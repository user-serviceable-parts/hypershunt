// Startup builders: helpers extracted from main.rs that turn parsed
// `config::*` types into the runtime objects each listener needs
// (authenticators, cert sources, ACME managers, upstream-TLS configs).
//
// Each function is independently testable.  The entry point in main.rs
// composes them in the right order, drops privileges between bind and
// spawn, and hands the results to `listener::run_*`.

use crate::cert::{self, acme::{AcmeConfig, AcmeManager}};
use crate::cert::acme::ChallengeMap;
use crate::cert::tls::CertSource;
use crate::config::{
    self, CertificateDef, ProxyConfig, TlsConfig, TlsListenerConfig,
};
use crate::auth;
use crate::metrics::Metrics;
use anyhow::Context;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Named-cert registry: shared across all listeners that name the
/// same certificate so renewals and OCSP staples appear in lockstep.
pub(crate) type CertRegistry = HashMap<String, CertSource>;

pub(crate) fn build_authenticator(
    backend: &Option<config::AuthBackend>,
) -> anyhow::Result<Arc<dyn auth::Authenticator>> {
    match backend {
        #[cfg(unix)]
        Some(config::AuthBackend::Pam { service }) => {
            tracing::info!(service, "auth: PAM");
            Ok(Arc::new(auth::PamAuthenticator::new(service.clone())))
        }
        Some(config::AuthBackend::Ldap(cfg)) => {
            tracing::info!(url = %cfg.url, "auth: LDAP");
            Ok(Arc::new(auth::LdapAuthenticator::new(cfg.clone())))
        }
        Some(config::AuthBackend::File(cfg)) => {
            tracing::info!(path = %cfg.path, "auth: file");
            Ok(Arc::new(auth::FileAuthenticator::new(cfg)?))
        }
        Some(config::AuthBackend::Subrequest(cfg)) => {
            tracing::info!(url = %cfg.url, "auth: subrequest");
            Ok(Arc::new(auth::SubrequestAuthenticator::new(cfg)?))
        }
        None => Ok(Arc::new(auth::AnonymousAuthenticator)),
        // On non-Unix builds, PAM is unavailable; fall through to anonymous.
        #[cfg(not(unix))]
        Some(config::AuthBackend::Pam { .. }) => {
            tracing::warn!(
                "PAM auth configured but not supported on this \
                 platform; falling back to anonymous"
            );
            Ok(Arc::new(auth::AnonymousAuthenticator))
        }
        // Jwt is handled before this function is called; the inner
        // back-end (if any) is built via a recursive call from main.
        Some(config::AuthBackend::Jwt { .. }) => {
            Ok(Arc::new(auth::AnonymousAuthenticator))
        }
        // OIDC authenticates via dedicated login/callback endpoints
        // dispatched in listener.rs -- it has nothing useful to do
        // when called from the lazy access-policy path, so the inner
        // authenticator is a placeholder that always returns Anonymous.
        Some(config::AuthBackend::Oidc(cfg)) => {
            tracing::info!(issuer = %cfg.issuer, "auth: OIDC");
            Ok(Arc::new(auth::OidcAuthenticator))
        }
    }
}

/// Build a `CertSource` for a listener: the hot-swappable TLS acceptor
/// for the TCP path, plus a watch channel publishing the underlying
/// cert+key pair so QUIC listeners can rebuild their own
/// `quinn::ServerConfig` on every renewal.
///
/// - `TlsConfig::Ref` is resolved by cloning the shared entry from
///   `registry`, so every listener that names the same cert observes
///   the same renewals on both TCP and QUIC paths.
/// - Inline ACME builds its own AcmeManager and spawns a per-listener
///   renewal loop (deduplication of inline blocks across listeners is
///   rejected at validation time).  Falls back to self-signed on
///   initial issuance failure and keeps retrying in the background.
/// - Inline files/self-signed seed the watch channel once and never
///   update it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_cert_source(
    tls_cfg: &TlsListenerConfig,
    tls_defaults: &config::TlsOptions,
    state_dir: Option<&PathBuf>,
    challenges: &ChallengeMap,
    cert_state: &cert::state::SharedCertState,
    accounts: &Arc<cert::acme_account::AccountStore>,
    registry: &CertRegistry,
    cert_key_mode: u32,
    alpn: Option<&[String]>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<(cert::tls::CertSource, Option<tokio::task::JoinHandle<()>>)> {
    if let TlsConfig::Ref(name) = &tls_cfg.cert {
        // Ref: lookup-only.  The cert source's renewal task (if any)
        // was already spawned and registered when the named cert
        // was built; nothing new to track here, so the second tuple
        // element is None.
        let src = registry
            .get(name)
            .cloned()
            .with_context(|| format!("unknown certificate '{name}'"))?;
        return Ok((src, None));
    }
    build_cert_source_from_source(
        &tls_cfg.cert,
        &tls_cfg.options,
        tls_defaults,
        state_dir,
        challenges,
        cert_state,
        accounts,
        cert_key_mode,
        alpn,
        metrics,
    )
    .await
}

/// Build a `CertSource` for a single concrete certificate source
/// (`Files`, `SelfSigned`, or `Acme`).  Shared by the named-cert
/// registry and the inline path in `build_cert_source`.
#[allow(clippy::too_many_arguments)]
async fn build_cert_source_from_source(
    cert: &TlsConfig,
    options: &config::TlsOptions,
    tls_defaults: &config::TlsOptions,
    state_dir: Option<&PathBuf>,
    challenges: &ChallengeMap,
    cert_state: &cert::state::SharedCertState,
    accounts: &Arc<cert::acme_account::AccountStore>,
    cert_key_mode: u32,
    alpn: Option<&[String]>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<(cert::tls::CertSource, Option<tokio::task::JoinHandle<()>>)> {
    match cert {
        TlsConfig::Acme {
            domains,
            name,
            email,
            staging,
            server,
            retry_interval_secs,
            challenge,
            dns_provider,
            profile,
            renew_before_secs,
        } => {
            let sd = state_dir
                .expect("state_dir required for ACME (validated earlier)");
            let resolved = options.resolve(tls_defaults);
            // TLS-ALPN-01 needs a shared store between the AcmeManager
            // (which publishes a challenge cert there during
            // validation) and the listener's rustls cert resolver.
            // Other challenge types leave it `None` so the listener
            // builds a regular `with_single_cert` ServerConfig.
            let alpn_store = if *challenge
                == crate::config::ChallengeKind::TlsAlpn01
            {
                Some(cert::acme_alpn::AlpnChallengeStore::new())
            } else {
                None
            };
            let acme_cfg = AcmeConfig {
                domains: domains.clone(),
                name: name.clone(),
                email: email.clone(),
                staging: *staging,
                server: server.clone(),
                state_dir: sd.clone(),
                retry_interval: Duration::from_secs(*retry_interval_secs),
                cert_key_mode,
                challenge: *challenge,
                dns_provider: dns_provider.clone(),
                profile: profile.clone(),
                renew_before: renew_before_secs.map(Duration::from_secs),
            };
            let mgr = Arc::new(
                match alpn_store.clone() {
                    Some(s) => AcmeManager::new_with_alpn_store(
                        acme_cfg,
                        challenges.clone(),
                        resolved,
                        s,
                        accounts.clone(),
                    ),
                    None => AcmeManager::new(
                        acme_cfg,
                        challenges.clone(),
                        resolved,
                        accounts.clone(),
                    ),
                }
                .with_cert_state(cert_state.clone())
                .with_metrics(metrics.clone()),
            );
            // Start on what is on disk, or on a self-signed stand-in,
            // and leave every exchange with the CA to the renewal
            // task.  Issuing here would deadlock: the CA validates
            // against listeners that only start once this returns.
            // The seed CertPair is whatever we actually serve, so
            // QUIC listeners always start with a working endpoint.
            let (initial_acc, mut initial_pair, fallback) =
                match mgr.current_acceptor() {
                    Some(acc) => {
                        let pair = mgr
                            .load_cert_pair()
                            .context("loading stored ACME cert pair")?;
                        (acc, pair, false)
                    }
                    None => {
                        tracing::warn!(
                            domains = ?domains,
                            "no usable ACME certificate stored; serving \
                             a self-signed one until the CA issues"
                        );
                        let (acc, pair) =
                            cert::tls::build_acceptor_with_pair_alpn(
                                &TlsListenerConfig {
                                    cert: TlsConfig::SelfSigned,
                                    options: options.clone(),
                                    mtls: None,
                                    ocsp: Default::default(),
                                },
                                tls_defaults,
                                alpn,
                            )
                            .context("building self-signed fallback")?;
                        (acc, pair, true)
                    }
                };
            // The rustls resolver answers `acme-tls/1` handshakes
            // from this store, so it goes with either certificate.
            initial_pair.alpn_store = alpn_store.clone();
            let acc = Arc::new(ArcSwap::new(Arc::new(initial_acc)));
            let (cert_tx, cert_rx) =
                tokio::sync::watch::channel(Arc::new(initial_pair));
            let cert_tx = Arc::new(ArcSwap::new(Arc::new(cert_tx)));
            // Capture the renewal loop's JoinHandle so the caller
            // can abort it when its lifetime ends (named cert
            // removed via SIGHUP, or the owning listener removed).
            // Letting this drop would leak the task -- it'd keep
            // refreshing forever, hitting ACME server rate limits
            // for a cert nobody serves any more.
            let renewal_handle = crate::task::spawn_supervised(
                "acme.renewal",
                {
                    let mgr = mgr.clone();
                    let acc = acc.clone();
                    let cert_tx = cert_tx.clone();
                    async move {
                        let tx = (**cert_tx.load()).clone();
                        mgr.renewal_loop(acc, tx, fallback).await
                    }
                },
            );
            Ok((
                cert::tls::CertSource { tls: acc, cert_rx, cert_tx },
                Some(renewal_handle),
            ))
        }
        TlsConfig::Files { .. } | TlsConfig::SelfSigned => {
            // Static cert sources: build once, seed the watch channel
            // with the resulting pair, and never update it.  Listeners
            // (TCP and QUIC) subscribing to this CertSource will see
            // the seed value and no further updates.
            let inline = TlsListenerConfig {
                cert: cert.clone(),
                options: options.clone(),
                mtls: None,
                ocsp: Default::default(),
            };
            let (initial, pair) = cert::tls::build_acceptor_with_pair_alpn(
                &inline,
                tls_defaults,
                alpn,
            )?;
            let (cert_tx, cert_rx) =
                tokio::sync::watch::channel(Arc::new(pair));
            Ok((
                cert::tls::CertSource {
                    tls: Arc::new(ArcSwap::new(Arc::new(initial))),
                    cert_rx,
                    cert_tx: Arc::new(ArcSwap::new(Arc::new(cert_tx))),
                },
                None,
            ))
        }
        TlsConfig::Ref(_) => {
            unreachable!("Ref resolved by caller before this point")
        }
    }
}

/// Build the registry of named certificate acceptors.  Each top-level
/// `certificate` definition yields one entry, regardless of how many
/// listeners later reference it.
///
/// Per-cert TLS options (cipher/version) fall back to the global
/// `tls-defaults` block here.  Listener-level overrides apply only to
/// the inline path; named certs intentionally do not carry their own
/// options because the same cert may be terminated by listeners with
/// differing TLS profiles.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_cert_registry(
    defs: &[CertificateDef],
    tls_defaults: &config::TlsOptions,
    state_dir: Option<&PathBuf>,
    challenges: &ChallengeMap,
    cert_state: &cert::state::SharedCertState,
    accounts: &Arc<cert::acme_account::AccountStore>,
    cert_key_mode: u32,
    // Reuse cache: for any name found in `existing` whose
    // Debug-fingerprint in `existing_sources` matches the new
    // source, the existing CertSource is cloned forward instead of
    // rebuilt.  Skips re-issuing ACME certs across SIGHUP.  Pass
    // an empty map at startup.
    existing: &CertRegistry,
    existing_sources: &std::collections::HashMap<String, String>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<(
    CertRegistry,
    // Per-cert ACME renewal handles, keyed by cert name.  The
    // SIGHUP reload path aborts these on cert removal so the
    // task doesn't keep refreshing a cert nobody references.
    HashMap<String, tokio::task::JoinHandle<()>>,
)> {
    let mut registry = HashMap::new();
    let mut handles: HashMap<String, tokio::task::JoinHandle<()>> =
        HashMap::new();
    for def in defs {
        // Carry forward unchanged entries: same name + same source
        // (compared by Debug fingerprint).  Avoids re-issuing ACME
        // certs on every SIGHUP and keeps the existing renewal
        // task / cert_rx wiring alive for any listener that was
        // already using this cert.
        let source_fp = format!("{:?}", def.source);
        if let Some(prev_fp) = existing_sources.get(&def.name)
            && *prev_fp == source_fp
            && let Some(prev_source) = existing.get(&def.name)
        {
            registry.insert(def.name.clone(), prev_source.clone());
            continue;
        }
        // Named certs are listener-agnostic, so there is no listener
        // ALPN to forward into a self-signed fallback.  The fallback
        // path only fires when there is no usable ACME certificate
        // on disk; the issued one arrives via the watch channel.
        let (cert_source, renewal_handle) = build_cert_source_from_source(
            &def.source,
            &Default::default(),
            tls_defaults,
            state_dir,
            challenges,
            cert_state,
            accounts,
            cert_key_mode,
            None,
            metrics,
        )
        .await
        .with_context(|| {
            format!("building certificate '{}'", def.name)
        })?;
        registry.insert(def.name.clone(), cert_source);
        if let Some(h) = renewal_handle {
            handles.insert(def.name.clone(), h);
        }
    }
    Ok((registry, handles))
}

/// Build the upstream TLS client for a stream proxy.  Returns `None`
/// when the proxy has no `upstream_tls`.
pub(crate) fn build_upstream_tls(
    proxy: &ProxyConfig,
) -> anyhow::Result<Option<crate::upstream_tls::UpstreamTls>> {
    proxy
        .upstream_tls
        .as_ref()
        .map(crate::upstream_tls::build_upstream_tls)
        .transpose()
        .with_context(|| {
            format!("stream proxy to {}", proxy.upstream)
        })
}

#[cfg(test)]
mod acme_startup_tests {
    use super::*;
    use crate::cert::acme_client::testca::DIRECTORY;
    use crate::cert::acme_client::{Method, Reply, Transport};
    use crate::config::Config;

    /// A CA that accepts the connection and never answers.
    struct HungCa;

    #[async_trait::async_trait]
    impl Transport for HungCa {
        async fn send(&self, _: Method, _: &str) -> anyhow::Result<Reply> {
            std::future::pending().await
        }
    }

    /// Building the registry runs before any listener accepts, so it
    /// must not depend on the CA: validation needs those listeners.
    #[tokio::test]
    async fn registry_does_not_wait_for_the_ca() {
        crate::test::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_path_buf();
        let defs = Config::parse(&format!(
            r#"
            server state-dir="{}"
            certificate "c" {{
                tls "acme" server="{DIRECTORY}" {{ domain "a.example" }}
            }}
            listener "tcp://127.0.0.1:0" {{ tls "ref" name="c" }}
            vhost "a.example" {{ location "/" {{ respond "x" }} }}
            "#,
            state_dir.display()
        ))
        .unwrap()
        .certificates;
        let accounts = Arc::new(
            cert::acme_account::AccountStore::with_transport(
                &state_dir,
                Arc::new(HungCa),
            ),
        );
        let challenges = ChallengeMap::default();
        let cert_state = cert::state::SharedCertState::default();
        let metrics = Arc::new(Metrics::new());
        let (none, no_fps) = (CertRegistry::new(), HashMap::new());
        let (registry, handles) = tokio::time::timeout(
            Duration::from_secs(20),
            build_cert_registry(
                &defs,
                &Default::default(),
                Some(&state_dir),
                &challenges,
                &cert_state,
                &accounts,
                0o600,
                &none,
                &no_fps,
                &metrics,
            ),
        )
        .await
        .expect("startup waited for the CA")
        .unwrap();
        assert!(registry.contains_key("c"));
        handles.values().for_each(|h| h.abort());
    }
}
