// ACME certificate management (Let's Encrypt / HTTP-01 challenge).
// AcmeManager acquires an initial certificate at startup and renews it
// in a background task once the cert enters its renewal window: the
// configured `renew-before`, or by default the smaller of 30 days and a
// third of the cert's validity (so short-lived profiles work unaided).

/// Fixed tracing target for ACME issuance/renewal events, so operators
/// can filter this stream regardless of internal module moves.
const TARGET: &str = "hypershunt::acme";

use crate::config::TlsOptions;
use crate::cert::tls;
use crate::metrics::Metrics;
use anyhow::{Context, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use crate::cert::acme_account::AccountStore;
use crate::cert::acme_client::{
    self, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING, Status,
};
use rcgen::{CertificateParams, DistinguishedName};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::tls_io::TlsAcceptor;

// Shared challenge token storage.
// Key = token, value = key_authorization.  Populated during HTTP-01
// validation; read by HypershuntService on /.well-known/acme-challenge/*.
pub type ChallengeMap = Arc<Mutex<HashMap<String, String>>>;

// -- Provisioner trait ---------------------------------------------

// Handles the ACME protocol and returns the issued cert + private key
// as PEM strings.  Receives the challenge map to register HTTP-01
// tokens during validation.
//
// The trait lets us swap in a MockProvisioner in tests without touching
// the network.
#[async_trait]
pub(crate) trait Provisioner: Send + Sync {
    async fn provision(
        &self,
        domains: &[String],
        challenges: &ChallengeMap,
    ) -> anyhow::Result<(String, String)>; // (cert_pem, key_pem)
}

// -- Config --------------------------------------------------------

pub struct AcmeConfig {
    // All domains become SANs in the issued cert.  First is primary.
    pub domains: Vec<String>,
    // Storage directory name; defaults to domains[0] if None.
    pub name: Option<String>,
    pub email: Option<String>,
    // Use Let's Encrypt staging directory when true.
    pub staging: bool,
    // Override the ACME directory URL.
    pub server: Option<String>,
    pub state_dir: PathBuf,
    // How long to wait between retries after a failed acquisition.
    pub retry_interval: Duration,
    // Unix file mode for key.pem. Default 0o600; set to 0o640 to allow
    // group-readable certs. The account key is always 0o600.
    pub cert_key_mode: u32,
    // Which ACME challenge type to perform.  HTTP-01 keeps the old
    // behaviour; DNS-01 needs a `dns_provider`; TLS-ALPN-01 only works
    // when the TLS listener terminates the cert's hostnames.
    pub challenge: crate::config::ChallengeKind,
    // DNS-01 provider config (only consulted when `challenge ==
    // Dns01`).  Parser already enforces presence in that case.
    pub dns_provider: Option<crate::config::DnsProviderConfig>,
    // ACME profile to request on each order; None = CA default.
    pub profile: Option<String>,
    // Explicit renewal window; None = adaptive (see
    // `renewal_window_secs`).
    pub renew_before: Option<Duration>,
}

// Upper bound of the adaptive renewal window.  Matches the historical
// fixed 30-day behaviour for the usual 90-day certificates.
const MAX_RENEWAL_WINDOW_SECS: i64 = 30 * 24 * 3600;

impl AcmeConfig {
    // Resolved storage directory name.
    pub fn cert_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.domains[0])
    }

    // Effective ACME server URL.
    //
    // Priority: explicit server= > staging flag or HYPERSHUNT_ACME_STAGING
    // env var > Let's Encrypt production.
    //
    // Setting HYPERSHUNT_ACME_STAGING=1 in the environment forces staging
    // without changing the config file -- useful during testing.
    pub fn acme_server_url(&self) -> &str {
        if let Some(ref url) = self.server {
            return url.as_str();
        }
        let env_staging = std::env::var("HYPERSHUNT_ACME_STAGING").is_ok();
        if self.staging || env_staging {
            LETS_ENCRYPT_STAGING
        } else {
            LETS_ENCRYPT_PRODUCTION
        }
    }

    fn is_staging(&self) -> bool {
        self.staging || std::env::var("HYPERSHUNT_ACME_STAGING").is_ok()
    }
}

// -- AcmeManager --------------------------------------------------

pub struct AcmeManager {
    config: AcmeConfig,
    challenges: ChallengeMap,
    tls_opts: TlsOptions,
    provisioner: Arc<dyn Provisioner>,
    cert_state: Option<crate::cert::state::SharedCertState>,
    /// Shared with the TLS listener's cert resolver when the
    /// challenge type is TLS-ALPN-01.  Carried here so every cert
    /// pair we publish from the renewal loop also points at the
    /// store; otherwise the resolver would lose its ALPN-01 hook
    /// after the first renewal.
    alpn_store: Option<crate::cert::acme_alpn::AlpnChallengeStore>,
    /// Optional metrics sink for issuance/renewal event counters.
    /// `None` in tests and until `with_metrics` is called.
    metrics: Option<Arc<Metrics>>,
}

impl AcmeManager {
    // Production constructor -- uses the real ACME protocol.
    pub fn new(
        config: AcmeConfig,
        challenges: ChallengeMap,
        tls_opts: TlsOptions,
        accounts: Arc<AccountStore>,
    ) -> Self {
        let dns_provider = config
            .dns_provider
            .as_ref()
            .map(crate::dns_provider::build)
            .transpose()
            .expect("dns provider build failed (validated at config-time)");
        let provisioner = Arc::new(RealProvisioner {
            server_url: config.acme_server_url().to_owned(),
            email: config.email.clone(),
            accounts,
            challenge: config.challenge,
            dns_provider,
            alpn_store: None,
            profile: config.profile.clone(),
            crypto_profile: tls_opts.crypto_profile.unwrap_or_default(),
        });
        Self::with_provisioner(config, challenges, tls_opts, provisioner)
    }

    /// Production constructor that also wires up the TLS-ALPN-01
    /// challenge store.  The store is shared with the listener's
    /// rustls cert resolver so a handshake carrying the
    /// `acme-tls/1` ALPN gets the validation cert instead of the
    /// production one.  No-op when the configured challenge isn't
    /// TLS-ALPN-01.
    pub fn new_with_alpn_store(
        config: AcmeConfig,
        challenges: ChallengeMap,
        tls_opts: TlsOptions,
        alpn_store: crate::cert::acme_alpn::AlpnChallengeStore,
        accounts: Arc<AccountStore>,
    ) -> Self {
        let dns_provider = config
            .dns_provider
            .as_ref()
            .map(crate::dns_provider::build)
            .transpose()
            .expect("dns provider build failed (validated at config-time)");
        let provisioner = Arc::new(RealProvisioner {
            server_url: config.acme_server_url().to_owned(),
            email: config.email.clone(),
            accounts,
            challenge: config.challenge,
            dns_provider,
            alpn_store: Some(alpn_store.clone()),
            profile: config.profile.clone(),
            crypto_profile: tls_opts.crypto_profile.unwrap_or_default(),
        });
        let mut mgr = Self::with_provisioner(
            config, challenges, tls_opts, provisioner,
        );
        mgr.alpn_store = Some(alpn_store);
        mgr
    }

    // Inject a custom provisioner -- used in tests.
    pub(crate) fn with_provisioner(
        config: AcmeConfig,
        challenges: ChallengeMap,
        tls_opts: TlsOptions,
        provisioner: Arc<dyn Provisioner>,
    ) -> Self {
        if config.is_staging() {
            tracing::info!(target: TARGET,
                cert = config.cert_name(),
                "ACME staging mode -- \
                 certificates are NOT trusted by browsers"
            );
        }
        Self {
            config,
            challenges,
            tls_opts,
            provisioner,
            cert_state: None,
            alpn_store: None,
            metrics: None,
        }
    }

    // Attach a shared cert-state sink so the status page can show
    // expiry countdowns.  Called from main.rs after construction,
    // before spawning the renewal loop.
    pub fn with_cert_state(
        mut self,
        state: crate::cert::state::SharedCertState,
    ) -> Self {
        self.cert_state = Some(state);
        self
    }

    /// Attach the shared metrics so issuance/renewal events are
    /// counted.  Chained alongside `with_cert_state` at construction.
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Increment one ACME event counter when a metrics sink is
    /// attached; a no-op otherwise (tests, or before `with_metrics`).
    fn count(
        &self,
        sel: impl Fn(&Metrics) -> &std::sync::atomic::AtomicU64,
    ) {
        if let Some(m) = &self.metrics {
            sel(m).fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // Return the directory where cert.pem and key.pem are stored.
    fn cert_dir(&self) -> PathBuf {
        self.config
            .state_dir
            .join("certs")
            .join(self.config.cert_name())
    }

    // Verify the state directory is writable *before* any rate-limited
    // ACME network call.  A read-only / mis-owned state dir is our
    // fault, not the CA's; discovering it only after issuance would
    // waste a rate-limited request.  Probes both the cert directory's
    // parent ({state_dir}/certs, where cert.pem/key.pem land) and the
    // state dir itself (under which acme/account-key.pem is written).
    async fn preflight_state_writable(&self) -> anyhow::Result<()> {
        let certs_dir = self.config.state_dir.join("certs");
        // create_dir_all is a no-op on an existing dir, so it can't
        // prove writability on its own -- follow it with a real probe
        // write that would catch an existing-but-read-only directory.
        tokio::fs::create_dir_all(&certs_dir).await.with_context(|| {
            format!("creating ACME cert directory {}", certs_dir.display())
        })?;
        probe_writable(&certs_dir, self.config.cert_name()).await?;
        probe_writable(&self.config.state_dir, self.config.cert_name())
            .await?;
        Ok(())
    }

    /// An acceptor on the stored certificate, if there is one that
    /// loads and has not expired -- even one that is due for
    /// replacement, which is `renewal_loop`'s business.
    ///
    /// Never contacts the CA.  Startup calls this before any listener
    /// accepts, and an HTTP-01 or TLS-ALPN-01 validation needs those
    /// listeners: waiting here for an issuance would hold the whole
    /// server down until the CA gave up on it.
    pub fn current_acceptor(&self) -> Option<TlsAcceptor> {
        let acceptor = self.unexpired_acceptor()?;
        self.publish_cert_state();
        Some(acceptor)
    }

    // Background task: issue at once if the certificate needs it,
    // then renew on schedule, or retry after failure.
    //
    // `fallback` says the listeners started on a self-signed
    // certificate because there was no usable one on disk.  The first
    // attempt then runs whatever the stored files say: they may be
    // present and unexpired but not loadable.
    //
    // The first attempt does not wait for the listeners.  Their
    // sockets are bound before this task exists, so a validation
    // request that beats the accept loop sits in the backlog.
    pub async fn renewal_loop(
        self: Arc<Self>,
        acceptor: Arc<ArcSwap<TlsAcceptor>>,
        cert_tx: tokio::sync::watch::Sender<Arc<tls::CertPair>>,
        fallback: bool,
    ) {
        // Until a certificate has been issued this is an issuance, to
        // the metrics, and not a renewal.
        let mut issuing = fallback;
        let mut sleep = if fallback || self.cert_needs_renewal() {
            Duration::ZERO
        } else {
            self.time_until_renewal()
        };
        loop {
            tracing::info!(target: TARGET,
                cert = self.config.cert_name(),
                sleep_secs = sleep.as_secs(),
                "ACME: next attempt scheduled"
            );
            tokio::time::sleep(sleep).await;

            match self.weak_key() {
                Some(key) => tracing::info!(target: TARGET,
                    domains = ?self.config.domains,
                    key = %key,
                    "reissuing ACME certificate: key is below the \
                     P-384 minimum"
                ),
                None => tracing::info!(target: TARGET,
                    domains = ?self.config.domains,
                    "acquiring ACME certificate"
                ),
            }
            match self.acquire_and_activate(&acceptor, &cert_tx).await {
                Ok(()) => {
                    self.count(|m| {
                        if issuing {
                            &m.acme_issuances_total
                        } else {
                            &m.acme_renewals_total
                        }
                    });
                    issuing = false;
                    sleep = self.time_until_renewal();
                    tracing::info!(target: TARGET,
                        cert = self.config.cert_name(),
                        "ACME certificate acquired and activated"
                    );
                }
                Err(e) => {
                    self.count(|m| {
                        if issuing {
                            &m.acme_issuance_failures_total
                        } else {
                            &m.acme_renewal_failures_total
                        }
                    });
                    sleep = self.config.retry_interval;
                    tracing::warn!(target: TARGET,
                        cert = self.config.cert_name(),
                        retry_secs = sleep.as_secs(),
                        "ACME certificate acquisition failed: {e:#}; \
                         keeping the certificate in service and retrying"
                    );
                }
            }
        }
    }

    // Issue a certificate and swap it in.  On any error the one in
    // service stays there.
    async fn acquire_and_activate(
        &self,
        acceptor: &ArcSwap<TlsAcceptor>,
        cert_tx: &tokio::sync::watch::Sender<Arc<tls::CertPair>>,
    ) -> anyhow::Result<()> {
        self.acquire_cert().await?;
        // Load the fresh pair once; reuse for both the TLS acceptor
        // (TCP path) and the watch publication (QUIC subscribers).
        let mut pair = self
            .load_cert_pair()
            .context("loading the new ACME certificate")?;
        pair.alpn_store = self.alpn_store.clone();
        let new_acc = tls::make_acceptor_from_refs(
            &pair.chain,
            &pair.key,
            &self.tls_opts,
        )
        .context("building an acceptor from the new ACME certificate")?;
        acceptor.store(Arc::new(new_acc));
        // send_replace, not send: the value must be updated even when
        // no listener has subscribed yet, which is possible now that
        // the first issuance runs alongside startup.
        cert_tx.send_replace(Arc::new(pair));
        self.publish_cert_state();
        Ok(())
    }

    // Seconds before expiry at which renewal should start.
    //
    // Default is adaptive: a third of the cert's validity, capped at
    // 30 days.  That reproduces the old fixed 30-day behaviour for
    // 90-day certs while giving a 6-day short-lived cert a 2-day
    // window instead of one that is always "already due".  An
    // explicit `renew-before` wins unless it is at least as long as
    // the validity itself, which would make the cert perpetually due
    // and spin the renewal loop at its 60-second floor; that case
    // falls back to the adaptive rule with a warning.
    pub(crate) fn renewal_window_secs(&self, pem: &[u8]) -> i64 {
        let validity = match (
            cert_not_before_timestamp(pem),
            cert_expiry_timestamp(pem),
        ) {
            (Ok(nb), Ok(na)) if na > nb => na - nb,
            // Unparseable or degenerate cert: any window will do,
            // the callers treat it as needing renewal anyway.
            _ => return MAX_RENEWAL_WINDOW_SECS,
        };
        let adaptive = (validity / 3).clamp(1, MAX_RENEWAL_WINDOW_SECS);
        match self.config.renew_before {
            Some(d) => {
                let explicit = d.as_secs().min(i64::MAX as u64) as i64;
                if explicit >= validity {
                    tracing::warn!(target: TARGET,
                        cert = self.config.cert_name(),
                        renew_before_secs = explicit,
                        validity_secs = validity,
                        "renew-before is not shorter than the \
                         certificate's validity; using {adaptive}s"
                    );
                    adaptive
                } else {
                    explicit
                }
            }
            None => adaptive,
        }
    }

    // The stored certificate's key kind when it is under the floor
    // for keys hypershunt holds, e.g. the P-256 key every release
    // before the P-384 default requested.  Such a certificate is
    // replaced at once rather than at its renewal window.
    fn weak_key(&self) -> Option<String> {
        let pem = std::fs::read(self.cert_dir().join("cert.pem")).ok()?;
        weak_key_in_pem(&pem)
    }

    // An acceptor on the stored certificate, if there is one that
    // loads under this listener's options and has not expired.
    fn unexpired_acceptor(&self) -> Option<TlsAcceptor> {
        let pem = std::fs::read(self.cert_dir().join("cert.pem")).ok()?;
        let expiry = cert_expiry_timestamp(&pem).ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if expiry <= now {
            return None;
        }
        self.build_acceptor().ok()
    }

    // True if no cert exists, it is inside its renewal window, or its
    // key is under the floor.
    pub(crate) fn cert_needs_renewal(&self) -> bool {
        let cert_path = self.cert_dir().join("cert.pem");
        if !cert_path.exists() {
            return true;
        }
        let Ok(pem) = std::fs::read(cert_path) else {
            return true;
        };
        if weak_key_in_pem(&pem).is_some() {
            return true;
        }
        match cert_expiry_timestamp(&pem) {
            Ok(expiry) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                expiry - now < self.renewal_window_secs(&pem)
            }
            Err(_) => true,
        }
    }

    // Duration to sleep before the next renewal attempt.
    // Targets the start of the renewal window; minimum 60 seconds.
    pub(crate) fn time_until_renewal(&self) -> Duration {
        let cert_path = self.cert_dir().join("cert.pem");
        let Ok(pem) = std::fs::read(cert_path) else {
            return Duration::from_secs(60);
        };
        let Ok(expiry) = cert_expiry_timestamp(&pem) else {
            return Duration::from_secs(60);
        };
        // Still on a weak key means the reissue at startup failed;
        // do not wait for the renewal window to try again.
        if weak_key_in_pem(&pem).is_some() {
            return Duration::from_secs(60);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let renewal_at = expiry - self.renewal_window_secs(&pem);
        let secs = (renewal_at - now).max(60);
        Duration::from_secs(secs as u64)
    }

    // Build a TlsAcceptor from stored cert+key.
    fn build_acceptor(&self) -> anyhow::Result<TlsAcceptor> {
        let dir = self.cert_dir();
        let (chain, key) = tls::load_cert_and_key(
            &dir.join("cert.pem"),
            &dir.join("key.pem"),
        )?;
        tls::make_acceptor(chain, key, &self.tls_opts)
    }

    // Load the stored cert+key as a `CertPair`, the canonical
    // representation shared between the TCP TLS acceptor and the QUIC
    // server config.  Used by `renewal_loop` to publish a fresh pair on
    // every rotation so subscribers (e.g. quinn::Endpoint) can rebuild
    // their own protocol-specific config without re-reading from disk.
    pub(crate) fn load_cert_pair(&self) -> anyhow::Result<tls::CertPair> {
        let dir = self.cert_dir();
        let (chain, key) = tls::load_cert_and_key(
            &dir.join("cert.pem"),
            &dir.join("key.pem"),
        )?;
        Ok(tls::CertPair {
            chain,
            key,
            alpn_store: None,
            ocsp: Vec::new(),
        })
    }

    // Publish the current cert's expiry into the shared state so the
    // status page can display countdown timers.  No-op if no sink is
    // configured or if the cert file cannot be read/parsed.
    fn publish_cert_state(&self) {
        let Some(ref shared) = self.cert_state else {
            return;
        };
        let cert_path = self.cert_dir().join("cert.pem");
        let Ok(pem) = std::fs::read(&cert_path) else {
            return;
        };
        let Ok(expiry_ts) = cert_expiry_timestamp(&pem) else {
            return;
        };
        let next_renewal_ts = expiry_ts - self.renewal_window_secs(&pem);
        let entry = crate::cert::state::CertState {
            domains: self.config.domains.clone(),
            expiry_ts,
            next_renewal_ts,
        };
        match shared.write() {
            Ok(mut v) => {
                let key = &self.config.domains;
                if let Some(e) = v.iter_mut().find(|c| &c.domains == key) {
                    *e = entry;
                } else {
                    v.push(entry);
                }
            }
            Err(e) => {
                tracing::warn!(target: TARGET, "cert_state lock poisoned: {e}");
            }
        }
    }

    // Acquire a certificate via the provisioner and persist it.
    async fn acquire_cert(&self) -> anyhow::Result<()> {
        // Fail before contacting the CA if we can't persist the result
        // -- issuance is rate-limited, so don't spend a request we are
        // unable to keep.
        if let Err(e) = self.preflight_state_writable().await {
            tracing::error!(target: TARGET,
                cert = self.config.cert_name(),
                state_dir = %self.config.state_dir.display(),
                "ACME aborted before contacting the CA: state directory \
                 is not writable: {e:#}"
            );
            return Err(e).context("ACME state-directory pre-flight");
        }

        let (cert_pem, key_pem) = self
            .provisioner
            .provision(&self.config.domains, &self.challenges)
            .await?;

        atomic_write_cert_dir(
            &self.cert_dir(),
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            self.config.cert_key_mode,
        )
        .await?;

        // Warn if the cert's notBefore is in the future (typically a
        // sign of clock skew between the server and the CA).  We serve
        // the cert immediately regardless rather than sleeping, because
        // TLS clients generally tolerate a small skew and sleeping here
        // would delay the service unnecessarily.
        warn_if_not_yet_valid(cert_pem.as_bytes());

        Ok(())
    }
}

// Confirm `dir` accepts writes by creating then removing a probe file.
// The cert name disambiguates concurrent managers (one per named cert)
// so their probes never collide.
async fn probe_writable(
    dir: &std::path::Path,
    cert_name: &str,
) -> anyhow::Result<()> {
    let probe = dir.join(format!(".hypershunt-acme-probe.{cert_name}"));
    tokio::fs::write(&probe, b"").await.with_context(|| {
        format!("state directory {} is not writable", dir.display())
    })?;
    // Best-effort cleanup; a leftover empty probe file is harmless.
    tokio::fs::remove_file(&probe).await.ok();
    Ok(())
}

// -- Atomic cert directory writer ----------------------------------

// Write cert_pem + key_pem into a staging directory, then move it
// over `dir` in two renames.
//
// This guarantees that readers never see a cert/key mismatch: either
// the old pair is intact or the new pair is, never a mix.  Linux's
// rename(2) cannot move a directory over a non-empty one, so we shift
// the live dir aside first.  The two-rename gap is a few microseconds;
// a crash there causes build_acceptor to fail on restart, which
// triggers a clean ACME reacquisition rather than serving mismatched
// files.
async fn atomic_write_cert_dir(
    dir: &std::path::Path,
    cert_pem: &[u8],
    key_pem: &[u8],
    mode: u32,
) -> anyhow::Result<()> {
    let parent = dir.parent().context("cert dir has no parent")?;
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("cert dir name is not valid UTF-8")?;
    let staging = parent.join(format!("{name}.new"));
    let old = parent.join(format!("{name}.old"));

    // Remove any leftover staging dir from a prior interrupted attempt.
    tokio::fs::remove_dir_all(&staging).await.ok();
    tokio::fs::create_dir_all(&staging)
        .await
        .context("creating staging directory")?;
    tokio::fs::write(staging.join("cert.pem"), cert_pem)
        .await
        .context("writing cert.pem to staging")?;
    write_private_file(&staging.join("key.pem"), key_pem, mode)
        .await
        .context("writing key.pem to staging")?;

    // Shift the live directory aside, then move staging into place.
    if dir.exists() {
        tokio::fs::remove_dir_all(&old).await.ok();
        tokio::fs::rename(dir, &old)
            .await
            .context("moving live cert dir aside")?;
    }
    tokio::fs::rename(&staging, dir)
        .await
        .context("moving staging cert dir into place")?;
    tokio::fs::remove_dir_all(&old).await.ok();

    Ok(())
}

// -- Real ACME provisioner ---------------------------------------

/// Trim a leading `*.` so DNS-01 publishes the TXT record under the
/// base domain.  The client reports a wildcard authorization as the
/// literal `*.example.com`; the TXT record goes on
/// `_acme-challenge.example.com`.
fn trim_wildcard(domain: &str) -> &str {
    domain.strip_prefix("*.").unwrap_or(domain)
}

/// Per-order cleanup bookkeeping.  Records which HTTP tokens, DNS
/// records, or ALPN SNIs we installed so we can tear them all down
/// in one place after the order completes (or fails).
#[derive(Default)]
struct ChallengeCleanup {
    http_tokens: Vec<String>,
    dns_records: Vec<(
        Arc<dyn crate::dns_provider::DnsProvider>,
        String,
        String,
    )>,
    alpn_snis: Vec<(crate::cert::acme_alpn::AlpnChallengeStore, String)>,
}

impl ChallengeCleanup {
    async fn run(self, challenges: &ChallengeMap) {
        if !self.http_tokens.is_empty() {
            let mut map =
                challenges.lock().unwrap_or_else(|p| p.into_inner());
            for t in &self.http_tokens {
                map.remove(t);
            }
        }
        for (store, sni) in &self.alpn_snis {
            store.remove(sni);
        }
        for (provider, fqdn, value) in &self.dns_records {
            if let Err(e) =
                provider.clear_txt(fqdn, value).await
            {
                tracing::warn!(target: TARGET,
                    fqdn = %fqdn,
                    "DNS-01: failed to clear TXT record: {e:#}"
                );
            }
        }
    }
}

struct RealProvisioner {
    server_url: String,
    email: Option<String>,
    // Process-wide account key + per-directory registrations.
    accounts: Arc<AccountStore>,
    // Which ACME challenge to perform.  Defaults to HTTP-01 for
    // backwards compatibility with every config that pre-dates the
    // multi-challenge support.
    challenge: crate::config::ChallengeKind,
    // DNS-01: provider that publishes / clears TXT records.  Built
    // by `dns_provider::build` at AcmeManager construction time.
    dns_provider:
        Option<Arc<dyn crate::dns_provider::DnsProvider>>,
    // TLS-ALPN-01: per-listener challenge cert store the rustls
    // resolver reads on every handshake.  AcmeManager publishes a
    // cert here before set_ready() and clears it after validation.
    alpn_store: Option<crate::cert::acme_alpn::AlpnChallengeStore>,
    // Certificate profile to request; validated against the CA's
    // advertised list before ordering so a typo fails with the real
    // choices rather than an opaque CA error.
    profile: Option<String>,
    // The listener's `crypto-profile`: decides the kind of key made
    // for the certificate and for a TLS-ALPN-01 challenge, since a
    // CNSA listener loads no key outside its profile.
    crypto_profile: crate::config::CryptoProfile,
}

#[async_trait]
impl Provisioner for RealProvisioner {
    async fn provision(
        &self,
        domains: &[String],
        challenges: &ChallengeMap,
    ) -> anyhow::Result<(String, String)> {
        let account = self
            .accounts
            .account(&self.server_url, self.email.as_deref())
            .await?;

        if let Some(profile) = self.profile.as_deref() {
            let advertised = account.profiles();
            if advertised.is_empty() {
                bail!(
                    "profile {profile:?} requested but the CA does not \
                     advertise any certificate profiles"
                );
            }
            if !advertised.contains(&profile) {
                bail!(
                    "profile {profile:?} is not offered by the CA; \
                     advertised profiles: {}",
                    advertised.join(", ")
                );
            }
            tracing::info!(target: TARGET, profile,
                "requesting ACME certificate profile");
        }
        let mut order = account
            .new_order(domains, self.profile.as_deref())
            .await
            .context("creating ACME order")?;

        // Register one challenge per identifier, branching on which
        // type the operator selected.  Cleanup state per challenge
        // type is captured in `cleanup` so we can tear everything
        // down regardless of how validation ended.
        let mut cleanup = ChallengeCleanup::default();
        for authz_url in order.authorizations.clone() {
            let authz = account
                .authorization(&authz_url)
                .await
                .context("fetching authorization")?;
            if authz.status == Status::Valid {
                continue;
            }
            let domain = authz.domain.clone();
            let acme_type = match self.challenge {
                crate::config::ChallengeKind::Http01 => "http-01",
                crate::config::ChallengeKind::Dns01 => "dns-01",
                crate::config::ChallengeKind::TlsAlpn01 => "tls-alpn-01",
            };
            let challenge = authz.challenge(acme_type).with_context(|| {
                format!(
                    "no {acme_type} challenge for '{domain}' \
                     (CA may not offer this type)"
                )
            })?;
            let key_auth = account.key_authorization(&challenge.token);
            match self.challenge {
                crate::config::ChallengeKind::Http01 => {
                    let token = challenge.token.clone();
                    let value = key_auth.as_str().to_owned();
                    challenges
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(token.clone(), value);
                    cleanup.http_tokens.push(token);
                }
                crate::config::ChallengeKind::Dns01 => {
                    let provider = self.dns_provider.as_ref().context(
                        "DNS-01 selected but no dns-provider configured \
                         (parser should have caught this)",
                    )?;
                    // RFC 8555 §8.4: record name is
                    // _acme-challenge.<domain>; value is the base64url
                    // SHA-256 of the key authorization.
                    let fqdn =
                        format!("_acme-challenge.{}", trim_wildcard(&domain));
                    let value = key_auth.dns_value();
                    provider.set_txt(&fqdn, &value).await.with_context(
                        || format!("publishing TXT for {fqdn}"),
                    )?;
                    cleanup.dns_records.push((
                        provider.clone(),
                        fqdn,
                        value,
                    ));
                }
                crate::config::ChallengeKind::TlsAlpn01 => {
                    let store = self.alpn_store.as_ref().context(
                        "TLS-ALPN-01 selected but no challenge store \
                         attached (use AcmeManager::new_with_alpn_store)",
                    )?;
                    let digest = key_auth.digest();
                    let ck = crate::cert::acme_alpn::build_challenge_cert(
                        &domain,
                        digest.as_ref(),
                        self.crypto_profile,
                    )
                    .context("building TLS-ALPN-01 challenge cert")?;
                    store.put(domain.clone(), ck);
                    cleanup.alpn_snis.push((store.clone(), domain));
                }
            }
            account
                .challenge_ready(challenge)
                .await
                .context("setting challenge ready")?;
        }
        // DNS-01 records need a propagation window before the CA's
        // resolvers will see them.  This is a coarse default; slow
        // providers can extend `retry-interval` to absorb a longer
        // wait on the next attempt.
        if self.challenge == crate::config::ChallengeKind::Dns01
            && !cleanup.dns_records.is_empty()
        {
            tokio::time::sleep(
                crate::dns_provider::DEFAULT_PROPAGATION_WAIT,
            )
            .await;
        }

        // Tear down challenge state however validation ended.
        let validated = await_validation(&account, &mut order).await;
        cleanup.run(challenges).await;
        validated?;

        // Generate a key pair of the profile's kind, submit the CSR,
        // and retrieve the cert.
        let (cert_chain_pem, key_pem) =
            finalize_order(
                &account,
                &mut order,
                domains,
                self.crypto_profile,
            )
            .await?;

        Ok((cert_chain_pem, key_pem))
    }
}


// How long to give the CA to validate an order.  It normally takes
// seconds; an order still pending after this is not going anywhere,
// and the caller's retry starts a fresh one.
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(300);

// Poll until the CA has validated the order's challenges.
async fn await_validation(
    account: &acme_client::Account,
    order: &mut acme_client::Order,
) -> anyhow::Result<()> {
    let poll = async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            account.refresh(order).await.context("polling order")?;
            match order.status {
                Status::Ready => return Ok(()),
                Status::Invalid => bail!(
                    "ACME order invalid -- check that the \
                     configured challenge type matches the \
                     deployment (HTTP-01 needs port 80, \
                     DNS-01 needs working DNS, TLS-ALPN-01 \
                     needs port 443)"
                ),
                _ => {}
            }
        }
    };
    tokio::time::timeout(VALIDATION_TIMEOUT, poll)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "the CA did not validate the order within {} seconds",
                VALIDATION_TIMEOUT.as_secs()
            )
        })?
}

// Generate a key pair, build a CSR, finalize the order, and return
// (cert_chain_pem, private_key_pem).
async fn finalize_order(
    account: &acme_client::Account,
    order: &mut acme_client::Order,
    domains: &[String],
    crypto_profile: crate::config::CryptoProfile,
) -> anyhow::Result<(String, String)> {
    let mut params = CertificateParams::new(domains.to_vec())
        .context("building CSR params")?;
    params.distinguished_name = DistinguishedName::new();
    let key_pair = tls::generate_key_pair(crypto_profile)
        .context("generating key pair")?;
    let csr = params
        .serialize_request(&key_pair)
        .context("serializing CSR")?;

    let cert_chain_pem = account.finalize(order, csr.der()).await?;

    Ok((cert_chain_pem, key_pair.serialize_pem()))
}

// -- Shared helpers ------------------------------------------------

// Read the notAfter timestamp from the first cert in a PEM chain.
pub(crate) fn cert_expiry_timestamp(pem: &[u8]) -> anyhow::Result<i64> {
    use x509_parser::prelude::*;
    let (_, pem_obj) = parse_x509_pem(pem)
        .map_err(|e| anyhow::anyhow!("PEM parse: {:?}", e))?;
    let cert = pem_obj
        .parse_x509()
        .map_err(|e| anyhow::anyhow!("X.509 parse: {:?}", e))?;
    Ok(cert.validity().not_after.timestamp())
}

// The key kind of the first cert in a PEM chain when it is under the
// floor (see `tls::leaf_key_below_floor`); None when it is not, or
// when the PEM does not parse -- expiry parsing reports that case.
fn weak_key_in_pem(pem: &[u8]) -> Option<String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let leaf = CertificateDer::from_pem_slice(pem).ok()?;
    tls::leaf_key_below_floor(&leaf)
}

// Read the notBefore timestamp from the first cert in a PEM chain.
fn cert_not_before_timestamp(pem: &[u8]) -> anyhow::Result<i64> {
    use x509_parser::prelude::*;
    let (_, pem_obj) = parse_x509_pem(pem)
        .map_err(|e| anyhow::anyhow!("PEM parse: {:?}", e))?;
    let cert = pem_obj
        .parse_x509()
        .map_err(|e| anyhow::anyhow!("X.509 parse: {:?}", e))?;
    Ok(cert.validity().not_before.timestamp())
}

// Log a warning if the certificate's notBefore is in the future.
// This typically indicates clock skew between the server and the CA
// (e.g. server in UTC+8 presenting local time as UTC).  The cert is
// served immediately regardless -- TLS clients tolerate small skew, and
// sleeping here would delay the service for no benefit.
fn warn_if_not_yet_valid(pem: &[u8]) {
    let Ok(not_before) = cert_not_before_timestamp(pem) else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if not_before > now {
        tracing::warn!(target: TARGET,
            secs_until_valid = not_before - now,
            "certificate notBefore is in the future -- \
             check that the server clock is set to UTC"
        );
    }
}

// -- Private file writer -------------------------------------------

async fn write_private_file(
    path: &std::path::Path,
    data: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .await?;
        f.write_all(data).await?;
        // set_permissions ensures the mode is applied even if the file
        // already existed (O_CREAT only sets mode for newly-created files).
        f.set_permissions(std::fs::Permissions::from_mode(mode)).await
    }

    #[cfg(not(unix))]
    {
        tokio::fs::write(path, data).await
    }
}

// -- Tests ---------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Test provisioner -----------------------------------------

    // Generates a real self-signed cert without touching the network.
    // Accepts an optional validity in days (default 90).
    struct MockProvisioner {
        validity_days: i64,
    }

    impl MockProvisioner {
        fn new() -> Self {
            Self { validity_days: 90 }
        }
    }

    #[async_trait]
    impl Provisioner for MockProvisioner {
        async fn provision(
            &self,
            domains: &[String],
            _challenges: &ChallengeMap,
        ) -> anyhow::Result<(String, String)> {
            Ok(make_cert_pem(domains, self.validity_days))
        }
    }

    // Build a self-signed cert for the given SANs expiring in `days`,
    // modelled as a 90-day cert with `days` remaining so the adaptive
    // window stays at 30 days (the historical behaviour these tests
    // were written against).
    fn make_cert_pem(domains: &[String], days: i64) -> (String, String) {
        make_cert_pem_span(domains, 90, days)
    }

    // Build a self-signed cert issued now that expires in `days`: a
    // genuinely short-lived certificate.
    fn make_short_cert_pem(
        domains: &[String],
        days: i64,
    ) -> (String, String) {
        make_cert_pem_span(domains, days, days)
    }

    fn make_cert_pem_span(
        domains: &[String],
        validity_days: i64,
        remaining_days: i64,
    ) -> (String, String) {
        make_cert_pem_with(
            domains,
            validity_days,
            remaining_days,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        )
    }

    // A 90-day cert with `days` remaining on a P-256 key, as issued
    // by releases before the P-384 default.
    fn make_p256_cert_pem(domains: &[String], days: i64) -> (String, String) {
        make_cert_pem_with(domains, 90, days, &rcgen::PKCS_ECDSA_P256_SHA256)
    }

    fn make_cert_pem_with(
        domains: &[String],
        validity_days: i64,
        remaining_days: i64,
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> (String, String) {
        use time::{Duration, OffsetDateTime};

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(domains.to_vec()).unwrap();
        // Pin notBefore: rcgen defaults it to 1975, which would make
        // the validity look multi-decade and hide the adaptive window.
        params.not_before = (now + Duration::days(remaining_days)
            - Duration::days(validity_days))
            .min(now - Duration::minutes(1));
        params.not_after = now + Duration::days(remaining_days);
        params.distinguished_name = DistinguishedName::new();
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    // A provisioner whose CA is unreachable.
    struct FailingProvisioner;

    #[async_trait]
    impl Provisioner for FailingProvisioner {
        async fn provision(
            &self,
            _domains: &[String],
            _challenges: &ChallengeMap,
        ) -> anyhow::Result<(String, String)> {
            bail!("CA unreachable")
        }
    }

    // Store `pair` as the manager's current certificate.
    fn store_cert(dir: &std::path::Path, pair: &(String, String)) {
        let cert_dir = dir.join("certs").join("example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), &pair.0).unwrap();
        std::fs::write(cert_dir.join("key.pem"), &pair.1).unwrap();
    }

    fn stored_cert(dir: &std::path::Path) -> String {
        std::fs::read_to_string(
            dir.join("certs").join("example.com").join("cert.pem"),
        )
        .unwrap()
    }

    fn install_provider() {
        crate::test::install_crypto_provider();
    }

    fn test_manager(
        dir: &std::path::Path,
        provisioner: Arc<dyn Provisioner>,
    ) -> AcmeManager {
        AcmeManager::with_provisioner(
            AcmeConfig {
                domains: vec!["example.com".into()],
                name: None,
                email: None,
                staging: false,
                server: None,
                state_dir: dir.to_owned(),
                retry_interval: Duration::from_secs(3600),
                cert_key_mode: 0o600,
                challenge: crate::config::ChallengeKind::Http01,
                dns_provider: None,
                profile: None,
                renew_before: None,
            },
            Arc::new(Mutex::new(HashMap::new())),
            TlsOptions::default(),
            provisioner,
        )
    }

    // -- AcmeConfig helpers ---------------------------------------

    #[test]
    fn cert_expiry_timestamp_reads_not_after() {
        let (pem, _) = make_cert_pem(&["a.example".into()], 90);
        let expiry = cert_expiry_timestamp(pem.as_bytes()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let expected = now + 90 * 24 * 3600;
        assert!(
            (expiry - expected).abs() < 120,
            "expiry {expiry} not within 2 min of {expected}"
        );
    }

    #[test]
    fn cert_not_before_timestamp_reads_not_before() {
        let (pem, _) = make_cert_pem(&["a.example".into()], 90);
        let not_before =
            cert_not_before_timestamp(pem.as_bytes()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // rcgen backdates notBefore (or uses "now"); either way a
        // freshly minted cert must already be valid.
        assert!(not_before <= now, "notBefore {not_before} > now {now}");
    }

    #[test]
    fn cert_timestamp_helpers_reject_garbage() {
        assert!(cert_expiry_timestamp(b"not pem").is_err());
        assert!(cert_not_before_timestamp(b"not pem").is_err());
    }

    #[test]
    fn warn_if_not_yet_valid_tolerates_garbage_and_valid_pem() {
        // Pure smoke: must not panic on either input shape.
        warn_if_not_yet_valid(b"not pem");
        let (pem, _) = make_cert_pem(&["a.example".into()], 1);
        warn_if_not_yet_valid(pem.as_bytes());
    }

    #[test]
    fn cert_name_defaults_to_first_domain() {
        let cfg = AcmeConfig {
            domains: vec!["example.com".into(), "www.example.com".into()],
            name: None,
            email: None,
            staging: false,
            server: None,
            state_dir: PathBuf::from("/tmp"),
            retry_interval: Duration::from_secs(3600),
            cert_key_mode: 0o600,
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            profile: None,
            renew_before: None,
        };
        assert_eq!(cfg.cert_name(), "example.com");
    }

    #[test]
    fn cert_name_uses_explicit_name() {
        let cfg = AcmeConfig {
            domains: vec!["example.com".into()],
            name: Some("my-cert".into()),
            email: None,
            staging: false,
            server: None,
            state_dir: PathBuf::from("/tmp"),
            retry_interval: Duration::from_secs(3600),
            cert_key_mode: 0o600,
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            profile: None,
            renew_before: None,
        };
        assert_eq!(cfg.cert_name(), "my-cert");
    }

    #[test]
    fn server_url_production_by_default() {
        let cfg = AcmeConfig {
            domains: vec!["example.com".into()],
            name: None,
            email: None,
            staging: false,
            server: None,
            state_dir: PathBuf::from("/tmp"),
            retry_interval: Duration::from_secs(3600),
            cert_key_mode: 0o600,
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            profile: None,
            renew_before: None,
        };
        assert_eq!(cfg.acme_server_url(), LETS_ENCRYPT_PRODUCTION);
    }

    #[test]
    fn server_url_staging_flag() {
        let cfg = AcmeConfig {
            domains: vec!["example.com".into()],
            name: None,
            email: None,
            staging: true,
            server: None,
            state_dir: PathBuf::from("/tmp"),
            retry_interval: Duration::from_secs(3600),
            cert_key_mode: 0o600,
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            profile: None,
            renew_before: None,
        };
        assert_eq!(cfg.acme_server_url(), LETS_ENCRYPT_STAGING);
    }

    #[test]
    fn server_url_custom_overrides_staging() {
        let cfg = AcmeConfig {
            domains: vec!["example.com".into()],
            name: None,
            email: None,
            staging: true,
            server: Some("https://acme.example.com/dir".into()),
            state_dir: PathBuf::from("/tmp"),
            retry_interval: Duration::from_secs(3600),
            cert_key_mode: 0o600,
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            profile: None,
            renew_before: None,
        };
        assert_eq!(cfg.acme_server_url(), "https://acme.example.com/dir");
    }

    // -- cert_expiry_timestamp ------------------------------------

    #[test]
    fn cert_expiry_parses() {
        let (pem, _) = make_cert_pem(&["localhost".to_owned()], 90);
        let ts = cert_expiry_timestamp(pem.as_bytes()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let diff = ts - now;
        assert!(diff > 88 * 24 * 3600, "expiry too soon: {diff}s");
        assert!(diff < 92 * 24 * 3600, "expiry too far: {diff}s");
    }

    // -- cert_needs_renewal ---------------------------------------

    #[test]
    fn cert_needs_renewal_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert!(mgr.cert_needs_renewal());
    }

    #[test]
    fn cert_needs_renewal_when_expiring_soon() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, _) = make_cert_pem(&["example.com".to_owned()], 15);
        let cert_dir = dir.path().join("certs").join("example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), pem).unwrap();

        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert!(mgr.cert_needs_renewal());
    }

    #[test]
    fn cert_does_not_need_renewal_when_valid() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, _) = make_cert_pem(&["example.com".to_owned()], 60);
        let cert_dir = dir.path().join("certs").join("example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), pem).unwrap();

        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert!(!mgr.cert_needs_renewal());
    }

    // -- RealProvisioner against an in-memory CA ------------------

    fn real_provisioner(
        dir: &std::path::Path,
        ca: Arc<crate::cert::acme_client::testca::TestCa>,
        profile: Option<&str>,
    ) -> RealProvisioner {
        RealProvisioner {
            server_url: crate::cert::acme_client::testca::DIRECTORY.into(),
            email: Some("ops@example.com".into()),
            accounts: Arc::new(AccountStore::with_transport(dir, ca)),
            challenge: crate::config::ChallengeKind::Http01,
            dns_provider: None,
            alpn_store: None,
            profile: profile.map(str::to_owned),
            crypto_profile: crate::config::CryptoProfile::Default,
        }
    }

    // The order loop sleeps between polls; a paused clock skips it.
    #[tokio::test(start_paused = true)]
    async fn provision_issues_on_p384_account_and_certificate_keys() {
        use crate::cert::acme_client::testca::TestCa;
        use x509_parser::prelude::FromDer as _;

        let dir = tempfile::tempdir().unwrap();
        let domains = ["a.example".to_owned(), "b.example".to_owned()];
        let (chain, _) = make_cert_pem(&domains, 90);
        let ca = Arc::new(TestCa::new().with_chain(chain.clone()));
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));

        let (got_chain, key_pem) = real_provisioner(dir.path(), ca.clone(), None)
            .provision(&domains, &challenges)
            .await
            .unwrap();

        assert_eq!(got_chain, chain);
        assert_eq!(ca.account_count(), 1);
        assert_eq!(ca.contacts(), ["mailto:ops@example.com"]);
        // HTTP-01 responses were published and then withdrawn.
        assert_eq!(ca.tokens().len(), 2);
        assert!(challenges.lock().unwrap().is_empty());

        // The CSR the CA received is for these names, on the P-384
        // key that came back.
        let csrs = ca.csrs();
        let (_, csr) =
            x509_parser::certification_request::X509CertificationRequest::
                from_der(&csrs[0])
            .unwrap();
        let spki = &csr.certification_request_info.subject_pki;
        let x509_parser::public_key::PublicKey::EC(point) =
            spki.parsed().unwrap()
        else {
            panic!("CSR key is not EC");
        };
        assert_eq!(point.key_size(), 384);
        let key = rcgen::KeyPair::from_pem(&key_pem).unwrap();
        assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
        assert_eq!(
            key.public_key_raw(),
            spki.subject_public_key.data.as_ref()
        );

        // And the account key on disk is the new P-384 file.
        assert!(dir.path().join("acme/account-p384.pem").exists());
        assert!(!dir.path().join("acme/account-key.pem").exists());
    }

    #[tokio::test]
    async fn provision_rejects_a_profile_the_ca_does_not_offer() {
        use crate::cert::acme_client::testca::TestCa;
        let dir = tempfile::tempdir().unwrap();
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));
        let domains = ["a.example".to_owned()];

        let ca = Arc::new(TestCa::new().with_profiles(&["classic"]));
        let err = real_provisioner(dir.path(), ca, Some("tlsserver"))
            .provision(&domains, &challenges)
            .await
            .err()
            .unwrap();
        let text = format!("{err:#}");
        assert!(text.contains("advertised profiles: classic"), "{text}");

        let none = Arc::new(TestCa::new());
        let err = real_provisioner(dir.path(), none, Some("classic"))
            .provision(&domains, &challenges)
            .await
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("does not advertise"),
            "{err:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn provision_cleans_up_when_validation_fails() {
        use crate::cert::acme_client::testca::TestCa;
        let dir = tempfile::tempdir().unwrap();
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));
        let ca = Arc::new(TestCa::new().rejecting_challenges());
        let err = real_provisioner(dir.path(), ca, None)
            .provision(&["a.example".to_owned()], &challenges)
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("order invalid"), "{err:#}");
        assert!(challenges.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn provision_gives_up_on_an_order_that_never_validates() {
        use crate::cert::acme_client::testca::TestCa;
        let dir = tempfile::tempdir().unwrap();
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));
        let ca = Arc::new(TestCa::new().never_validating());
        let err = real_provisioner(dir.path(), ca, None)
            .provision(&["a.example".to_owned()], &challenges)
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("did not validate"), "{err:#}");
        assert!(challenges.lock().unwrap().is_empty());
    }

    // -- weak-key reissue -----------------------------------------

    #[test]
    fn weak_key_in_pem_names_p256_only() {
        let domains = ["example.com".to_owned()];
        let (p256, _) = make_p256_cert_pem(&domains, 60);
        let (p384, _) = make_cert_pem(&domains, 60);
        assert_eq!(
            weak_key_in_pem(p256.as_bytes()).as_deref(),
            Some("ECDSA P-256")
        );
        assert_eq!(weak_key_in_pem(p384.as_bytes()), None);
        assert_eq!(weak_key_in_pem(b"not pem"), None);
    }

    #[test]
    fn cert_needs_renewal_when_key_is_p256() {
        let dir = tempfile::tempdir().unwrap();
        // Well outside the renewal window: only the key condemns it.
        store_cert(
            dir.path(),
            &make_p256_cert_pem(&["example.com".to_owned()], 80),
        );
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert!(mgr.cert_needs_renewal());
        assert_eq!(mgr.time_until_renewal(), Duration::from_secs(60));
    }

    // Run the renewal loop on `mgr` until it publishes a certificate.
    // The first attempt must be immediate: the bound is far below the
    // 60 s floor any scheduled attempt would wait.
    async fn first_issue(mgr: AcmeManager, fallback: bool) {
        let seed =
            tls::build_self_signed_pair(Default::default()).unwrap();
        let acc = tls::make_acceptor_from_refs(
            &seed.chain,
            &seed.key,
            &mgr.tls_opts,
        )
        .unwrap();
        let acceptor = Arc::new(ArcSwap::from_pointee(acc));
        let before = acceptor.load_full();
        let (tx, mut rx) = tokio::sync::watch::channel(Arc::new(seed));
        let task = tokio::spawn(Arc::new(mgr).renewal_loop(
            acceptor.clone(),
            tx,
            fallback,
        ));
        tokio::time::timeout(Duration::from_secs(20), rx.changed())
            .await
            .expect("first attempt was not immediate")
            .unwrap();
        task.abort();
        assert!(!Arc::ptr_eq(&before, &acceptor.load_full()));
    }

    #[tokio::test]
    async fn loop_replaces_a_p256_cert_at_once() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let old = make_p256_cert_pem(&["example.com".to_owned()], 80);
        store_cert(dir.path(), &old);
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        let metrics = Arc::new(Metrics::new());
        first_issue(mgr.with_metrics(metrics.clone()), false).await;

        let new = stored_cert(dir.path());
        assert_ne!(new, old.0);
        assert_eq!(weak_key_in_pem(new.as_bytes()), None);
        let n = |c: &std::sync::atomic::AtomicU64| {
            c.load(std::sync::atomic::Ordering::Relaxed)
        };
        assert_eq!(n(&metrics.acme_renewals_total), 1);
        assert_eq!(n(&metrics.acme_issuances_total), 0);
    }

    #[tokio::test]
    async fn loop_issues_at_once_when_nothing_is_stored() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        let metrics = Arc::new(Metrics::new());
        first_issue(mgr.with_metrics(metrics.clone()), true).await;
        assert!(stored_cert(dir.path()).contains("BEGIN CERTIFICATE"));
        assert_eq!(
            metrics
                .acme_issuances_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn loop_issues_at_once_when_the_stored_key_is_unusable() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        // A certificate that looks healthy next to a broken key.
        let (pem, _) = make_cert_pem(&["example.com".to_owned()], 80);
        store_cert(dir.path(), &(pem, "not a key".to_owned()));
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert!(!mgr.cert_needs_renewal());
        assert!(mgr.current_acceptor().is_none());
        first_issue(mgr, true).await;
    }

    #[tokio::test]
    async fn failed_reissue_keeps_the_current_cert() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let old = make_p256_cert_pem(&["example.com".to_owned()], 80);
        store_cert(dir.path(), &old);
        let mgr = test_manager(dir.path(), Arc::new(FailingProvisioner));

        let acc = mgr.current_acceptor().expect("P-256 cert still serves");
        let acceptor = ArcSwap::from_pointee(acc);
        let before = acceptor.load_full();
        let seed = Arc::new(mgr.load_cert_pair().unwrap());
        let (tx, rx) = tokio::sync::watch::channel(seed);

        assert!(mgr.acquire_and_activate(&acceptor, &tx).await.is_err());
        assert!(Arc::ptr_eq(&before, &acceptor.load_full()));
        assert!(!rx.has_changed().unwrap());
        assert_eq!(stored_cert(dir.path()), old.0);
    }

    #[test]
    fn current_acceptor_needs_an_unexpired_cert() {
        install_provider();
        let domains = ["example.com".to_owned()];
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_manager(dir.path(), Arc::new(FailingProvisioner));
        assert!(mgr.current_acceptor().is_none(), "nothing stored");
        store_cert(dir.path(), &make_cert_pem(&domains, -1));
        assert!(mgr.current_acceptor().is_none(), "expired");
        // Due for renewal is not a reason to stop serving it.
        store_cert(dir.path(), &make_cert_pem(&domains, 15));
        assert!(mgr.cert_needs_renewal());
        assert!(mgr.current_acceptor().is_some());
    }

    // -- time_until_renewal ---------------------------------------

    #[test]
    fn time_until_renewal_is_60s_when_cert_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        assert_eq!(mgr.time_until_renewal(), Duration::from_secs(60));
    }

    #[test]
    fn time_until_renewal_targets_30_days_before_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, _) = make_cert_pem(&["example.com".to_owned()], 90);
        let cert_dir = dir.path().join("certs").join("example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), pem).unwrap();

        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));
        let sleep = mgr.time_until_renewal();
        // 90 days cert -> renewal at 60 days from now (90 - 30)
        let expected = 60u64 * 24 * 3600;
        let diff = (sleep.as_secs() as i64 - expected as i64).abs();
        assert!(
            diff < 120,
            "renewal sleep {s}s, expected ~{expected}s",
            s = sleep.as_secs()
        );
    }

    // -- renewal_window_secs --------------------------------------

    fn manager_with_renew_before(
        dir: &std::path::Path,
        renew_before: Option<Duration>,
    ) -> AcmeManager {
        let mut mgr = test_manager(dir, Arc::new(MockProvisioner::new()));
        mgr.config.renew_before = renew_before;
        mgr
    }

    fn write_cert(dir: &std::path::Path, days: i64) -> Vec<u8> {
        let (pem, _) =
            make_short_cert_pem(&["example.com".to_owned()], days);
        let cert_dir = dir.join("certs").join("example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), &pem).unwrap();
        pem.into_bytes()
    }

    #[test]
    fn renewal_window_defaults_to_30_days_for_long_certs() {
        let dir = tempfile::tempdir().unwrap();
        let pem = write_cert(dir.path(), 90);
        let mgr = manager_with_renew_before(dir.path(), None);
        // 90-day validity / 3 == the 30-day cap exactly.
        assert_eq!(mgr.renewal_window_secs(&pem), 30 * 24 * 3600);
    }

    #[test]
    fn renewal_window_is_a_third_of_short_lived_validity() {
        let dir = tempfile::tempdir().unwrap();
        let pem = write_cert(dir.path(), 6);
        let mgr = manager_with_renew_before(dir.path(), None);
        // 6 days + 1 minute of validity -> ~2 days.
        let window = mgr.renewal_window_secs(&pem);
        assert!((window - 2 * 24 * 3600).abs() < 60, "window {window}s");
        assert!(!mgr.cert_needs_renewal(), "fresh short cert is not due");
        let sleep = mgr.time_until_renewal().as_secs() as i64;
        assert!((sleep - 4 * 24 * 3600).abs() < 120, "sleep {sleep}s");
    }

    #[test]
    fn explicit_renew_before_overrides_adaptive_window() {
        let dir = tempfile::tempdir().unwrap();
        let pem = write_cert(dir.path(), 90);
        let two_days = Duration::from_secs(2 * 24 * 3600);
        let mgr = manager_with_renew_before(dir.path(), Some(two_days));
        assert_eq!(mgr.renewal_window_secs(&pem), 2 * 24 * 3600);
        let sleep = mgr.time_until_renewal().as_secs() as i64;
        assert!((sleep - 88 * 24 * 3600).abs() < 120, "sleep {sleep}s");
    }

    #[test]
    fn renew_before_longer_than_validity_falls_back_to_adaptive() {
        let dir = tempfile::tempdir().unwrap();
        let pem = write_cert(dir.path(), 6);
        let month = Duration::from_secs(30 * 24 * 3600);
        let mgr = manager_with_renew_before(dir.path(), Some(month));
        let window = mgr.renewal_window_secs(&pem);
        assert!((window - 2 * 24 * 3600).abs() < 60, "window {window}s");
        assert!(!mgr.cert_needs_renewal(), "must not spin on a fresh cert");
    }

    #[test]
    fn renewal_window_for_garbage_pem_is_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = manager_with_renew_before(dir.path(), None);
        assert_eq!(
            mgr.renewal_window_secs(b"not a cert"),
            30 * 24 * 3600
        );
    }

    #[test]
    fn publish_cert_state_uses_adaptive_window() {
        let dir = tempfile::tempdir().unwrap();
        let pem = write_cert(dir.path(), 6);
        let expiry = cert_expiry_timestamp(&pem).unwrap();
        let state = crate::cert::state::SharedCertState::default();
        let mgr = manager_with_renew_before(dir.path(), None)
            .with_cert_state(state.clone());
        mgr.publish_cert_state();
        let v = state.read().unwrap();
        assert_eq!(v.len(), 1);
        let next = v[0].next_renewal_ts;
        assert!(
            (expiry - next - 2 * 24 * 3600).abs() < 60,
            "next_renewal_ts {next} vs expiry {expiry}"
        );
    }

    // -- Full flow via MockProvisioner ----------------------------

    #[tokio::test]
    async fn acquire_cert_writes_cert_and_private_key() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = test_manager(dir.path(), Arc::new(MockProvisioner::new()));

        mgr.acquire_cert().await.unwrap();
        assert!(mgr.current_acceptor().is_some());

        // Files should be written
        let cert_dir = dir.path().join("certs").join("example.com");
        assert!(cert_dir.join("cert.pem").exists());
        assert!(cert_dir.join("key.pem").exists());

        // Private key must not be world-readable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(cert_dir.join("key.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "key.pem mode should be 0o600");
        }
    }

    // -- State-dir pre-flight -------------------------------------

    // A provisioner that records how many times it was invoked, so a
    // test can prove the pre-flight aborted before any network call.
    struct CountingProvisioner {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingProvisioner {
        fn new() -> Self {
            Self { calls: std::sync::atomic::AtomicUsize::new(0) }
        }
    }

    #[async_trait]
    impl Provisioner for CountingProvisioner {
        async fn provision(
            &self,
            domains: &[String],
            _challenges: &ChallengeMap,
        ) -> anyhow::Result<(String, String)> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(make_cert_pem(domains, 90))
        }
    }

    // A non-writable state dir must fail the pre-flight *before* the
    // rate-limited provisioner is ever called.  Rooting state_dir under
    // a regular file makes create_dir_all fail deterministically
    // regardless of UID -- a root test runner would simply ignore a
    // chmod 0o500.
    #[tokio::test]
    async fn preflight_aborts_before_provisioning() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let state_dir = file.path().join("sub");

        let provisioner = Arc::new(CountingProvisioner::new());
        let mgr = test_manager(&state_dir, provisioner.clone());

        let err = mgr.acquire_cert().await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("cert directory") || msg.contains("not writable"),
            "expected a writability error, got: {msg}"
        );
        assert_eq!(
            provisioner.calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "provisioner must not run when the state dir is unwritable"
        );
    }

    // A writable state dir issues as normal and leaves no probe file
    // behind once the pre-flight completes.
    #[tokio::test]
    async fn preflight_passes_and_leaves_no_probe_file() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr =
            test_manager(dir.path(), Arc::new(MockProvisioner::new()));

        mgr.acquire_cert().await.unwrap();

        let probe = ".hypershunt-acme-probe.example.com";
        assert!(!dir.path().join(probe).exists());
        assert!(!dir.path().join("certs").join(probe).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acquire_cert_respects_cert_key_mode() {
        use std::os::unix::fs::PermissionsExt;
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = AcmeManager::with_provisioner(
            AcmeConfig {
                domains: vec!["example.com".into()],
                name: None,
                email: None,
                staging: false,
                server: None,
                state_dir: dir.path().to_owned(),
                retry_interval: Duration::from_secs(3600),
                cert_key_mode: 0o640,
                challenge: crate::config::ChallengeKind::Http01,
                dns_provider: None,
                profile: None,
                renew_before: None,
            },
            Arc::new(Mutex::new(HashMap::new())),
            TlsOptions::default(),
            Arc::new(MockProvisioner::new()),
        );
        mgr.acquire_cert().await.unwrap();
        let cert_dir = dir.path().join("certs").join("example.com");
        let mode = std::fs::metadata(cert_dir.join("key.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "key.pem mode should be 0o640");
    }

    #[tokio::test(start_paused = true)]
    async fn loop_leaves_a_healthy_cert_alone() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        store_cert(
            dir.path(),
            &make_cert_pem(&["example.com".to_owned()], 60),
        );
        let provisioner = Arc::new(CountingProvisioner::new());
        let mgr = test_manager(dir.path(), provisioner.clone());
        let acceptor =
            Arc::new(ArcSwap::from_pointee(mgr.current_acceptor().unwrap()));
        let (tx, _rx) = tokio::sync::watch::channel(Arc::new(
            mgr.load_cert_pair().unwrap(),
        ));
        let task =
            tokio::spawn(Arc::new(mgr).renewal_loop(acceptor, tx, false));
        // A day in, with 30 to go before the window opens.
        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        task.abort();
        assert_eq!(
            provisioner.calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    // -- atomic_write_cert_dir ------------------------------------

    #[tokio::test]
    async fn atomic_write_creates_dir_on_first_run() {
        let base = tempfile::tempdir().unwrap();
        let cert_dir = base.path().join("certs").join("example.com");

        atomic_write_cert_dir(&cert_dir, b"CERT", b"KEY", 0o600)
            .await
            .unwrap();

        assert_eq!(std::fs::read(cert_dir.join("cert.pem")).unwrap(), b"CERT");
        assert_eq!(std::fs::read(cert_dir.join("key.pem")).unwrap(), b"KEY");
    }

    #[tokio::test]
    async fn atomic_write_replaces_existing_dir() {
        let base = tempfile::tempdir().unwrap();
        let cert_dir = base.path().join("certs").join("example.com");

        // First write
        atomic_write_cert_dir(&cert_dir, b"CERT1", b"KEY1", 0o600)
            .await
            .unwrap();

        // Second write -- should replace atomically
        atomic_write_cert_dir(&cert_dir, b"CERT2", b"KEY2", 0o600)
            .await
            .unwrap();

        assert_eq!(std::fs::read(cert_dir.join("cert.pem")).unwrap(), b"CERT2");
        assert_eq!(std::fs::read(cert_dir.join("key.pem")).unwrap(), b"KEY2");
    }

    #[tokio::test]
    async fn atomic_write_cleans_up_staging_and_old_dirs() {
        let base = tempfile::tempdir().unwrap();
        let cert_dir = base.path().join("certs").join("example.com");
        let staging = base.path().join("certs").join("example.com.new");
        let old = base.path().join("certs").join("example.com.old");

        // Seed a leftover staging dir to verify it is cleaned up.
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("stale"), b"x").unwrap();

        atomic_write_cert_dir(&cert_dir, b"CERT", b"KEY", 0o600)
            .await
            .unwrap();

        // Staging and old dirs must be gone after a clean run.
        assert!(!staging.exists(), ".new dir should be removed");
        assert!(!old.exists(), ".old dir should be removed");
    }

    #[tokio::test]
    async fn challenge_map_is_empty_after_provision() {
        install_provider();
        let dir = tempfile::tempdir().unwrap();
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));

        // A provisioner that briefly inserts a token then removes it
        struct ChallengeCheckProvisioner;
        #[async_trait]
        impl Provisioner for ChallengeCheckProvisioner {
            async fn provision(
                &self,
                domains: &[String],
                challenges: &ChallengeMap,
            ) -> anyhow::Result<(String, String)> {
                // Simulate inserting and then cleaning up a token
                challenges
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert("tok".into(), "auth".into());
                challenges
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove("tok");
                let (cert, key) = super::tests::make_cert_pem(domains, 90);
                Ok((cert, key))
            }
        }

        let mgr = AcmeManager::with_provisioner(
            AcmeConfig {
                domains: vec!["example.com".into()],
                name: None,
                email: None,
                staging: false,
                server: None,
                state_dir: dir.path().to_owned(),
                retry_interval: Duration::from_secs(3600),
                cert_key_mode: 0o600,
                challenge: crate::config::ChallengeKind::Http01,
                dns_provider: None,
                profile: None,
                renew_before: None,
            },
            challenges.clone(),
            TlsOptions::default(),
            Arc::new(ChallengeCheckProvisioner),
        );

        mgr.acquire_cert().await.unwrap();

        // Map must be clean after acquisition
        assert!(
            challenges
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty(),
            "challenge map not cleaned up"
        );
    }

    // -- trim_wildcard --------------------------------------------

    #[test]
    fn trim_wildcard_strips_leading_star_dot() {
        assert_eq!(trim_wildcard("*.example.com"), "example.com");
    }

    #[test]
    fn trim_wildcard_leaves_non_wildcard_alone() {
        assert_eq!(trim_wildcard("api.example.com"), "api.example.com");
        // A bare `*` (without `.`) isn't a wildcard SAN form we
        // emit; passthrough is fine.
        assert_eq!(trim_wildcard("*"), "*");
    }

    // -- ChallengeCleanup -----------------------------------------

    /// Fake DNS provider that records every set/clear call so the
    /// cleanup test can verify the right (fqdn, value) tuples were
    /// cleared.  Calls are appended in arrival order under a Mutex.
    #[derive(Default)]
    struct FakeDns {
        cleared: Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl crate::dns_provider::DnsProvider for FakeDns {
        async fn set_txt(
            &self,
            _fqdn: &str,
            _value: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn clear_txt(
            &self,
            fqdn: &str,
            value: &str,
        ) -> anyhow::Result<()> {
            self.cleared
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((fqdn.to_owned(), value.to_owned()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn challenge_cleanup_clears_all_three_kinds() {
        // Set up a cleanup with one HTTP token, one DNS record, and
        // one ALPN SNI; run() must clear all three side effects.
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));
        challenges
            .lock()
            .unwrap()
            .insert("tok-1".into(), "ka".into());
        challenges
            .lock()
            .unwrap()
            .insert("tok-other".into(), "untouched".into());

        let dns: Arc<FakeDns> = Arc::new(FakeDns::default());
        let dns_dyn: Arc<dyn crate::dns_provider::DnsProvider> =
            dns.clone();
        let alpn_store = crate::cert::acme_alpn::AlpnChallengeStore::new();
        let dummy_ck = crate::cert::acme_alpn::build_challenge_cert(
            "foo.example",
            &[0u8; 32],
            crate::config::CryptoProfile::Default,
        )
        .unwrap();
        alpn_store.put("foo.example".into(), dummy_ck);

        let cleanup = ChallengeCleanup {
            http_tokens: vec!["tok-1".into()],
            dns_records: vec![(
                dns_dyn,
                "_acme-challenge.foo.example".into(),
                "value-xyz".into(),
            )],
            alpn_snis: vec![(alpn_store.clone(), "foo.example".into())],
        };
        cleanup.run(&challenges).await;

        // HTTP token specific to this order got removed; the
        // unrelated one stays.
        let map = challenges.lock().unwrap();
        assert!(!map.contains_key("tok-1"));
        assert!(map.contains_key("tok-other"));
        drop(map);

        // DNS provider received the matching clear call.
        let cleared = dns.cleared.lock().unwrap();
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].0, "_acme-challenge.foo.example");
        assert_eq!(cleared[0].1, "value-xyz");
        drop(cleared);

        // ALPN store no longer holds the SNI entry.
        assert!(alpn_store.get("foo.example").is_none());
    }

    #[tokio::test]
    async fn challenge_cleanup_empty_is_noop() {
        // An empty cleanup must not touch the challenge map at all,
        // including not taking the lock unnecessarily.
        let challenges: ChallengeMap = Arc::new(Mutex::new(HashMap::new()));
        challenges
            .lock()
            .unwrap()
            .insert("k".into(), "v".into());
        let cleanup = ChallengeCleanup::default();
        cleanup.run(&challenges).await;
        assert_eq!(challenges.lock().unwrap().len(), 1);
    }
}
