// TLS acceptor construction: loads PEM files, generates self-signed
// certificates, and maps config cipher/version names to rustls types.
// ACME-managed certificates are handled separately in acme.rs.

use crate::cert::provider::build_provider;
use crate::config::{
    CryptoProfile, MtlsConfig, MtlsMode, TlsConfig, TlsListenerConfig,
    TlsOptions,
};
use crate::tls_io::TlsAcceptor;
use anyhow::Context;
use arc_swap::ArcSwap;
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::crypto::{Credentials, Identity};
use rustls::enums::ApplicationProtocol;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
    PrivatePkcs8KeyDer,
};
use rustls::server::danger::ClientVerifier;
use rustls::server::{PreferServerOrder, WebPkiClientVerifier};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::watch;

/// Certificate and private key in DER form, used as the canonical
/// representation that both the TCP TLS acceptor and the QUIC server
/// config are derived from.  Stored behind an `Arc` so that publishing
/// a renewal does not have to clone the key bytes (which `PrivateKeyDer`
/// does not implement `Clone` for).
pub struct CertPair {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// When present, the rustls `ServerConfig` built from this pair
    /// uses an ALPN-aware cert resolver: handshakes negotiating
    /// `acme-tls/1` ALPN against a known SNI get the challenge cert
    /// from this store; all other handshakes get the production
    /// cert from `chain`/`key`.  Empty for static cert sources and
    /// any ACME listener not using the TLS-ALPN-01 challenge.
    pub alpn_store: Option<crate::cert::acme_alpn::AlpnChallengeStore>,
    /// OCSP staple bytes (a DER-encoded OCSPResponse, fetched from the
    /// issuer's responder).  Empty when stapling is disabled, when the
    /// cert has no AIA OCSP URL, or when no successful fetch has
    /// happened yet.  rustls passes these bytes verbatim as the
    /// CertificateStatus / certificate_status_request extension.
    pub ocsp: Vec<u8>,
}

/// Live certificate "subscription" for a listener.  `tls` is the
/// existing hot-swappable acceptor used by the TCP path; `cert_rx`
/// publishes the underlying cert+key pair so that other consumers
/// (notably the QUIC endpoint) can rebuild their own protocol-specific
/// config on each renewal without having to know about ACME.
///
/// For static cert sources (`Files`, `SelfSigned`) the watch channel is
/// seeded once and never updated.  For ACME the renewal loop publishes
/// the new pair before swapping the TLS acceptor, so any QUIC listener
/// subscribed to the same source rolls over the cert atomically.
#[derive(Clone)]
pub struct CertSource {
    pub tls: Arc<ArcSwap<TlsAcceptor>>,
    pub cert_rx: watch::Receiver<Arc<CertPair>>,
    /// Sender for the cert pair channel.  Kept alive even for static
    /// cert sources so the OCSP refresh task can republish a fresh
    /// `CertPair` (same chain + key, updated `ocsp` bytes) on every
    /// staple refresh.  Wrapped in `Arc<ArcSwap<...>>` so the OCSP
    /// task can share it across cert rotations without unsafe casts;
    /// callers that don't need it can simply ignore the field.
    pub cert_tx: Arc<ArcSwap<watch::Sender<Arc<CertPair>>>>,
}

/// SNI-keyed map of `rustls::ServerConfig`s for one TCP/TLS listener.
/// `default` carries the listener-level ALPN; `by_sni` only contains
/// entries for vhosts that override ALPN.  Used by `run_tls`'s
/// `LazyConfigAcceptor` flow to pick the right ServerConfig once the
/// ClientHello's `server_name` is known.
pub struct VhostAlpnMap {
    pub default: Arc<rustls::ServerConfig>,
    pub by_sni: std::collections::HashMap<String, Arc<rustls::ServerConfig>>,
}

impl VhostAlpnMap {
    /// Look up the ServerConfig for a given SNI.  Falls back to the
    /// listener default when the SNI is missing or unmatched (e.g.
    /// regex vhosts, or a client that didn't send SNI).
    pub fn pick(&self, sni: Option<&str>) -> Arc<rustls::ServerConfig> {
        if let Some(name) = sni
            && let Some(cfg) = self.by_sni.get(name)
        {
            return cfg.clone();
        }
        self.default.clone()
    }

    /// Build a `VhostAlpnMap` from a cert pair, the listener's default
    /// ALPN, and a list of (literal SNI name, ALPN override) entries.
    /// Each entry produces one rustls ServerConfig that shares the
    /// cert/key but advertises the per-vhost ALPN.
    pub fn build(
        pair: &CertPair,
        opts: &TlsOptions,
        listener_alpn: Option<&[String]>,
        vhost_overrides: &[(String, Vec<String>)],
        client_verifier: Option<Arc<dyn ClientVerifier>>,
    ) -> anyhow::Result<Self> {
        let default = Arc::new(make_rustls_server_config(
            pair,
            opts,
            listener_alpn,
            client_verifier.clone(),
        )?);
        let mut by_sni = std::collections::HashMap::new();
        for (sni, alpn) in vhost_overrides {
            let cfg = Arc::new(make_rustls_server_config(
                pair,
                opts,
                Some(alpn),
                client_verifier.clone(),
            )?);
            by_sni.insert(sni.clone(), cfg);
        }
        Ok(VhostAlpnMap { default, by_sni })
    }
}

/// Build a single `rustls::ServerConfig` with the given ALPN list.
/// Shared by `VhostAlpnMap::build` and the existing `make_acceptor`
/// path so cipher / protocol-version handling stays in one place.
pub fn make_rustls_server_config(
    pair: &CertPair,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    client_verifier: Option<Arc<dyn ClientVerifier>>,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(build_provider(opts)?);
    let builder = ServerConfig::builder(provider.clone());
    let auth_stage = match client_verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let identity = Arc::new(
        Identity::from_cert_chain(pair.chain.clone())
            .context("TLS certificate chain is empty")?,
    );
    // Two independent toggles can change how the ServerConfig is
    // built: TLS-ALPN-01 (handshake-time cert routing) needs a
    // credential resolver; OCSP stapling needs the staple bytes
    // attached to the credentials.  We compose them by going
    // through the resolver path whenever ALPN-01 is active, and
    // `with_single_cert_with_ocsp` otherwise.
    let mut config = if let Some(store) = pair.alpn_store.as_ref() {
        let mut production = Credentials::from_der(
            identity,
            clone_key(&pair.key),
            &provider,
        )
        .map_err(|e| anyhow::anyhow!("loading TLS server key: {e}"))?;
        // Attach the OCSP staple to the production credentials so
        // ALPN-01 listeners still emit a staple on the production
        // handshake path; the challenge-cert path stays staple-less.
        if !pair.ocsp.is_empty() {
            production.ocsp = Some(pair.ocsp.as_slice().into());
        }
        let resolver = Arc::new(crate::cert::acme_alpn::AlpnAwareResolver {
            store: store.clone(),
            production,
        });
        auth_stage.with_server_credential_resolver(resolver)
    } else {
        auth_stage.with_single_cert_with_ocsp(
            identity,
            clone_key(&pair.key),
            pair.ocsp.as_slice().into(),
        )
    }
    .context("building TLS ServerConfig")?;
    config.alpn_protocols = alpn
        .map(|list| list.iter().map(|s| alpn_protocol(s)).collect())
        .unwrap_or_else(|| {
            vec![alpn_protocol("h2"), alpn_protocol("http/1.1")]
        });
    // `acme-tls/1` must always be advertised as an ALPN option when
    // an ALPN-01 challenge could be in flight; otherwise the CA's
    // validator will fail to negotiate it.
    if pair.alpn_store.is_some()
        && !config
            .alpn_protocols
            .iter()
            .any(|p| p.as_ref() == b"acme-tls/1")
    {
        config.alpn_protocols.push(alpn_protocol("acme-tls/1"));
    }
    // Both CNSA documents have a server take CNSA 2.0's group and
    // suite whenever the client offers them, wherever in its list.
    // rustls follows the client's order unless told otherwise.  Only
    // `cnsa` needs telling about groups: `cnsa2` has one, and the
    // default profile leaves the choice to the client, as it always
    // has.
    if opts.crypto_profile == Some(CryptoProfile::Cnsa) {
        config.kx_selector = &PreferServerOrder;
    }
    // The CNSA providers list TLS_AES_128_GCM_SHA256 because rustls
    // will not run QUIC without it, and neither profile allows it
    // for traffic.  This selector takes the server's order and never
    // that suite, so a client offering nothing else is refused.
    if matches!(
        opts.crypto_profile,
        Some(CryptoProfile::Cnsa | CryptoProfile::Cnsa2)
    ) {
        config.cipher_suite_selector =
            &rustls_scytale::ServerOrderWithoutTls13Aes128Gcm;
    }
    Ok(config)
}

fn alpn_protocol(name: &str) -> ApplicationProtocol<'static> {
    ApplicationProtocol::from(name.as_bytes().to_vec())
}

/// Compile an `mtls { }` config into a rustls `ClientVerifier`.
/// Loads each `ca` PEM into a `RootCertStore`, attaches any `revocation`
/// CRL files, and selects between strict and "anonymous-or-authenticated"
/// modes.  Returns the verifier as an `Arc<dyn ClientVerifier>` so
/// callers can plug it straight into a `ServerConfig` builder.
///
/// `opts` are the listener's resolved TLS options: the verifier takes
/// its signature algorithms from the same provider as the listener,
/// so a CNSA listener also holds client certificates to CNSA.
pub fn build_client_verifier(
    mtls: &MtlsConfig,
    opts: &TlsOptions,
) -> anyhow::Result<Arc<dyn ClientVerifier>> {
    let provider = build_provider(opts)?;
    let mut roots = RootCertStore::empty();
    for ca_path in &mtls.cas {
        let mut rd = BufReader::new(File::open(ca_path).with_context(
            || format!("opening mtls CA file {ca_path}"),
        )?);
        let parsed: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut rd)
                .collect::<Result<_, _>>()
                .with_context(|| {
                    format!("reading mtls CA certificates from {ca_path}")
                })?;
        if parsed.is_empty() {
            anyhow::bail!(
                "no CA certificates found in mtls CA file {ca_path}"
            );
        }
        let (added, _ignored) = roots.add_parsable_certificates(parsed);
        if added == 0 {
            anyhow::bail!(
                "mtls CA file {ca_path} contained no usable trust anchors"
            );
        }
    }

    let crls = load_crls(&mtls.crls)?;
    let mut builder =
        WebPkiClientVerifier::builder(Arc::new(roots), &provider);
    if !crls.is_empty() {
        builder = builder.with_crls(crls);
    }
    if mtls.mode == MtlsMode::Optional {
        builder = builder.allow_unauthenticated();
    }
    builder
        .build()
        .context("building rustls WebPkiClientVerifier")
        .map(|v| Arc::new(v) as Arc<dyn ClientVerifier>)
}

/// Read every `revocation`-listed PEM file into a list of rustls
/// `CertificateRevocationListDer`s.  Split out so the future CRL-refresh
/// task can reuse the same loading path without rebuilding the rest of
/// the verifier wiring.
pub fn load_crls(
    paths: &[String],
) -> anyhow::Result<Vec<CertificateRevocationListDer<'static>>> {
    let mut out = Vec::new();
    for p in paths {
        let mut rd = BufReader::new(File::open(p).with_context(|| {
            format!("opening mtls revocation file {p}")
        })?);
        let mut got = 0;
        for crl in CertificateRevocationListDer::pem_reader_iter(&mut rd) {
            out.push(crl.with_context(|| {
                format!("reading CRL entries from {p}")
            })?);
            got += 1;
        }
        if got == 0 {
            anyhow::bail!("no CRL entries found in {p}");
        }
    }
    Ok(out)
}

// Build a TlsAcceptor for the given listener config.
// `defaults` supplies global options; per-listener options win where set.
// ALPN is advertised for both h2 and http/1.1 so that
// hyper's auto::Builder selects the right protocol per connection.
/// Build the TLS acceptor *and* return the underlying cert+key pair
/// so callers can publish it (see `CertSource`) or derive additional
/// protocol-specific configs (e.g. `quinn::ServerConfig` for QUIC).
/// Only valid for the `Files` and `SelfSigned` variants; the `Acme`
/// variant is acquired via `AcmeManager` and panics here, matching
/// the long-standing invariant on `build_acceptor`.
/// `build_acceptor_with_pair_alpn` accepts an ALPN override so the
/// resulting acceptor advertises a per-listener protocol set; pass
/// `None` for the default `["h2", "http/1.1"]` set.
pub fn build_acceptor_with_pair_alpn(
    tls: &TlsListenerConfig,
    defaults: &TlsOptions,
    alpn: Option<&[String]>,
) -> anyhow::Result<(TlsAcceptor, CertPair)> {
    let opts = tls.options.resolve(defaults);
    // The CertSource acceptor is used by TLS stream listeners and by
    // ACME-fallback paths; neither participates in mTLS in v1.  HTTPS
    // and QUIC build their own ServerConfigs via VhostAlpnMap /
    // build_quic_rustls_config that thread the verifier through
    // explicitly.
    let verifier: Option<Arc<dyn ClientVerifier>> = None;
    match &tls.cert {
        TlsConfig::Files { cert, key } => {
            let (chain, key) =
                load_cert_and_key(Path::new(cert), Path::new(key))?;
            // An operator's certificate is theirs to replace, so
            // this only says so; refusing would take a site down
            // on upgrade.
            if let Some(kind) =
                chain.first().and_then(leaf_key_below_floor)
            {
                tracing::warn!(
                    cert = %cert,
                    key = %kind,
                    "certificate key is below the P-384 / RSA-3072 \
                     minimum; replace the certificate"
                );
            }
            let acc = make_acceptor_from_refs_with_alpn(
                &chain, &key, &opts, alpn, verifier,
            )?;
            Ok((
                acc,
                CertPair {
                    chain,
                    key,
                    alpn_store: None,
                    ocsp: Vec::new(),
                },
            ))
        }
        TlsConfig::SelfSigned => {
            tracing::warn!(
                "using ephemeral self-signed certificate -- \
                 not suitable for production"
            );
            let pair = build_self_signed_pair(
                opts.crypto_profile.unwrap_or_default(),
            )?;
            let acc = make_acceptor_from_refs_with_alpn(
                &pair.chain, &pair.key, &opts, alpn, verifier,
            )?;
            Ok((acc, pair))
        }
        TlsConfig::Acme { .. } => {
            unreachable!("Acme TLS handled by AcmeManager")
        }
        TlsConfig::Ref(_) => {
            // Refs are resolved by the cert registry in main.rs before
            // any acceptor construction.
            unreachable!("TlsConfig::Ref resolved before build_acceptor")
        }
    }
}

// Generate an in-memory self-signed certificate valid for "localhost".
// Returns the raw cert+key pair so the caller can build whatever
// protocol-specific config they need (TLS acceptor, QUIC server, ...).
//
// The key follows the profile, because a CNSA provider refuses to
// load any other kind: a P-256 key under `cnsa` would fail at
// startup, not fall back.
pub(crate) fn build_self_signed_pair(
    profile: CryptoProfile,
) -> anyhow::Result<CertPair> {
    let signing_key = generate_key_pair(profile)
        .context("generating self-signed key")?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .and_then(|params| params.self_signed(&signing_key))
        .context("generating self-signed certificate")?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        signing_key.serialize_der(),
    ));
    Ok(CertPair {
        chain: vec![cert_der],
        key: key_der,
        alpn_store: None,
        ocsp: Vec::new(),
    })
}

/// A fresh key of the kind `profile` signs with: P-384, or ML-DSA-87
/// where only CNSA 2.0 is allowed.  Used for every certificate
/// hypershunt makes itself.
///
/// The default profile shares P-384 with `cnsa` because P-256 is
/// under the floor for keys hypershunt holds (see
/// `leaf_key_below_floor`); there is deliberately no way to ask for
/// it back.
pub(crate) fn generate_key_pair(
    profile: CryptoProfile,
) -> Result<rcgen::KeyPair, rcgen::Error> {
    rcgen::KeyPair::generate_for(match profile {
        CryptoProfile::Default | CryptoProfile::Cnsa => {
            &rcgen::PKCS_ECDSA_P384_SHA384
        }
        CryptoProfile::Cnsa2 => &rcgen::PKCS_ML_DSA_87,
    })
}

/// Names the key of `cert` when it is under the floor for keys
/// hypershunt holds -- P-384 or RSA-3072 -- and returns `None` when
/// it meets the floor.  A certificate that does not parse, or whose
/// key is of a kind this does not grade (ML-DSA), also gives `None`:
/// the callers only act on a positive finding, and loading reports
/// a broken certificate on its own.
pub(crate) fn leaf_key_below_floor(
    cert: &CertificateDer<'_>,
) -> Option<String> {
    use x509_parser::prelude::FromDer as _;
    use x509_parser::public_key::PublicKey;

    const ED25519: &str = "1.3.101.112";
    let (_, cert) =
        x509_parser::certificate::X509Certificate::from_der(cert).ok()?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() == ED25519 {
        return Some("Ed25519".to_owned());
    }
    match spki.parsed().ok()? {
        PublicKey::EC(point) => match point.key_size() {
            // An encoding x509-parser cannot size; not ours to judge.
            0 => None,
            256 => Some("ECDSA P-256".to_owned()),
            bits if bits < 384 => Some(format!("ECDSA {bits}-bit")),
            _ => None,
        },
        PublicKey::RSA(rsa) => {
            // DER integers carry a leading zero octet when the top
            // bit is set; it is not part of the modulus.
            let zeros =
                rsa.modulus.iter().take_while(|b| **b == 0).count();
            let bits = (rsa.modulus.len() - zeros) * 8;
            (bits < 3072).then(|| format!("RSA {bits}"))
        }
        _ => None,
    }
}

// Build a TLS acceptor without consuming the cert/key.  This is the
// preferred entry point now that the same pair is shared with the
// QUIC server config; the by-value `make_acceptor` is preserved for
// existing call sites in acme.rs.
pub fn make_acceptor_from_refs(
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
    opts: &TlsOptions,
) -> anyhow::Result<TlsAcceptor> {
    make_acceptor_with_alpn(chain.to_vec(), clone_key(key), opts, None, None)
}

/// `make_acceptor_from_refs` plus an explicit ALPN override.  Used by
/// the cert-source plumbing in main.rs to pick up the listener's
/// `alpn` config when (re-)building the TLS acceptor.
pub fn make_acceptor_from_refs_with_alpn(
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    client_verifier: Option<Arc<dyn ClientVerifier>>,
) -> anyhow::Result<TlsAcceptor> {
    make_acceptor_with_alpn(
        chain.to_vec(),
        clone_key(key),
        opts,
        alpn,
        client_verifier,
    )
}

/// The TLS half of an HTTP/3 listener's configuration: the same
/// provider, certificate and client verification as a TCP listener
/// with these options, so `crypto-profile` means the same on both.
fn make_quic_rustls_config(
    pair: &CertPair,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    transport: Option<&crate::config::QuicTransport>,
    client_verifier: Option<Arc<dyn ClientVerifier>>,
) -> anyhow::Result<ServerConfig> {
    // TLS-ALPN-01 is validated over TCP; a QUIC listener sharing the
    // certificate has no challenge to answer.
    let pair = CertPair {
        chain: pair.chain.clone(),
        key: clone_key(&pair.key),
        alpn_store: None,
        ocsp: pair.ocsp.clone(),
    };
    // QUIC defaults to advertising only `h3`; HTTP/1.1 and h2 are
    // TCP-only ALPNs.  An explicit override on the listener (e.g.
    // `alpn "h3" "h3-29"` for legacy clients) wins when provided.
    let h3 = [String::from("h3")];
    let mut config = make_rustls_server_config(
        &pair,
        opts,
        Some(alpn.unwrap_or(&h3)),
        client_verifier,
    )?;
    // 0-RTT (early data): opt-in via quic-transport.zero-rtt.  Replays
    // are possible at the application layer, so this is unsafe for any
    // non-idempotent endpoint.  Operators take responsibility when they
    // set the flag.
    //
    // RFC 9001 section 4.6.1 requires the NewSessionTicket
    // `max_early_data_size` for QUIC to be exactly `0xFFFFFFFF`; any
    // other value is a PROTOCOL_VIOLATION on conformant clients.  Real
    // flow control of 0-RTT bytes happens at the QUIC layer via
    // `initial_max_data`.
    if let Some(t) = transport
        && t.zero_rtt_enabled
    {
        config.max_early_data_size = u32::MAX;
    }
    Ok(config)
}

/// Build the `quinn::ServerConfig` for an HTTP/3 listener.
pub fn build_quic_server_config(
    pair: &CertPair,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    transport: Option<&crate::config::QuicTransport>,
    client_verifier: Option<Arc<dyn ClientVerifier>>,
) -> anyhow::Result<quinn::ServerConfig> {
    let tls = make_quic_rustls_config(
        pair,
        opts,
        alpn,
        transport,
        client_verifier,
    )?;
    let mut server = crate::quic_tls::server_config(Arc::new(tls))
        .context("building the QUIC TLS configuration")?;

    // Apply the QUIC transport knobs.  Each is optional; unset fields
    // leave quinn's defaults in place.
    if let Some(t) = transport {
        let mut tc = quinn::TransportConfig::default();
        if let Some(n) = t.max_concurrent_bidi_streams {
            tc.max_concurrent_bidi_streams(
                quinn::VarInt::from_u64(n)
                    .context("max-concurrent-bidi-streams out of range")?,
            );
        }
        if let Some(secs) = t.max_idle_timeout_secs {
            // 0 disables; quinn rejects > 2^62 so clamp via VarInt.
            let dur = std::time::Duration::from_secs(secs);
            let it: quinn::IdleTimeout =
                dur.try_into().context("max-idle-timeout out of range")?;
            tc.max_idle_timeout(Some(it));
        }
        if let Some(secs) = t.keep_alive_interval_secs {
            tc.keep_alive_interval(if secs == 0 {
                None
            } else {
                Some(std::time::Duration::from_secs(secs))
            });
        }
        server.transport_config(Arc::new(tc));
        if let Some(secs) = t.retry_token_lifetime_secs {
            server
                .retry_token_lifetime(std::time::Duration::from_secs(secs));
        }
    }
    Ok(server)
}

/// Clone a `PrivateKeyDer` by round-tripping its raw DER bytes, working
/// around the fact that `rustls::pki_types::PrivateKeyDer` does not
/// implement `Clone` (its variants wrap secret material that must be
/// cloned explicitly).  Used when the same key is needed by both the
/// rustls TLS acceptor and the QUIC server configuration.
pub fn clone_key(key: &PrivateKeyDer<'static>) -> PrivateKeyDer<'static> {
    use rustls::pki_types::{
        PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    match key {
        PrivateKeyDer::Pkcs1(k) => PrivateKeyDer::Pkcs1(
            PrivatePkcs1KeyDer::from(k.secret_pkcs1_der().to_vec()),
        ),
        PrivateKeyDer::Pkcs8(k) => PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(k.secret_pkcs8_der().to_vec()),
        ),
        PrivateKeyDer::Sec1(k) => PrivateKeyDer::Sec1(
            PrivateSec1KeyDer::from(k.secret_sec1_der().to_vec()),
        ),
        // PrivateKeyDer is marked #[non_exhaustive]; future variants
        // should be added here explicitly so any new key type forces
        // a compile-time review of the QUIC path.
        _ => unreachable!("unhandled PrivateKeyDer variant"),
    }
}

// Shared acceptor construction from any cert+key source.
// Public so acme.rs can reuse it when loading stored ACME certs.
pub fn make_acceptor(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    opts: &TlsOptions,
) -> anyhow::Result<TlsAcceptor> {
    make_acceptor_with_alpn(chain, key, opts, None, None)
}

/// Like `make_acceptor`, but accepts an optional ALPN override.  When
/// `alpn` is `None` the listener advertises the standard TCP ALPN
/// set (`["h2", "http/1.1"]`); when `Some(list)` is provided those
/// protocols are used verbatim.  Empty lists must be rejected upstream
/// at parse time.
pub fn make_acceptor_with_alpn(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    client_verifier: Option<Arc<dyn ClientVerifier>>,
) -> anyhow::Result<TlsAcceptor> {
    // No-OCSP entry point.  Callers that need stapling go through
    // `make_rustls_server_config` (via `VhostAlpnMap::build`) with a
    // CertPair that carries the staple bytes.
    let pair =
        CertPair { chain, key, alpn_store: None, ocsp: Vec::new() };
    let config =
        make_rustls_server_config(&pair, opts, alpn, client_verifier)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}


pub fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(BufReader::new(
            File::open(cert_path).with_context(|| {
                format!("opening cert file {}", cert_path.display())
            })?,
        ))
        .collect::<Result<_, _>>()
        .context("reading certificate PEM")?;

    if cert_chain.is_empty() {
        anyhow::bail!("no certificates found in {}", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_reader(BufReader::new(
        File::open(key_path).with_context(|| {
            format!("opening key file {}", key_path.display())
        })?,
    ))
    .with_context(|| {
        format!("reading private key PEM from {}", key_path.display())
    })?;

    Ok((cert_chain, key))
}

// -- Tests ---------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TlsVersion;
    use crate::tls_io::{self, ClientStream, ServerStream};
    use rustls::ClientConfig;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// When 0-RTT is enabled on the QUIC listener, the rustls
    /// NewSessionTicket `max_early_data_size` MUST be `0xFFFFFFFF`.
    /// Any other value is a PROTOCOL_VIOLATION on conformant clients
    /// per RFC 9001 section 4.6.1; flow control of 0-RTT bytes happens
    /// at the QUIC layer (`initial_max_data`), not at the TLS layer.
    #[test]
    fn quic_zero_rtt_uses_rfc9001_sentinel_value() {
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let transport = crate::config::QuicTransport {
            zero_rtt_enabled: true,
            ..Default::default()
        };
        let cfg = make_quic_rustls_config(
            &pair,
            &TlsOptions::default(),
            None,
            Some(&transport),
            None,
        )
        .unwrap();
        assert_eq!(cfg.max_early_data_size, u32::MAX);
    }

    /// With 0-RTT disabled (the default), the rustls
    /// `max_early_data_size` stays at its default of 0: the TLS
    /// stack will reject any early_data extension from the client.
    #[test]
    fn quic_zero_rtt_disabled_leaves_default_zero() {
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let opts = TlsOptions::default();
        let transport = crate::config::QuicTransport::default();
        let cfg = make_quic_rustls_config(
            &pair,
            &opts,
            None,
            Some(&transport),
            None,
        )
        .unwrap();
        assert_eq!(cfg.max_early_data_size, 0);
        let cfg =
            make_quic_rustls_config(&pair, &opts, None, None, None).unwrap();
        assert_eq!(cfg.max_early_data_size, 0);
    }

    /// HTTP/3 offers `h3` unless the listener says otherwise, and
    /// never the TCP protocols.
    #[test]
    fn quic_alpn_defaults_to_h3() {
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let opts = TlsOptions::default();
        let alpn = |list: Option<&[String]>| -> Vec<Vec<u8>> {
            make_quic_rustls_config(&pair, &opts, list, None, None)
                .unwrap()
                .alpn_protocols
                .iter()
                .map(|p| p.as_ref().to_vec())
                .collect()
        };
        assert_eq!(alpn(None), [b"h3".to_vec()]);
        let custom = ["h3".to_owned(), "h3-29".to_owned()];
        assert_eq!(alpn(Some(&custom)), [b"h3".to_vec(), b"h3-29".to_vec()]);
    }

    fn install_provider() {
        crate::test::install_crypto_provider();
    }

    fn profile_opts(profile: CryptoProfile) -> TlsOptions {
        TlsOptions {
            crypto_profile: Some(profile),
            ..Default::default()
        }
    }

    /// A self-signed pair for `profile` and the server config built
    /// from it under `opts`.
    fn server(opts: &TlsOptions) -> (CertPair, Arc<ServerConfig>) {
        let pair =
            build_self_signed_pair(opts.crypto_profile.unwrap_or_default())
                .unwrap();
        let cfg = make_rustls_server_config(&pair, opts, None, None).unwrap();
        (pair, Arc::new(cfg))
    }

    /// A client on `provider` that trusts `pair`'s certificate, so
    /// the handshake also exercises the client's own verification.
    fn client(provider: CryptoProvider, pair: &CertPair) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(pair.chain[0].clone()).unwrap();
        Arc::new(
            ClientConfig::builder(Arc::new(provider))
                .with_root_certificates(roots)
                .with_no_client_auth()
                .unwrap(),
        )
    }

    type Handshake = (
        std::io::Result<ServerStream<DuplexStream>>,
        std::io::Result<ClientStream<DuplexStream>>,
    );

    async fn handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> Handshake {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let name = ServerName::try_from("localhost").unwrap();
        tokio::join!(
            tls_io::accept_with(server, server_io),
            tls_io::connect(&client, name, client_io),
        )
    }

    /// What a finished handshake settled on: version, suite, group.
    fn negotiated(s: &ServerStream<DuplexStream>) -> (String, String, String) {
        let c = s.connection();
        (
            format!("{:?}", c.protocol_version().unwrap()),
            format!("{:?}", c.negotiated_cipher_suite().unwrap().suite()),
            format!("{:?}", c.negotiated_key_exchange_group().unwrap().name()),
        )
    }

    /// A provider like the default but with only these groups, for a
    /// client that has no post-quantum key exchange.
    fn with_groups(
        groups: Vec<&'static dyn rustls::crypto::kx::SupportedKxGroup>,
    ) -> CryptoProvider {
        CryptoProvider {
            kx_groups: groups.into(),
            ..rustls_scytale::DEFAULT_PROVIDER
        }
    }

    // -- HTTP/3 ------------------------------------------------------

    use crate::quic_tls::{self, HandshakeData};

    /// What both ends of a finished QUIC handshake report, and the
    /// certificate chain the client was shown.
    struct QuicOutcome {
        server: HandshakeData,
        client: HandshakeData,
        peer_chain: Vec<CertificateDer<'static>>,
        exporters_agree: bool,
    }

    fn handshake_data(conn: &quinn::Connection) -> HandshakeData {
        *conn
            .handshake_data()
            .expect("handshake data")
            .downcast::<HandshakeData>()
            .expect("our HandshakeData")
    }

    /// A real quinn server under `opts` and a real quinn client on
    /// `provider`, over loopback.  With `retry`, the server answers
    /// the first Initial with a Retry, so the client has to check the
    /// Retry's tag and the server its own address-validation token.
    async fn quic_handshake(
        opts: &TlsOptions,
        provider: CryptoProvider,
        retry: bool,
    ) -> Result<QuicOutcome, String> {
        let pair =
            build_self_signed_pair(opts.crypto_profile.unwrap_or_default())
                .unwrap();
        let server_cfg =
            build_quic_server_config(&pair, opts, None, None, None).unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = quinn::Endpoint::new(
            quic_tls::endpoint_config().unwrap(),
            Some(server_cfg),
            socket,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let accept = tokio::spawn(async move {
            loop {
                let incoming = server.accept().await?;
                if retry && !incoming.remote_address_validated() {
                    incoming.retry().unwrap();
                    continue;
                }
                let conn = incoming.await.ok()?;
                let mut exported = [0u8; 32];
                conn.export_keying_material(&mut exported, b"test", b"ctx")
                    .unwrap();
                // Hold the connection until the client has looked.
                let closed = conn.clone();
                tokio::spawn(async move { closed.closed().await });
                return Some((handshake_data(&conn), exported, conn));
            }
        });

        let mut tls = (*client(provider, &pair)).clone();
        tls.alpn_protocols = vec![alpn_protocol("h3")];
        let mut endpoint =
            quic_tls::client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(
            quic_tls::client_config(Arc::new(tls)).unwrap(),
        );
        let connecting =
            endpoint.connect(addr, "localhost").map_err(|e| e.to_string())?;
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            connecting,
        )
        .await
        .map_err(|_| "handshake timed out".to_owned())?
        .map_err(|e| e.to_string())?;
        let (server, server_exported, _held) =
            accept.await.unwrap().ok_or("server saw no connection")?;
        let mut exported = [0u8; 32];
        conn.export_keying_material(&mut exported, b"test", b"ctx")
            .unwrap();
        let peer_chain = *conn
            .peer_identity()
            .expect("server identity")
            .downcast::<Vec<CertificateDer<'static>>>()
            .expect("a certificate chain");
        Ok(QuicOutcome {
            server,
            client: handshake_data(&conn),
            peer_chain,
            exporters_agree: exported == server_exported,
        })
    }

    #[tokio::test]
    async fn quic_default_profile_is_post_quantum() {
        let opts = TlsOptions::default();
        let out =
            quic_handshake(&opts, rustls_scytale::DEFAULT_PROVIDER, false)
                .await
                .unwrap();
        // The two ends agree, but for the name only a server is told.
        assert_eq!(
            out.server,
            HandshakeData {
                server_name: Some("localhost".to_owned()),
                ..out.client.clone()
            }
        );
        assert_eq!(out.client.server_name, None);
        assert_eq!(out.server.protocol.as_deref(), Some(&b"h3"[..]));
        assert_eq!(out.server.server_name.as_deref(), Some("localhost"));
        assert_eq!(
            format!("{:?}", out.server.key_exchange_group.unwrap()),
            "MLKEM1024"
        );
        assert_eq!(
            format!("{:?}", out.server.cipher_suite.unwrap()),
            "TLS13_AES_256_GCM_SHA384"
        );
        assert_eq!(out.peer_chain.len(), 1);
        assert!(out.exporters_agree);
    }

    #[tokio::test]
    async fn quic_default_profile_serves_a_classical_only_client() {
        let out = quic_handshake(
            &TlsOptions::default(),
            with_groups(vec![rustls_scytale::kx_group::X25519]),
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            format!("{:?}", out.server.key_exchange_group.unwrap()),
            "X25519"
        );
    }

    /// CNSA 2.0 over QUIC: ML-KEM-1024, AES-256, an ML-DSA-87
    /// certificate, although the Initial packets that carry the
    /// handshake are AES-128 by the RFC's rule.
    #[tokio::test]
    async fn quic_cnsa2_handshake() {
        let out = quic_handshake(
            &profile_opts(CryptoProfile::Cnsa2),
            rustls_scytale::DEFAULT_PROVIDER,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            format!("{:?}", out.server.key_exchange_group.unwrap()),
            "MLKEM1024"
        );
        assert_eq!(
            format!("{:?}", out.server.cipher_suite.unwrap()),
            "TLS13_AES_256_GCM_SHA384"
        );
        assert!(out.exporters_agree);
    }

    #[tokio::test]
    async fn quic_cnsa2_refuses_a_client_without_mlkem1024() {
        let err = quic_handshake(
            &profile_opts(CryptoProfile::Cnsa2),
            with_groups(vec![
                rustls_scytale::kx_group::X25519MLKEM768,
                rustls_scytale::kx_group::SECP384R1,
            ]),
            false,
        )
        .await
        .err()
        .expect("CNSA 2.0 server accepted a non-CNSA group over QUIC");
        // The TLS alert reaches the client as a QUIC crypto error.
        assert!(err.contains("cryptographic handshake failed"), "{err}");
    }

    #[tokio::test]
    async fn quic_cnsa_falls_back_to_p384_for_a_classical_client() {
        let out = quic_handshake(
            &profile_opts(CryptoProfile::Cnsa),
            with_groups(vec![
                rustls_scytale::kx_group::X25519,
                rustls_scytale::kx_group::SECP384R1,
            ]),
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            format!("{:?}", out.server.key_exchange_group.unwrap()),
            "secp384r1"
        );
    }

    /// Retry: the client checks the integrity tag, and the server
    /// opens the token it sealed with the endpoint's token key.
    #[tokio::test]
    async fn quic_handshake_through_a_retry() {
        for profile in [CryptoProfile::Default, CryptoProfile::Cnsa2] {
            let out = quic_handshake(
                &profile_opts(profile),
                rustls_scytale::DEFAULT_PROVIDER,
                true,
            )
            .await
            .unwrap();
            assert!(out.exporters_agree, "{profile}");
        }
    }

    /// A client that does not trust the certificate gets nowhere.
    #[tokio::test]
    async fn quic_untrusted_server_is_refused() {
        let other = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let server_cfg = build_quic_server_config(
            &pair,
            &TlsOptions::default(),
            None,
            None,
            None,
        )
        .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = quinn::Endpoint::new(
            quic_tls::endpoint_config().unwrap(),
            Some(server_cfg),
            socket,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        // quinn answers nothing until the connection is accepted.
        let accept = tokio::spawn(async move {
            match server.accept().await {
                Some(incoming) => incoming.await.is_ok(),
                None => false,
            }
        });
        let mut tls =
            (*client(rustls_scytale::DEFAULT_PROVIDER, &other)).clone();
        tls.alpn_protocols = vec![alpn_protocol("h3")];
        let mut endpoint =
            quic_tls::client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(
            quic_tls::client_config(Arc::new(tls)).unwrap(),
        );
        let err = endpoint
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect_err("an untrusted certificate was accepted");
        assert!(err.to_string().contains("TLS error"), "{err}");
        // The client's alert ends the server's handshake too.
        assert!(!accept.await.unwrap());
    }

    // -- self-signed keys -----------------------------------------

    #[test]
    fn self_signed_key_follows_profile() {
        for profile in [
            CryptoProfile::Default,
            CryptoProfile::Cnsa,
            CryptoProfile::Cnsa2,
        ] {
            let opts = profile_opts(profile);
            let pair = build_self_signed_pair(profile).unwrap();
            let built =
                make_acceptor_from_refs(&pair.chain, &pair.key, &opts);
            assert!(built.is_ok(), "{profile}: {:?}", built.err());
        }
    }

    /// A self-signed pair on a key of `alg`, for the kinds no profile
    /// generates any more.
    fn self_signed_with(alg: &'static rcgen::SignatureAlgorithm) -> CertPair {
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertPair {
            chain: vec![CertificateDer::from(cert.der().to_vec())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            )),
            alpn_store: None,
            ocsp: Vec::new(),
        }
    }

    /// Nothing hypershunt generates is under the floor, whichever
    /// profile asks.
    #[test]
    fn generated_keys_meet_the_floor() {
        for profile in [
            CryptoProfile::Default,
            CryptoProfile::Cnsa,
            CryptoProfile::Cnsa2,
        ] {
            let pair = build_self_signed_pair(profile).unwrap();
            assert_eq!(
                leaf_key_below_floor(&pair.chain[0]),
                None,
                "{profile}"
            );
        }
        // And the two ECDSA profiles make the same kind of key.
        for profile in [CryptoProfile::Default, CryptoProfile::Cnsa] {
            let key = generate_key_pair(profile).unwrap();
            assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
        }
    }

    #[test]
    fn leaf_key_below_floor_names_weak_keys() {
        let kind = |alg| {
            leaf_key_below_floor(&self_signed_with(alg).chain[0])
        };
        assert_eq!(
            kind(&rcgen::PKCS_ECDSA_P256_SHA256).as_deref(),
            Some("ECDSA P-256")
        );
        assert_eq!(
            kind(&rcgen::PKCS_ED25519).as_deref(),
            Some("Ed25519")
        );
        assert_eq!(kind(&rcgen::PKCS_ECDSA_P384_SHA384), None);
        assert_eq!(kind(&rcgen::PKCS_ECDSA_P521_SHA512), None);
        assert_eq!(kind(&rcgen::PKCS_ML_DSA_87), None);
    }

    #[test]
    fn leaf_key_below_floor_grades_rsa_by_modulus() {
        for (bits, want) in [
            (rcgen::RsaKeySize::_2048, Some("RSA 2048")),
            (rcgen::RsaKeySize::_3072, None),
        ] {
            let key = rcgen::KeyPair::generate_rsa_for(
                &rcgen::PKCS_RSA_SHA256,
                bits,
            )
            .unwrap();
            let cert =
                rcgen::CertificateParams::new(vec!["localhost".into()])
                    .unwrap()
                    .self_signed(&key)
                    .unwrap();
            let der = CertificateDer::from(cert.der().to_vec());
            assert_eq!(leaf_key_below_floor(&der).as_deref(), want);
        }
    }

    #[test]
    fn leaf_key_below_floor_ignores_garbage() {
        let der = CertificateDer::from(b"not a certificate".to_vec());
        assert_eq!(leaf_key_below_floor(&der), None);
    }

    /// A CNSA provider loads no key outside its profile, and says so
    /// when the config is built rather than at the first handshake.
    #[test]
    fn cnsa_profiles_refuse_a_p256_key() {
        let pair = self_signed_with(&rcgen::PKCS_ECDSA_P256_SHA256);
        for profile in [CryptoProfile::Cnsa, CryptoProfile::Cnsa2] {
            let built = make_rustls_server_config(
                &pair,
                &profile_opts(profile),
                None,
                None,
            );
            assert!(built.is_err(), "{profile} loaded a P-256 key");
        }
    }

    // -- handshakes per profile -----------------------------------

    /// The headline behaviour: a default client and a server on any
    /// profile settle on ML-KEM-1024 and AES-256-GCM, and data flows.
    #[tokio::test]
    async fn default_client_reaches_every_profile_post_quantum() {
        for profile in [
            CryptoProfile::Default,
            CryptoProfile::Cnsa,
            CryptoProfile::Cnsa2,
        ] {
            let (pair, server_cfg) = server(&profile_opts(profile));
            let client_cfg =
                client(rustls_scytale::DEFAULT_PROVIDER, &pair);
            let (s, c) = handshake(server_cfg, client_cfg).await;
            let (mut s, mut c) = (
                s.unwrap_or_else(|e| panic!("{profile} server: {e}")),
                c.unwrap_or_else(|e| panic!("{profile} client: {e}")),
            );
            assert_eq!(
                negotiated(&s),
                (
                    "TLSv1_3".to_owned(),
                    "TLS13_AES_256_GCM_SHA384".to_owned(),
                    "MLKEM1024".to_owned(),
                ),
                "{profile}"
            );
            c.write_all(b"ping").await.unwrap();
            c.flush().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping", "{profile}");
        }
    }

    /// The default still serves a client with no post-quantum group:
    /// that is what "tuned for interoperability" means.
    #[tokio::test]
    async fn default_profile_serves_a_classical_only_client() {
        let (pair, server_cfg) = server(&TlsOptions::default());
        let client_cfg = client(
            with_groups(vec![rustls_scytale::kx_group::X25519]),
            &pair,
        );
        let (s, c) = handshake(server_cfg, client_cfg).await;
        c.unwrap();
        assert_eq!(negotiated(&s.unwrap()).2, "X25519");
    }

    #[tokio::test]
    async fn cnsa2_refuses_a_client_without_mlkem1024() {
        let (pair, server_cfg) = server(&profile_opts(CryptoProfile::Cnsa2));
        let client_cfg = client(
            with_groups(vec![
                rustls_scytale::kx_group::X25519MLKEM768,
                rustls_scytale::kx_group::SECP384R1,
            ]),
            &pair,
        );
        let (s, c) = handshake(server_cfg, client_cfg).await;
        assert!(s.is_err(), "CNSA 2.0 server accepted a non-CNSA group");
        assert!(c.is_err());
    }

    /// A provider like the default but with AES-128-GCM as its only
    /// TLS 1.3 suite and no TLS 1.2.
    fn aes128_only() -> CryptoProvider {
        CryptoProvider {
            tls13_cipher_suites: vec![
                rustls_scytale::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ]
            .into(),
            tls12_cipher_suites: Vec::new().into(),
            ..rustls_scytale::DEFAULT_PROVIDER
        }
    }

    /// The CNSA providers list AES-128-GCM for QUIC's Initial
    /// packets; it must not be negotiable for traffic.
    #[tokio::test]
    async fn cnsa_profiles_refuse_an_aes128_only_client() {
        for profile in [CryptoProfile::Cnsa, CryptoProfile::Cnsa2] {
            let (pair, server_cfg) = server(&profile_opts(profile));
            let (s, c) =
                handshake(server_cfg, client(aes128_only(), &pair)).await;
            assert!(s.is_err(), "{profile} negotiated AES-128-GCM");
            assert!(c.is_err(), "{profile}");
        }
        // The default profile still serves such a client.
        let (pair, server_cfg) = server(&TlsOptions::default());
        let (s, c) = handshake(server_cfg, client(aes128_only(), &pair)).await;
        c.unwrap();
        assert_eq!(negotiated(&s.unwrap()).1, "TLS13_AES_128_GCM_SHA256");
    }

    #[tokio::test]
    async fn quic_cnsa_profiles_refuse_an_aes128_only_client() {
        for profile in [CryptoProfile::Cnsa, CryptoProfile::Cnsa2] {
            let err =
                quic_handshake(&profile_opts(profile), aes128_only(), false)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("{profile} negotiated AES-128-GCM over QUIC")
                    });
            assert!(
                err.contains("cryptographic handshake failed"),
                "{profile}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn cnsa_falls_back_to_p384_for_a_classical_client() {
        let (pair, server_cfg) = server(&profile_opts(CryptoProfile::Cnsa));
        let client_cfg = client(
            with_groups(vec![
                rustls_scytale::kx_group::X25519,
                rustls_scytale::kx_group::SECP384R1,
            ]),
            &pair,
        );
        let (s, c) = handshake(server_cfg, client_cfg).await;
        c.unwrap();
        assert_eq!(negotiated(&s.unwrap()).2, "secp384r1");
    }

    /// RFC 9151 and the CNSA 2.0 profile both have the server choose
    /// CNSA 2.0 when offered, wherever the client lists it.
    #[tokio::test]
    async fn cnsa_prefers_mlkem1024_whatever_the_client_order() {
        let (pair, server_cfg) = server(&profile_opts(CryptoProfile::Cnsa));
        let client_cfg = client(
            with_groups(vec![
                rustls_scytale::kx_group::SECP384R1,
                rustls_scytale::kx_group::MLKEM1024,
            ]),
            &pair,
        );
        let (s, c) = handshake(server_cfg, client_cfg).await;
        c.unwrap();
        assert_eq!(negotiated(&s.unwrap()).2, "MLKEM1024");
    }

    #[tokio::test]
    async fn tls12_client_per_profile_and_min_version() {
        let tls12 = || rustls_scytale::DEFAULT_TLS12_PROVIDER;

        // CNSA 1.0 still governs TLS 1.2, so `cnsa` takes it.
        let (pair, server_cfg) = server(&profile_opts(CryptoProfile::Cnsa));
        let (s, c) = handshake(server_cfg, client(tls12(), &pair)).await;
        c.unwrap();
        let (version, suite, group) = negotiated(&s.unwrap());
        assert_eq!(version, "TLSv1_2");
        assert_eq!(suite, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
        assert_eq!(group, "secp384r1");

        // CNSA 2.0 is TLS 1.3 only.
        let (pair, server_cfg) = server(&profile_opts(CryptoProfile::Cnsa2));
        // The client must still be able to verify an ML-DSA-87 chain
        // to get as far as being refused for its version.
        let (s, _) = handshake(server_cfg, client(tls12(), &pair)).await;
        assert!(s.is_err(), "CNSA 2.0 server spoke TLS 1.2");

        // And `min-version="1.3"` removes TLS 1.2 from the default.
        let opts = TlsOptions {
            min_version: Some(TlsVersion::Tls13),
            ..Default::default()
        };
        let (pair, server_cfg) = server(&opts);
        let (s, _) = handshake(server_cfg, client(tls12(), &pair)).await;
        assert!(s.is_err(), "min-version 1.3 server spoke TLS 1.2");
    }

    // -- VhostAlpnMap ---------------------------------------------

    /// A vhost override must produce a `ServerConfig` whose
    /// `alpn_protocols` matches the override list, while the default
    /// entry advertises the listener-level ALPN (or rustls defaults
    /// when none).
    #[tokio::test]
    async fn vhost_alpn_map_picks_per_sni() {
        install_provider();
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let opts = TlsOptions::default();
        let overrides = vec![(
            "alpha.example.com".to_string(),
            vec!["http/1.1".to_string()],
        )];
        let map = VhostAlpnMap::build(
            &pair,
            &opts,
            Some(&["h2".to_string(), "http/1.1".to_string()]),
            &overrides,
            None,
        )
        .unwrap();
        // SNI hit -> per-vhost ALPN (h1 only).
        let picked = map.pick(Some("alpha.example.com"));
        assert_eq!(picked.alpn_protocols, vec![alpn_protocol("http/1.1")]);
        // SNI miss -> listener default (h2 + h1).
        let fallback = map.pick(Some("beta.example.com"));
        assert_eq!(
            fallback.alpn_protocols,
            vec![alpn_protocol("h2"), alpn_protocol("http/1.1")]
        );
        // No SNI -> listener default.
        let no_sni = map.pick(None);
        assert_eq!(
            no_sni.alpn_protocols,
            vec![alpn_protocol("h2"), alpn_protocol("http/1.1")]
        );
    }

    // -- mTLS verifier --------------------------------------------

    use crate::config::{MtlsConfig, MtlsMode};

    /// Write `pem` to a fresh temp file and return its path; used by
    /// the verifier tests to feed CA / CRL bytes into the disk-loading
    /// code path without a fixture directory.
    fn write_tmp(pem: &str, suffix: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hypershunt-mtls-{}-{}.pem",
            std::process::id(),
            suffix
        ));
        std::fs::write(&path, pem).unwrap();
        path
    }

    /// Generate a minimal CA certificate, returning its PEM serialisation.
    /// Kept inline so the test stays self-contained.
    fn make_ca_pem() -> String {
        use rcgen::{
            CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, KeyUsagePurpose,
        };
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "hypershunt test CA");
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(KeyUsagePurpose::CrlSign);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let kp = KeyPair::generate().unwrap();
        params.self_signed(&kp).unwrap().pem()
    }

    #[test]
    fn build_client_verifier_required_loads_ca() {
        install_provider();
        let ca = make_ca_pem();
        let ca_path = write_tmp(&ca, "ca-required");
        let mtls = MtlsConfig {
            cas: vec![ca_path.to_string_lossy().into_owned()],
            mode: MtlsMode::Required,
            crls: vec![],
            crl_refresh_secs: 0,
        };
        let v = build_client_verifier(&mtls, &TlsOptions::default()).unwrap();
        // Required mode: rustls reports client-cert is mandatory.
        assert!(v.client_auth_mandatory());
        // The verifier advertises at least one trust-anchor DN.
        assert!(!v.root_hint_subjects().is_empty());
        let _ = std::fs::remove_file(ca_path);
    }

    #[test]
    fn build_client_verifier_optional_allows_anon() {
        install_provider();
        let ca = make_ca_pem();
        let ca_path = write_tmp(&ca, "ca-optional");
        let mtls = MtlsConfig {
            cas: vec![ca_path.to_string_lossy().into_owned()],
            mode: MtlsMode::Optional,
            crls: vec![],
            crl_refresh_secs: 0,
        };
        let v = build_client_verifier(&mtls, &TlsOptions::default()).unwrap();
        // Optional mode: anonymous clients are tolerated at the TLS
        // layer; the request pipeline decides what to do with them.
        assert!(!v.client_auth_mandatory());
        let _ = std::fs::remove_file(ca_path);
    }

    #[test]
    fn build_client_verifier_rejects_missing_ca_file() {
        install_provider();
        let mtls = MtlsConfig {
            cas: vec!["/no/such/path-hypershunt-mtls-test.pem".to_string()],
            mode: MtlsMode::Required,
            crls: vec![],
            crl_refresh_secs: 0,
        };
        let err = build_client_verifier(&mtls, &TlsOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("mtls CA file"), "got: {err}");
    }

    #[test]
    fn build_client_verifier_rejects_empty_ca_pem() {
        install_provider();
        let ca_path = write_tmp("", "ca-empty");
        let mtls = MtlsConfig {
            cas: vec![ca_path.to_string_lossy().into_owned()],
            mode: MtlsMode::Required,
            crls: vec![],
            crl_refresh_secs: 0,
        };
        let err = build_client_verifier(&mtls, &TlsOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no CA certificates"), "got: {err}");
        let _ = std::fs::remove_file(ca_path);
    }

    /// End-to-end proof that a rejected client certificate (here: none
    /// presented to a required-mTLS server) surfaces from `tls_io` as
    /// an `io::Error` that `security::client_cert_rejection` can downcast
    /// and classify.  This is the assumption the `bad-client-cert` signal
    /// depends on -- if `tls_io` ever changes its error wrapping, this
    /// test catches it.
    #[tokio::test]
    async fn missing_client_cert_classifies_as_bad_client_cert() {
        install_provider();

        // Required-mTLS server config.
        let ca_path = write_tmp(&make_ca_pem(), "ca-loopback");
        let mtls = MtlsConfig {
            cas: vec![ca_path.to_string_lossy().into_owned()],
            mode: MtlsMode::Required,
            crls: vec![],
            crl_refresh_secs: 0,
        };
        let opts = TlsOptions::default();
        let verifier = build_client_verifier(&mtls, &opts).unwrap();
        let pair = build_self_signed_pair(CryptoProfile::Default).unwrap();
        let server_cfg =
            make_rustls_server_config(&pair, &opts, None, Some(verifier))
                .unwrap();

        // A client that trusts the server and presents NO client cert.
        // It sees the server's fatal alert; only the server-side
        // error matters here.
        let client_cfg = client(rustls_scytale::DEFAULT_PROVIDER, &pair);
        let (server_res, _) =
            handshake(Arc::new(server_cfg), client_cfg).await;
        let server_err = server_res
            .err()
            .expect("required mTLS must reject a client with no cert");
        assert_eq!(
            crate::security::client_cert_rejection(&server_err),
            Some("no-cert"),
            "server handshake error did not classify as a client-cert rejection"
        );
        let _ = std::fs::remove_file(ca_path);
    }
}
