// HTTP/3 TLS configuration on rustls 0.23 + aws-lc-rs.
//
// quinn 0.11's own TLS binding is built on rustls 0.23, so until the
// QUIC handshake is ported to rustls 0.24 (the in-tree binding that
// replaces quinn's) a `udp:` listener keeps the previous stack.  This
// file is that stack, moved here unchanged so the rest of `cert`
// could move on; it goes away with the port.
//
// Two consequences while it lives: `crypto-profile` does not apply
// to HTTP/3, and a client-certificate verifier is built twice, once
// per rustls version.

use crate::cert::tls::{CertPair, clone_key};
use crate::config::{MtlsConfig, MtlsMode, TlsOptions, TlsVersion};
use anyhow::Context;
use rustls023 as rustls;
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

/// Compile an `mtls { }` config into a rustls `ClientCertVerifier`.
/// Loads each `ca` PEM into a `RootCertStore`, attaches any `revocation`
/// CRL files, and selects between strict and "anonymous-or-authenticated"
/// modes.  Returns the verifier as an `Arc<dyn ClientCertVerifier>` so
/// callers can plug it straight into a `ServerConfig` builder.
pub fn build_client_verifier(
    mtls: &MtlsConfig,
) -> anyhow::Result<Arc<dyn ClientCertVerifier>> {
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

    let crls = crate::cert::tls::load_crls(&mtls.crls)?;
    let mut builder = WebPkiClientVerifier::builder(Arc::new(roots));
    if !crls.is_empty() {
        builder = builder.with_crls(crls);
    }
    if mtls.mode == MtlsMode::Optional {
        builder = builder.allow_unauthenticated();
    }
    builder
        .build()
        .context("building rustls WebPkiClientVerifier")
        .map(|v| v as Arc<dyn ClientCertVerifier>)
}

/// Build a `quinn::ServerConfig` for HTTP/3 from the same cert+key
/// pair used by the TCP TLS acceptor.  ALPN advertises only `h3` so
/// clients negotiate HTTP/3 against this endpoint; cipher and minimum
/// protocol-version options are honoured identically to the TCP path
/// to keep operator expectations consistent.
/// Build the rustls `ServerConfig` used to back the QUIC endpoint.
/// Split out from [`build_quic_server_config`] so unit tests can pin
/// invariants on the rustls layer (notably the RFC 9001 section 4.6.1 rule
/// that `max_early_data_size` for QUIC must be `0xFFFFFFFF`).
fn build_quic_rustls_config(
    pair: &CertPair,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    transport: Option<&crate::config::QuicTransport>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> anyhow::Result<ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !opts.ciphers.is_empty() {
        provider.cipher_suites = resolve_ciphers(&opts.ciphers)?;
    }
    let versions = protocol_versions(opts.min_version);
    let builder = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .context("invalid TLS protocol version configuration")?;
    let mut rustls_cfg = match client_verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    }
    .with_single_cert_with_ocsp(
        pair.chain.clone(),
        clone_key(&pair.key),
        pair.ocsp.clone(),
    )
    .context("building rustls ServerConfig for QUIC")?;
    // QUIC defaults to advertising only `h3`; HTTP/1.1 and h2 are
    // TCP-only ALPNs.  An explicit override on the listener (e.g.
    // `alpn "h3" "h3-29"` for legacy clients) wins when provided.
    rustls_cfg.alpn_protocols = alpn
        .map(|list| list.iter().map(|s| s.as_bytes().to_vec()).collect())
        .unwrap_or_else(|| vec![b"h3".to_vec()]);
    // 0-RTT (early data): opt-in via quic-transport.zero-rtt.  Replays
    // are possible at the application layer, so this is unsafe for any
    // non-idempotent endpoint.  Operators take responsibility when they
    // set the flag.
    //
    // RFC 9001 section 4.6.1 requires the NewSessionTicket
    // `max_early_data_size` for QUIC to be exactly `0xFFFFFFFF`; any
    // other value is a
    // PROTOCOL_VIOLATION on conformant clients.  Real flow control of
    // 0-RTT bytes happens at the QUIC layer via `initial_max_data`.
    if let Some(t) = transport
        && t.zero_rtt_enabled
    {
        rustls_cfg.max_early_data_size = u32::MAX;
    }
    Ok(rustls_cfg)
}

pub fn build_quic_server_config(
    pair: &CertPair,
    opts: &TlsOptions,
    alpn: Option<&[String]>,
    transport: Option<&crate::config::QuicTransport>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> anyhow::Result<quinn::ServerConfig> {
    let rustls_cfg = build_quic_rustls_config(
        pair, opts, alpn, transport, client_verifier,
    )?;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .context("wrapping rustls config as QuicServerConfig")?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));

    // Apply the QUIC transport knobs.  Each is optional; unset fields
    // leave quinn's defaults in place.
    if let Some(t) = transport {
        let mut tc = quinn::TransportConfig::default();
        if let Some(n) = t.max_concurrent_bidi_streams {
            tc.max_concurrent_bidi_streams(quinn::VarInt::from_u64(n)
                .context("max-concurrent-bidi-streams out of range")?);
        }
        if let Some(secs) = t.max_idle_timeout_secs {
            // 0 disables; quinn rejects > 2^62 so clamp via VarInt.
            let dur = std::time::Duration::from_secs(secs);
            let it: quinn::IdleTimeout = dur
                .try_into()
                .context("max-idle-timeout out of range")?;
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
            server.retry_token_lifetime(std::time::Duration::from_secs(
                secs,
            ));
        }
    }
    Ok(server)
}

// Map min_version to the set of enabled rustls protocol versions.
// "1.3" means TLS 1.3 only; "1.2" (or absent) means 1.2 and 1.3.
fn protocol_versions(
    min: Option<TlsVersion>,
) -> Vec<&'static rustls::SupportedProtocolVersion> {
    match min {
        None | Some(TlsVersion::Tls12) => {
            vec![&rustls::version::TLS12, &rustls::version::TLS13]
        }
        Some(TlsVersion::Tls13) => vec![&rustls::version::TLS13],
    }
}

// Map cipher suite name strings to SupportedCipherSuite values.
//
// We match against rustls::CipherSuite enum variants (IANA names),
// then find the corresponding SupportedCipherSuite in the provider's
// list.  This keeps us decoupled from provider-internal module paths.
fn resolve_ciphers(
    names: &[String],
) -> anyhow::Result<Vec<rustls::SupportedCipherSuite>> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    names
        .iter()
        .map(|name| {
            let cs = name_to_cipher_suite(name)?;
            provider
                .cipher_suites
                .iter()
                .find(|s| s.suite() == cs)
                .copied()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "cipher suite '{name}' is not available \
                 with the current provider"
                    )
                })
        })
        .collect()
}

fn name_to_cipher_suite(name: &str) -> anyhow::Result<rustls::CipherSuite> {
    use rustls::CipherSuite::*;
    Ok(match name {
        "TLS13_AES_256_GCM_SHA384" => TLS13_AES_256_GCM_SHA384,
        "TLS13_AES_128_GCM_SHA256" => TLS13_AES_128_GCM_SHA256,
        "TLS13_CHACHA20_POLY1305_SHA256" => TLS13_CHACHA20_POLY1305_SHA256,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        other => anyhow::bail!("unknown cipher suite '{other}'"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::tls::build_self_signed_pair;
    use crate::config::CryptoProfile;

    fn pair() -> CertPair {
        crate::test::install_crypto_provider();
        build_self_signed_pair(CryptoProfile::Default).unwrap()
    }

    /// When 0-RTT is enabled on the QUIC listener, the rustls
    /// NewSessionTicket `max_early_data_size` MUST be `0xFFFFFFFF`.
    /// Any other value is a PROTOCOL_VIOLATION on conformant clients
    /// per RFC 9001 section 4.6.1; flow control of 0-RTT bytes happens
    /// at the QUIC layer (`initial_max_data`), not at the TLS layer.
    #[tokio::test]
    async fn quic_zero_rtt_uses_rfc9001_sentinel_value() {
        let opts = TlsOptions::default();
        let transport = crate::config::QuicTransport {
            zero_rtt_enabled: true,
            ..Default::default()
        };
        let cfg = build_quic_rustls_config(
            &pair(),
            &opts,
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
    #[tokio::test]
    async fn quic_zero_rtt_disabled_leaves_default_zero() {
        let pair = pair();
        let opts = TlsOptions::default();
        let transport = crate::config::QuicTransport::default();
        let cfg = build_quic_rustls_config(
            &pair,
            &opts,
            None,
            Some(&transport),
            None,
        )
        .unwrap();
        assert_eq!(cfg.max_early_data_size, 0);
        let cfg_none =
            build_quic_rustls_config(&pair, &opts, None, None, None).unwrap();
        assert_eq!(cfg_none.max_early_data_size, 0);
    }
}
