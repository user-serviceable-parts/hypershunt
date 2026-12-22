// Which cryptography a TLS endpoint offers.
//
// A rustls `CryptoProvider` is a struct of lists: cipher suites per
// protocol version, key exchange groups, signature algorithms and
// the key loader.  rustls-scytale ships three, and `crypto-profile`
// picks one by name.  `cipher` and `min-version` then narrow the
// chosen provider; they never widen it, so a CNSA profile cannot be
// configured out of CNSA.

use crate::config::{CryptoProfile, TlsOptions, TlsVersion};
use rustls::crypto::{CipherSuite, CryptoProvider};
use rustls::{Tls12CipherSuite, Tls13CipherSuite};

/// The provider `profile` names, before `cipher` and `min-version`.
pub fn profile_provider(profile: CryptoProfile) -> CryptoProvider {
    match profile {
        CryptoProfile::Default => rustls_scytale::DEFAULT_PROVIDER,
        CryptoProfile::Cnsa2 => rustls_scytale::CNSA2_PROVIDER,
        CryptoProfile::Cnsa => rustls_scytale::CNSA_PROVIDER,
    }
}

/// The suites a `cipher` child may name under `profile`.  The default
/// profile reaches everything the provider implements with a full
/// tag, which is more than it offers unasked: the AES-CCM suites are
/// there for the device profiles that require them.  A CNSA profile
/// reaches only its own.
fn selectable(
    profile: CryptoProfile,
) -> (
    Vec<&'static Tls13CipherSuite>,
    Vec<&'static Tls12CipherSuite>,
) {
    match profile {
        CryptoProfile::Default => (
            rustls_scytale::ALL_TLS13_CIPHER_SUITES.to_vec(),
            rustls_scytale::ALL_TLS12_CIPHER_SUITES.to_vec(),
        ),
        CryptoProfile::Cnsa2 | CryptoProfile::Cnsa => {
            let p = profile_provider(profile);
            (
                p.tls13_cipher_suites.to_vec(),
                p.tls12_cipher_suites.to_vec(),
            )
        }
    }
}

/// Build the provider for one endpoint from its resolved options.
///
/// Called at config validation as well as when a listener is built,
/// so a bad name or an impossible combination is reported by
/// `--check-config` and not at the first handshake.
pub fn build_provider(opts: &TlsOptions) -> anyhow::Result<CryptoProvider> {
    let profile = opts.crypto_profile.unwrap_or_default();
    let mut provider = profile_provider(profile);

    if !opts.ciphers.is_empty() {
        let (all13, all12) = selectable(profile);
        let mut tls13 = Vec::new();
        let mut tls12 = Vec::new();
        for name in &opts.ciphers {
            let id = cipher_suite_by_name(name)?;
            if let Some(s) = all13.iter().find(|s| s.common.suite == id) {
                tls13.push(*s);
            } else if let Some(s) = all12.iter().find(|s| s.common.suite == id)
            {
                tls12.push(*s);
            } else {
                anyhow::bail!(
                    "cipher suite '{name}' is not part of \
                     crypto-profile \"{profile}\""
                );
            }
        }
        provider.tls13_cipher_suites = tls13.into();
        provider.tls12_cipher_suites = tls12.into();
    }

    // rustls 0.24 has no protocol-version setting: a version is
    // offered exactly when the provider has a suite for it.
    if matches!(opts.min_version, Some(TlsVersion::Tls13)) {
        provider.tls12_cipher_suites = Vec::new().into();
    }

    if provider.tls13_cipher_suites.is_empty()
        && provider.tls12_cipher_suites.is_empty()
    {
        anyhow::bail!(
            "TLS options leave no cipher suite: check `cipher` against \
             `min-version` and crypto-profile \"{profile}\""
        );
    }
    Ok(provider)
}

/// Map a config name to a suite.  Two spellings are accepted for the
/// TLS 1.3 suites: IANA's (`TLS_AES_256_GCM_SHA384`), which is what
/// every other tool prints, and rustls's (`TLS13_AES_256_GCM_SHA384`),
/// which earlier releases required.
fn cipher_suite_by_name(name: &str) -> anyhow::Result<CipherSuite> {
    Ok(match name {
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" => {
            CipherSuite::TLS13_AES_256_GCM_SHA384
        }
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" => {
            CipherSuite::TLS13_AES_128_GCM_SHA256
        }
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS13_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        }
        "TLS_AES_128_CCM_SHA256" | "TLS13_AES_128_CCM_SHA256" => {
            CipherSuite::TLS13_AES_128_CCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM
        }
        other => anyhow::bail!("unknown cipher suite '{other}'"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(
        profile: Option<CryptoProfile>,
        min: Option<TlsVersion>,
        ciphers: &[&str],
    ) -> TlsOptions {
        TlsOptions {
            min_version: min,
            ciphers: ciphers.iter().map(|s| s.to_string()).collect(),
            crypto_profile: profile,
        }
    }

    fn suites(p: &CryptoProvider) -> (Vec<CipherSuite>, Vec<CipherSuite>) {
        (
            p.tls13_cipher_suites
                .iter()
                .map(|s| s.common.suite)
                .collect(),
            p.tls12_cipher_suites
                .iter()
                .map(|s| s.common.suite)
                .collect(),
        )
    }

    fn groups(p: &CryptoProvider) -> Vec<String> {
        p.kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect()
    }

    #[test]
    fn default_profile_is_post_quantum_first() {
        let p = build_provider(&TlsOptions::default()).unwrap();
        let (tls13, tls12) = suites(&p);
        assert_eq!(tls13[0], CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(tls13.len(), 3);
        assert_eq!(tls12.len(), 6);
        let g = groups(&p);
        assert_eq!(g[0], "MLKEM1024", "groups: {g:?}");
        // Every post-quantum group comes before every classical one.
        let first_classical =
            g.iter().position(|n| !n.contains("MLKEM")).unwrap();
        assert!(
            g[first_classical..].iter().all(|n| !n.contains("MLKEM")),
            "groups: {g:?}"
        );
        // And the default still talks to classical-only peers.
        assert!(g.iter().any(|n| n == "X25519"), "groups: {g:?}");
    }

    #[test]
    fn cnsa2_profile_is_tls13_aes256_mlkem1024_only() {
        let p = build_provider(&opts(Some(CryptoProfile::Cnsa2), None, &[]))
            .unwrap();
        let (tls13, tls12) = suites(&p);
        // AES-128-GCM is listed last because rustls refuses QUIC to
        // a provider without the suite that protects Initial packets.
        // The listener's suite selector never chooses it.
        assert_eq!(
            tls13,
            [
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );
        assert!(tls12.is_empty());
        assert_eq!(groups(&p), ["MLKEM1024"]);
    }

    #[test]
    fn cnsa_profile_adds_cnsa1() {
        let p = build_provider(&opts(Some(CryptoProfile::Cnsa), None, &[]))
            .unwrap();
        let (tls13, tls12) = suites(&p);
        // AES-128-GCM is listed last because rustls refuses QUIC to
        // a provider without the suite that protects Initial packets.
        // The listener's suite selector never chooses it.
        assert_eq!(
            tls13,
            [
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );
        assert_eq!(
            tls12,
            [
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ]
        );
        assert_eq!(groups(&p), ["MLKEM1024", "secp384r1"]);
    }

    #[test]
    fn min_version_13_drops_tls12() {
        for profile in [CryptoProfile::Default, CryptoProfile::Cnsa] {
            let p = build_provider(&opts(
                Some(profile),
                Some(TlsVersion::Tls13),
                &[],
            ))
            .unwrap();
            assert!(p.tls12_cipher_suites.is_empty(), "{profile}");
            assert!(!p.tls13_cipher_suites.is_empty(), "{profile}");
        }
    }

    #[test]
    fn min_version_12_is_a_floor_under_cnsa2() {
        let p = build_provider(&opts(
            Some(CryptoProfile::Cnsa2),
            Some(TlsVersion::Tls12),
            &[],
        ))
        .unwrap();
        assert!(p.tls12_cipher_suites.is_empty());
    }

    #[test]
    fn ciphers_narrow_in_listed_order() {
        let p = build_provider(&opts(
            None,
            None,
            &[
                "TLS13_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS13_AES_256_GCM_SHA384",
            ],
        ))
        .unwrap();
        let (tls13, tls12) = suites(&p);
        assert_eq!(
            tls13,
            [
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ]
        );
        assert_eq!(tls12, [CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
    }

    #[test]
    fn iana_and_rustls_spellings_are_the_same_suite() {
        for (iana, old) in [
            ("TLS_AES_256_GCM_SHA384", "TLS13_AES_256_GCM_SHA384"),
            ("TLS_AES_128_GCM_SHA256", "TLS13_AES_128_GCM_SHA256"),
            (
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS13_CHACHA20_POLY1305_SHA256",
            ),
        ] {
            assert_eq!(
                cipher_suite_by_name(iana).unwrap(),
                cipher_suite_by_name(old).unwrap()
            );
        }
    }

    #[test]
    fn unknown_cipher_name_is_error() {
        for name in ["RC4_MD5", ""] {
            let err = build_provider(&opts(None, None, &[name]))
                .unwrap_err()
                .to_string();
            assert!(err.contains("unknown cipher suite"), "{err}");
        }
    }

    #[test]
    fn cipher_outside_cnsa_profile_is_error() {
        for profile in [CryptoProfile::Cnsa2, CryptoProfile::Cnsa] {
            let err = build_provider(&opts(
                Some(profile),
                None,
                &["TLS13_CHACHA20_POLY1305_SHA256"],
            ))
            .unwrap_err()
            .to_string();
            assert!(err.contains("is not part of crypto-profile"), "{err}");
        }
        // A TLS 1.2 suite is CNSA 1.0, so only the 2.0 profile
        // refuses it.
        let tls12 = ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"];
        assert!(
            build_provider(&opts(Some(CryptoProfile::Cnsa2), None, &tls12))
                .is_err()
        );
        assert!(
            build_provider(&opts(Some(CryptoProfile::Cnsa), None, &tls12))
                .is_ok()
        );
    }

    #[test]
    fn default_profile_can_opt_in_to_ccm() {
        let p = build_provider(&opts(
            None,
            None,
            &["TLS_AES_128_CCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"],
        ))
        .unwrap();
        let (tls13, tls12) = suites(&p);
        assert_eq!(tls13, [CipherSuite::TLS13_AES_128_CCM_SHA256]);
        assert_eq!(tls12, [CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM]);
    }

    #[test]
    fn options_that_leave_no_suite_are_error() {
        let err = build_provider(&opts(
            None,
            Some(TlsVersion::Tls13),
            &["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"],
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("leave no cipher suite"), "{err}");
    }

    #[test]
    fn every_profile_passes_the_provider_consistency_check() {
        for profile in [
            CryptoProfile::Default,
            CryptoProfile::Cnsa2,
            CryptoProfile::Cnsa,
        ] {
            let p = build_provider(&opts(Some(profile), None, &[])).unwrap();
            let built = rustls::ServerConfig::builder(p.into())
                .with_no_client_auth()
                .with_server_credential_resolver(std::sync::Arc::new(
                    rustls::server::ServerNameResolver::new(),
                ));
            assert!(built.is_ok(), "{profile}: {:?}", built.err());
        }
    }
}
