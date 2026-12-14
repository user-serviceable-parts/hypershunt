// The account key and the JWS it signs ACME requests with.
//
// RFC 8555 section 6.2: every request body is a flattened JSON JWS
// whose protected header carries the algorithm, a nonce, the request
// URL, and either the public key (`jwk`, before an account exists)
// or the account URL (`kid`).  The key is P-384 and the algorithm
// ES384, the only ones this client speaks.

use anyhow::anyhow;
use base64::Engine as _;
use scytale::hash::{Hash as _, sha2::Sha256, sha2::Sha384};
use scytale::random::CtrDrbg;
use scytale::sig::ecdsa::p384::{self, PrivateKey};
use std::sync::Mutex;

pub(super) const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

const ALG: &str = "ES384";
const CRV: &str = "P-384";

/// How a request names the key that signed it.
pub(super) enum KeyId<'a> {
    /// The public key itself: `newAccount`, where the CA has no
    /// account URL to look the key up by yet.
    Jwk,
    /// The account URL the CA assigned.
    Account(&'a str),
}

/// An ACME account key: a P-384 private key and what derives from it.
pub struct AccountKey {
    key: PrivateKey,
    // Hedges each signature's RFC 6979 nonce.  A DRBG is stateful,
    // hence the lock; signing happens a handful of times per order.
    rng: Mutex<CtrDrbg>,
    thumbprint: String,
}

impl AccountKey {
    /// A fresh key and its PKCS#8 PEM, for the caller to persist.
    pub fn generate() -> anyhow::Result<(Self, Vec<u8>)> {
        let ctx = scytale::Context::default();
        let mut rng = new_rng()?;
        let key = PrivateKey::generate(ctx, &mut rng)
            .map_err(|e| anyhow!("generating ACME account key: {e}"))?;
        let mut pem = [0u8; p384::PEM_SIZE];
        let n = key
            .pem_bytes(&mut pem)
            .map_err(|e| anyhow!("encoding ACME account key: {e}"))?;
        Ok((Self::from_parts(key, rng), pem[..n].to_vec()))
    }

    /// The key in a PKCS#8 PEM file.  Anything but a P-384 key is an
    /// error: this client has no other algorithm to sign with.
    pub fn try_from_pem(pem: &[u8]) -> anyhow::Result<Self> {
        let key = PrivateKey::try_from_pem(scytale::Context::default(), pem)
            .map_err(|e| anyhow!("not a P-384 PKCS#8 private key: {e}"))?;
        Ok(Self::from_parts(key, new_rng()?))
    }

    fn from_parts(key: PrivateKey, rng: CtrDrbg) -> Self {
        let thumbprint = thumbprint(&key);
        Self {
            key,
            rng: Mutex::new(rng),
            thumbprint,
        }
    }

    /// The public key as a JWK.
    pub(super) fn jwk(&self) -> serde_json::Value {
        let (x, y) = coordinates(&self.key);
        serde_json::json!({ "crv": CRV, "kty": "EC", "x": x, "y": y })
    }

    /// The RFC 7638 thumbprint, which is what a challenge response
    /// proves knowledge of the account key with.
    #[cfg(test)]
    pub(super) fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The key authorization for a challenge `token` (RFC 8555
    /// section 8.1).
    pub fn key_authorization(&self, token: &str) -> KeyAuthorization {
        KeyAuthorization(format!("{token}.{}", self.thumbprint))
    }

    /// A signed request body for `url`.  `payload` is the JSON to
    /// send, or `None` for a POST-as-GET, whose payload is the empty
    /// string rather than an empty object.
    pub(super) fn sign(
        &self,
        id: KeyId<'_>,
        nonce: &str,
        url: &str,
        payload: Option<&serde_json::Value>,
    ) -> anyhow::Result<Vec<u8>> {
        let mut protected = serde_json::json!({
            "alg": ALG,
            "nonce": nonce,
            "url": url,
        });
        match id {
            KeyId::Jwk => protected["jwk"] = self.jwk(),
            KeyId::Account(kid) => protected["kid"] = kid.into(),
        }
        let protected = B64.encode(protected.to_string());
        let payload = match payload {
            Some(p) => B64.encode(p.to_string()),
            None => String::new(),
        };
        let signature = {
            // A poisoned lock only means another signer panicked
            // mid-call; the generator's state is still sound.
            let mut rng = self.rng.lock().unwrap_or_else(|e| e.into_inner());
            self.key
                .sign::<Sha384, _>(
                    &mut *rng,
                    format!("{protected}.{payload}").as_bytes(),
                )
                .map_err(|e| anyhow!("signing ACME request: {e}"))?
        };
        Ok(serde_json::json!({
            "protected": protected,
            "payload": payload,
            "signature": B64.encode(signature),
        })
        .to_string()
        .into_bytes())
    }
}

/// `token "." thumbprint`: what each challenge type publishes, in
/// its own encoding.
pub struct KeyAuthorization(String);

impl KeyAuthorization {
    /// HTTP-01: the body served at the well-known URL.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// TLS-ALPN-01: the digest carried in the challenge certificate.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(scytale::Context::default(), self.0.as_bytes())
    }

    /// DNS-01: the TXT record value.
    pub fn dns_value(&self) -> String {
        B64.encode(self.digest())
    }
}

fn new_rng() -> anyhow::Result<CtrDrbg> {
    CtrDrbg::from_system(scytale::Context::default())
        .map_err(|e| anyhow!("seeding ACME random generator: {e}"))
}

/// The base64url `x` and `y` JWK members, split out of the key's
/// uncompressed SEC 1 encoding (`0x04 || x || y`).
fn coordinates(key: &PrivateKey) -> (String, String) {
    let sec1 = key.public_key().sec1_bytes();
    let (x, y) = sec1[1..].split_at(p384::KEY_SIZE);
    (B64.encode(x), B64.encode(y))
}

/// RFC 7638: SHA-256 over the JWK's required members in
/// lexicographic order, with no whitespace.  SHA-256 is fixed by
/// RFC 8555 section 8.1 whatever the key's curve.
fn thumbprint(key: &PrivateKey) -> String {
    let (x, y) = coordinates(key);
    let canonical =
        format!(r#"{{"crv":"{CRV}","kty":"EC","x":"{x}","y":"{y}"}}"#);
    B64.encode(Sha256::digest(
        scytale::Context::default(),
        canonical.as_bytes(),
    ))
}

/// A parsed, signature-checked JWS, as the receiving side sees it.
/// Only the in-memory CA of the tests reads requests back, but it
/// lives here so the encoding and its inverse stay side by side.
#[cfg(test)]
pub(super) struct Opened {
    pub protected: serde_json::Value,
    /// `None` for a POST-as-GET.
    pub payload: Option<serde_json::Value>,
    /// Thumbprint of the key in `jwk`, when the header carried one.
    pub jwk_thumbprint: Option<String>,
}

/// Parse `body` and verify its signature against `key`, or against
/// the `jwk` in its own header when `key` is `None`.
#[cfg(test)]
pub(super) fn open(
    body: &[u8],
    key: Option<&p384::PublicKey>,
) -> anyhow::Result<Opened> {
    use anyhow::bail;
    use scytale::sig::ecdsa::p384::PublicKey;

    let jws: serde_json::Value = serde_json::from_slice(body)?;
    let field = |name: &str| {
        jws[name]
            .as_str()
            .ok_or_else(|| anyhow!("JWS has no {name:?}"))
    };
    let (protected_b64, payload_b64) = (field("protected")?, field("payload")?);
    let protected: serde_json::Value =
        serde_json::from_slice(&B64.decode(protected_b64)?)?;
    if protected["alg"] != ALG {
        bail!("alg is {}, not {ALG}", protected["alg"]);
    }

    let embedded = match protected.get("jwk") {
        Some(jwk) => {
            if jwk["crv"] != CRV || jwk["kty"] != "EC" {
                bail!("jwk is not an EC {CRV} key: {jwk}");
            }
            let mut sec1 = vec![4u8];
            for member in ["x", "y"] {
                let part = jwk[member]
                    .as_str()
                    .ok_or_else(|| anyhow!("jwk has no {member:?}"))?;
                sec1.extend(B64.decode(part)?);
            }
            let sec1: [u8; p384::PUBLIC_KEY_SIZE] = sec1
                .try_into()
                .map_err(|_| anyhow!("jwk coordinates have wrong length"))?;
            let key =
                PublicKey::try_from_sec1(scytale::Context::default(), &sec1)
                    .map_err(|e| anyhow!("jwk is not a curve point: {e}"))?;
            let canonical = format!(
                r#"{{"crv":"{CRV}","kty":"EC","x":"{}","y":"{}"}}"#,
                jwk["x"].as_str().unwrap_or_default(),
                jwk["y"].as_str().unwrap_or_default(),
            );
            let print = B64.encode(Sha256::digest(
                scytale::Context::default(),
                canonical.as_bytes(),
            ));
            Some((key, print))
        }
        None => None,
    };
    let verify_with = match (key, &embedded) {
        (Some(k), _) => k,
        (None, Some((k, _))) => k,
        (None, None) => bail!("no key to verify the JWS with"),
    };
    let signature: [u8; p384::SIGNATURE_SIZE] = B64
        .decode(field("signature")?)?
        .try_into()
        .map_err(|_| anyhow!("signature has wrong length"))?;
    verify_with
        .verify::<Sha384>(
            format!("{protected_b64}.{payload_b64}").as_bytes(),
            &signature,
        )
        .map_err(|_| anyhow!("JWS signature does not verify"))?;

    let payload = if payload_b64.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&B64.decode(payload_b64)?)?)
    };
    Ok(Opened {
        protected,
        payload,
        jwk_thumbprint: embedded.map(|(_, print)| print),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `openssl genpkey -algorithm EC -pkeyopt
    /// ec_paramgen_curve:P-384`.
    const PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
        MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCzTsPek4hdta2rhscp\n\
        9rIY1wZBOFvDH1b6pdcql7egj686jLFj0iIHZfi+Vw6Y1BWhZANiAAQQdv/omHT/\n\
        bHN3R3I6DndN2teKTXbnMKPx4sgq8bbTst6xI3PE6GipyPRTL2ksJnHoeGqJtnny\n\
        4cBaJ8XTeVtaUVkxyt7E1yRStxO/xuqExuALWSsJQU0TXzCxGhEjZU4=\n\
        -----END PRIVATE KEY-----\n";

    /// A P-256 key, which this client must not accept as an account.
    const P256_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgB/aOoz3xdXpnb+Lo\n\
        CU2H3nmI++86daKltGQhtGxvZx2hRANCAASBCk2N7Q+ISt+ES+2Y41DC8Mda5nLA\n\
        pWG6nFqW9J5Xjltl1H7ZhXux5qvmVTkhr97/ckCgUuHfO9Kqc5hs9EPl\n\
        -----END PRIVATE KEY-----\n";

    #[test]
    fn jwk_is_p384_with_48_byte_coordinates() {
        let key = AccountKey::try_from_pem(PEM).unwrap();
        let jwk = key.jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-384");
        for member in ["x", "y"] {
            let bytes = B64.decode(jwk[member].as_str().unwrap()).unwrap();
            assert_eq!(bytes.len(), 48, "{member}");
        }
    }

    #[test]
    fn thumbprint_matches_an_independent_computation() {
        // Computed outside this crate, from the public half of PEM:
        //   openssl pkey -pubout, x and y base64url-encoded into
        //   {"crv":"P-384","kty":"EC","x":"...","y":"..."}, then
        //   sha256 and base64url.
        let key = AccountKey::try_from_pem(PEM).unwrap();
        assert_eq!(key.thumbprint(), THUMBPRINT);
    }

    // Filled in from the shell computation described above.
    const THUMBPRINT: &str = "bs93eQPUZliYczaYDbGDvRBMG3I5MWFFLj-FUNzxJH0";

    #[test]
    fn generated_key_round_trips_through_its_pem() {
        let (key, pem) = AccountKey::generate().unwrap();
        let again = AccountKey::try_from_pem(&pem).unwrap();
        assert_eq!(key.thumbprint(), again.thumbprint());
        assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn p256_key_is_refused() {
        assert!(AccountKey::try_from_pem(P256_PEM).is_err());
        assert!(AccountKey::try_from_pem(b"not a key").is_err());
    }

    #[test]
    fn key_authorization_encodings() {
        let key = AccountKey::try_from_pem(PEM).unwrap();
        let ka = key.key_authorization("tok");
        assert_eq!(ka.as_str(), format!("tok.{THUMBPRINT}"));
        let digest =
            Sha256::digest(scytale::Context::default(), ka.as_str().as_bytes());
        assert_eq!(ka.digest(), digest);
        assert_eq!(ka.dns_value(), B64.encode(digest));
        // base64url of 32 bytes, unpadded.
        assert_eq!(ka.dns_value().len(), 43);
    }

    #[test]
    fn jwk_request_verifies_under_its_own_key() {
        let key = AccountKey::try_from_pem(PEM).unwrap();
        let payload = serde_json::json!({ "termsOfServiceAgreed": true });
        let body = key
            .sign(KeyId::Jwk, "nonce-1", "https://ca/new-acct", Some(&payload))
            .unwrap();
        let opened = open(&body, None).unwrap();
        assert_eq!(opened.protected["alg"], "ES384");
        assert_eq!(opened.protected["nonce"], "nonce-1");
        assert_eq!(opened.protected["url"], "https://ca/new-acct");
        assert!(opened.protected.get("kid").is_none());
        assert_eq!(opened.payload, Some(payload));
        assert_eq!(opened.jwk_thumbprint.as_deref(), Some(THUMBPRINT));
    }

    #[test]
    fn kid_request_carries_no_jwk_and_post_as_get_is_empty() {
        let key = AccountKey::try_from_pem(PEM).unwrap();
        let body = key
            .sign(
                KeyId::Account("https://ca/acct/7"),
                "n",
                "https://ca/order/1",
                None,
            )
            .unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(raw["payload"], "");
        let opened = open(&body, Some(key.key.public_key())).unwrap();
        assert_eq!(opened.protected["kid"], "https://ca/acct/7");
        assert!(opened.protected.get("jwk").is_none());
        assert_eq!(opened.payload, None);
    }

    #[test]
    fn tampered_request_does_not_verify() {
        let key = AccountKey::try_from_pem(PEM).unwrap();
        let body = key.sign(KeyId::Jwk, "n", "https://ca/x", None).unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&body).unwrap();
        raw["payload"] = B64.encode("{}").into();
        assert!(open(raw.to_string().as_bytes(), None).is_err());

        let (other, _) = AccountKey::generate().unwrap();
        assert!(open(&body, Some(other.key.public_key())).is_err());
    }
}
