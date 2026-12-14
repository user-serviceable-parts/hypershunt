// JWT issuance and validation using ES384 (ECDSA P-384 + SHA-384).
//
// Keys are stored as PKCS#8 PEM in {state_dir}/jwt/es384-key.pem and
// generated on first startup.  The corresponding public key is served
// as a JWKS document at /.well-known/jwks.json so that any client can
// verify tokens without holding the private key.
//
// Releases before the P-384 floor signed ES256 with a P-256 key at
// {state_dir}/jwt/ec-key.pem.  That file is neither read nor touched:
// the first start on this version generates the P-384 key beside it,
// old cookies stop matching by `kid` and their holders sign in again,
// and a downgrade finds its key where it left it.
//
// Two operating modes:
//   Session  (inner = Some): validates JWT cookie first, falls back to
//            the inner credential authenticator, issues a cookie on
//            successful credential login.
//   Standalone (inner = None): validates incoming JWT cookies / Bearer
//            tokens only; never issues tokens itself.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use base64::Engine as _;
use scytale::hash::{Hash as _, sha2::Sha256, sha2::Sha384};
use scytale::random::CtrDrbg;
use scytale::sig::ecdsa::p384::{self, PrivateKey, PublicKey};

use crate::auth::{Authenticator, Identity};

/// Outcome of a JWT validation attempt.
///
/// `None` from `validate()` means no token was present at all.
/// This type covers the case where a token *was* found but failed.
#[derive(Debug)]
pub enum JwtResult {
    /// Token is valid; contains the resolved identity.
    Valid(Identity),
    /// Token present but failed validation: bad signature or
    /// malformed payload.  (A `kid` mismatch is NOT counted as
    /// Invalid -- see `NotMine`.)
    Invalid,
    /// Token present and structurally valid, but past its `exp` claim.
    Expired,
    /// Token present but its `kid` does not match hypershunt's key,
    /// so it isn't ours to validate.  Treated by `validate()` as
    /// "no token present" so callers fall through to other auth
    /// paths (notably the OIDC bearer-token mode).  Folded to
    /// `None` in the public `validate()` return.
    NotMine,
}

/// JWS algorithm and JWK curve of every token issued and accepted.
const ALG: &str = "ES384";
const CRV: &str = "P-384";

/// Signing key file under `{state_dir}/jwt/`.  Named for the
/// algorithm so it cannot be mistaken for, or collide with, the
/// `ec-key.pem` earlier releases wrote.
const KEY_FILE: &str = "es384-key.pem";

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

// Maximum number of validated tokens held in the LRU cache.
// Each entry is ~32 bytes (key) + ~100 bytes (identity), so 1024
// entries ≈ 130 KB — a negligible footprint.
const JWT_CACHE_CAPACITY: usize = 1024;

// Cached result of a successful token validation.
struct CachedToken {
    identity: Identity,
    // Expiry epoch-seconds copied from the JWT `exp` claim.
    exp: u64,
}

// -- Configuration -------------------------------------------------

pub struct JwtConfig {
    /// Cookie name for the session token (default: `hypershunt_session`).
    pub cookie_name: String,
    /// How long issued tokens are valid (default: 300 s).
    pub validity_secs: u64,
}

// -- JwtManager ----------------------------------------------------

pub struct JwtManager {
    private_key: PrivateKey,
    // Hedges each signature's RFC 6979 nonce with fresh randomness.
    // A DRBG is stateful, hence the lock; signing is a login-time
    // event, so contention is not a concern.
    rng: Mutex<CtrDrbg>,
    /// RFC 7638 JWK Thumbprint, used as the `kid` JWT header field.
    pub kid: String,
    config: JwtConfig,
    /// None = standalone validator; Some = session mode (issues cookies).
    pub inner: Option<Arc<dyn Authenticator>>,
    // LRU cache keyed on SHA-256(raw_token).  Avoids repeated ECDSA
    // verification for the same active session token.  Mutex (not
    // RwLock) because LruCache::get requires &mut self for LRU bookkeeping.
    cache: Mutex<lru::LruCache<[u8; 32], CachedToken>>,
}

impl JwtManager {
    /// Load the EC key from `{state_dir}/jwt/es384-key.pem`,
    /// generating and persisting a fresh P-384 key if the file does
    /// not exist.
    pub fn load_or_generate(
        state_dir: &Path,
        config: JwtConfig,
        inner: Option<Arc<dyn Authenticator>>,
    ) -> anyhow::Result<Self> {
        let key_dir = state_dir.join("jwt");
        std::fs::create_dir_all(&key_dir).map_err(|e| {
            anyhow!("creating jwt key dir {}: {e}", key_dir.display())
        })?;
        let key_path = key_dir.join(KEY_FILE);

        let ctx = scytale::Context::default();
        let mut rng = CtrDrbg::from_system(ctx)
            .map_err(|e| anyhow!("seeding jwt random generator: {e}"))?;
        let private_key = if key_path.exists() {
            let pem = std::fs::read(&key_path).map_err(|e| {
                anyhow!("reading jwt key {}: {e}", key_path.display())
            })?;
            PrivateKey::try_from_pem(ctx, &pem).map_err(|e| {
                anyhow!("parsing jwt key {}: {e}", key_path.display())
            })?
        } else {
            let key = PrivateKey::generate(ctx, &mut rng)
                .map_err(|e| anyhow!("generating jwt key: {e}"))?;
            let mut pem = [0u8; p384::PEM_SIZE];
            let n = key
                .pem_bytes(&mut pem)
                .map_err(|e| anyhow!("encoding jwt key: {e}"))?;
            write_private_file(&key_path, &pem[..n]).map_err(|e| {
                anyhow!("writing jwt key {}: {e}", key_path.display())
            })?;
            tracing::info!(
                path = %key_path.display(),
                "generated new P-384 JWT signing key"
            );
            key
        };

        let kid = compute_kid(private_key.public_key());
        let cache = Mutex::new(lru::LruCache::new(
            NonZeroUsize::new(JWT_CACHE_CAPACITY).unwrap(),
        ));
        Ok(Self {
            private_key,
            rng: Mutex::new(rng),
            kid,
            config,
            inner,
            cache,
        })
    }

    /// Try to validate a JWT from the session cookie or Bearer header.
    /// Returns the identity if the token is present, correctly signed,
    /// and not expired.  Returns `None` (not `JwtResult::Invalid`) when
    /// no token is present at all, so the caller can tell "no token" from
    /// "bad token" and only count the latter as a security event.
    pub fn validate(&self, headers: &hyper::HeaderMap) -> Option<JwtResult> {
        let token = extract_token(headers, &self.config.cookie_name)?;
        // A `kid` mismatch isn't an hypershunt-side problem -- it just
        // means the token was issued by someone else.  Fold to
        // `None` so callers (notably the bearer-token path in
        // listener.rs) can pick the same token up downstream
        // without us recording a spurious jwt_failure.
        match self.validate_token(&token) {
            JwtResult::NotMine => None,
            other => Some(other),
        }
    }

    fn validate_token(&self, token: &str) -> JwtResult {
        let key = Sha256::digest(scytale::Context::default(), token.as_bytes());
        let now = match now_secs() {
            Some(t) => t,
            None => return JwtResult::Invalid,
        };

        // Fast path: return cached identity if not yet expired.
        {
            let mut cache = self.cache.lock().expect("jwt cache mutex");
            if let Some(cached) = cache.get(&key) {
                if cached.exp > now {
                    return JwtResult::Valid(cached.identity.clone());
                }
                // Expired: evict proactively so the slot is reusable.
                cache.pop(&key);
                return JwtResult::Expired;
            }
        }

        // Slow path: full ECDSA verification.
        let parts: Vec<&str> = token.splitn(3, '.').collect();
        if parts.len() != 3 {
            tracing::debug!("invalid token format");
            return JwtResult::Invalid;
        }
        let (header_b64, payload_b64, sig_b64) = (parts[0], parts[1], parts[2]);

        // Verify the header claims the expected algorithm and key id.
        let header_bytes = match B64.decode(header_b64) {
            Ok(b) => b,
            Err(_) => return JwtResult::Invalid,
        };
        let header: serde_json::Value =
            match serde_json::from_slice(&header_bytes) {
                Ok(v) => v,
                Err(_) => return JwtResult::Invalid,
            };
        // `kid` before `alg`: a cookie from the retired ES256 key
        // names another key, and must read as "not ours" rather than
        // as a forgery -- every signed-in user carries one across the
        // upgrade, and Invalid is a security event.
        if header.get("kid").and_then(|v| v.as_str()) != Some(self.kid.as_str())
        {
            tracing::debug!("kid mismatch (not our token)");
            return JwtResult::NotMine;
        }
        if header.get("alg").and_then(|v| v.as_str()) != Some(ALG) {
            tracing::debug!("unexpected algorithm in header");
            return JwtResult::Invalid;
        }

        // Verify the ES384 signature over header.payload.
        let sig_bytes = match B64.decode(sig_b64) {
            Ok(b) => b,
            Err(_) => return JwtResult::Invalid,
        };
        let sig: [u8; p384::SIGNATURE_SIZE] = match sig_bytes.try_into() {
            Ok(s) => s,
            Err(_) => return JwtResult::Invalid,
        };
        let signed_input = format!("{header_b64}.{payload_b64}");
        if self
            .private_key
            .public_key()
            .verify::<Sha384>(signed_input.as_bytes(), &sig)
            .is_err()
        {
            tracing::debug!("signature verification failed");
            return JwtResult::Invalid;
        }

        // Decode the payload, check expiry, extract identity.
        let payload_bytes = match B64.decode(payload_b64) {
            Ok(b) => b,
            Err(_) => return JwtResult::Invalid,
        };
        let payload: serde_json::Value =
            match serde_json::from_slice(&payload_bytes) {
                Ok(v) => v,
                Err(_) => return JwtResult::Invalid,
            };

        let exp = match payload.get("exp").and_then(|v| v.as_u64()) {
            Some(e) => e,
            None => return JwtResult::Invalid,
        };
        if exp <= now {
            tracing::debug!("token expired");
            return JwtResult::Expired;
        }

        let username = match payload
            .get("sub")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        {
            Some(u) => u,
            None => return JwtResult::Invalid,
        };
        let groups: Vec<String> = payload
            .get("groups")
            .and_then(|g| g.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        let identity = Identity { username, groups };
        self.cache.lock().expect("jwt cache mutex").put(
            key,
            CachedToken {
                identity: identity.clone(),
                exp,
            },
        );
        JwtResult::Valid(identity)
    }

    /// Sign a new JWT for the given identity.
    pub fn issue(&self, identity: &Identity) -> anyhow::Result<String> {
        let now = now_secs().ok_or_else(|| anyhow!("system clock error"))?;
        let exp = now + self.config.validity_secs;

        let header = serde_json::json!({
            "alg": ALG,
            "typ": "JWT",
            "kid": self.kid,
        });
        let payload = serde_json::json!({
            "sub":    identity.username,
            "groups": identity.groups,
            "iat":    now,
            "exp":    exp,
            "iss":    "hypershunt",
        });

        let h = B64.encode(serde_json::to_string(&header)?);
        let p = B64.encode(serde_json::to_string(&payload)?);
        let signed_input = format!("{h}.{p}");

        // A poisoned lock only means another signer panicked
        // mid-call; the generator's state is still sound to use.
        let sig = {
            let mut rng = self.rng.lock().unwrap_or_else(|e| e.into_inner());
            self.private_key
                .sign::<Sha384, _>(&mut *rng, signed_input.as_bytes())
                .map_err(|e| anyhow!("signing jwt: {e}"))?
        };
        let s = B64.encode(sig);

        Ok(format!("{signed_input}.{s}"))
    }

    /// Build a `Set-Cookie` header value for the issued JWT.
    /// The `Secure` flag is appended only for TLS connections.
    pub fn make_set_cookie(
        &self,
        identity: &Identity,
        is_tls: bool,
    ) -> anyhow::Result<String> {
        let token = self.issue(identity)?;
        let mut cookie = format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
            self.config.cookie_name, token, self.config.validity_secs,
        );
        if is_tls {
            cookie.push_str("; Secure");
        }
        Ok(cookie)
    }

    /// Return the JWKS JSON document exposing the public key.
    pub fn jwks_json(&self) -> String {
        let (x, y) = jwk_coordinates(self.private_key.public_key());
        serde_json::to_string(&serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": CRV,
                "use": "sig",
                "alg": ALG,
                "kid": self.kid,
                "x":   x,
                "y":   y,
            }]
        }))
        .expect("JWKS serialization is infallible")
    }

    /// True when this manager can issue tokens (session mode).
    pub fn is_session_mode(&self) -> bool {
        self.inner.is_some()
    }

    /// Cookie name carrying issued tokens.  Exposed so the OIDC
    /// logout endpoint can emit a past-dated Set-Cookie matching
    /// the name actually issued at login.
    pub fn cookie_name(&self) -> &str {
        &self.config.cookie_name
    }
}

// -- Helpers -------------------------------------------------------

/// Extract a JWT from the named cookie or from `Authorization: Bearer`.
/// Cookie is preferred so that browsers with an active session do not
/// need to supply an explicit Authorization header.
fn extract_token(
    headers: &hyper::HeaderMap,
    cookie_name: &str,
) -> Option<String> {
    if let Some(cookie_hdr) = headers.get(hyper::header::COOKIE)
        && let Ok(cookie_str) = cookie_hdr.to_str()
    {
        let prefix = format!("{cookie_name}=");
        for part in cookie_str.split(';') {
            let part = part.trim();
            if let Some(val) = part.strip_prefix(&prefix) {
                return Some(val.to_owned());
            }
        }
    }
    if let Some(auth_hdr) = headers.get(hyper::header::AUTHORIZATION)
        && let Ok(s) = auth_hdr.to_str()
        && let Some(token) = s.strip_prefix("Bearer ")
    {
        return Some(token.to_owned());
    }
    None
}

/// Compute the RFC 7638 JWK Thumbprint for a P-384 public key.
/// This is the base64url-encoded SHA-256 of the canonical JSON
/// containing only the required members in alphabetical order.
/// SHA-256 here is the thumbprint's own hash, fixed by the RFC and
/// independent of the key's curve.
fn compute_kid(key: &PublicKey) -> String {
    let (x, y) = jwk_coordinates(key);
    // Members must be in alphabetical order (RFC 7638 s.3).
    let thumbprint_input =
        format!(r#"{{"crv":"{CRV}","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let ctx = scytale::Context::default();
    let hash = Sha256::digest(ctx, thumbprint_input.as_bytes());
    B64.encode(hash)
}

/// The base64url `x` and `y` JWK members of a P-384 public key,
/// split out of its uncompressed SEC 1 encoding (`0x04 || x || y`).
fn jwk_coordinates(key: &PublicKey) -> (String, String) {
    let sec1 = key.sec1_bytes();
    let (x, y) = sec1[1..].split_at(p384::KEY_SIZE);
    (B64.encode(x), B64.encode(y))
}

fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Write `data` to `path` with 0o600 permissions (owner-read-only).
fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)
    }

    #[cfg(not(unix))]
    {
        let mut f = std::fs::File::create(path)?;
        f.write_all(data)
    }
}

// -- Tests ---------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AnonymousAuthenticator;
    use tempfile::TempDir;

    fn test_manager(tmp: &TempDir) -> JwtManager {
        JwtManager::load_or_generate(
            tmp.path(),
            JwtConfig {
                cookie_name: "sess".to_owned(),
                validity_secs: 300,
            },
            None,
        )
        .expect("manager creation")
    }

    fn identity(user: &str) -> Identity {
        Identity {
            username: user.to_owned(),
            groups: vec!["admins".to_owned()],
        }
    }

    #[test]
    fn issue_then_validate_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let id = identity("alice");
        let token = mgr.issue(&id).expect("issue");
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={token}").parse().unwrap(),
        );
        let got = match mgr.validate(&hdrs).expect("validate") {
            JwtResult::Valid(id) => id,
            JwtResult::Invalid | JwtResult::Expired | JwtResult::NotMine => {
                panic!("expected Valid")
            }
        };
        assert_eq!(got.username, "alice");
        assert_eq!(got.groups, vec!["admins"]);
    }

    /// A P-384 key as OpenSSL writes it (`openssl genpkey -algorithm
    /// EC -pkeyopt ec_paramgen_curve:P-384`), which is also the PKCS#8
    /// form persisted at `jwt/es384-key.pem`; the matching public key
    /// from `openssl pkey -pubout`.
    const OPENSSL_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
        MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCzTsPek4hdta2rhscp\n\
        9rIY1wZBOFvDH1b6pdcql7egj686jLFj0iIHZfi+Vw6Y1BWhZANiAAQQdv/omHT/\n\
        bHN3R3I6DndN2teKTXbnMKPx4sgq8bbTst6xI3PE6GipyPRTL2ksJnHoeGqJtnny\n\
        4cBaJ8XTeVtaUVkxyt7E1yRStxO/xuqExuALWSsJQU0TXzCxGhEjZU4=\n\
        -----END PRIVATE KEY-----\n";
    const OPENSSL_PUBLIC_PEM: &[u8] = b"-----BEGIN PUBLIC KEY-----\n\
        MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEEHb/6Jh0/2xzd0dyOg53TdrXik125zCj\n\
        8eLIKvG207LesSNzxOhoqcj0Uy9pLCZx6HhqibZ58uHAWifF03lbWlFZMcrexNck\n\
        UrcTv8bqhMbgC1krCUFNE18wsRoRI2VO\n\
        -----END PUBLIC KEY-----\n";

    /// The P-256 key file an earlier release left at
    /// `jwt/ec-key.pem`.
    const LEGACY_P256_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgB/aOoz3xdXpnb+Lo\n\
        CU2H3nmI++86daKltGQhtGxvZx2hRANCAASBCk2N7Q+ISt+ES+2Y41DC8Mda5nLA\n\
        pWG6nFqW9J5Xjltl1H7ZhXux5qvmVTkhr97/ckCgUuHfO9Kqc5hs9EPl\n\
        -----END PRIVATE KEY-----\n";

    #[test]
    fn existing_pkcs8_key_file_is_loaded_not_replaced() {
        // A restart must keep the deployment's key: tokens issued
        // before it stay valid and the JWKS does not change under
        // clients that cached it.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("jwt");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(KEY_FILE);
        std::fs::write(&path, OPENSSL_PEM).unwrap();

        let mgr = test_manager(&tmp);
        let ctx = scytale::Context::default();
        let expected =
            PublicKey::try_from_pem(ctx, OPENSSL_PUBLIC_PEM).unwrap();
        assert_eq!(
            mgr.private_key.public_key().sec1_bytes(),
            expected.sec1_bytes(),
        );
        assert_eq!(std::fs::read(&path).unwrap(), OPENSSL_PEM);

        // And it signs: a token from the loaded key validates.
        let token = mgr.issue(&identity("carol")).unwrap();
        assert!(matches!(mgr.validate_token(&token), JwtResult::Valid(_)));
    }

    #[test]
    fn legacy_p256_key_file_is_ignored_and_untouched() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("jwt");
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = dir.join("ec-key.pem");
        std::fs::write(&legacy, LEGACY_P256_PEM).unwrap();

        // Starting up neither trips over the P-256 file nor adopts
        // it: a fresh P-384 key appears beside it.
        let mgr = test_manager(&tmp);
        assert!(dir.join(KEY_FILE).exists());
        assert_eq!(std::fs::read(&legacy).unwrap(), LEGACY_P256_PEM);
        let jwks: serde_json::Value =
            serde_json::from_str(&mgr.jwks_json()).unwrap();
        assert_eq!(jwks["keys"][0]["crv"], "P-384");
    }

    /// A token with the given header, a plausible payload and a
    /// signature of the right length that verifies under no key.
    fn forged_token(header: serde_json::Value) -> String {
        let h = B64.encode(header.to_string());
        let p = B64.encode(r#"{"sub":"mallory","exp":99999999999}"#);
        let s = B64.encode([0u8; p384::SIGNATURE_SIZE]);
        format!("{h}.{p}.{s}")
    }

    #[test]
    fn es256_cookie_from_the_retired_key_is_not_a_failure() {
        // What every signed-in browser presents after the upgrade.
        // It must fold to "no token", not to a counted failure.
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let token = forged_token(serde_json::json!({
            "alg": "ES256", "typ": "JWT", "kid": "the-old-p256-key",
        }));
        assert!(matches!(mgr.validate_token(&token), JwtResult::NotMine));
    }

    #[test]
    fn wrong_alg_under_our_kid_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        for alg in ["ES256", "none", "HS384"] {
            let token = forged_token(serde_json::json!({
                "alg": alg, "typ": "JWT", "kid": mgr.kid,
            }));
            assert!(
                matches!(mgr.validate_token(&token), JwtResult::Invalid),
                "{alg}"
            );
        }
    }

    #[test]
    fn issued_token_is_es384_with_a_96_byte_signature() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let token = mgr.issue(&identity("erin")).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let header: serde_json::Value =
            serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES384");
        assert_eq!(B64.decode(parts[2]).unwrap().len(), 96);
    }

    #[test]
    fn generated_key_survives_restart() {
        let tmp = TempDir::new().unwrap();
        let first = test_manager(&tmp);
        let token = first.issue(&identity("dave")).unwrap();
        let kid = first.kid.clone();
        drop(first);

        let second = test_manager(&tmp);
        assert_eq!(second.kid, kid);
        assert!(matches!(second.validate_token(&token), JwtResult::Valid(_)));
    }

    #[test]
    fn kid_mismatch_returns_none_from_validate() {
        // A token signed by a different hypershunt instance carries a
        // different `kid` from ours; the public validate() must
        // collapse that to None so callers don't record it as a
        // failure (the bearer-token mode picks the token up
        // downstream).
        let tmp_a = TempDir::new().unwrap();
        let mgr_a = test_manager(&tmp_a);
        let alien_token = mgr_a.issue(&identity("alice")).unwrap();

        let tmp_b = TempDir::new().unwrap();
        let mgr_b = test_manager(&tmp_b);

        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={alien_token}").parse().unwrap(),
        );
        assert!(
            mgr_b.validate(&hdrs).is_none(),
            "kid mismatch must be folded to None",
        );
    }

    #[test]
    fn bearer_token_is_accepted() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let id = identity("bob");
        let token = mgr.issue(&id).expect("issue");
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let got = match mgr.validate(&hdrs).expect("validate via bearer") {
            JwtResult::Valid(id) => id,
            JwtResult::Invalid | JwtResult::Expired | JwtResult::NotMine => {
                panic!("expected Valid")
            }
        };
        assert_eq!(got.username, "bob");
    }

    #[test]
    fn expired_token_returns_none() {
        let tmp = TempDir::new().unwrap();
        // zero validity means exp == iat, which is already expired
        let mgr = JwtManager::load_or_generate(
            tmp.path(),
            JwtConfig {
                cookie_name: "sess".to_owned(),
                validity_secs: 0,
            },
            None,
        )
        .unwrap();
        let token = mgr.issue(&identity("carol")).expect("issue");
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={token}").parse().unwrap(),
        );
        // Expired token: structurally valid but past exp — returns Expired.
        assert!(
            matches!(mgr.validate(&hdrs), Some(JwtResult::Expired)),
            "expired must be Some(Expired)"
        );
    }

    #[test]
    fn tampered_signature_returns_none() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let token = mgr.issue(&identity("dave")).expect("issue");
        // Flip a byte in the signature (last segment).
        let mut parts: Vec<String> =
            token.split('.').map(str::to_owned).collect();
        let mut sig_bytes = B64.decode(&parts[2]).expect("base64 decode sig");
        sig_bytes[0] ^= 0xff;
        parts[2] = B64.encode(&sig_bytes);
        let tampered = parts.join(".");
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={tampered}").parse().unwrap(),
        );
        assert!(
            matches!(mgr.validate(&hdrs), Some(JwtResult::Invalid)),
            "tampered must be Some(Invalid)"
        );
    }

    #[test]
    fn jwks_contains_correct_coordinates() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let jwks: serde_json::Value =
            serde_json::from_str(&mgr.jwks_json()).unwrap();
        let key = &jwks["keys"][0];
        assert_eq!(key["kty"], "EC");
        assert_eq!(key["crv"], "P-384");
        assert_eq!(key["alg"], "ES384");
        // x and y must decode to 48 bytes.
        let x = B64.decode(key["x"].as_str().unwrap()).unwrap();
        let y = B64.decode(key["y"].as_str().unwrap()).unwrap();
        assert_eq!(x.len(), 48);
        assert_eq!(y.len(), 48);
        // kid matches compute_kid.
        let expected_kid = compute_kid(mgr.private_key.public_key());
        assert_eq!(key["kid"].as_str().unwrap(), expected_kid);
    }

    #[test]
    fn make_set_cookie_secure_flag() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let id = identity("eve");
        let plain = mgr.make_set_cookie(&id, false).expect("plain cookie");
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Strict"));
        assert!(!plain.contains("Secure"));

        let secure = mgr.make_set_cookie(&id, true).expect("secure cookie");
        assert!(secure.contains("; Secure"));
    }

    #[test]
    fn key_persists_across_reload() {
        let tmp = TempDir::new().unwrap();
        let mgr1 = test_manager(&tmp);
        let token = mgr1.issue(&identity("frank")).expect("issue");
        // Load from the same directory; must accept tokens from mgr1.
        let mgr2 = test_manager(&tmp);
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={token}").parse().unwrap(),
        );
        assert!(
            matches!(mgr2.validate(&hdrs), Some(JwtResult::Valid(_))),
            "reloaded key must accept prior tokens"
        );
    }

    #[test]
    fn cache_hit_returns_consistent_identity() {
        // Validates the same token twice; the second call takes the
        // cached fast path and must return the same identity.
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        let id = identity("zara");
        let token = mgr.issue(&id).expect("issue");
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            hyper::header::COOKIE,
            format!("sess={token}").parse().unwrap(),
        );
        let first = match mgr.validate(&hdrs).expect("first validate") {
            JwtResult::Valid(id) => id,
            JwtResult::Invalid | JwtResult::Expired | JwtResult::NotMine => {
                panic!("expected Valid")
            }
        };
        let second = match mgr.validate(&hdrs).expect("second validate") {
            JwtResult::Valid(id) => id,
            JwtResult::Invalid | JwtResult::Expired | JwtResult::NotMine => {
                panic!("expected Valid")
            }
        };
        assert_eq!(first.username, second.username);
        assert_eq!(first.groups, second.groups);
    }

    #[test]
    fn standalone_mode_does_not_issue() {
        let tmp = TempDir::new().unwrap();
        let mgr = test_manager(&tmp);
        assert!(!mgr.is_session_mode());
    }

    #[test]
    fn session_mode_is_detected() {
        let tmp = TempDir::new().unwrap();
        let inner: Arc<dyn Authenticator> = Arc::new(AnonymousAuthenticator);
        let mgr = JwtManager::load_or_generate(
            tmp.path(),
            JwtConfig {
                cookie_name: "sess".to_owned(),
                validity_secs: 300,
            },
            Some(inner),
        )
        .unwrap();
        assert!(mgr.is_session_mode());
    }
}
