// A small ACME client (RFC 8555), covering what hypershunt uses:
// one account per directory, orders with an optional certificate
// profile, the three challenge types, finalization, and download.
//
// It exists so the account key can be P-384: the client it replaced
// signed with P-256 only.  It also puts ACME traffic on the same TLS
// stack as every other outbound connection.
//
// Not here because nothing uses them: external account binding,
// renewal information (ARI), revocation, and key rollover.

mod jws;
#[cfg(test)]
pub(crate) mod testca;

pub use jws::{AccountKey, KeyAuthorization};

use anyhow::{Context, anyhow, bail};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use jws::KeyId;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Let's Encrypt's directories, the default CA.
pub const LETS_ENCRYPT_PRODUCTION: &str =
    "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";

// A CA may reject a nonce it issued moments ago (another frontend,
// an expiry); RFC 8555 section 6.5 says to retry with the one the
// error carries.  More than a couple in a row is a broken CA.
const NONCE_RETRIES: usize = 3;

// How long to wait for a finalized order to produce its certificate.
const ISSUANCE_TIMEOUT: Duration = Duration::from_secs(90);

// -- Transport -----------------------------------------------------

/// One HTTP exchange with the CA, reduced to what ACME reads.
pub(crate) struct Reply {
    pub status: u16,
    /// `Replay-Nonce`.
    pub nonce: Option<String>,
    /// `Location`.
    pub location: Option<String>,
    pub body: Bytes,
}

pub(crate) enum Method {
    Get,
    Head,
    /// A JWS body, sent as `application/jose+json`.
    Post(Vec<u8>),
}

/// The wire under the client.  Production is HTTPS; the tests put an
/// in-memory CA here instead.
#[async_trait]
pub(crate) trait Transport: Send + Sync {
    async fn send(&self, method: Method, url: &str) -> anyhow::Result<Reply>;
}

/// HTTPS to a real CA.
pub(crate) struct HttpsTransport {
    client: hyper_util::client::legacy::Client<
        crate::https::HttpsConnector,
        http_body_util::Full<Bytes>,
    >,
}

// Generous for a directory or a certificate chain, and a bound on
// what a misbehaving endpoint can make us hold.
const MAX_REPLY_BYTES: usize = 1 << 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

impl HttpsTransport {
    pub(crate) fn try_new() -> anyhow::Result<Self> {
        let tls = rustls::ClientConfig::builder(Arc::new(
            rustls_scytale::DEFAULT_PROVIDER,
        ))
        .with_root_certificates(trust_roots())
        .with_no_client_auth()
        .context("building ACME TLS client configuration")?;
        let connector = crate::https::HttpsConnector::new(
            hyper_util::client::legacy::connect::HttpConnector::new(),
            &tls,
            None,
            crate::https::Alpn::Http1,
        );
        Ok(Self {
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(connector),
        })
    }
}

/// The CAs an ACME directory may chain to: the bundled Mozilla roots
/// plus the host's own store.  The host store is what lets a private
/// CA (step-ca and the like) be trusted by installing its root the
/// usual way, as it could be with the previous client; the bundled
/// roots keep a container with no store working.
fn trust_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    // Unreadable or unparsable entries are routine in a host store
    // and no reason to refuse the rest.
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    tracing::debug!(target: "hypershunt::acme",
        host_roots = added, "ACME trust roots loaded");
    roots
}

#[async_trait]
impl Transport for HttpsTransport {
    async fn send(&self, method: Method, url: &str) -> anyhow::Result<Reply> {
        use http_body_util::BodyExt as _;

        let uri: hyper::Uri =
            url.parse().with_context(|| format!("ACME URL {url:?}"))?;
        // Account-signed requests and the certificate come back over
        // this; plain HTTP would let anyone on the path read or
        // replace them.
        if uri.scheme_str() != Some("https") {
            bail!("ACME URL {url:?} is not https");
        }
        let (verb, body, content_type) = match method {
            Method::Get => (hyper::Method::GET, Bytes::new(), None),
            Method::Head => (hyper::Method::HEAD, Bytes::new(), None),
            Method::Post(b) => (
                hyper::Method::POST,
                Bytes::from(b),
                Some("application/jose+json"),
            ),
        };
        let mut req = hyper::Request::builder()
            .method(verb)
            .uri(uri)
            // RFC 8555 section 6.1 requires a User-Agent.
            .header(
                hyper::header::USER_AGENT,
                concat!("hypershunt/", env!("CARGO_PKG_VERSION")),
            );
        if let Some(ct) = content_type {
            req = req.header(hyper::header::CONTENT_TYPE, ct);
        }
        let req = req
            .body(http_body_util::Full::new(body))
            .context("building ACME request")?;

        let exchange = async {
            let resp = self
                .client
                .request(req)
                .await
                .with_context(|| format!("requesting {url}"))?;
            let header = |name: &str| {
                resp.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let status = resp.status().as_u16();
            let nonce = header("replay-nonce");
            let location = header("location");
            let body =
                http_body_util::Limited::new(resp.into_body(), MAX_REPLY_BYTES)
                    .collect()
                    .await
                    .map_err(|e| anyhow!("reading reply from {url}: {e}"))?
                    .to_bytes();
            Ok(Reply {
                status,
                nonce,
                location,
                body,
            })
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| anyhow!("request to {url} timed out"))?
    }
}

// -- Protocol objects ----------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    #[serde(default)]
    meta: Meta,
}

#[derive(Deserialize, Default)]
struct Meta {
    /// Profile name -> description (the ACME profiles extension).
    #[serde(default)]
    profiles: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

#[derive(Deserialize)]
struct OrderBody {
    status: Status,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

/// An order and the URL the CA knows it by.
pub struct Order {
    url: String,
    pub status: Status,
    pub authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

impl Order {
    fn absorb(&mut self, body: OrderBody) {
        self.status = body.status;
        self.authorizations = body.authorizations;
        self.finalize = body.finalize;
        self.certificate = body.certificate;
    }
}

#[derive(Deserialize)]
struct AuthorizationBody {
    status: Status,
    identifier: IdentifierBody,
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

#[derive(Deserialize)]
struct IdentifierBody {
    value: String,
}

pub struct Authorization {
    pub status: Status,
    /// The name being authorized, with its `*.` restored for a
    /// wildcard: the CA reports the base name and a separate flag.
    pub domain: String,
    pub challenges: Vec<Challenge>,
}

impl Authorization {
    /// The challenge of `kind` (`http-01`, `dns-01`, `tls-alpn-01`),
    /// if the CA offers it for this name.
    pub fn challenge(&self, kind: &str) -> Option<&Challenge> {
        self.challenges.iter().find(|c| c.kind == kind)
    }
}

#[derive(Deserialize, Clone)]
pub struct Challenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    /// Absent on challenge types this client does not perform.
    #[serde(default)]
    pub token: String,
}

/// What a CA says when it refuses a request (RFC 7807).
#[derive(Deserialize, Default)]
struct Problem {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    detail: String,
}

// -- Account -------------------------------------------------------

/// The account key as registered at one directory.
pub struct Account {
    http: Arc<dyn Transport>,
    key: Arc<AccountKey>,
    directory: Directory,
    /// The account URL: the `kid` of every later request.
    url: String,
    // The nonce the CA handed back with its last reply.  One slot is
    // enough: a missing nonce costs a HEAD, and orders run serially.
    nonce: Mutex<Option<String>>,
}

impl Account {
    /// Present `key` to the directory at `directory_url`.  The CA
    /// returns the existing account when it has seen the key before
    /// and creates one otherwise, so this is the same call on first
    /// use and on every restart.
    pub(crate) async fn register(
        http: Arc<dyn Transport>,
        key: Arc<AccountKey>,
        directory_url: &str,
    ) -> anyhow::Result<Self> {
        let reply = http
            .send(Method::Get, directory_url)
            .await
            .context("fetching ACME directory")?;
        if reply.status != 200 {
            bail!(
                "ACME directory {directory_url} returned HTTP {}",
                reply.status
            );
        }
        let directory: Directory = serde_json::from_slice(&reply.body)
            .context("parsing ACME directory")?;

        let mut account = Self {
            http,
            key,
            directory,
            url: String::new(),
            nonce: Mutex::new(reply.nonce),
        };
        let new_account = account.directory.new_account.clone();
        let reply = account
            .post(
                &new_account,
                Some(&serde_json::json!({ "termsOfServiceAgreed": true })),
            )
            .await
            .context("registering ACME account")?;
        account.url = reply
            .location
            .context("ACME account reply has no Location header")?;
        Ok(account)
    }

    /// Certificate profiles the CA advertises; empty when it has
    /// none.
    pub fn profiles(&self) -> Vec<&str> {
        self.directory
            .meta
            .profiles
            .keys()
            .map(String::as_str)
            .collect()
    }

    /// Replace the account's contact URLs (`mailto:...`).
    pub async fn update_contacts(
        &self,
        contacts: &[&str],
    ) -> anyhow::Result<()> {
        self.post(
            &self.url,
            Some(&serde_json::json!({ "contact": contacts })),
        )
        .await
        .map(drop)
    }

    /// The key authorization for a challenge token.
    pub fn key_authorization(&self, token: &str) -> KeyAuthorization {
        self.key.key_authorization(token)
    }

    pub async fn new_order(
        &self,
        domains: &[String],
        profile: Option<&str>,
    ) -> anyhow::Result<Order> {
        let identifiers: Vec<_> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let mut payload = serde_json::json!({ "identifiers": identifiers });
        if let Some(profile) = profile {
            payload["profile"] = profile.into();
        }
        let reply = self
            .post(&self.directory.new_order, Some(&payload))
            .await?;
        let url = reply
            .location
            .clone()
            .context("ACME order reply has no Location header")?;
        let body: OrderBody = parse(&reply, "order")?;
        Ok(Order {
            url,
            status: body.status,
            authorizations: body.authorizations,
            finalize: body.finalize,
            certificate: body.certificate,
        })
    }

    pub async fn authorization(
        &self,
        url: &str,
    ) -> anyhow::Result<Authorization> {
        let reply = self.post(url, None).await?;
        let body: AuthorizationBody = parse(&reply, "authorization")?;
        let domain = if body.wildcard {
            format!("*.{}", body.identifier.value)
        } else {
            body.identifier.value
        };
        Ok(Authorization {
            status: body.status,
            domain,
            challenges: body.challenges,
        })
    }

    /// Tell the CA the challenge response is in place.
    pub async fn challenge_ready(
        &self,
        challenge: &Challenge,
    ) -> anyhow::Result<()> {
        // The payload is an empty object, not a POST-as-GET: that
        // difference is what triggers validation.
        self.post(&challenge.url, Some(&serde_json::json!({})))
            .await
            .map(drop)
    }

    /// Re-read the order's state from the CA.
    pub async fn refresh(&self, order: &mut Order) -> anyhow::Result<()> {
        let reply = self.post(&order.url, None).await?;
        order.absorb(parse(&reply, "order")?);
        Ok(())
    }

    /// Submit the CSR for a `ready` order, wait for the CA to issue,
    /// and return the certificate chain as PEM.
    pub async fn finalize(
        &self,
        order: &mut Order,
        csr_der: &[u8],
    ) -> anyhow::Result<String> {
        let payload = serde_json::json!({ "csr": jws::B64.encode(csr_der) });
        let reply = self
            .post(&order.finalize, Some(&payload))
            .await
            .context("finalizing ACME order")?;
        order.absorb(parse(&reply, "order")?);

        let deadline = tokio::time::Instant::now() + ISSUANCE_TIMEOUT;
        let mut pause = Duration::from_secs(1);
        let certificate = loop {
            match (order.status, &order.certificate) {
                (Status::Valid, Some(url)) => break url.clone(),
                (Status::Processing | Status::Ready | Status::Valid, _) => {}
                (status, _) => {
                    bail!("ACME order became {status:?} after finalization")
                }
            }
            if tokio::time::Instant::now() + pause > deadline {
                bail!("timed out waiting for the CA to issue the certificate");
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(8));
            self.refresh(order).await.context("polling ACME order")?;
        };

        let reply = self
            .post(&certificate, None)
            .await
            .context("fetching certificate")?;
        let pem = String::from_utf8(reply.body.to_vec())
            .context("certificate chain is not text")?;
        if !pem.contains("-----BEGIN CERTIFICATE-----") {
            bail!("CA returned no PEM certificate");
        }
        Ok(pem)
    }

    // -- Signed requests -------------------------------------------

    /// POST a signed request, or a POST-as-GET when `payload` is
    /// `None`.  Returns the reply for any 2xx; anything else is an
    /// error carrying the CA's problem document.
    async fn post(
        &self,
        url: &str,
        payload: Option<&serde_json::Value>,
    ) -> anyhow::Result<Reply> {
        let mut retries = NONCE_RETRIES;
        loop {
            let nonce = self.take_nonce().await?;
            let id = if self.url.is_empty() {
                KeyId::Jwk
            } else {
                KeyId::Account(&self.url)
            };
            let body = self.key.sign(id, &nonce, url, payload)?;
            let reply = self.http.send(Method::Post(body), url).await?;
            *self.nonce.lock().unwrap_or_else(|e| e.into_inner()) =
                reply.nonce.clone();
            if (200..300).contains(&reply.status) {
                return Ok(reply);
            }
            let problem: Problem =
                serde_json::from_slice(&reply.body).unwrap_or_default();
            if problem.kind == BAD_NONCE && retries > 0 {
                retries -= 1;
                continue;
            }
            bail!(
                "ACME server refused {url} (HTTP {}): {} {}",
                reply.status,
                problem.kind,
                problem.detail
            );
        }
    }

    async fn take_nonce(&self) -> anyhow::Result<String> {
        let cached = self
            .nonce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(nonce) = cached {
            return Ok(nonce);
        }
        self.http
            .send(Method::Head, &self.directory.new_nonce)
            .await
            .context("fetching ACME nonce")?
            .nonce
            .context("ACME newNonce reply has no Replay-Nonce header")
    }
}

fn parse<T: serde::de::DeserializeOwned>(
    reply: &Reply,
    what: &str,
) -> anyhow::Result<T> {
    serde_json::from_slice(&reply.body)
        .with_context(|| format!("parsing ACME {what}"))
}

#[cfg(test)]
mod tests {
    use super::testca::{BASE, DIRECTORY, TestCa};
    use super::*;

    async fn account(ca: &Arc<TestCa>) -> Account {
        let (key, _) = AccountKey::generate().unwrap();
        Account::register(ca.clone(), Arc::new(key), DIRECTORY)
            .await
            .unwrap()
    }

    /// Answer every challenge of `kind` on `order`.
    async fn answer(account: &Account, order: &Order, kind: &str) {
        for url in &order.authorizations {
            let authz = account.authorization(url).await.unwrap();
            assert_eq!(authz.status, Status::Pending);
            let challenge = authz.challenge(kind).unwrap();
            account.challenge_ready(challenge).await.unwrap();
        }
    }

    #[tokio::test]
    async fn registers_with_a_jwk_then_signs_with_the_account_url() {
        let ca = Arc::new(TestCa::new());
        let (key, _) = AccountKey::generate().unwrap();
        let key = Arc::new(key);
        let acct = Account::register(ca.clone(), key.clone(), DIRECTORY)
            .await
            .unwrap();
        assert!(acct.url.starts_with(&format!("{BASE}/acct/")));
        // The CA saw this key, and it is a P-384 one: TestCa refuses
        // any other curve or algorithm outright.
        assert_eq!(ca.thumbprints(), [key.thumbprint()]);

        // Registering again is a lookup, not a second account.
        let again = Account::register(ca.clone(), key, DIRECTORY)
            .await
            .unwrap();
        assert_eq!(again.url, acct.url);
        assert_eq!(ca.account_count(), 1);
    }

    #[tokio::test]
    async fn contacts_reach_the_ca() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        acct.update_contacts(&["mailto:a@example.com"]).await.unwrap();
        assert_eq!(ca.contacts(), ["mailto:a@example.com"]);
    }

    #[tokio::test(start_paused = true)]
    async fn order_to_certificate() {
        let chain = "-----BEGIN CERTIFICATE-----\nAAAA\n\
                     -----END CERTIFICATE-----\n";
        let ca = Arc::new(TestCa::new().with_chain(chain.to_owned()));
        // Two polls of `processing` before the certificate appears.
        ca.slow_issuance(2);
        let acct = account(&ca).await;
        let domains = ["a.example".to_owned(), "b.example".to_owned()];

        let mut order = acct.new_order(&domains, None).await.unwrap();
        assert_eq!(order.status, Status::Pending);
        assert_eq!(order.authorizations.len(), 2);
        answer(&acct, &order, "http-01").await;
        acct.refresh(&mut order).await.unwrap();
        assert_eq!(order.status, Status::Ready);

        let pem = acct.finalize(&mut order, b"csr-bytes").await.unwrap();
        assert_eq!(pem, chain);
        assert_eq!(ca.csrs(), [b"csr-bytes".to_vec()]);
        assert_eq!(ca.requested_profiles(), [None]);
    }

    #[tokio::test]
    async fn profile_is_sent_and_advertised_profiles_are_listed() {
        let ca =
            Arc::new(TestCa::new().with_profiles(&["classic", "shortlived"]));
        let acct = account(&ca).await;
        assert_eq!(acct.profiles(), ["classic", "shortlived"]);
        acct.new_order(&["a.example".to_owned()], Some("shortlived"))
            .await
            .unwrap();
        assert_eq!(
            ca.requested_profiles(),
            [Some("shortlived".to_owned())]
        );
    }

    #[tokio::test]
    async fn no_profiles_when_the_ca_has_none() {
        let ca = Arc::new(TestCa::new());
        assert!(account(&ca).await.profiles().is_empty());
    }

    #[tokio::test]
    async fn wildcard_authorization_gets_its_star_back() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        let order = acct
            .new_order(&["*.example.com".to_owned()], None)
            .await
            .unwrap();
        let authz =
            acct.authorization(&order.authorizations[0]).await.unwrap();
        assert_eq!(authz.domain, "*.example.com");
        assert!(authz.challenge("dns-01").is_some());
        assert!(authz.challenge("no-such-01").is_none());
    }

    #[tokio::test]
    async fn bad_nonce_is_retried_with_the_fresh_one() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        ca.fail_nonces(2);
        let before = ca.posts().len();
        acct.new_order(&["a.example".to_owned()], None).await.unwrap();
        // Two refusals and the one that went through.
        assert_eq!(ca.posts().len() - before, 3);
    }

    #[tokio::test]
    async fn persistent_bad_nonce_gives_up() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        ca.fail_nonces(usize::MAX);
        let err = acct
            .new_order(&["a.example".to_owned()], None)
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("badNonce"), "{err:#}");
    }

    #[tokio::test]
    async fn refusal_carries_the_problem_document() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        let err = acct.new_order(&[], None).await.err().unwrap();
        let text = format!("{err:#}");
        assert!(text.contains("HTTP 400"), "{text}");
        assert!(text.contains("malformed"), "{text}");
        assert!(text.contains("no identifiers"), "{text}");
    }

    #[tokio::test]
    async fn finalizing_an_unready_order_is_an_error() {
        let ca = Arc::new(TestCa::new());
        let acct = account(&ca).await;
        let mut order =
            acct.new_order(&["a.example".to_owned()], None).await.unwrap();
        let err = acct.finalize(&mut order, b"csr").await.err().unwrap();
        assert!(format!("{err:#}").contains("orderNotReady"), "{err:#}");
    }

    #[tokio::test]
    async fn rejected_challenge_makes_the_order_invalid() {
        let ca = Arc::new(TestCa::new().rejecting_challenges());
        let acct = account(&ca).await;
        let mut order =
            acct.new_order(&["a.example".to_owned()], None).await.unwrap();
        answer(&acct, &order, "http-01").await;
        acct.refresh(&mut order).await.unwrap();
        assert_eq!(order.status, Status::Invalid);
    }

    #[tokio::test]
    async fn plain_http_directory_is_refused() {
        crate::test::install_crypto_provider();
        let transport = HttpsTransport::try_new().unwrap();
        let err = transport
            .send(Method::Get, "http://ca.example/directory")
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("not https"), "{err:#}");
    }

    #[test]
    fn trust_roots_include_the_bundled_set() {
        assert!(trust_roots().len() >= webpki_roots::TLS_SERVER_ROOTS.len());
    }
}
