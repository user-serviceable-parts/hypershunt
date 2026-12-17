// An ACME CA that lives in memory, for tests.
//
// It sits where the HTTPS transport does and checks what a real CA
// would: every POST is a JWS under ES384 whose signature verifies,
// whose nonce it issued and has not seen before, whose `url` is the
// URL it arrived at, and which names the account by `jwk` or `kid`
// as the endpoint requires.  A client that gets any of that wrong
// fails here rather than against Let's Encrypt.

use super::jws::{self, B64};
use super::{Method, Reply, Transport};
use anyhow::{anyhow, bail};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use scytale::sig::ecdsa::p384;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub(crate) const BASE: &str = "https://ca.test";
pub(crate) const DIRECTORY: &str = "https://ca.test/directory";

#[derive(Default)]
struct State {
    next_id: u64,
    live_nonces: HashSet<String>,
    /// Account URL -> (key thumbprint, public key, contacts).
    accounts: HashMap<String, AccountRec>,
    orders: HashMap<String, OrderRec>,
    /// Authorization URL -> order URL.
    authz: HashMap<String, (String, String)>,
    /// Challenge URL -> order URL.
    challenges: HashMap<String, String>,
    /// Tokens handed out, so a test can look its response up.
    tokens: Vec<String>,
    /// POSTs still to be refused with `badNonce` before behaving.
    bad_nonces: usize,
    /// Order polls to answer `processing` after finalization.
    processing_polls: usize,
    /// CSRs received, DER.
    csrs: Vec<Vec<u8>>,
    /// Every POSTed URL, in order.
    log: Vec<String>,
}

struct AccountRec {
    thumbprint: String,
    key: p384::PublicKey,
    contacts: Vec<String>,
}

struct OrderRec {
    account: String,
    domains: Vec<String>,
    profile: Option<String>,
    /// Challenges not yet answered.
    outstanding: usize,
    status: &'static str,
    processing_left: usize,
}

pub(crate) struct TestCa {
    state: Mutex<State>,
    profiles: Vec<&'static str>,
    /// What the CA returns as the issued chain.
    chain_pem: String,
    /// Refuse validation: orders go `invalid` instead of `ready`.
    reject_challenges: bool,
    /// Accept challenge responses and never act on them.
    never_validate: bool,
}

impl TestCa {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            profiles: Vec::new(),
            chain_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n\
                        -----END CERTIFICATE-----\n"
                .to_owned(),
            reject_challenges: false,
            never_validate: false,
        }
    }

    pub(crate) fn with_profiles(mut self, names: &[&'static str]) -> Self {
        self.profiles = names.to_vec();
        self
    }

    pub(crate) fn with_chain(mut self, pem: String) -> Self {
        self.chain_pem = pem;
        self
    }

    pub(crate) fn rejecting_challenges(mut self) -> Self {
        self.reject_challenges = true;
        self
    }

    pub(crate) fn never_validating(mut self) -> Self {
        self.never_validate = true;
        self
    }

    /// Refuse the next `n` POSTs with `badNonce`.
    pub(crate) fn fail_nonces(&self, n: usize) {
        self.lock().bad_nonces = n;
    }

    /// Answer `processing` to the first `n` polls after finalization.
    pub(crate) fn slow_issuance(&self, n: usize) {
        self.lock().processing_polls = n;
    }

    pub(crate) fn account_count(&self) -> usize {
        self.lock().accounts.len()
    }

    pub(crate) fn contacts(&self) -> Vec<String> {
        self.lock()
            .accounts
            .values()
            .flat_map(|a| a.contacts.clone())
            .collect()
    }

    pub(crate) fn thumbprints(&self) -> Vec<String> {
        self.lock()
            .accounts
            .values()
            .map(|a| a.thumbprint.clone())
            .collect()
    }

    pub(crate) fn tokens(&self) -> Vec<String> {
        self.lock().tokens.clone()
    }

    pub(crate) fn csrs(&self) -> Vec<Vec<u8>> {
        self.lock().csrs.clone()
    }

    pub(crate) fn requested_profiles(&self) -> Vec<Option<String>> {
        self.lock().orders.values().map(|o| o.profile.clone()).collect()
    }

    pub(crate) fn posts(&self) -> Vec<String> {
        self.lock().log.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn directory(&self) -> serde_json::Value {
        let profiles: serde_json::Map<_, _> = self
            .profiles
            .iter()
            .map(|p| ((*p).to_owned(), "a profile".into()))
            .collect();
        let mut dir = serde_json::json!({
            "newNonce": format!("{BASE}/new-nonce"),
            "newAccount": format!("{BASE}/new-acct"),
            "newOrder": format!("{BASE}/new-order"),
        });
        if !profiles.is_empty() {
            dir["meta"] = serde_json::json!({ "profiles": profiles });
        }
        dir
    }

    fn handle_post(
        &self,
        st: &mut State,
        url: &str,
        body: &[u8],
    ) -> anyhow::Result<(u16, Option<String>, Bytes)> {
        st.log.push(url.to_owned());
        // Find the claimed account before verifying, as a CA must.
        let raw: serde_json::Value = serde_json::from_slice(body)?;
        let protected: serde_json::Value = serde_json::from_slice(
            &B64.decode(raw["protected"].as_str().unwrap_or_default())?,
        )?;
        let kid = protected["kid"].as_str().map(str::to_owned);
        let opened = match &kid {
            Some(kid) => {
                let acct = st
                    .accounts
                    .get(kid)
                    .ok_or_else(|| anyhow!("unknown account {kid}"))?;
                jws::open(body, Some(&acct.key))?
            }
            None => jws::open(body, None)?,
        };
        if opened.protected["url"] != url {
            bail!("JWS url {} is not {url}", opened.protected["url"]);
        }
        let nonce = opened.protected["nonce"].as_str().unwrap_or_default();
        if !st.live_nonces.remove(nonce) {
            return Ok(problem(400, "badNonce", "unknown or reused nonce"));
        }
        if st.bad_nonces > 0 {
            st.bad_nonces -= 1;
            return Ok(problem(400, "badNonce", "nonce rejected by test"));
        }

        if url == format!("{BASE}/new-acct") {
            let print = opened
                .jwk_thumbprint
                .ok_or_else(|| anyhow!("newAccount must carry a jwk"))?;
            if kid.is_some() {
                bail!("newAccount must not carry a kid");
            }
            if opened.payload.as_ref().map(|p| &p["termsOfServiceAgreed"])
                != Some(&serde_json::Value::Bool(true))
            {
                bail!("terms of service not agreed");
            }
            let existing = st
                .accounts
                .iter()
                .find(|(_, a)| a.thumbprint == print)
                .map(|(u, _)| u.clone());
            let body = Bytes::from_static(br#"{"status":"valid"}"#);
            if let Some(acct) = existing {
                return Ok((200, Some(acct), body));
            }
            st.next_id += 1;
            let acct = format!("{BASE}/acct/{}", st.next_id);
            st.accounts.insert(
                acct.clone(),
                AccountRec {
                    thumbprint: print,
                    key: embedded_key(&opened.protected["jwk"])?,
                    contacts: Vec::new(),
                },
            );
            return Ok((201, Some(acct), body));
        }

        // Everything else is signed by an existing account.
        let kid = kid.ok_or_else(|| anyhow!("{url} must carry a kid"))?;
        if opened.jwk_thumbprint.is_some() {
            bail!("{url} must not carry a jwk");
        }

        if url == kid {
            let payload = opened.payload.unwrap_or_default();
            let contacts = payload["contact"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(acct) = st.accounts.get_mut(&kid) {
                acct.contacts = contacts;
            }
            return Ok(ok(serde_json::json!({ "status": "valid" })));
        }

        if url == format!("{BASE}/new-order") {
            let payload = opened
                .payload
                .ok_or_else(|| anyhow!("newOrder needs a payload"))?;
            let domains: Vec<String> = payload["identifiers"]
                .as_array()
                .map(|ids| {
                    ids.iter()
                        .filter_map(|i| i["value"].as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if domains.is_empty() {
                return Ok(problem(400, "malformed", "no identifiers"));
            }
            let profile = payload["profile"].as_str().map(str::to_owned);
            st.next_id += 1;
            let order = format!("{BASE}/order/{}", st.next_id);
            for (i, domain) in domains.iter().enumerate() {
                let authz = format!("{order}/authz/{i}");
                st.authz.insert(authz, (order.clone(), domain.clone()));
            }
            st.orders.insert(
                order.clone(),
                OrderRec {
                    account: kid,
                    outstanding: domains.len(),
                    domains,
                    profile,
                    status: "pending",
                    processing_left: 0,
                },
            );
            let body = self.order_json(st, &order)?;
            return Ok((201, Some(order), body));
        }

        if let Some((order, domain)) = st.authz.get(url).cloned() {
            if opened.payload.is_some() {
                bail!("authorization fetch must be a POST-as-GET");
            }
            let token = format!("token-{}", url.replace([':', '/'], "-"));
            if !st.tokens.contains(&token) {
                st.tokens.push(token.clone());
            }
            let challenges: Vec<_> = ["http-01", "dns-01", "tls-alpn-01"]
                .iter()
                .map(|kind| {
                    let chall = format!("{url}/{kind}");
                    st.challenges.insert(chall.clone(), order.clone());
                    serde_json::json!({
                        "type": kind, "url": chall,
                        "status": "pending", "token": token,
                    })
                })
                .collect();
            // RFC 8555 section 7.1.4: a wildcard is reported as its
            // base name plus a flag.
            let (value, wildcard) = match domain.strip_prefix("*.") {
                Some(base) => (base, true),
                None => (domain.as_str(), false),
            };
            return Ok(ok(serde_json::json!({
                "status": "pending",
                "identifier": { "type": "dns", "value": value },
                "wildcard": wildcard,
                "challenges": challenges,
            })));
        }

        if let Some(order) = st.challenges.get(url).cloned() {
            if opened.payload != Some(serde_json::json!({})) {
                bail!("challenge response must be an empty object");
            }
            let rec = order_mut(st, &order)?;
            if self.reject_challenges {
                rec.status = "invalid";
            } else if !self.never_validate {
                rec.outstanding = rec.outstanding.saturating_sub(1);
                if rec.outstanding == 0 {
                    rec.status = "ready";
                }
            }
            return Ok(ok(serde_json::json!({ "status": "processing" })));
        }

        if let Some(order) = url.strip_suffix("/finalize") {
            let payload = opened.payload.unwrap_or_default();
            let csr = B64.decode(payload["csr"].as_str().unwrap_or_default())?;
            let polls = st.processing_polls;
            let rec = order_mut(st, order)?;
            if rec.account != kid {
                return Ok(problem(403, "unauthorized", "not your order"));
            }
            if rec.status != "ready" {
                return Ok(problem(403, "orderNotReady", "order not ready"));
            }
            rec.status = "valid";
            rec.processing_left = polls;
            st.csrs.push(csr);
            return Ok((200, None, self.order_json(st, order)?));
        }

        if let Some(order) = url.strip_suffix("/cert") {
            order_mut(st, order)?;
            return Ok((200, None, Bytes::from(self.chain_pem.clone())));
        }

        if st.orders.contains_key(url) {
            return Ok((200, None, self.order_json(st, url)?));
        }

        Ok(problem(404, "malformed", "no such resource"))
    }

    /// The order object, counting down any simulated issuance delay.
    fn order_json(&self, st: &mut State, url: &str) -> anyhow::Result<Bytes> {
        let authorizations: Vec<String> = {
            let mut a: Vec<_> = st
                .authz
                .iter()
                .filter(|(_, (o, _))| o == url)
                .map(|(u, _)| u.clone())
                .collect();
            a.sort();
            a
        };
        let rec = order_mut(st, url)?;
        let (status, certificate) = match rec.status {
            "valid" if rec.processing_left > 0 => {
                rec.processing_left -= 1;
                ("processing", None)
            }
            "valid" => ("valid", Some(format!("{url}/cert"))),
            other => (other, None),
        };
        let identifiers: Vec<_> = rec
            .domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let mut body = serde_json::json!({
            "status": status,
            "identifiers": identifiers,
            "authorizations": authorizations,
            "finalize": format!("{url}/finalize"),
        });
        if let Some(cert) = certificate {
            body["certificate"] = cert.into();
        }
        Ok(Bytes::from(body.to_string()))
    }
}

fn order_mut<'a>(
    st: &'a mut State,
    url: &str,
) -> anyhow::Result<&'a mut OrderRec> {
    st.orders
        .get_mut(url)
        .ok_or_else(|| anyhow!("no order {url}"))
}

fn ok(body: serde_json::Value) -> (u16, Option<String>, Bytes) {
    (200, None, Bytes::from(body.to_string()))
}

fn problem(
    status: u16,
    kind: &str,
    detail: &str,
) -> (u16, Option<String>, Bytes) {
    let body = serde_json::json!({
        "type": format!("urn:ietf:params:acme:error:{kind}"),
        "detail": detail,
    });
    (status, None, Bytes::from(body.to_string()))
}

fn embedded_key(jwk: &serde_json::Value) -> anyhow::Result<p384::PublicKey> {
    let mut sec1 = vec![4u8];
    for member in ["x", "y"] {
        sec1.extend(B64.decode(jwk[member].as_str().unwrap_or_default())?);
    }
    let sec1: [u8; p384::PUBLIC_KEY_SIZE] = sec1
        .try_into()
        .map_err(|_| anyhow!("jwk coordinates have wrong length"))?;
    p384::PublicKey::try_from_sec1(scytale::Context::default(), &sec1)
        .map_err(|e| anyhow!("jwk is not a curve point: {e}"))
}

#[async_trait]
impl Transport for TestCa {
    async fn send(&self, method: Method, url: &str) -> anyhow::Result<Reply> {
        let mut st = self.lock();
        let (status, location, body) = match method {
            Method::Get if url == DIRECTORY => {
                (200, None, Bytes::from(self.directory().to_string()))
            }
            Method::Head if url == format!("{BASE}/new-nonce") => {
                (200, None, Bytes::new())
            }
            Method::Post(body) => self.handle_post(&mut st, url, &body)?,
            _ => (405, None, Bytes::new()),
        };
        // Every reply but the directory carries a fresh nonce, as
        // RFC 8555 section 6.5 has a real CA do.
        let nonce = (url != DIRECTORY).then(|| {
            st.next_id += 1;
            let nonce = format!("nonce-{}", st.next_id);
            st.live_nonces.insert(nonce.clone());
            nonce
        });
        Ok(Reply {
            status,
            nonce,
            location,
            body,
        })
    }
}
