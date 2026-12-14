// ACME account storage.
//
// An ACME account *is* a key pair.  The CA identifies the account by
// that key; everything else -- the account URL a given directory
// assigns it, the contact addresses -- is a property of the key's
// registration at one CA.  One key may be registered at any number
// of directories (Let's Encrypt production and staging, a private
// step-ca, ...), and the operator may point a certificate at a
// different directory at any time without the account changing.
//
// So the only state persisted here is the key itself, a P-384 key at
// `{state_dir}/acme/account-p384.pem`.  Registrations are
// rediscovered from the key on first use after startup (the CA
// returns the existing account or creates one) and cached in memory
// per directory URL for the life of the process.  Nothing on disk
// binds the key to a URL, so a config change can never leave a stale
// binding behind.
//
// Earlier releases kept a P-256 key, at `acme/account-key.pem` or
// inside `acme_account.json`.  P-256 is under the floor for keys
// hypershunt holds, so neither is read: the first certificate after
// an upgrade generates the P-384 key, which is a new account, and
// registers it.  Nothing is carried over because nothing needs to
// be -- the certificates on disk stay valid and the next order
// authorizes its names afresh.  The old files are left in place so
// a downgrade keeps working.

use crate::cert::acme_client::{Account, AccountKey, HttpsTransport, Transport};
use anyhow::Context;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

const TARGET: &str = "hypershunt::acme";

/// One registration of the account key at one directory.
struct Registration {
    account: Arc<Account>,
    /// Contact registered (or confirmed) at this directory by the
    /// first certificate that used it in this process.
    contact: Option<String>,
}

/// Process-wide holder of the ACME account key and its per-directory
/// registrations.  Shared by every `AcmeManager`; one per `state-dir`.
pub struct AccountStore {
    key_path: PathBuf,
    /// The account key, loaded or generated on first use so a config
    /// that never issues a certificate never touches the state
    /// directory.
    key: OnceCell<Arc<AccountKey>>,
    /// The connection to CAs, built on first use for the same
    /// reason; tests supply their own.
    transport: OnceCell<Arc<dyn Transport>>,
    /// Directory URL -> registration.  One cell per directory: two
    /// blocks starting together against the same CA register the
    /// key once rather than racing, while a slow CA holds up only
    /// the certificates that use it.  The map lock is never held
    /// across a network call.
    registrations: Mutex<HashMap<String, Arc<OnceCell<Registration>>>>,
}

impl AccountStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            key_path: state_dir.join("acme").join("account-p384.pem"),
            key: OnceCell::new(),
            transport: OnceCell::new(),
            registrations: Mutex::new(HashMap::new()),
        }
    }

    /// A store that talks to `transport` instead of the network.
    #[cfg(test)]
    pub(crate) fn with_transport(
        state_dir: &Path,
        transport: Arc<dyn Transport>,
    ) -> Self {
        let store = Self::new(state_dir);
        // A fresh cell: cannot already be set.
        let _ = store.transport.set(transport);
        store
    }

    /// The account as registered at `directory_url`, registering it
    /// on first use.  `email` is the contact to attach to that
    /// registration; when another certificate already registered
    /// this directory with a different contact in this process the
    /// first one stands and the mismatch is logged, since a CA holds
    /// one contact set per account.
    pub async fn account(
        &self,
        directory_url: &str,
        email: Option<&str>,
    ) -> anyhow::Result<Arc<Account>> {
        let cell = {
            let mut regs = self
                .registrations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            regs.entry(directory_url.to_owned()).or_default().clone()
        };
        let reg = cell
            .get_or_try_init(|| self.register(directory_url, email))
            .await?;
        if contact_conflicts(reg.contact.as_deref(), email) {
            tracing::warn!(target: TARGET,
                directory = directory_url,
                registered = reg.contact.as_deref().unwrap_or(""),
                requested = email.unwrap_or(""),
                "ACME contact differs between certificates using \
                 the same directory; keeping the first"
            );
        }
        Ok(reg.account.clone())
    }

    /// Present the key to `directory_url`, creating the account there
    /// if the CA has not seen it before, and attach the contact.
    async fn register(
        &self,
        directory_url: &str,
        email: Option<&str>,
    ) -> anyhow::Result<Registration> {
        let key = self.key().await?;
        let transport = self
            .transport
            .get_or_try_init(|| async {
                HttpsTransport::try_new()
                    .map(|t| Arc::new(t) as Arc<dyn Transport>)
            })
            .await?
            .clone();
        tracing::info!(target: TARGET, directory = directory_url,
            "registering ACME account key");
        let account = Account::register(transport, key, directory_url)
            .await
            .context("registering ACME account")?;

        if let Some(email) = email {
            let mailto = format!("mailto:{email}");
            // Best effort: a rejected contact must not block issuance.
            // Running this on every first use also means a changed
            // `email=` reaches the CA on the next restart.
            if let Err(e) = account.update_contacts(&[&mailto]).await {
                tracing::warn!(target: TARGET,
                    directory = directory_url, email,
                    "could not set ACME account contact: {e:#}");
            }
        }

        Ok(Registration {
            account: Arc::new(account),
            contact: email.map(str::to_owned),
        })
    }

    async fn key(&self) -> anyhow::Result<Arc<AccountKey>> {
        let key = self
            .key
            .get_or_try_init(|| async {
                let key_path = self.key_path.clone();
                tokio::task::spawn_blocking(move || {
                    load_or_create_key(&key_path).map(Arc::new)
                })
                .await
                .context("account key task")?
            })
            .await?;
        Ok(key.clone())
    }
}

/// Whether a requested contact disagrees with the one already
/// registered.  Absence on either side is not a conflict.
fn contact_conflicts(
    registered: Option<&str>,
    requested: Option<&str>,
) -> bool {
    matches!((registered, requested), (Some(a), Some(b)) if a != b)
}

/// Load the account key from `key_path`, generating and persisting a
/// fresh one when the file is absent.  A file that is there but does
/// not hold a P-384 key is an error, not a cue to replace it: it is
/// somebody's account.
fn load_or_create_key(key_path: &Path) -> anyhow::Result<AccountKey> {
    if key_path.exists() {
        let pem = std::fs::read(key_path).with_context(|| {
            format!("reading ACME account key {}", key_path.display())
        })?;
        return AccountKey::try_from_pem(&pem).with_context(|| {
            format!("parsing ACME account key {}", key_path.display())
        });
    }

    let (key, pem) = AccountKey::generate()?;
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("creating {}", parent.display())
        })?;
    }
    write_private_file(key_path, &pem).with_context(|| {
        format!("writing ACME account key {}", key_path.display())
    })?;
    tracing::info!(target: TARGET, path = %key_path.display(),
        "generated new P-384 ACME account key");
    Ok(key)
}

fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    // O_CREAT only applies the mode to a new file; enforce it on an
    // existing one too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::acme_client::testca::{DIRECTORY, TestCa};

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The P-256 account key an earlier release left behind.
    const LEGACY_P256_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgB/aOoz3xdXpnb+Lo\n\
        CU2H3nmI++86daKltGQhtGxvZx2hRANCAASBCk2N7Q+ISt+ES+2Y41DC8Mda5nLA\n\
        pWG6nFqW9J5Xjltl1H7ZhXux5qvmVTkhr97/ckCgUuHfO9Kqc5hs9EPl\n\
        -----END PRIVATE KEY-----\n";

    #[test]
    fn generates_a_p384_key_when_nothing_exists() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("acme").join("account-p384.pem");

        let first = load_or_create_key(&key_path).unwrap();
        assert!(key_path.exists());
        #[cfg(unix)]
        assert_eq!(mode_of(&key_path), 0o600);
        // 48-byte coordinates: P-384, whatever the file is called.
        let token = first.key_authorization("t");
        let second = load_or_create_key(&key_path).unwrap();
        assert_eq!(
            token.as_str(),
            second.key_authorization("t").as_str(),
            "a restart must find the same account"
        );
    }

    #[test]
    fn legacy_p256_files_are_ignored_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let acme = dir.path().join("acme");
        std::fs::create_dir_all(&acme).unwrap();
        let old_key = acme.join("account-key.pem");
        let old_json = dir.path().join("acme_account.json");
        std::fs::write(&old_key, LEGACY_P256_PEM).unwrap();
        std::fs::write(&old_json, b"{\"legacy\":true}").unwrap();

        let store = AccountStore::new(dir.path());
        load_or_create_key(&store.key_path).unwrap();

        assert!(store.key_path.exists());
        assert_ne!(store.key_path, old_key);
        assert_eq!(std::fs::read(&old_key).unwrap(), LEGACY_P256_PEM);
        assert_eq!(std::fs::read(&old_json).unwrap(), b"{\"legacy\":true}");
    }

    #[test]
    fn a_p256_key_at_the_new_path_is_an_error_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("account-p384.pem");
        std::fs::write(&key_path, LEGACY_P256_PEM).unwrap();
        assert!(load_or_create_key(&key_path).is_err());
        assert_eq!(std::fs::read(&key_path).unwrap(), LEGACY_P256_PEM);
    }

    #[cfg(unix)]
    #[test]
    fn tightens_mode_on_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.pem");
        std::fs::write(&p, b"old").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
            .unwrap();
        write_private_file(&p, b"new").unwrap();
        assert_eq!(mode_of(&p), 0o600);
        assert_eq!(std::fs::read(&p).unwrap(), b"new");
    }

    #[test]
    fn contact_conflict_only_when_both_set_and_different() {
        assert!(!contact_conflicts(None, None));
        assert!(!contact_conflicts(Some("a@x"), None));
        assert!(!contact_conflicts(None, Some("a@x")));
        assert!(!contact_conflicts(Some("a@x"), Some("a@x")));
        assert!(contact_conflicts(Some("a@x"), Some("b@x")));
    }

    #[test]
    fn store_path_follows_state_dir() {
        let store = AccountStore::new(Path::new("/var/lib/hs"));
        assert_eq!(
            store.key_path,
            Path::new("/var/lib/hs/acme/account-p384.pem")
        );
    }

    #[tokio::test]
    async fn registers_once_per_directory_and_sets_the_contact() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(TestCa::new());
        let store = AccountStore::with_transport(dir.path(), ca.clone());

        let a = store.account(DIRECTORY, Some("ops@example.com")).await;
        let b = store.account(DIRECTORY, Some("ops@example.com")).await;
        assert!(Arc::ptr_eq(&a.unwrap(), &b.unwrap()));
        assert_eq!(ca.account_count(), 1);
        assert_eq!(ca.contacts(), ["mailto:ops@example.com"]);
    }

    #[tokio::test]
    async fn a_restart_finds_the_same_account() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(TestCa::new());
        for _ in 0..2 {
            // A new store is a new process: same key file, no cache.
            let store = AccountStore::with_transport(dir.path(), ca.clone());
            store.account(DIRECTORY, None).await.unwrap();
        }
        assert_eq!(ca.account_count(), 1);
    }
}
