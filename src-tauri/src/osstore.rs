//! The operating system's certificate stores, read only: the macOS keychains, the Windows system
//! stores and the Linux trust bundle files. Certificates are read; private keys are never asked
//! for, let alone exported, and nothing is added, removed or trusted.

use crate::model::CertificateInfo;
use crate::util::Res;
use crate::x509;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Store {
    pub id: String,
    pub name: String,
    /// What the store holds, and where it is.
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreCertificate {
    pub certificate: CertificateInfo,
    /// Whether the system holds a private key for it. None where that is not looked up.
    pub has_private_key: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreContents {
    pub store: Store,
    pub certificates: Vec<StoreCertificate>,
    /// Entries that could not be parsed as X.509.
    pub unreadable: usize,
}

/// A store larger than this is cut off, which is far above any real one.
const MAX_CERTIFICATES: usize = 5000;

fn store(id: impl Into<String>, name: impl Into<String>, description: impl Into<String>) -> Store {
    Store { id: id.into(), name: name.into(), description: description.into() }
}

/// What the platform reader returns: each certificate's DER, with the private key flag.
type Raw = Vec<(Vec<u8>, Option<bool>)>;

#[cfg(target_os = "macos")]
mod platform {
    use super::{Raw, Store, store};
    use crate::util::Res;
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
    use security_framework::os::macos::keychain::SecKeychain;
    use std::collections::HashSet;

    /// `errSecItemNotFound`: an empty search, not a failure.
    const NOT_FOUND: i32 = -25300;

    const SYSTEM_ROOTS: &str = "/System/Library/Keychains/SystemRootCertificates.keychain";
    const SYSTEM: &str = "/Library/Keychains/System.keychain";

    pub fn list() -> Vec<Store> {
        vec![
            store("macos-login", "Login keychain", "Your default keychain: your own certificates and any you added"),
            store("macos-system", "System keychain", format!("Certificates installed for every user ({SYSTEM})")),
            store("macos-system-roots", "System Roots", "The root certificates Apple ships"),
        ]
    }

    fn search(keychain: &SecKeychain, class: ItemClass) -> Res<Vec<SearchResult>> {
        let mut options = ItemSearchOptions::new();
        options.class(class).load_refs(true).limit(Limit::All);
        options.keychains(std::slice::from_ref(keychain));
        match options.search() {
            Ok(found) => Ok(found),
            Err(err) if err.code() == NOT_FOUND => Ok(Vec::new()),
            Err(err) => Err(format!("the keychain could not be read: {err}")),
        }
    }

    pub fn read(id: &str) -> Res<Raw> {
        let open = |path: &str| SecKeychain::open(path).map_err(|err| format!("cannot open {path}: {err}"));
        let keychain = match id {
            "macos-login" => SecKeychain::default().map_err(|err| format!("cannot open the default keychain: {err}"))?,
            "macos-system" => open(SYSTEM)?,
            "macos-system-roots" => open(SYSTEM_ROOTS)?,
            _ => return Err("no such certificate store".into()),
        };
        // An identity is a certificate whose private key is present. Finding one reads no key.
        let mut with_key = HashSet::new();
        for found in search(&keychain, ItemClass::identity())? {
            if let SearchResult::Ref(Reference::Identity(identity)) = found
                && let Ok(certificate) = identity.certificate()
            {
                with_key.insert(certificate.to_der());
            }
        }
        Ok(search(&keychain, ItemClass::certificate())?
            .into_iter()
            .filter_map(|found| match found {
                SearchResult::Ref(Reference::Certificate(certificate)) => Some(certificate.to_der()),
                _ => None,
            })
            .map(|der| {
                let has = with_key.contains(&der);
                (der, Some(has))
            })
            .collect())
    }
}

#[cfg(windows)]
mod platform {
    use super::{Raw, Store, store};
    use crate::util::Res;
    use schannel::cert_store::CertStoreBuilder;

    /// (id, system store name, local machine, display name, description)
    const STORES: [(&str, &str, bool, &str, &str); 7] = [
        ("windows-user-my", "My", false, "Personal (current user)", "Your own certificates (CurrentUser\\My)"),
        ("windows-user-root", "Root", false, "Trusted roots (current user)", "CurrentUser\\Root"),
        ("windows-user-ca", "CA", false, "Intermediate CAs (current user)", "CurrentUser\\CA"),
        ("windows-user-publisher", "TrustedPublisher", false, "Trusted publishers (current user)", "CurrentUser\\TrustedPublisher"),
        ("windows-machine-my", "My", true, "Personal (this computer)", "LocalMachine\\My"),
        ("windows-machine-root", "Root", true, "Trusted roots (this computer)", "LocalMachine\\Root"),
        ("windows-machine-ca", "CA", true, "Intermediate CAs (this computer)", "LocalMachine\\CA"),
    ];

    pub fn list() -> Vec<Store> {
        STORES.iter().map(|(id, _, _, name, description)| store(*id, *name, *description)).collect()
    }

    pub fn read(id: &str) -> Res<Raw> {
        let (_, name, machine, ..) = STORES.iter().find(|s| s.0 == id).ok_or("no such certificate store")?;
        let mut builder = CertStoreBuilder::new();
        builder.read_only();
        let opened = if *machine { builder.open_local_machine(name) } else { builder.open_current_user(name) };
        let opened = opened.map_err(|err| format!("the certificate store could not be opened: {err}"))?;
        // Whether a private key exists is not looked up: asking Windows for it can reach into a
        // smart card or token.
        Ok(opened.certs().map(|c| (c.to_der().to_vec(), None)).collect())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::{Raw, Store, store};
    use crate::util::{Res, pem_blocks};

    /// Where distributions keep the bundle of trusted roots.
    const BUNDLES: [(&str, &str); 6] = [
        ("/etc/ssl/certs/ca-certificates.crt", "Debian, Ubuntu, Arch and others"),
        ("/etc/pki/tls/certs/ca-bundle.crt", "Fedora, RHEL and others"),
        ("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "Fedora, RHEL: extracted TLS anchors"),
        ("/etc/ssl/ca-bundle.pem", "openSUSE"),
        ("/etc/ssl/cert.pem", "Alpine and BSD"),
        ("/usr/local/share/certs/ca-root-nss.crt", "FreeBSD"),
    ];

    pub fn list() -> Vec<Store> {
        BUNDLES.iter().filter(|(path, _)| std::path::Path::new(path).is_file()).map(|(path, who)| store(format!("linux:{path}"), *path, format!("Trusted root bundle ({who})"))).collect()
    }

    pub fn read(id: &str) -> Res<Raw> {
        // Only the listed paths: the identifier is not a way to read any file.
        let path = BUNDLES.iter().map(|(path, _)| *path).find(|path| id.strip_prefix("linux:") == Some(path)).ok_or("no such certificate store")?;
        let meta = std::fs::metadata(path).map_err(|err| format!("cannot read {path}: {err}"))?;
        if meta.len() > 32 * 1024 * 1024 {
            return Err(format!("{path} is too large to be a certificate bundle"));
        }
        let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read {path}: {err}"))?;
        Ok(pem_blocks(&text).into_iter().filter(|b| b.tag.ends_with("CERTIFICATE")).map(|b| (b.der, None)).collect())
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    pub fn list() -> Vec<super::Store> {
        Vec::new()
    }
    pub fn read(_: &str) -> crate::util::Res<super::Raw> {
        Err("this system's certificate stores cannot be read".into())
    }
}

/// The stores this system offers.
pub fn list() -> Vec<Store> {
    platform::list()
}

/// The certificates of one store, sorted by subject.
pub fn read(id: &str) -> Res<StoreContents> {
    let store = list().into_iter().find(|s| s.id == id).ok_or("no such certificate store")?;
    let mut certificates = Vec::new();
    let mut unreadable = 0;
    for (der, has_private_key) in platform::read(id)?.into_iter().take(MAX_CERTIFICATES) {
        match x509::parse_certificate(&der) {
            Ok(certificate) => certificates.push(StoreCertificate { certificate, has_private_key }),
            Err(_) => unreadable += 1,
        }
    }
    certificates.sort_by_cached_key(|c| (c.certificate.subject.to_lowercase(), c.certificate.sha256_fingerprint.clone()));
    Ok(StoreContents { store, certificates, unreadable })
}
