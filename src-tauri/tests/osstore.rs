//! The certificate stores against the system's own tool. Only macOS has a test here; the Windows
//! and Linux readers are type-checked for their targets but have not been run.

use keystore_studio_lib::osstore;

#[cfg(target_os = "macos")]
#[test]
fn keychain_certificates_match_security_find_certificate() {
    use std::collections::BTreeSet;
    use std::process::Command;

    let run = |args: &[&str]| -> String { String::from_utf8_lossy(&Command::new("security").args(args).output().expect("security runs").stdout).into_owned() };
    let default = run(&["default-keychain"]).trim().trim_matches('"').to_string();
    let stores = osstore::list();
    assert_eq!(stores.len(), 3);
    for (id, path) in [("macos-system-roots", "/System/Library/Keychains/SystemRootCertificates.keychain"), ("macos-system", "/Library/Keychains/System.keychain"), ("macos-login", default.as_str())] {
        let pem = run(&["find-certificate", "-a", "-p", path]);
        let expected: BTreeSet<String> =
            keystore_studio_lib::util::pem_blocks(&pem).iter().filter_map(|b| keystore_studio_lib::x509::parse_certificate(&b.der).ok()).map(|c| c.sha256_fingerprint).collect();
        let contents = osstore::read(id).unwrap_or_else(|e| panic!("{id}: {e}"));
        let ours: BTreeSet<String> = contents.certificates.iter().map(|c| c.certificate.sha256_fingerprint.clone()).collect();
        assert_eq!(ours, expected, "{id}");
        assert!(contents.certificates.iter().all(|c| c.has_private_key.is_some()));
        if id == "macos-system-roots" {
            assert!(ours.len() > 50 && contents.certificates.iter().all(|c| c.has_private_key == Some(false)));
        }
    }
}

#[test]
fn an_unknown_store_is_refused() {
    for id in ["", "linux:/etc/passwd", "macos-system/../x", "/etc/hosts"] {
        assert!(osstore::read(id).is_err(), "{id}");
    }
}
