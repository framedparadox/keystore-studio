//! Interoperability tests against the real tools users pair Keystore Studio with: Java `keytool` /
//! `jarsigner` and `openssl`. Each test is skipped (with a message) if the tool is missing.

use keystore_studio_lib::model::*;
use keystore_studio_lib::{asn1, cms, container, dh, entry, export, filesign, jar, jarverify, jwt, keystore, lint, matcher, ops, sshcert, templates, tls, x509};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new("sh").arg("-c").arg(format!("command -v {tool}")).output().map(|o| o.status.success()).unwrap_or(false)
}

/// Discard path for openssl `-out`. `/dev/null` does not exist on Windows; `NUL` does.
fn null_out() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// PEM / OpenSSL text comparison that ignores CRLF differences on Windows.
fn same_pem(a: &str, b: &str) -> bool {
    a.replace("\r\n", "\n").replace('\r', "\n").trim() == b.replace("\r\n", "\n").replace('\r', "\n").trim()
}

/// Runs a command, returning (success, combined output).
fn run(dir: &Path, cmd: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(cmd).args(args).current_dir(dir).env("JAVA_TOOL_OPTIONS", "").output().unwrap_or_else(|e| panic!("cannot run {cmd}: {e}"));
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn must(dir: &Path, cmd: &str, args: &[&str]) -> String {
    let (ok, out) = run(dir, cmd, args);
    assert!(ok, "{cmd} {args:?} failed:\n{out}");
    out
}

fn kp_input(alias: &str, alg: &str, curve: &str, is_ca: bool) -> GenerateKeyPairInput {
    GenerateKeyPairInput {
        alias: alias.into(),
        algorithm: alg.into(),
        key_size: 2048,
        curve: Some(curve.into()),
        signature_hash: None,
        subject_dn: format!("CN={alias}.example.test, OU=Interop, O=Keystore Studio, C=US"),
        common_name: String::new(),
        organization: String::new(),
        organizational_unit: String::new(),
        locality: String::new(),
        state: String::new(),
        country: String::new(),
        email: String::new(),
        validity_days: 365,
        is_ca,
        path_len: None,
        sans: if is_ca { vec![] } else { vec![format!("{alias}.example.test"), "127.0.0.1".into()] },
        key_usage: vec![],
        extended_key_usage: vec![],
        labels: vec![],
        not_before: String::new(),
        not_after: String::new(),
        crl_distribution_points: vec![],
        ocsp_urls: vec![],
        ca_issuer_urls: vec![],
        extra: Default::default(),
    }
}

struct Pki {
    root: KeystoreEntry,
    inter: KeystoreEntry,
    rsa: KeystoreEntry,
    ec: KeystoreEntry,
    ed: KeystoreEntry,
}

fn pki() -> Pki {
    let root = ops::generate_key_pair(&kp_input("root-ca", "RSA", "", true), None).unwrap();
    let inter = ops::generate_key_pair(&kp_input("issuing-ca", "ECDSA", "P-384", true), Some(&root)).unwrap();
    let rsa = ops::generate_key_pair(&kp_input("web-rsa", "RSA", "", false), Some(&inter)).unwrap();
    let ec = ops::generate_key_pair(&kp_input("web-ec", "ECDSA", "P-256", false), Some(&inter)).unwrap();
    let ed = ops::generate_key_pair(&kp_input("signer-ed", "Ed25519", "", false), None).unwrap();
    Pki { root, inter, rsa, ec, ed }
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn write(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

fn ks(entries: Vec<KeystoreEntry>) -> KeystoreFile {
    KeystoreFile { entries, ..Default::default() }
}

#[test]
fn our_keystores_open_in_keytool() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    let trusted = entry::trusted_cert_entry("root", &entry::chain_der(&p.root).unwrap()[0], None).unwrap();
    let aes = entry::secret_key_entry("aes-key", "AES", &[7u8; 32], None);
    let hmac = entry::secret_key_entry("hmac-key", "HmacSHA256", &[9u8; 32], None);
    for (fmt, name, with_secret) in [(keystore::Format::Pkcs12, "o.p12", true), (keystore::Format::Jks, "o.jks", false), (keystore::Format::Jceks, "o.jceks", true)] {
        let mut entries = vec![p.rsa.clone(), p.ec.clone(), p.ed.clone(), trusted.clone()];
        if with_secret {
            entries.push(aes.clone());
            entries.push(hmac.clone());
        }
        let path = d.path().join(name);
        keystore::save(&ks(entries.clone()), path.to_str().unwrap(), "interop-pw", fmt).unwrap();
        let out = must(d.path(), "keytool", &["-list", "-v", "-keystore", name, "-storepass", "interop-pw"]);
        assert_eq!(out.matches("PrivateKeyEntry").count(), 3, "{name}:\n{out}");
        assert_eq!(out.matches("trustedCertEntry").count(), 1, "{name}:\n{out}");
        if with_secret {
            assert_eq!(out.matches("SecretKeyEntry").count(), 2, "{name}:\n{out}");
        }
        assert!(out.contains("Certificate chain length: 3"), "{name}: chain not preserved:\n{out}");
        // keytool can use the key: export the certificate and re-sign a CSR with it.
        must(d.path(), "keytool", &["-certreq", "-alias", "web-ec", "-keystore", name, "-storepass", "interop-pw", "-file", &format!("{name}.csr")]);
        // And keytool's wrong-password check agrees.
        let (ok, _) = run(d.path(), "keytool", &["-list", "-keystore", name, "-storepass", "wrong-pw"]);
        assert!(!ok);
    }
}

#[test]
fn keytool_keystores_open_in_keystore_studio() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    std::thread::scope(|s| {
        for (t, f) in [("PKCS12", "k.p12"), ("JKS", "k.jks"), ("JCEKS", "k.jceks")] {
            let sub = d.path().join(t);
            std::fs::create_dir_all(&sub).unwrap();
            s.spawn(move || {
                let k = |args: &[&str]| must(&sub, "keytool", args);
                k(&[
                    "-genkeypair",
                    "-alias",
                    "rsa",
                    "-keyalg",
                    "RSA",
                    "-keysize",
                    "2048",
                    "-dname",
                    "CN=rsa, O=keytool",
                    "-storetype",
                    t,
                    "-keystore",
                    f,
                    "-storepass",
                    "changeit",
                    "-keypass",
                    "changeit",
                ]);
                k(&["-genkeypair", "-alias", "ec", "-keyalg", "EC", "-groupname", "secp384r1", "-dname", "CN=ec", "-storetype", t, "-keystore", f, "-storepass", "changeit", "-keypass", "changeit"]);
                k(&["-exportcert", "-alias", "rsa", "-keystore", f, "-storepass", "changeit", "-file", &format!("{f}.cer")]);
                k(&["-importcert", "-noprompt", "-alias", "trusted", "-file", &format!("{f}.cer"), "-keystore", f, "-storepass", "changeit"]);
                if t != "JKS" {
                    k(&["-genseckey", "-alias", "aes", "-keyalg", "AES", "-keysize", "256", "-storetype", t, "-keystore", f, "-storepass", "changeit", "-keypass", "changeit"]);
                }
                let opened = keystore::open(sub.join(f).to_str().unwrap(), "changeit", &HashMap::new()).unwrap();
                assert_eq!(opened.format, t);
                let by = |a: &str| opened.entries.iter().find(|e| e.alias == a).unwrap_or_else(|| panic!("{f}: missing {a}"));
                assert_eq!(by("rsa").entry_type, "KeyPair");
                assert!(by("rsa").private_key_pem.is_some());
                assert_eq!(by("ec").curve.as_deref(), Some("P-384"));
                assert_eq!(by("trusted").entry_type, "TrustedCertificate");
                assert_eq!(by("trusted").sha256_fingerprint, by("rsa").sha256_fingerprint);
                if t != "JKS" {
                    assert_eq!(by("aes").entry_type, "SecretKey");
                    assert_eq!(by("aes").algorithm, "AES");
                    assert_eq!(by("aes").key_size, 256);
                }
                assert!(keystore::open(sub.join(f).to_str().unwrap(), "bad", &HashMap::new()).is_err());

                // Round trip through our writer and back into keytool.
                let out = format!("re-{f}");
                keystore::save(&opened, sub.join(&out).to_str().unwrap(), "newpass", keystore::Format::parse(t).unwrap()).unwrap();
                let listing = must(&sub, "keytool", &["-list", "-keystore", &out, "-storepass", "newpass"]);
                assert!(listing.contains(&format!("contains {} entr", opened.entries.len())), "{listing}");
            });
        }
    });

    // Separate key password in JKS: entry loads locked, unlocks with the key password, and
    // survives a re-save untouched.
    let k = |args: &[&str]| must(d.path(), "keytool", args);
    k(&["-genkeypair", "-alias", "sep", "-keyalg", "EC", "-dname", "CN=sep", "-storetype", "JKS", "-keystore", "sep.jks", "-storepass", "storepw", "-keypass", "keypass99"]);
    let locked = keystore::open(d.path().join("sep.jks").to_str().unwrap(), "storepw", &HashMap::new()).unwrap();
    assert!(locked.entries[0].locked);
    keystore::save(&locked, d.path().join("sep2.jks").to_str().unwrap(), "storepw", keystore::Format::Jks).unwrap();
    must(d.path(), "keytool", &["-certreq", "-alias", "sep", "-keystore", "sep2.jks", "-storepass", "storepw", "-keypass", "keypass99", "-file", "sep.csr"]);
    let mut kp = HashMap::new();
    kp.insert("sep".to_string(), "keypass99".to_string());
    let unlocked = keystore::open(d.path().join("sep.jks").to_str().unwrap(), "storepw", &kp).unwrap();
    assert!(!unlocked.entries[0].locked && unlocked.entries[0].private_key_pem.is_some());
}

/// keytool stores the CA certificates of a key's chain under their subject names, next to the
/// trusted entries. Only what `keytool -list` shows may appear, under the aliases it shows.
#[test]
fn keytool_pkcs12_chain_certificates_are_not_extra_entries() {
    if !have("keytool") {
        eprintln!("skipped: keytool not found");
        return;
    }
    let dir = tmp();
    let d = dir.path();
    let kt = |args: &[&str]| must(d, "keytool", &[args, &["-keystore", "chain.p12", "-storepass", "chainpw1", "-storetype", "PKCS12"]].concat());
    kt(&["-genkeypair", "-alias", "root", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=Chain Root, O=Interop", "-ext", "bc:c"]);
    kt(&["-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=server.example.test, O=Interop"]);
    kt(&["-certreq", "-alias", "server", "-file", "server.csr"]);
    kt(&["-gencert", "-alias", "root", "-infile", "server.csr", "-outfile", "server.pem", "-rfc"]);
    kt(&["-exportcert", "-alias", "root", "-file", "root.pem", "-rfc"]);
    kt(&["-delete", "-alias", "root"]);
    let open = || {
        let ks = keystore::open(d.join("chain.p12").to_str().unwrap(), "chainpw1", &HashMap::new()).unwrap();
        let mut names: Vec<String> = ks.entries.iter().map(|e| e.alias.clone()).collect();
        names.sort();
        names
    };
    // The root has to be trusted before keytool accepts the reply and stores the chain.
    kt(&["-importcert", "-alias", "anchor", "-file", "root.pem", "-noprompt"]);
    kt(&["-importcert", "-alias", "server", "-file", "server.pem", "-noprompt"]);
    assert_eq!(open(), ["anchor", "server"]);
    kt(&["-importcert", "-alias", "second-name", "-file", "root.pem", "-noprompt"]);
    assert_eq!(open(), ["anchor", "second-name", "server"]);
    kt(&["-delete", "-alias", "anchor"]);
    kt(&["-delete", "-alias", "second-name"]);
    assert_eq!(open(), ["server"]);
}

#[test]
fn openssl_pkcs12_variants_open() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let o = |args: &[&str]| must(d.path(), "openssl", args);
    o(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-subj", "/CN=openssl.test", "-days", "30"]);
    o(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Extra CA", "-days", "30"]);
    let variants: Vec<(&str, Vec<&str>)> = vec![
        ("default.p12", vec![]),
        ("3des.p12", vec!["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"]),
        ("aes128.p12", vec!["-keypbe", "AES-128-CBC", "-certpbe", "AES-128-CBC", "-macalg", "sha512"]),
        ("nocrypt-certs.p12", vec!["-certpbe", "NONE"]),
    ];
    for (name, extra) in &variants {
        let mut args = vec!["pkcs12", "-export", "-in", "cert.pem", "-inkey", "key.pem", "-certfile", "ca.pem", "-name", "my key", "-out", name, "-passout", "pass:p12pass"];
        args.extend(extra.iter());
        o(&args);
        let opened = keystore::open(d.path().join(name).to_str().unwrap(), "p12pass", &HashMap::new()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let key = opened.entries.iter().find(|e| e.entry_type == "KeyPair").unwrap_or_else(|| panic!("{name}: no key pair"));
        assert_eq!(key.alias, "my key");
        assert!(key.subject.contains("CN=openssl.test"));
        // The unrelated extra CA becomes a trusted entry, not part of the chain.
        assert_eq!(key.chain_length, 1, "{name}");
        assert!(opened.entries.iter().any(|e| e.entry_type == "TrustedCertificate" && e.subject.contains("Extra CA")), "{name}");
    }
    // Legacy RC2-40 (needs OpenSSL's legacy provider; skip if unavailable).
    let (ok, _) = run(d.path(), "openssl", &["pkcs12", "-export", "-legacy", "-in", "cert.pem", "-inkey", "key.pem", "-out", "legacy.p12", "-passout", "pass:p12pass"]);
    if ok {
        let opened = keystore::open(d.path().join("legacy.p12").to_str().unwrap(), "p12pass", &HashMap::new()).unwrap();
        assert_eq!(opened.entries.len(), 1);
    }
    // Our PKCS#12 opens in OpenSSL with the key intact.
    let p = pki();
    keystore::save(&ks(vec![p.ec.clone()]), d.path().join("ours.p12").to_str().unwrap(), "pw12345", keystore::Format::Pkcs12).unwrap();
    let dump = o(&["pkcs12", "-in", "ours.p12", "-passin", "pass:pw12345", "-nodes", "-info"]);
    assert!(dump.contains("BEGIN PRIVATE KEY") && dump.matches("BEGIN CERTIFICATE").count() == 3, "{dump}");
}

/// PBMAC1 integrity protection (RFC 9579), both directions. Needs OpenSSL 3.4+ for
/// `-pbmac1_pbkdf2`; older builds skip the test rather than fail it.
#[test]
fn pbmac1_pkcs12_interop_with_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let o = |args: &[&str]| must(d.path(), "openssl", args);
    o(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-subj", "/CN=pbmac1.test", "-days", "30"]);
    let (ok, out) = run(d.path(), "openssl", &["pkcs12", "-export", "-in", "cert.pem", "-inkey", "key.pem", "-name", "pbmac1 key", "-out", "theirs.p12", "-passout", "pass:macpass", "-pbmac1_pbkdf2"]);
    if !ok {
        eprintln!("skipping PBMAC1 interop: this OpenSSL has no -pbmac1_pbkdf2 ({})", out.trim());
        return;
    }

    // Theirs → ours.
    let opened = keystore::open(d.path().join("theirs.p12").to_str().unwrap(), "macpass", &HashMap::new()).expect("open OpenSSL PBMAC1 file");
    let key = opened.entries.iter().find(|e| e.entry_type == "KeyPair").expect("no key pair");
    assert_eq!(key.alias, "pbmac1 key");
    assert!(key.subject.contains("CN=pbmac1.test"));
    // A wrong password must be reported as such, which proves the MAC is really being checked.
    assert!(keystore::open(d.path().join("theirs.p12").to_str().unwrap(), "wrong", &HashMap::new()).is_err());

    // Ours → theirs. Written with PBMAC1 and read back by OpenSSL, key and certificate intact.
    let p = pki();
    let ours = d.path().join("ours-pbmac1.p12");
    let bytes = keystore_studio_lib::pkcs12::encode_with_mac(std::slice::from_ref(&p.rsa), "macpass", keystore_studio_lib::pkcs12::MacKind::Pbmac1).unwrap();
    std::fs::write(&ours, &bytes).unwrap();
    let dump = o(&["pkcs12", "-in", "ours-pbmac1.p12", "-passin", "pass:macpass", "-nodes", "-info"]);
    assert!(dump.contains("PBMAC1"), "OpenSSL did not report PBMAC1 protection:\n{dump}");
    assert!(dump.contains("BEGIN PRIVATE KEY"), "{dump}");
    // And it still opens in our own reader.
    assert_eq!(keystore::open(ours.to_str().unwrap(), "macpass", &HashMap::new()).unwrap().entries.len(), 1);
}

#[test]
fn certificates_csrs_and_crls_verify_with_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    write(d.path(), "root.pem", p.root.certificate_chain[0].pem.as_bytes());
    write(d.path(), "inter.pem", p.inter.certificate_chain[0].pem.as_bytes());
    write(d.path(), "leaf.pem", p.rsa.certificate_chain[0].pem.as_bytes());
    let out = must(d.path(), "openssl", &["verify", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-purpose", "sslserver", "leaf.pem"]);
    assert!(out.contains("leaf.pem: OK"), "{out}");
    must(d.path(), "openssl", &["verify", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-verify_hostname", "web-rsa.example.test", "leaf.pem"]);
    must(d.path(), "openssl", &["verify", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-verify_ip", "127.0.0.1", "leaf.pem"]);
    let text = must(d.path(), "openssl", &["x509", "-in", "leaf.pem", "-noout", "-text"]);
    assert!(text.contains("DNS:web-rsa.example.test, IP Address:127.0.0.1"), "{text}");
    assert!(text.contains("CA:FALSE") && text.contains("TLS Web Server Authentication"), "{text}");
    // Our fingerprints match OpenSSL's.
    let fp = must(d.path(), "openssl", &["x509", "-in", "leaf.pem", "-noout", "-fingerprint", "-sha256"]);
    assert!(fp.contains(&p.rsa.sha256_fingerprint), "{fp} vs {}", p.rsa.sha256_fingerprint);
    let fp1 = must(d.path(), "openssl", &["x509", "-in", "leaf.pem", "-noout", "-fingerprint", "-sha1"]);
    assert!(fp1.contains(&p.rsa.sha1_fingerprint));

    // Our CSR verifies in OpenSSL.
    for e in [&p.rsa, &p.ec, &p.ed] {
        let csr = ops::generate_csr(e, &CsrOptions { subject_dn: None, sans: None, signature_hash: None, challenge_password: None }).unwrap();
        write(d.path(), "ours.csr", csr.csr_pem.as_bytes());
        let out = must(d.path(), "openssl", &["req", "-in", "ours.csr", "-noout", "-verify", "-text"]);
        assert!(out.to_lowercase().contains("verify ok"), "{out}");
    }

    // An OpenSSL CSR signed by our CA verifies with OpenSSL.
    must(
        d.path(),
        "openssl",
        &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "req.key", "-out", "req.csr", "-subj", "/CN=from-openssl.test/O=Req", "-addext", "subjectAltName=DNS:from-openssl.test"],
    );
    let signed = ops::sign_csr(
        &SignCsrInput {
            csr_pem: std::fs::read_to_string(d.path().join("req.csr")).unwrap(),
            subject_override: None,
            validity_days: 30,
            is_ca: false,
            path_len: None,
            sans: vec![],
            key_usage: vec![],
            extended_key_usage: vec![],
            copy_requested_sans: Some(true),
            copy_requested_usages: None,
            not_before: String::new(),
            not_after: String::new(),
            crl_distribution_points: vec![],
            ocsp_urls: vec![],
            ca_issuer_urls: vec![],
            signature_hash: None,
            renew_from_pem: None,
            extra: Default::default(),
        },
        &p.inter,
    )
    .unwrap();
    write(d.path(), "issued.pem", signed.certificate.pem.as_bytes());
    must(d.path(), "openssl", &["verify", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-verify_hostname", "from-openssl.test", "issued.pem"]);
    // ... and the key matches the issued certificate.
    let m1 = must(d.path(), "openssl", &["x509", "-in", "issued.pem", "-noout", "-pubkey"]);
    let m2 = must(d.path(), "openssl", &["pkey", "-in", "req.key", "-pubout"]);
    assert_eq!(m1.trim(), m2.trim());

    // CRL signed by the intermediate verifies.
    let crl =
        ops::generate_crl(&p.inter, 30, 42, &[RevokedCertEntry { serial_number: p.rsa.serial_number.clone(), revocation_date: "2026-01-15".into(), reason: "keyCompromise".into() }], None).unwrap();
    write(d.path(), "crl.pem", crl.pem.as_bytes());
    let out = must(d.path(), "openssl", &["crl", "-in", "crl.pem", "-CAfile", "inter.pem", "-noout", "-text"]);
    assert!(out.contains("verify OK") || out.contains("verify ok"), "{out}");
    assert!(out.contains("Key Compromise") && out.contains("42"), "{out}");
    // OpenSSL rejects the revoked leaf when CRL checking is on.
    write(d.path(), "chain.pem", format!("{}{}", p.root.certificate_chain[0].pem, p.inter.certificate_chain[0].pem).as_bytes());
    let root_crl = ops::generate_crl(&p.root, 30, 1, &[], None).unwrap();
    write(d.path(), "crls.pem", format!("{}{}", crl.pem, root_crl.pem).as_bytes());
    let (ok, out) = run(d.path(), "openssl", &["verify", "-crl_check_all", "-CAfile", "chain.pem", "-CRLfile", "crls.pem", "leaf.pem"]);
    assert!(!ok && out.contains("revoked"), "{out}");
}

#[test]
fn keytool_ca_workflow_with_keystore_studio_ca() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    let k = |args: &[&str]| must(d.path(), "keytool", args);
    k(&["-genkeypair", "-alias", "app", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=app.example.test", "-storetype", "PKCS12", "-keystore", "app.p12", "-storepass", "changeit"]);
    k(&["-certreq", "-alias", "app", "-keystore", "app.p12", "-storepass", "changeit", "-ext", "SAN=dns:app.example.test", "-file", "app.csr"]);
    let signed = ops::sign_csr(
        &SignCsrInput {
            csr_pem: std::fs::read_to_string(d.path().join("app.csr")).unwrap(),
            subject_override: None,
            validity_days: 30,
            is_ca: false,
            path_len: None,
            sans: vec![],
            key_usage: vec![],
            extended_key_usage: vec![],
            copy_requested_sans: Some(true),
            copy_requested_usages: None,
            not_before: String::new(),
            not_after: String::new(),
            crl_distribution_points: vec![],
            ocsp_urls: vec![],
            ca_issuer_urls: vec![],
            signature_hash: None,
            renew_from_pem: None,
            extra: Default::default(),
        },
        &p.inter,
    )
    .unwrap();
    write(d.path(), "reply.pem", signed.chain_pem.as_bytes());
    write(d.path(), "root.pem", p.root.certificate_chain[0].pem.as_bytes());
    k(&["-importcert", "-noprompt", "-alias", "root", "-file", "root.pem", "-keystore", "app.p12", "-storepass", "changeit"]);
    let out = k(&["-importcert", "-noprompt", "-alias", "app", "-file", "reply.pem", "-keystore", "app.p12", "-storepass", "changeit"]);
    assert!(out.contains("Certificate reply was installed"), "{out}");
    let listing = k(&["-list", "-v", "-alias", "app", "-keystore", "app.p12", "-storepass", "changeit"]);
    assert!(listing.contains("Certificate chain length: 3"), "{listing}");
}

#[test]
fn cms_interop_with_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    write(d.path(), "data.txt", b"interop payload\n");
    // OpenSSL 3.0 has no Ed25519 CMS support (it cannot even sign one); Ed25519 signature blocks
    // are covered by the jarsigner test instead.
    for e in [&p.rsa, &p.ec] {
        let key = entry::private_key(e).unwrap();
        let chain = entry::chain_der(e).unwrap();
        let attached = cms::sign(b"interop payload\n", &key, &chain, false).unwrap();
        write(d.path(), "att.pem", keystore_studio_lib::util::to_pem("CMS", &attached).as_bytes());
        let out = must(d.path(), "openssl", &["cms", "-verify", "-in", "att.pem", "-inform", "PEM", "-noverify", "-binary"]);
        assert!(out.contains("interop payload") && out.contains("Verification successful"), "{} {out}", e.alias);
        let detached = cms::sign(b"interop payload\n", &key, &chain, true).unwrap();
        write(d.path(), "det.der", &detached);
        let out = must(d.path(), "openssl", &["cms", "-verify", "-in", "det.der", "-inform", "DER", "-content", "data.txt", "-noverify", "-binary", "-out", null_out()]);
        assert!(out.contains("Verification successful"), "{out}");
        // Tampered content fails in OpenSSL.
        write(d.path(), "bad.txt", b"interop payloaD\n");
        let (ok, _) = run(d.path(), "openssl", &["cms", "-verify", "-in", "det.der", "-inform", "DER", "-content", "bad.txt", "-noverify", "-binary", "-out", null_out()]);
        assert!(!ok);
    }
    // OpenSSL-produced signatures verify in Keystore Studio.
    write(d.path(), "s.crt", p.rsa.certificate_chain[0].pem.as_bytes());
    write(d.path(), "s.key", p.rsa.private_key_pem.as_ref().unwrap().as_bytes());
    must(d.path(), "openssl", &["cms", "-sign", "-signer", "s.crt", "-inkey", "s.key", "-in", "data.txt", "-binary", "-nodetach", "-outform", "DER", "-out", "o.p7s"]);
    let r = cms::verify(&std::fs::read(d.path().join("o.p7s")).unwrap(), None, &[]).unwrap();
    assert!(r.valid, "{}", r.message);
    must(d.path(), "openssl", &["cms", "-sign", "-signer", "s.crt", "-inkey", "s.key", "-in", "data.txt", "-binary", "-outform", "PEM", "-out", "od.pem"]);
    let der = cms::cms_der_from_bytes(&std::fs::read(d.path().join("od.pem")).unwrap()).unwrap();
    assert!(cms::verify(&der, Some(b"interop payload\n"), &[]).unwrap().valid);
    assert!(!cms::verify(&der, Some(b"other"), &[]).unwrap().valid);
}

#[test]
fn exports_are_readable_by_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    for e in [&p.rsa, &p.ec, &p.ed] {
        let path = |n: &str| d.path().join(n).to_string_lossy().to_string();
        export::export_entry(e, "private_pkcs8_encrypted", &path("enc.key"), Some("exportpw")).unwrap();
        let out = must(d.path(), "openssl", &["pkey", "-in", "enc.key", "-passin", "pass:exportpw", "-pubout"]);
        assert!(same_pem(&out, e.public_key_pem.as_ref().unwrap()), "{out}");
        export::export_entry(e, "pkcs7_der", &path("b.p7b"), None).unwrap();
        let certs = must(d.path(), "openssl", &["pkcs7", "-in", "b.p7b", "-inform", "DER", "-print_certs", "-noout"]);
        assert_eq!(certs.matches("subject=").count(), e.chain_length, "{certs}");
        export::export_entry(e, "cert_der", &path("c.cer"), None).unwrap();
        must(d.path(), "openssl", &["x509", "-in", "c.cer", "-inform", "DER", "-noout"]);
        export::export_entry(e, "pkcs12", &path("one.p12"), Some("p12pw")).unwrap();
        must(d.path(), "openssl", &["pkcs12", "-in", "one.p12", "-passin", "pass:p12pw", "-nodes", "-noout"]);
        if have("ssh-keygen") {
            export::export_entry(e, "public_openssh", &path("id.pub"), None).unwrap();
            must(d.path(), "ssh-keygen", &["-l", "-f", "id.pub"]);
        }
    }
    // RS256 JWT verifies with OpenSSL.
    let token = jwt::sign(&jwt::JwtClaims { issuer: "i", subject: "s", audience: "a", validity_minutes: 5, custom_claims_json: "" }, &p.rsa, Some("RS256")).unwrap();
    let (input, sig) = token.rsplit_once('.').unwrap();
    use base64::Engine;
    write(d.path(), "in.txt", input.as_bytes());
    write(d.path(), "sig.bin", &base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig).unwrap());
    write(d.path(), "pub.pem", p.rsa.public_key_pem.as_ref().unwrap().as_bytes());
    let out = must(d.path(), "openssl", &["dgst", "-sha256", "-verify", "pub.pem", "-signature", "sig.bin", "in.txt"]);
    assert!(out.contains("Verified OK"));
}

/// The headline flow: a user has `cert.pem` + `key.pem` and a passphrase, and wants a .pfx/.p12.
/// Whatever we produce has to be readable by the tools they will actually hand it to.
#[test]
fn built_pkcs12_opens_in_openssl_and_keytool() {
    let d = tmp();
    let p = pki();

    for (name, src) in [("rsa", &p.rsa), ("ec", &p.ec)] {
        // Write out the inputs the way a user would have them on disk.
        let chain: String = entry::chain_der(src).unwrap().iter().map(|c| keystore_studio_lib::util::to_pem("CERTIFICATE", c)).collect();
        write(d.path(), "cert.pem", chain.as_bytes());
        write(d.path(), "key.pem", src.private_key_pem.as_ref().unwrap().as_bytes());

        let der = ops::build_pkcs12(&BuildPkcs12Input {
            alias: name.into(),
            key: std::fs::read(d.path().join("key.pem")).unwrap(),
            certificate: Some(std::fs::read(d.path().join("cert.pem")).unwrap()),
            key_password: None,
            passphrase: "pfxpw".into(),
            mac: None,
        })
        .unwrap();
        let out = format!("{name}.pfx");
        write(d.path(), &out, &der);

        if have("openssl") {
            // The key and the certificate must both come back, and the key must match the cert.
            let dump = must(d.path(), "openssl", &["pkcs12", "-in", &out, "-passin", "pass:pfxpw", "-nodes"]);
            assert!(dump.contains("BEGIN PRIVATE KEY") || dump.contains("BEGIN EC PRIVATE KEY"), "no private key in {out}:\n{dump}");
            assert!(dump.contains("BEGIN CERTIFICATE"), "no certificate in {out}:\n{dump}");
            assert!(dump.contains(&format!("friendlyName: {name}")), "alias missing from {out}:\n{dump}");
            // The wrong passphrase must fail.
            let (ok, _) = run(d.path(), "openssl", &["pkcs12", "-in", &out, "-passin", "pass:wrong", "-nodes", "-noout"]);
            assert!(!ok, "{out} opened with the wrong passphrase");
        }

        if have("keytool") {
            let list = must(d.path(), "keytool", &["-list", "-v", "-keystore", &out, "-storetype", "PKCS12", "-storepass", "pfxpw"]);
            assert!(list.contains("PrivateKeyEntry"), "keytool does not see a private key in {out}:\n{list}");
            assert!(list.to_lowercase().contains(name), "alias missing from keytool output:\n{list}");
        }
    }

    // The same thing again, but driven the way the command layer drives it: inputs read from the
    // paths the user picked, and the result written to disk with the same atomic writer.
    {
        let cert_path = d.path().join("cert.pem");
        let key_path = d.path().join("key.pem");
        let out_path = d.path().join("from-paths.pfx");
        let der = ops::build_pkcs12(&BuildPkcs12Input {
            alias: "from-paths".into(),
            key: std::fs::read(&key_path).unwrap(),
            certificate: Some(std::fs::read(&cert_path).unwrap()),
            key_password: None,
            passphrase: "pathpw".into(),
            mac: None,
        })
        .unwrap();
        keystore_studio_lib::util::write_atomic(&out_path, &der).unwrap();
        assert_eq!(std::fs::read(&out_path).unwrap(), der, "the written file must match what we built");
        let back = keystore::open(&out_path.to_string_lossy(), "pathpw", &HashMap::new()).unwrap();
        assert_eq!(back.entries.iter().filter(|e| e.entry_type == "KeyPair").count(), 1);
    }

    // Round-trip through our own reader as well: same key, same certificate.
    let reopened = keystore::open(&d.path().join("rsa.pfx").to_string_lossy(), "pfxpw", &HashMap::new()).unwrap();
    let kp = reopened.entries.iter().find(|e| e.entry_type == "KeyPair").unwrap();
    assert_eq!(kp.sha256_fingerprint, p.rsa.sha256_fingerprint);
    assert!(kp.private_key_pem.is_some());

    if !have("openssl") && !have("keytool") {
        eprintln!("note: neither openssl nor keytool installed; only the internal round trip ran");
    }
}

#[test]
fn dh_parameters_pass_openssl_check() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    for r in [dh::ffdhe(2048).unwrap(), dh::ffdhe(4096).unwrap(), dh::generate(1024).unwrap()] {
        write(d.path(), "dh.pem", r.pem.as_bytes());
        let out = must(d.path(), "openssl", &["dhparam", "-in", "dh.pem", "-check", "-noout"]);
        assert!(out.contains("appear to be ok"), "{} {out}", r.group);
    }
}

#[test]
fn signed_jars_verify_with_jarsigner() {
    if !have("jarsigner") {
        eprintln!("skipping: jarsigner not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    // Build a small JAR with a pre-existing manifest main attribute and a long entry name.
    let jar_path = d.path().join("app.jar");
    {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::fs::File::create(&jar_path).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        w.add_directory("META-INF/", o).unwrap();
        w.start_file("META-INF/MANIFEST.MF", o).unwrap();
        w.write_all(b"Manifest-Version: 1.0\r\nMain-Class: com.example.App\r\n\r\nName: com/example/\r\nSealed: true\r\nImplementation-Version: 4.2\r\n\r\nName: com/example/App.class\r\nJava-Bean: True\r\nSHA1-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n").unwrap();
        w.start_file("com/example/App.class", o).unwrap();
        w.write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]).unwrap();
        let long = format!("assets/{}/resource.txt", "very-long-directory-name".repeat(4));
        w.start_file(long, o).unwrap();
        w.write_all(b"hello").unwrap();
        w.start_file("META-INF/services/com.example.Service", o).unwrap();
        w.write_all(b"com.example.Impl\n").unwrap();
        w.finish().unwrap();
    }
    for e in [&p.rsa, &p.ec, &p.ed] {
        let out = d.path().join(format!("signed-{}.jar", e.alias));
        let r = jar::sign_jar(jar_path.to_str().unwrap(), out.to_str().unwrap(), e).unwrap();
        assert_eq!(r.entries_signed, 3);
        let v = must(d.path(), "jarsigner", &["-verify", "-verbose", out.to_str().unwrap()]);
        assert!(v.contains("jar verified"), "{}: {v}", e.alias);
        assert!(r.manifest_preview.contains("Main-Class: com.example.App"));
        assert!(r.manifest_preview.contains("Name: com/example/\r\nSealed: true\r\nImplementation-Version: 4.2\r\n"), "{}", r.manifest_preview);
        assert!(r.manifest_preview.contains("Name: com/example/App.class\r\nJava-Bean: True\r\nSHA-256-Digest: "), "{}", r.manifest_preview);
        assert!(!r.manifest_preview.contains("SHA1-Digest") && r.removed_signatures.is_empty());
        // Re-signing an already signed jar replaces the old signature.
        let again = d.path().join(format!("resigned-{}.jar", e.alias));
        let resigned = jar::sign_jar(out.to_str().unwrap(), again.to_str().unwrap(), e).unwrap();
        assert!(resigned.removed_signatures.iter().any(|n| n.ends_with(".SF")), "{:?}", resigned.removed_signatures);
        assert!(resigned.manifest_preview.contains("Sealed: true"));
        let v = must(d.path(), "jarsigner", &["-verify", again.to_str().unwrap()]);
        assert!(v.contains("jar verified"), "{v}");
        assert!(!d.path().join(format!("resigned-{}.jar.xks-tmp", e.alias)).exists(), "the temp file must be renamed away");
    }
    // A failed write removes its temp file instead of leaving it beside the output.
    let missing_dir = d.path().join("no-such-dir").join("out.jar");
    assert!(jar::sign_jar(jar_path.to_str().unwrap(), missing_dir.to_str().unwrap(), &p.rsa).is_err());
    // A missing input is reported as missing, not as "same file as the output".
    let gone = d.path().join("gone.jar");
    let err = jar::sign_jar(gone.to_str().unwrap(), d.path().join("gone-out.jar").to_str().unwrap(), &p.rsa).unwrap_err();
    assert!(err.contains("cannot open"), "{err}");
    // Signing in place is refused: the original is never modified.
    assert!(jar::sign_jar(jar_path.to_str().unwrap(), jar_path.to_str().unwrap(), &p.rsa).is_err());
}

/// A minimal RFC 3161 HTTP timestamp authority backed by `openssl ts -reply`, so timestamping can
/// be tested end to end without reaching a public TSA. Returns its URL and a shutdown handle.
struct TestTsa {
    url: String,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for TestTsa {
    fn drop(&mut self) {
        self.shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        // The listener polls with a timeout rather than blocking forever in accept(), so setting
        // the flag is enough; no wake-up connection is needed. (An earlier version opened one, and
        // the server then blocked reading an HTTP request that never arrived, so join() hung and
        // took the whole test binary with it.)
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_test_tsa(dir: &Path) -> Option<TestTsa> {
    use std::io::{Read, Write};
    let o = |args: &[&str]| must(dir, "openssl", args);
    // A TSA certificate needs the critical timeStamping extended key usage; openssl ts refuses
    // anything else.
    o(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "tsakey.pem",
        "-out",
        "tsacert.pem",
        "-subj",
        "/CN=Keystore Studio Test TSA/O=Interop",
        "-days",
        "30",
        "-addext",
        "extendedKeyUsage=critical,timeStamping",
        "-addext",
        "keyUsage=critical,digitalSignature",
    ]);
    std::fs::write(dir.join("tsaserial"), b"01\n").unwrap();
    std::fs::write(
        dir.join("tsa.cnf"),
        b"[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\nserial = tsaserial\ncrypto_device = builtin\n\
          signer_cert = tsacert.pem\nsigner_key = tsakey.pem\nsigner_digest = sha256\ncerts = tsacert.pem\n\
          default_policy = 1.3.6.1.4.1.99999.1\ndigests = sha256, sha384, sha512\naccuracy = secs:1\n\
          clock_precision_digits = 0\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n",
    )
    .unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    // Non-blocking accept, so the loop can notice the shutdown flag instead of sitting in
    // accept() until something connects.
    listener.set_nonblocking(true).ok()?;
    let dir = dir.to_path_buf();
    let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = shutdown.clone();
    let handle = std::thread::spawn(move || {
        loop {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                Err(_) => return,
            };
            // A client that connects and sends nothing must not wedge the server.
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let _ = stream.set_nonblocking(false);
            // Read headers, then exactly Content-Length bytes of DER body.
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let body = loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..at]).to_lowercase();
                            let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                            let start = at + 4;
                            while buf.len() < start + len {
                                match stream.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                    Err(_) => break,
                                }
                            }
                            break Some(buf[start..(start + len).min(buf.len())].to_vec());
                        }
                    }
                    Err(_) => break None,
                }
            };
            let Some(body) = body else { continue };
            let req_path = dir.join("req-in.tsq");
            let resp_path = dir.join("resp-out.tsr");
            let _ = std::fs::write(&req_path, &body);
            let out = Command::new("openssl").args(["ts", "-reply", "-queryfile", "req-in.tsq", "-config", "tsa.cnf", "-section", "tsa_config1", "-out", "resp-out.tsr"]).current_dir(&dir).output();
            let reply = out.ok().filter(|o| o.status.success()).and_then(|_| std::fs::read(&resp_path).ok());
            let _ = match reply {
                Some(der) => stream
                    .write_all(&[format!("HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", der.len()).into_bytes(), der].concat()),
                None => stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            };
        }
    });
    Some(TestTsa { url: format!("http://127.0.0.1:{port}/tsa"), shutdown, handle: Some(handle) })
}

/// RFC 3161 timestamping, end to end: our request reaches a real TSA implementation, the token
/// comes back, we attach it to a CMS SignerInfo, and both OpenSSL and our own reader accept it.
#[test]
fn timestamps_verify_with_openssl_ts() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let Some(tsa) = start_test_tsa(d.path()) else {
        eprintln!("skipping: cannot start the local test TSA");
        return;
    };
    let p = pki();
    let key = entry::private_key(&p.ec).unwrap();
    let chain = entry::chain_der(&p.ec).unwrap();

    let (signed, ts) = cms::sign_timestamped(b"timestamped payload", &key, &chain, true, Some(&tsa.url)).expect("timestamped signing");
    let ts = ts.expect("a timestamp should have been returned");
    assert!(ts.authority.contains("Keystore Studio Test TSA"), "authority was {:?}", ts.authority);
    assert_eq!(ts.hash_algorithm, "SHA-256");
    assert!(ts.time.ends_with("UTC"), "{:?}", ts.time);

    // OpenSSL verifies the token itself against the TSA certificate.
    write(d.path(), "token.tst", &ts.token);
    let out = must(d.path(), "openssl", &["ts", "-verify", "-in", "token.tst", "-token_in", "-queryfile", "req-in.tsq", "-CAfile", "tsacert.pem", "-untrusted", "tsacert.pem"]);
    assert!(out.contains("Verification: OK"), "{out}");

    // Our verifier finds the token in the unsigned attributes and binds it to the signature.
    let v = cms::verify(&signed, Some(b"timestamped payload"), &[]).unwrap();
    assert!(v.valid, "{}", v.message);
    let got = v.signers[0].timestamp.as_ref().expect("verify should surface the timestamp");
    assert!(got.valid && got.error.is_none(), "{got:?}");
    assert_eq!(got.serial_number, ts.serial_number);

    // The signature still verifies in OpenSSL with the token attached, so the extra unsigned
    // attribute did not corrupt the structure. `-noverify` skips the certificate purpose check
    // (the test PKI's leaf is not an S/MIME certificate); the signature itself is still checked.
    write(d.path(), "msg.txt", b"timestamped payload");
    write(d.path(), "sig.p7s", &signed);
    let out = must(d.path(), "openssl", &["cms", "-verify", "-in", "sig.p7s", "-inform", "DER", "-content", "msg.txt", "-noverify", "-binary", "-out", null_out()]);
    assert!(out.contains("Verification successful"), "{out}");

    // A token moved onto a different signature must be rejected, not accepted silently.
    let (other, _) = cms::sign_timestamped(b"different payload", &key, &chain, true, None).unwrap();
    assert!(keystore_studio_lib::tsa::verify_token(&ts.token, &other).is_err());

    // An unreachable authority must fail the whole signing operation, not produce an unstamped file.
    let err = cms::sign_timestamped(b"x", &key, &chain, true, Some("http://127.0.0.1:1/tsa")).unwrap_err();
    assert!(err.contains("cannot reach the timestamp authority"), "{err}");
}

/// A signed JAR carrying a timestamp still satisfies `jarsigner -verify`.
#[test]
fn timestamped_jars_verify_with_jarsigner() {
    if !have("jarsigner") || !have("openssl") {
        eprintln!("skipping: jarsigner or openssl not installed");
        return;
    }
    let d = tmp();
    let Some(tsa) = start_test_tsa(d.path()) else {
        eprintln!("skipping: cannot start the local test TSA");
        return;
    };
    let jar_path = d.path().join("app.jar");
    {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::fs::File::create(&jar_path).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        w.start_file("com/example/App.class", o).unwrap();
        w.write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]).unwrap();
        w.finish().unwrap();
    }
    let p = pki();
    let out = d.path().join("signed-ts.jar");
    let r = jar::sign_jar_timestamped(jar_path.to_str().unwrap(), out.to_str().unwrap(), &p.rsa, Some(&tsa.url)).expect("timestamped jar signing");
    let ts = r.timestamp.expect("the result should report the timestamp");
    assert!(ts.valid && ts.authority.contains("Test TSA"), "{ts:?}");

    let v = must(d.path(), "jarsigner", &["-verify", "-verbose", out.to_str().unwrap()]);
    assert!(v.contains("jar verified"), "{v}");
    // jarsigner prints "signature was verified ... timestamp" only when it actually parsed a
    // timestamp token out of our unsigned attributes, so this is the real cross-check.
    assert!(v.to_lowercase().contains("timestamp"), "jarsigner saw no timestamp:\n{v}");
}

#[test]
fn tls_inspection_against_openssl_server() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    write(d.path(), "cert.pem", p.ec.certificate_chain[0].pem.as_bytes());
    write(d.path(), "inter.pem", p.inter.certificate_chain[0].pem.as_bytes());
    write(d.path(), "key.pem", p.ec.private_key_pem.as_ref().unwrap().as_bytes());
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut server = Command::new("openssl")
        .args(["s_server", "-accept", &port.to_string(), "-cert", "cert.pem", "-cert_chain", "inter.pem", "-key", "key.pem", "-www", "-quiet"])
        .current_dir(d.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut result = Err("server did not start".to_string());
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        result = tls::inspect("127.0.0.1", port, 5);
        if result.is_ok() {
            break;
        }
    }
    // The certificate names 127.0.0.1 but not localhost; the verdict on that must not depend on
    // the chain being untrusted, and must agree with openssl.
    let by_name = tls::inspect("localhost", port, 5);
    let _ = server.kill();
    // Reap it, or the killed server lingers as a zombie for the rest of the test run.
    let _ = server.wait();
    let by_name = by_name.unwrap();
    assert!(!by_name.trusted && !by_name.hostname_matches, "{:?}", by_name.verification_error);
    // OpenSSL 4 exits non-zero on a mismatch and earlier versions do not, so read the text.
    let (_, checkhost) = run(d.path(), "openssl", &["x509", "-in", "cert.pem", "-noout", "-checkhost", "localhost"]);
    assert!(checkhost.contains("does NOT match"), "{checkhost}");
    assert!(must(d.path(), "openssl", &["x509", "-in", "cert.pem", "-noout", "-checkip", "127.0.0.1"]).contains("does match"));
    let r = result.unwrap();
    assert!(r.hostname_matches);
    assert_eq!(r.certificates.len(), 2);
    assert_eq!(r.certificates[0].sha256_fingerprint, p.ec.sha256_fingerprint);
    assert!(!r.trusted, "a private CA must not be reported as trusted");
    assert!(r.verification_error.is_some());
    assert!(r.protocol.starts_with("TLS 1."));
    // Nothing is listening on a closed port.
    assert!(tls::inspect("127.0.0.1", port, 2).is_err());
}

#[test]
fn keytool_keypasswd_round_trips() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    must(d.path(), "keytool", &["-genkeypair", "-alias", "sep", "-keyalg", "EC", "-dname", "CN=sep", "-storetype", "JKS", "-keystore", "a.jks", "-storepass", "storepw", "-keypass", "storepw"]);
    must(d.path(), "keytool", &["-keypasswd", "-alias", "sep", "-keystore", "a.jks", "-storetype", "JKS", "-storepass", "storepw", "-keypass", "storepw", "-new", "keypass99"]);
    let mut kp = HashMap::new();
    kp.insert("sep".into(), "keypass99".into());
    let opened = keystore::open(d.path().join("a.jks").to_str().unwrap(), "storepw", &kp).unwrap();
    assert_eq!(opened.entries[0].key_password.as_deref(), Some("keypass99"));
    keystore::save(&opened, d.path().join("b.jks").to_str().unwrap(), "storepw", keystore::Format::Jks).unwrap();
    must(d.path(), "keytool", &["-certreq", "-alias", "sep", "-keystore", "b.jks", "-storepass", "storepw", "-keypass", "keypass99", "-file", "sep.csr"]);
    let (ok, _) = run(d.path(), "keytool", &["-certreq", "-alias", "sep", "-keystore", "b.jks", "-storepass", "storepw", "-keypass", "storepw", "-file", "no.csr"]);
    assert!(!ok);
}

#[test]
fn ec_server_extensions_match_openssl_text() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let mut input = kp_input("web-ec", "ECDSA", "P-256", false);
    input.key_usage = vec!["digitalSignature".into()];
    input.extended_key_usage = vec!["serverAuth".into()];
    let entry = ops::generate_key_pair(&input, None).unwrap();
    write(d.path(), "web.pem", entry.certificate_chain[0].pem.as_bytes());
    let text = must(d.path(), "openssl", &["x509", "-in", "web.pem", "-noout", "-text"]);
    assert!(text.contains("Digital Signature"), "{text}");
    assert!(!text.contains("Key Encipherment"), "{text}");
    assert!(text.contains("TLS Web Server Authentication"), "{text}");
    assert!(!text.contains("TLS Web Client Authentication"), "{text}");
}

#[test]
fn jceks_alias_case_matches_keytool() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    let mut input = kp_input("API", "ECDSA", "P-256", false);
    input.alias = "API".into();
    let entry = ops::generate_key_pair(&input, None).unwrap();
    assert_eq!(entry.alias, "API");
    keystore::save(&ks(vec![entry]), d.path().join("mixed.jceks").to_str().unwrap(), "pw", keystore::Format::Jceks).unwrap();
    let listing = must(d.path(), "keytool", &["-list", "-v", "-keystore", "mixed.jceks", "-storepass", "pw"]);
    assert!(listing.contains("Alias name: api"), "{listing}");
    assert!(!listing.contains("Alias name: API"), "{listing}");
    let opened = keystore::open(d.path().join("mixed.jceks").to_str().unwrap(), "pw", &HashMap::new()).unwrap();
    assert_eq!(opened.entries[0].alias, "api");
}

#[test]
fn openssl_pkcs12_keeps_mixed_case_alias() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    must(d.path(), "openssl", &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-subj", "/CN=case.test", "-days", "30"]);
    must(d.path(), "openssl", &["pkcs12", "-export", "-in", "c.pem", "-inkey", "k.pem", "-name", "API", "-out", "case.p12", "-passout", "pass:pw"]);
    let opened = keystore::open(d.path().join("case.p12").to_str().unwrap(), "pw", &HashMap::new()).unwrap();
    let key = opened.entries.iter().find(|e| e.entry_type == "KeyPair").unwrap();
    assert_eq!(key.alias, "API");
}

// ---------------------------------------------------------------------------------------------
// Formats added in the 2026-11 coverage pass: OpenSSH, legacy key encodings, unusual signatures,
// certificate containers, the legacy PKCS#12 profile, truststores and Bouncy Castle keystores.
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
fn private_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
#[cfg(not(unix))]
fn private_mode(_: &Path) {}

fn first_two_words(line: &str) -> String {
    line.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[test]
fn openssh_keys_interop_with_ssh_keygen() {
    use keystore_studio_lib::{convert, keys::PrivateKey};
    if !have("ssh-keygen") {
        eprintln!("skipping: ssh-keygen not installed");
        return;
    }
    let d = tmp();
    let kinds: [(&str, &[&str]); 5] = [("rsa", &["-b", "2048"]), ("ecdsa", &["-b", "256"]), ("ecdsa", &["-b", "384"]), ("ecdsa", &["-b", "521"]), ("ed25519", &[])];
    let ciphers = ["none", "aes256-ctr", "aes128-cbc", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"];
    let mut checked = 0;
    for (i, (kind, bits)) in kinds.iter().enumerate() {
        for cipher in ciphers {
            let name = format!("k{i}-{}", cipher.replace(['@', '.'], "_"));
            let mut args = vec!["-q", "-t", kind];
            args.extend_from_slice(bits);
            let pass = if cipher == "none" { "" } else { "theirs-pw" };
            args.extend_from_slice(&["-N", pass, "-C", "them@host", "-f", &name]);
            if cipher != "none" {
                args.extend_from_slice(&["-Z", cipher]);
            }
            let (ok, out) = run(d.path(), "ssh-keygen", &args);
            if !ok {
                assert!(cipher != "none" && cipher != "aes256-ctr", "ssh-keygen {args:?}: {out}");
                eprintln!("skipping {kind} {cipher}: this ssh-keygen does not offer it");
                continue;
            }
            // Theirs, read by us: the public key we derive is the one ssh-keygen wrote.
            let theirs = std::fs::read(d.path().join(&name)).unwrap();
            let pw = (!pass.is_empty()).then_some(pass);
            PrivateKey::from_bytes(&theirs, pw).unwrap_or_else(|e| panic!("{kind} {cipher}: {e}"));
            let expected = std::fs::read_to_string(d.path().join(format!("{name}.pub"))).unwrap();
            let ours_pub = String::from_utf8(convert::public_key(&theirs, pw, "openssh", "").unwrap().bytes).unwrap();
            assert_eq!(first_two_words(&ours_pub), first_two_words(&expected), "{kind} {cipher}");
            // The public half needs no password.
            assert_eq!(convert::spki_from_any(&theirs, None).unwrap().0, convert::spki_from_any(expected.as_bytes(), None).unwrap().0, "{kind} {cipher}");
            checked += 1;
        }
        // Ours, read by ssh-keygen, plain and encrypted.
        let theirs = std::fs::read(d.path().join(format!("k{i}-none"))).unwrap();
        for pw in [None, Some("ours-pw")] {
            let out = convert::private_key(&theirs, None, "openssh", pw, "us@host").unwrap();
            let path = write(d.path(), &format!("ours{i}"), &out.bytes);
            private_mode(&path);
            let line = must(d.path(), "ssh-keygen", &["-y", "-P", pw.unwrap_or(""), "-f", &format!("ours{i}")]);
            let expected = std::fs::read_to_string(d.path().join(format!("k{i}-none.pub"))).unwrap();
            assert_eq!(first_two_words(&line), first_two_words(&expected), "{kind} ours {pw:?}");
        }
        // RFC 4716 both ways.
        let rfc = must(d.path(), "ssh-keygen", &["-e", "-m", "RFC4716", "-f", &format!("k{i}-none.pub")]);
        let line = std::fs::read_to_string(d.path().join(format!("k{i}-none.pub"))).unwrap();
        assert_eq!(convert::spki_from_any(rfc.as_bytes(), None).unwrap().0, convert::spki_from_any(line.as_bytes(), None).unwrap().0, "{kind}: their RFC 4716");
        let ours = convert::public_key(line.as_bytes(), None, "ssh2", "converted").unwrap();
        write(d.path(), &format!("ours{i}.ssh2"), &ours.bytes);
        let back = must(d.path(), "ssh-keygen", &["-i", "-m", "RFC4716", "-f", &format!("ours{i}.ssh2")]);
        assert_eq!(first_two_words(&back), first_two_words(&line), "{kind}: our RFC 4716");
    }
    assert!(checked >= 10, "only {checked} ssh-keygen keys were read");
}

#[test]
fn openssl_key_encodings_open() {
    use keystore_studio_lib::{convert, keys::PrivateKey};
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    must(d.path(), "openssl", &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "k.pem"]);
    let original = PrivateKey::from_bytes(&std::fs::read(d.path().join("k.pem")).unwrap(), None).unwrap().to_pkcs8_der().unwrap();
    let variants: [(&str, &[&str]); 5] = [
        ("scrypt.pem", &["pkcs8", "-topk8", "-scrypt", "-in", "k.pem", "-out", "scrypt.pem", "-passout", "pass:pw"]),
        ("pbes1.pem", &["pkcs8", "-topk8", "-v1", "PBE-SHA1-3DES", "-in", "k.pem", "-out", "pbes1.pem", "-passout", "pass:pw"]),
        ("sha512.pem", &["pkcs8", "-topk8", "-v2", "aes-128-cbc", "-v2prf", "hmacWithSHA512", "-in", "k.pem", "-out", "sha512.pem", "-passout", "pass:pw"]),
        ("trad-aes.pem", &["pkey", "-in", "k.pem", "-traditional", "-aes256", "-out", "trad-aes.pem", "-passout", "pass:pw"]),
        ("trad-3des.pem", &["pkey", "-in", "k.pem", "-traditional", "-des3", "-out", "trad-3des.pem", "-passout", "pass:pw"]),
    ];
    for (file, args) in variants {
        must(d.path(), "openssl", args);
        let bytes = std::fs::read(d.path().join(file)).unwrap();
        let key = PrivateKey::from_bytes(&bytes, Some("pw")).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(key.to_pkcs8_der().unwrap(), original, "{file}");
        assert!(PrivateKey::from_bytes(&bytes, Some("wrong")).is_err(), "{file}");
    }
    // DES-based PBES1 needs OpenSSL's legacy provider; read it when this OpenSSL can write it.
    if run(d.path(), "openssl", &["pkcs8", "-topk8", "-v1", "PBE-MD5-DES", "-in", "k.pem", "-out", "md5des.pem", "-passout", "pass:pw"]).0 {
        let key = PrivateKey::from_bytes(&std::fs::read(d.path().join("md5des.pem")).unwrap(), Some("pw")).unwrap();
        assert_eq!(key.to_pkcs8_der().unwrap(), original);
    }
    // Ours in the legacy PBES1 form, read by OpenSSL.
    let ours = convert::private_key(&std::fs::read(d.path().join("k.pem")).unwrap(), None, "pkcs8_encrypted_3des_pem", Some("ours"), "").unwrap();
    write(d.path(), "ours.pem", &ours.bytes);
    let info = must(d.path(), "openssl", &["asn1parse", "-in", "ours.pem"]);
    assert!(info.contains("pbeWithSHA1And3-KeyTripleDES-CBC"), "{info}");
    must(d.path(), "openssl", &["pkey", "-in", "ours.pem", "-passin", "pass:ours", "-noout"]);
}

#[test]
fn dsa_and_pss_signatures_verify() {
    use keystore_studio_lib::x509;
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    must(d.path(), "openssl", &["genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048", "-out", "dsa.param"]);
    must(d.path(), "openssl", &["genpkey", "-paramfile", "dsa.param", "-out", "dsa.key"]);
    must(d.path(), "openssl", &["req", "-x509", "-key", "dsa.key", "-sha256", "-subj", "/CN=dsa.test", "-days", "30", "-out", "dsa.pem"]);
    must(
        d.path(),
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "pss.key",
            "-sha256",
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:32",
            "-subj",
            "/CN=pss.test",
            "-days",
            "30",
            "-out",
            "pss.pem",
        ],
    );
    for (file, name) in [("dsa.pem", "SHA256withDSA"), ("pss.pem", "SHA256withRSA/PSS")] {
        let der = x509::certificates_from_bytes(&std::fs::read(d.path().join(file)).unwrap()).unwrap().remove(0);
        let info = x509::parse_certificate(&der).unwrap();
        assert_eq!(info.signature_algorithm, name, "{file}");
        let spki = x509::cert_summary(&der).unwrap().spki;
        assert!(x509::verify_certificate_signature(&der, &spki).unwrap(), "{file}");
        let mut altered = der.clone();
        let at = altered.len() - 10;
        altered[at] ^= 1;
        assert!(!x509::verify_certificate_signature(&altered, &spki).unwrap_or(false), "{file}");
    }
    // A DSA key from OpenSSL loads, and its OpenSSH public key matches ssh-keygen's reading.
    let key = keystore_studio_lib::keys::PrivateKey::from_bytes(&std::fs::read(d.path().join("dsa.key")).unwrap(), None).unwrap();
    assert_eq!(key.algorithm(), "DSA");
    assert_eq!(key.key_size(), 2048);
}

#[test]
fn certificate_containers_from_openssl_open() {
    use keystore_studio_lib::{convert, x509};
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let p = pki();
    let chain: String = p.ec.certificate_chain.iter().map(|c| c.pem.clone()).collect();
    write(d.path(), "chain.pem", chain.as_bytes());
    must(d.path(), "openssl", &["nseq", "-in", "chain.pem", "-toseq", "-out", "chain.nseq"]);
    let nseq = std::fs::read(d.path().join("chain.nseq")).unwrap();
    assert_eq!(convert::read_certificates(&nseq).unwrap().len(), p.ec.certificate_chain.len(), "Netscape certificate sequence (PEM)");
    let der = keystore_studio_lib::util::pem_blocks(&String::from_utf8_lossy(&nseq)).remove(0).der;
    assert_eq!(convert::read_certificates(&der).unwrap().len(), p.ec.certificate_chain.len(), "Netscape certificate sequence (DER)");
    write(d.path(), "leaf.pem", p.ec.certificate_chain[0].pem.as_bytes());
    must(d.path(), "openssl", &["x509", "-in", "leaf.pem", "-trustout", "-addtrust", "serverAuth", "-out", "trusted.pem"]);
    let trusted = std::fs::read_to_string(d.path().join("trusted.pem")).unwrap();
    assert!(trusted.contains("BEGIN TRUSTED CERTIFICATE"));
    let certs = x509::certificates_from_bytes(trusted.as_bytes()).unwrap();
    assert_eq!(certs, vec![entry::chain_der(&p.ec).unwrap().remove(0)], "the trust settings are not part of the certificate");
}

#[test]
fn legacy_pkcs12_opens_in_openssl_and_keytool() {
    let p = pki();
    let d = tmp();
    let path = d.path().join("legacy.p12");
    keystore::save_with(
        &ks(vec![p.rsa.clone()]),
        path.to_str().unwrap(),
        "legacy-pw",
        keystore::Format::Pkcs12,
        keystore::SavePolicy { mac: keystore_studio_lib::pkcs12::MacKind::Legacy, force: false },
    )
    .unwrap();
    if have("openssl") {
        let info = must(d.path(), "openssl", &["pkcs12", "-in", "legacy.p12", "-info", "-noout", "-passin", "pass:legacy-pw"]);
        assert!(info.contains("MAC: sha1"), "{info}");
        assert!(info.contains("pbeWithSHA1And3-KeyTripleDES-CBC"), "{info}");
        assert!(!info.contains("PBES2"), "{info}");
    }
    if have("keytool") {
        let listing = must(d.path(), "keytool", &["-list", "-keystore", "legacy.p12", "-storetype", "PKCS12", "-storepass", "legacy-pw"]);
        assert!(listing.contains("PrivateKeyEntry"), "{listing}");
    }
}

#[test]
fn truststores_open_in_keytool() {
    use keystore_studio_lib::convert;
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let p = pki();
    let d = tmp();
    let pem = format!("{}{}", p.root.certificate_chain[0].pem, p.inter.certificate_chain[0].pem);
    for (format, file) in [("PKCS12", "trust.p12"), ("JKS", "trust.jks"), ("JCEKS", "trust.jceks")] {
        let out = convert::truststore(pem.as_bytes(), format, "trust-pw", "").unwrap();
        write(d.path(), file, &out.bytes);
        let listing = must(d.path(), "keytool", &["-list", "-keystore", file, "-storetype", format, "-storepass", "trust-pw"]);
        assert_eq!(listing.matches("trustedCertEntry").count(), 2, "{format}: {listing}");
    }
}

/// The Bouncy Castle provider jar, from `BCPROV_JAR` or the local Maven repository.
fn bcprov_jar() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BCPROV_JAR").map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let root = dirs::home_dir()?.join(".m2/repository/org/bouncycastle");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&root)
        .ok()?
        .flatten()
        .filter(|d| d.file_name().to_string_lossy().starts_with("bcprov"))
        .flat_map(|d| std::fs::read_dir(d.path()).into_iter().flatten().flatten())
        .flat_map(|v| std::fs::read_dir(v.path()).into_iter().flatten().flatten())
        .map(|f| f.path())
        .filter(|p| p.extension().is_some_and(|e| e == "jar") && !p.to_string_lossy().contains("sources"))
        .collect();
    found.sort();
    found.pop()
}

#[test]
fn bouncy_castle_keystores_interop_with_keytool() {
    let Some(jar) = bcprov_jar() else {
        eprintln!("skipping: set BCPROV_JAR to a bcprov jar to run the Bouncy Castle keytool round trip");
        return;
    };
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let jar = jar.to_string_lossy().to_string();
    let provider = ["-providerpath", jar.as_str(), "-providerclass", "org.bouncycastle.jce.provider.BouncyCastleProvider"];
    let p = pki();
    let d = tmp();
    let secret = entry::secret_key_entry("aes", "AES", &[5u8; 32], None);
    for (format, file) in [(keystore::Format::Bks, "ours.bks"), (keystore::Format::Uber, "ours.uber"), (keystore::Format::Bcfks, "ours.bcfks")] {
        keystore::save(&ks(vec![p.rsa.clone(), p.ec.clone(), secret.clone()]), d.path().join(file).to_str().unwrap(), "bc-pass-1", format).unwrap();
        // Ours, read by Bouncy Castle.
        let mut args = vec!["-list", "-keystore", file, "-storetype", format.name(), "-storepass", "bc-pass-1"];
        args.extend_from_slice(&provider);
        let listing = must(d.path(), "keytool", &args);
        assert_eq!(listing.matches("PrivateKeyEntry").count(), 2, "{}: {listing}", format.name());
        assert!(listing.contains("SecretKeyEntry"), "{}: {listing}", format.name());
        // Theirs, written by Bouncy Castle from a PKCS#12, read by us.
        let theirs = format!("theirs.{}", format.extension());
        keystore::save(&ks(vec![p.rsa.clone(), p.ec.clone()]), d.path().join("src.p12").to_str().unwrap(), "bc-pass-1", keystore::Format::Pkcs12).unwrap();
        let mut args = vec!["-importkeystore", "-noprompt", "-srckeystore", "src.p12", "-srcstoretype", "PKCS12", "-srcstorepass", "bc-pass-1"];
        args.extend_from_slice(&["-destkeystore", &theirs, "-deststoretype", format.name(), "-deststorepass", "bc-pass-1"]);
        args.extend_from_slice(&provider);
        must(d.path(), "keytool", &args);
        let opened = keystore::open(d.path().join(&theirs).to_str().unwrap(), "bc-pass-1", &HashMap::new()).unwrap();
        assert_eq!(opened.entries.iter().filter(|e| e.entry_type == "KeyPair" && !e.locked).count(), 2, "{}", format.name());
    }
}

/// A subordinate CA and its issuer made by openssl, with constraints a replacement must keep.
fn constrained_ca(dir: &Path) -> (KeystoreEntry, KeystoreEntry) {
    std::fs::write(
        dir.join("ca.cnf"),
        "[req]\ndistinguished_name=dn\n[dn]\n[root]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\
         [sub]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign,keyEncipherment\n\
         nameConstraints=critical,permitted;DNS:corp.example\ncertificatePolicies=1.3.6.1.4.1.99999.7\n\
         subjectAltName=DNS:ca.corp.example,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:svc@corp.example\n\
         extendedKeyUsage=serverAuth,1.3.6.1.4.1.99999.9\n1.3.6.1.4.1.99999.1=ASN1:UTF8String:keep me\n",
    )
    .unwrap();
    must(
        dir,
        "openssl",
        &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "900", "-subj", "/CN=Ext Root", "-config", "ca.cnf", "-extensions", "root"],
    );
    must(dir, "openssl", &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "sub.key", "-out", "sub.csr", "-subj", "/CN=Constrained CA", "-config", "ca.cnf"]);
    must(
        dir,
        "openssl",
        &["x509", "-req", "-sha384", "-in", "sub.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "300", "-extfile", "ca.cnf", "-extensions", "sub", "-out", "sub.pem"],
    );
    let load = |name: &str| ops::import_key_pair(name, &std::fs::read(dir.join(format!("{name}.key"))).unwrap(), None, Some(&std::fs::read(dir.join(format!("{name}.pem"))).unwrap())).unwrap();
    (load("root"), load("sub"))
}

#[test]
fn renewal_and_rotation_keep_every_extension() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let (root, sub) = constrained_ca(d.path());
    let text = |pem: &str| {
        write(d.path(), "out.pem", pem.as_bytes());
        must(d.path(), "openssl", &["x509", "-in", "out.pem", "-noout", "-text"])
    };
    let kept = [
        "X509v3 Name Constraints: critical",
        "DNS:corp.example",
        "1.3.6.1.4.1.99999.7",
        "1.3.6.1.4.1.99999.9",
        "1.3.6.1.4.1.99999.1",
        "keep me",
        "DNS:ca.corp.example",
        "svc@corp.example",
        "pathlen:0",
    ];

    let rotated = ops::rotate_key(&sub, "ECDSA", 0, Some("P-256"), Some(&root)).unwrap();
    let out = text(&rotated.certificate_chain[0].pem);
    for needle in kept {
        assert!(out.contains(needle), "rotation lost {needle}:\n{out}");
    }
    assert!(!out.contains("Key Encipherment"), "an EC key cannot encipher:\n{out}");

    let csr = ops::generate_csr(&sub, &CsrOptions { subject_dn: None, sans: None, signature_hash: None, challenge_password: Some("s3cret challenge".into()) }).unwrap();
    write(d.path(), "renew.csr", csr.csr_pem.as_bytes());
    let req = must(d.path(), "openssl", &["req", "-in", "renew.csr", "-noout", "-text", "-verify"]);
    assert!(req.contains("challengePassword") && req.contains("s3cret challenge") && req.contains("svc@corp.example"), "{req}");
    assert!(x509::parse_csr(&x509::csr_der_from_bytes(csr.csr_pem.as_bytes()).unwrap()).unwrap().challenge_password);

    let mut input = SignCsrInput {
        csr_pem: csr.csr_pem.clone(),
        subject_override: None,
        validity_days: 100,
        // Ignored for a renewal: the certificate being replaced decides.
        is_ca: false,
        path_len: None,
        sans: vec![],
        key_usage: vec![],
        extended_key_usage: vec![],
        copy_requested_sans: None,
        copy_requested_usages: None,
        not_before: String::new(),
        not_after: String::new(),
        crl_distribution_points: vec![],
        ocsp_urls: vec![],
        ca_issuer_urls: vec![],
        signature_hash: None,
        renew_from_pem: Some(sub.certificate_chain[0].pem.clone()),
        extra: Default::default(),
    };
    let renewed = ops::sign_csr(&input, &root).unwrap();
    let out = text(&renewed.certificate.pem);
    for needle in kept.iter().chain(&["Key Encipherment", "sha384WithRSAEncryption"]) {
        assert!(out.contains(needle), "renewal lost {needle}:\n{out}");
    }
    input.signature_hash = Some("SHA-512".into());
    assert!(text(&ops::sign_csr(&input, &root).unwrap().certificate.pem).contains("sha512WithRSAEncryption"));
    // A renewal cannot be used to move the old certificate's powers to another key.
    input.renew_from_pem = Some(root.certificate_chain[0].pem.clone());
    assert!(ops::sign_csr(&input, &root).unwrap_err().contains("different key"));

    // Issuing from the request as an ordinary CSR refuses names it cannot write...
    input.renew_from_pem = None;
    input.copy_requested_sans = Some(true);
    let err = ops::sign_csr(&input, &root).unwrap_err();
    assert!(err.contains("othername"), "{err}");
    // ...and says which requested extensions it leaves out.
    must(
        d.path(),
        "openssl",
        &[
            "req",
            "-new",
            "-key",
            "sub.key",
            "-out",
            "ask.csr",
            "-subj",
            "/CN=asks",
            "-config",
            "ca.cnf",
            "-addext",
            "nameConstraints=critical,permitted;DNS:x.test",
            "-addext",
            "1.3.6.1.4.1.99999.1=critical,ASN1:UTF8String:x",
        ],
    );
    input.csr_pem = std::fs::read_to_string(d.path().join("ask.csr")).unwrap();
    let signed = ops::sign_csr(&input, &root).unwrap();
    assert_eq!(signed.not_copied.len(), 2, "{:?}", signed.not_copied);
    assert!(signed.not_copied.iter().any(|n| n.contains("2.5.29.30") && n.contains("critical")), "{:?}", signed.not_copied);
}

/// The matcher's verdicts and fingerprints against `openssl pkey/x509/req -pubkey`.
#[test]
fn key_matcher_agrees_with_openssl_public_keys() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    for (name, algorithm) in
        [("rsa", vec!["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]), ("ec", vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]), ("ed", vec!["-algorithm", "ED25519"])]
    {
        let key = format!("{name}.key");
        let mut args = vec!["genpkey"];
        args.extend(&algorithm);
        args.extend(["-out", key.as_str()]);
        must(dir, "openssl", &args);
        let (enc, crt, csr, public) = (format!("{name}.enc"), format!("{name}.crt"), format!("{name}.csr"), format!("{name}.pub.der"));
        must(dir, "openssl", &["pkcs8", "-topk8", "-in", &key, "-passout", "pass:pw", "-out", &enc]);
        must(dir, "openssl", &["req", "-x509", "-new", "-key", &key, "-subj", "/CN=match.test", "-days", "5", "-out", &crt]);
        must(dir, "openssl", &["req", "-new", "-key", &key, "-subj", "/CN=match.test", "-out", &csr]);
        must(dir, "openssl", &["pkey", "-in", &key, "-pubout", "-outform", "DER", "-out", &public]);
        let expected = keystore_studio_lib::util::colon_hex(&keystore_studio_lib::util::sha256(&std::fs::read(dir.join(&public)).unwrap()));
        // What openssl derives from the certificate and the request is that same key.
        for args in [["x509", "-in", crt.as_str(), "-noout", "-pubkey"].as_slice(), ["req", "-in", csr.as_str(), "-noout", "-pubkey"].as_slice()] {
            let pem_text = must(dir, "openssl", args);
            let der = keystore_studio_lib::util::pem_blocks(&pem_text).remove(0).der;
            assert_eq!(der, std::fs::read(dir.join(&public)).unwrap());
        }
        let source = |file: &str, password: Option<&str>| matcher::MatchSource { name: file.into(), data: std::fs::read(dir.join(file)).unwrap(), password: password.map(String::from) };
        let r = matcher::compare(&[source(&key, None), source(&enc, Some("pw")), source(&crt, None), source(&csr, None), source(&public, None)]).unwrap();
        assert!(r.all_match, "{name}: {r:?}");
        for item in &r.items {
            assert_eq!(item.spki_sha256.as_deref(), Some(expected.as_str()), "{name}: {item:?}");
        }
        // Without its password the encrypted key is reported, not guessed.
        let r = matcher::compare(&[source(&enc, None), source(&crt, None)]).unwrap();
        assert!(!r.all_match && r.items[0].error.is_some() && r.pairs.is_empty(), "{r:?}");
    }
    let source = |file: &str| matcher::MatchSource { name: file.into(), data: std::fs::read(dir.join(file)).unwrap(), password: None };
    let r = matcher::compare(&[source("rsa.key"), source("ec.crt")]).unwrap();
    assert!(!r.all_match && !r.pairs[0].matches);
}

/// One row of `openssl asn1parse -i`: offset, depth, header length, length (None = inf),
/// constructed, tag name.
type Asn1Row = (usize, usize, usize, Option<usize>, bool, String);

fn asn1parse_rows(output: &str) -> Vec<Asn1Row> {
    output
        .lines()
        .filter_map(|line| {
            let (offset, rest) = line.trim_start().split_once(":d=")?;
            let (depth, rest) = rest.split_once("hl=")?;
            let (hl, rest) = rest.split_once("l=")?;
            let (length, rest) = rest.trim_start().split_once(' ')?;
            let (kind, name) = rest.trim_start().split_once(": ")?;
            let name = name.trim_start().split("  ").next().unwrap_or("").split(':').next().unwrap_or("").trim();
            let name = match name.strip_prefix("cont [") {
                Some(n) => format!("[{}]", n.trim_end_matches(']').trim()),
                None => name.to_string(),
            };
            Some((offset.parse().ok()?, depth.trim().parse().ok()?, hl.trim().parse().ok()?, length.parse().ok(), kind == "cons", name))
        })
        .collect()
}

/// Offsets, depths, lengths and tags of the viewer against `openssl asn1parse -i`, including
/// BER indefinite lengths and the structures nested in OCTET STRINGs (`-strparse`).
#[test]
fn asn1_viewer_matches_openssl_asn1parse() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    must(
        dir,
        "openssl",
        &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-subj", "/CN=asn1.test/O=Org", "-addext", "subjectAltName=DNS:asn1.test,IP:10.0.0.1", "-days", "5", "-out", "c.pem"],
    );
    must(dir, "openssl", &["x509", "-in", "c.pem", "-outform", "DER", "-out", "cert.der"]);
    must(dir, "openssl", &["req", "-new", "-key", "k.pem", "-subj", "/CN=asn1.test", "-outform", "DER", "-out", "csr.der"]);
    must(dir, "openssl", &["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-passout", "pass:pw", "-out", "store.der"]);
    write(dir, "content.txt", &[b'x'; 6000]);
    must(dir, "openssl", &["cms", "-sign", "-binary", "-nodetach", "-stream", "-indef", "-signer", "c.pem", "-inkey", "k.pem", "-in", "content.txt", "-outform", "DER", "-out", "cms.der"]);
    let mut saw_indefinite = false;
    for file in ["cert.der", "csr.der", "store.der", "cms.der"] {
        let theirs = asn1parse_rows(&must(dir, "openssl", &["asn1parse", "-inform", "DER", "-i", "-in", file]));
        assert!(theirs.len() > 10, "{file}");
        let bytes = std::fs::read(dir.join(file)).unwrap();
        let tree = asn1::parse(&bytes, 0, true).unwrap();
        assert!(tree.warnings.is_empty(), "{file}: {:?}", tree.warnings);
        // Nothing in these files is an unencrypted private key, so nothing is withheld.
        let guarded = asn1::parse(&bytes, 0, false).unwrap();
        assert!(!guarded.contains_private_key && guarded.nodes.iter().all(|n| !n.hidden), "{file} was taken for a private key");
        // openssl does not descend into primitive values unless asked, so those rows are compared below.
        let mut skip = None;
        let mut ours: Vec<Asn1Row> = Vec::new();
        for n in &tree.nodes {
            if skip.is_some_and(|d| n.depth > d) {
                continue;
            }
            skip = n.encapsulates.then_some(n.depth);
            saw_indefinite |= n.indefinite;
            ours.push((n.offset, n.depth, n.header_len, (!n.indefinite).then_some(n.length), n.constructed, n.name.clone()));
        }
        assert_eq!(ours.len(), theirs.len(), "{file}");
        for (a, b) in ours.iter().zip(&theirs) {
            assert_eq!(a, b, "{file}");
        }
        // Every nested structure the viewer opens reads the same with -strparse.
        let mut checked = 0;
        for (i, n) in tree.nodes.iter().enumerate().filter(|(_, n)| n.encapsulates) {
            let offset = n.offset.to_string();
            // -strparse cannot be applied twice, so only values openssl reaches directly.
            if !theirs.iter().any(|r| r.0 == n.offset) {
                continue;
            }
            let inner = asn1parse_rows(&must(dir, "openssl", &["asn1parse", "-inform", "DER", "-i", "-in", file, "-strparse", &offset]));
            let base = n.offset + n.header_len + usize::from(n.name == "BIT STRING");
            let mut nested = None;
            let mine: Vec<Asn1Row> = tree.nodes[i + 1..]
                .iter()
                .take_while(|c| c.depth > n.depth)
                .filter(|c| {
                    if nested.is_some_and(|d| c.depth > d) {
                        return false;
                    }
                    nested = c.encapsulates.then_some(c.depth);
                    true
                })
                .map(|c| (c.offset - base, c.depth - n.depth - 1, c.header_len, Some(c.length), c.constructed, c.name.clone()))
                .collect();
            assert_eq!(mine, inner, "{file} at {offset}");
            checked += 1;
        }
        assert!(checked > 0 || file == "cms.der", "{file}: nothing nested was checked");
    }
    assert!(saw_indefinite, "openssl produced no indefinite lengths to compare");
    // openssl's key encodings are all recognised as private, wherever they are.
    must(dir, "openssl", &["pkey", "-in", "k.pem", "-outform", "DER", "-out", "key.der"]);
    must(dir, "openssl", &["pkey", "-in", "k.pem", "-traditional", "-outform", "DER", "-out", "rsa.der"]);
    must(dir, "openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ec.pem"]);
    must(dir, "openssl", &["pkey", "-in", "ec.pem", "-traditional", "-outform", "DER", "-out", "sec1.der"]);
    must(dir, "openssl", &["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-keypbe", "NONE", "-passout", "pass:pw", "-out", "clear.der"]);
    for file in ["key.der", "rsa.der", "sec1.der", "clear.der"] {
        let guarded = asn1::parse(&std::fs::read(dir.join(file)).unwrap(), 0, false).unwrap();
        assert!(guarded.contains_private_key && guarded.hex.is_empty() && guarded.nodes.iter().any(|n| n.hidden), "{file} was not recognised as private");
    }
}

fn rows_text(report: &container::Report) -> String {
    report.sections.iter().flat_map(|s| s.rows.iter().map(move |r| format!("{} | {} | {}\n", s.title, r.label, r.value))).collect()
}

fn titles(report: &container::Report) -> Vec<&str> {
    report.findings.iter().map(|f| f.title.as_str()).collect()
}

/// The PKCS#12 report against `openssl pkcs12 -info -noout`, for modern, legacy, MAC-less,
/// PBMAC1-free and low-iteration files.
#[test]
fn pkcs12_container_report_matches_openssl_info() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    must(dir, "openssl", &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-subj", "/CN=p12.test", "-days", "5", "-out", "c.pem"]);
    let export = |name: &str, extra: &[&str]| {
        let mut args = vec!["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-name", "server", "-passout", "pass:pw", "-out", name];
        args.extend_from_slice(extra);
        run(dir, "openssl", &args)
    };
    // Modern defaults.
    assert!(export("modern.p12", &["-iter", "3000"]).0);
    let info = must(dir, "openssl", &["pkcs12", "-info", "-noout", "-in", "modern.p12", "-passin", "pass:pw"]);
    assert!(info.contains("MAC: sha256, Iteration 3000"), "{info}");
    assert!(info.contains("PBES2, PBKDF2, AES-256-CBC, Iteration 3000, PRF hmacWithSHA256"), "{info}");
    let bytes = std::fs::read(dir.join("modern.p12")).unwrap();
    let report = container::report(&bytes, Some("pw")).unwrap();
    let text = rows_text(&report);
    assert!(text.contains("HMAC with SHA-256") && text.contains("Iterations | 3000") && text.contains("Verified with the password | yes"), "{text}");
    assert_eq!(text.matches("PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC, 3000 iterations)").count(), 2, "{text}");
    assert!(text.contains("Certificate 'server'") && text.contains("Private key 'server'"), "{text}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    // openssl's salt and MAC lengths.
    let lengths = info.lines().find(|l| l.starts_with("MAC length:")).expect("MAC length line");
    let salt = lengths.rsplit(' ').next().unwrap();
    assert!(text.contains(&format!("Salt length | {salt} bytes")), "{lengths}\n{text}");
    assert!(rows_text(&container::report(&bytes, Some("wrong")).unwrap()).contains("Verified with the password | no"));
    let blind = rows_text(&container::report(&bytes, None).unwrap());
    assert!(blind.contains("encrypted; give the password") && !blind.contains("Certificate 'server'"), "{blind}");

    // Low iterations and an unencrypted key.
    assert!(export("weak.p12", &["-iter", "1", "-keypbe", "NONE", "-macalg", "sha1"]).0);
    let info = must(dir, "openssl", &["pkcs12", "-info", "-noout", "-in", "weak.p12", "-passin", "pass:pw"]);
    assert!(info.contains("MAC: sha1, Iteration 1") && info.contains("Key bag") && !info.contains("Shrouded"), "{info}");
    let report = container::report(&std::fs::read(dir.join("weak.p12")).unwrap(), None).unwrap();
    for title in ["SHA-1 integrity MAC", "Low iteration count", "Unencrypted private key"] {
        assert!(titles(&report).contains(&title), "{title}: {:?}", report.findings);
    }

    // No MAC at all.
    assert!(export("nomac.p12", &["-nomac"]).0);
    let report = container::report(&std::fs::read(dir.join("nomac.p12")).unwrap(), None).unwrap();
    assert!(titles(&report).contains(&"No integrity MAC"), "{:?}", report.findings);

    // The legacy profile: RC2 and Triple DES (needs the legacy provider where RC2 lives).
    if export("legacy.p12", &["-legacy"]).0 {
        let info = must(dir, "openssl", &["pkcs12", "-legacy", "-info", "-noout", "-in", "legacy.p12", "-passin", "pass:pw"]);
        assert!(info.contains("pbeWithSHA1And40BitRC2-CBC, Iteration 2048") && info.contains("pbeWithSHA1And3-KeyTripleDES-CBC, Iteration 2048"), "{info}");
        let report = container::report(&std::fs::read(dir.join("legacy.p12")).unwrap(), Some("pw")).unwrap();
        let text = rows_text(&report);
        assert!(text.contains("PBE-SHA1-RC2-40, 2048 iterations") && text.contains("PBE-SHA1-3DES, 2048 iterations"), "{text}");
        assert!(titles(&report).contains(&"RC2 encryption") && titles(&report).contains(&"Triple DES encryption"), "{:?}", report.findings);
    } else {
        eprintln!("legacy PKCS#12 not checked: this openssl has no legacy provider");
    }
}

/// JKS and JCEKS: entry kinds as `keytool -list` shows them, and the JCEKS iteration count the
/// JDK was told to use.
#[test]
fn jks_container_report_matches_keytool() {
    if !have("keytool") {
        eprintln!("skipping: keytool not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let common = ["-storepass", "interop-pw", "-keypass", "interop-pw"];
    for store in ["JKS", "JCEKS"] {
        let file = format!("k.{}", store.to_lowercase());
        let mut args = vec![
            "-J-Djdk.jceks.iterationCount=12345",
            "-genkeypair",
            "-alias",
            "server",
            "-keyalg",
            "EC",
            "-groupname",
            "secp256r1",
            "-dname",
            "CN=jks.test",
            "-keystore",
            file.as_str(),
            "-storetype",
            store,
        ];
        args.extend(common);
        must(dir, "keytool", &args);
        if store == "JCEKS" {
            let mut args = vec!["-J-Djdk.jceks.iterationCount=12000", "-genseckey", "-alias", "secret", "-keyalg", "AES", "-keysize", "256", "-keystore", file.as_str(), "-storetype", store];
            args.extend(common);
            must(dir, "keytool", &args);
        }
        let listing = must(dir, "keytool", &["-list", "-keystore", &file, "-storepass", "interop-pw", "-storetype", store]);
        let report = container::report(&std::fs::read(dir.join(&file)).unwrap(), Some("interop-pw")).unwrap();
        let text = rows_text(&report);
        assert_eq!(report.format, store);
        assert!(text.contains("Verified with the password | yes"), "{text}");
        let entries = if store == "JCEKS" { 2 } else { 1 };
        assert!(listing.contains(&format!("contains {entries} entr")), "{listing}");
        assert!(text.contains(&format!("Entries | {entries}")), "{text}");
        assert!(listing.contains("PrivateKeyEntry") && text.contains("Private key 'server' (1 certificate)"), "{text}");
        if store == "JCEKS" {
            assert!(text.contains("PBEWithMD5AndTripleDES, 12345 iterations"), "{text}");
            assert!(listing.contains("SecretKeyEntry") && text.contains("Secret key 'secret' | PBEWithMD5AndTripleDES, 12000 iterations"), "{text}");
            assert!(titles(&report).contains(&"MD5-based key protection"), "{:?}", report.findings);
        } else {
            assert!(text.contains("Sun JKS KeyProtector"), "{text}");
            assert!(titles(&report).contains(&"Weak private key protection"), "{:?}", report.findings);
        }
    }
}

/// Real Bouncy Castle BCFKS files: the integrity iteration count reported is the one
/// `openssl asn1parse` shows after the PBKDF2 identifier.
#[test]
fn bcfks_container_report_matches_openssl_asn1parse() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.bcfks");
    let bytes = std::fs::read(&path).unwrap();
    let parsed = must(path.parent().unwrap(), "openssl", &["asn1parse", "-inform", "DER", "-in", "sample.bcfks"]);
    // Every PBKDF2 parameter block is: OBJECT PBKDF2, SEQUENCE, OCTET STRING salt, INTEGER count.
    let lines: Vec<&str> = parsed.lines().collect();
    let counts: Vec<u64> =
        lines.iter().enumerate().filter(|(_, l)| l.contains("OBJECT") && l.ends_with(":PBKDF2")).map(|(i, _)| u64::from_str_radix(lines[i + 3].rsplit(':').next().unwrap(), 16).unwrap()).collect();
    assert_eq!(counts.len(), 2, "{parsed}");
    let report = container::report(&bytes, Some("changeit")).unwrap();
    let text = rows_text(&report);
    // The store's encryption comes first in the file, its integrity check last.
    assert!(text.contains(&format!("Encryption | PBES2 (PBKDF2-HMAC-SHA512, AES-256-CCM, {} iterations)", counts[0])), "{counts:?}\n{text}");
    assert!(text.contains(&format!("Key derivation | PBKDF2-HMAC-SHA512, {} iterations", counts[1])), "{counts:?}\n{text}");
    assert!(parsed.contains("hmacWithSHA512") && text.contains("MAC | HMAC-SHA512"), "{text}");
    assert!(text.contains("Verified with the password | yes") && text.contains("Private key 'server'"), "{text}");
    // A store from Bouncy Castle's own tests, with every kind of entry.
    let kwp = std::fs::read(path.parent().unwrap().join("bouncycastle/kwpKeyStore.bcfks")).unwrap();
    let text = rows_text(&container::report(&kwp, Some("hello world")).unwrap());
    assert!(text.contains("Private key 'privkey'") && text.contains("Certificate 'trusted'") && text.contains("Secret key 'secret1'") && text.contains("Secret key 'secret2'"), "{text}");
    let blind = rows_text(&container::report(&bytes, None).unwrap());
    assert!(blind.contains("encrypted; give the password") && !blind.contains("server"), "{blind}");
}

/// Selected lint checks against certificates openssl builds to order. `openssl x509 -text`
/// confirms each fixture has the property, and where `openssl verify -x509_strict` enforces the
/// same rule it has to reject the certificate too.
#[test]
fn lint_findings_match_openssl_fixtures() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let ca_ext = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n";
    write(dir, "ca.ext", ca_ext.as_bytes());
    must(dir, "openssl", &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "ca.key"]);
    must(dir, "openssl", &["req", "-new", "-key", "ca.key", "-subj", "/CN=Lint Test CA/C=US", "-out", "ca.csr"]);
    must(dir, "openssl", &["x509", "-req", "-in", "ca.csr", "-signkey", "ca.key", "-days", "3000", "-extfile", "ca.ext", "-out", "ca.pem"]);
    must(dir, "openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ec.key"]);
    must(dir, "openssl", &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "small.key"]);

    // Signs a request for `subject` under the test CA with exactly these extensions.
    let issue = |name: &str, key: &str, subject: &str, days: &str, extensions: &str, extra: &[&str]| -> Vec<u8> {
        let (csr, ext, pem) = (format!("{name}.csr"), format!("{name}.ext"), format!("{name}.pem"));
        write(dir, &ext, extensions.as_bytes());
        must(dir, "openssl", &["req", "-new", "-key", key, "-subj", subject, "-out", &csr]);
        let mut args = vec!["x509", "-req", "-in", csr.as_str(), "-CA", "ca.pem", "-CAkey", "ca.key", "-days", days, "-extfile", ext.as_str(), "-out", pem.as_str()];
        if !extra.contains(&"-set_serial") {
            args.extend(["-set_serial", "0x1122334455667788990011"]);
        }
        args.extend_from_slice(extra);
        must(dir, "openssl", &args);
        keystore_studio_lib::util::pem_blocks(&std::fs::read_to_string(dir.join(&pem)).unwrap()).remove(0).der
    };
    let text = |name: &str| must(dir, "openssl", &["x509", "-in", &format!("{name}.pem"), "-noout", "-text"]);
    let strict = |name: &str| run(dir, "openssl", &["verify", "-x509_strict", "-CAfile", "ca.pem", &format!("{name}.pem")]);
    let ids = |der: &[u8], profile: &str| lint::lint(der, profile).unwrap().findings.iter().map(|f| f.id).collect::<Vec<_>>();
    let ids_ids = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n";
    let leaf = |san: &str| format!("keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n{ids_ids}");

    // Clean certificates: nothing to report, and openssl agrees they are well formed.
    let good = issue("good", "ec.key", "/CN=www.keystore-studio.org", "199", &leaf("DNS:www.keystore-studio.org"), &[]);
    assert_eq!(ids(&good, "private"), Vec::<&str>::new());
    assert!(strict("good").0, "{}", strict("good").1);
    let web = format!(
        "{}certificatePolicies=2.23.140.1.2.1\ncrlDistributionPoints=URI:http://crl.keystore-studio.org/ca.crl\nauthorityInfoAccess=caIssuers;URI:http://ca.keystore-studio.org/ca.der\n",
        leaf("DNS:www.keystore-studio.org")
    );
    let good_web = issue("goodweb", "ec.key", "/CN=www.keystore-studio.org", "90", &web, &[]);
    assert_eq!(ids(&good_web, "web"), Vec::<&str>::new());
    assert_eq!(lint::lint(&good_web, "auto").unwrap().profile, "private", "no CT timestamps");
    let ca_der = keystore_studio_lib::util::pem_blocks(&std::fs::read_to_string(dir.join("ca.pem")).unwrap()).remove(0).der;
    assert_eq!(ids(&ca_der, "private"), Vec::<&str>::new());

    // Missing authority key identifier.
    let no_aki = issue(
        "noaki",
        "ec.key",
        "/CN=a.keystore-studio.org",
        "90",
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:a.keystore-studio.org\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=none\n",
        &[],
    );
    assert!(!text("noaki").contains("Authority Key Identifier"));
    assert!(ids(&no_aki, "private").contains(&"authority_key_id_missing"));
    assert!(strict("noaki").1.contains("Missing Authority Key Identifier"), "{}", strict("noaki").1);

    // EC key with an encipherment bit.
    let ec_usage = issue("ecku", "ec.key", "/CN=a.keystore-studio.org", "90", &leaf("DNS:a.keystore-studio.org").replace("digitalSignature", "digitalSignature,keyEncipherment"), &[]);
    assert!(text("ecku").contains("Key Encipherment"));
    assert!(ids(&ec_usage, "private").contains(&"ec_encipherment"));

    // A purpose the key usage does not allow, and keyCertSign on a leaf.
    let wrong = issue("wrongku", "ec.key", "/CN=a.keystore-studio.org", "90", &leaf("DNS:a.keystore-studio.org").replace("digitalSignature", "keyCertSign"), &[]);
    let found = ids(&wrong, "private");
    assert!(found.contains(&"eku_key_usage") && found.contains(&"cert_sign_without_ca"), "{found:?}");
    assert!(!strict("wrongku").0);

    // Names: the common name is missing from the SAN, an underscore, an internal name, a private address.
    let names = issue("names", "ec.key", "/CN=other.keystore-studio.org", "90", &leaf("DNS:a_b.keystore-studio.org,DNS:db.internal,IP:10.0.0.1"), &[]);
    assert!(text("names").contains("DNS:a_b.keystore-studio.org, DNS:db.internal, IP Address:10.0.0.1"), "{}", text("names"));
    let found = ids(&names, "web");
    for id in ["common_name_not_in_san", "dns_name_syntax", "web_internal_name", "web_reserved_ip", "web_policies_missing", "web_no_revocation", "web_no_ca_issuers"] {
        assert!(found.contains(&id), "{id}: {found:?}");
    }
    let found = ids(&names, "private");
    assert!(found.contains(&"common_name_not_in_san") && !found.contains(&"web_internal_name"), "{found:?}");

    // No SAN at all, and a lifetime over both limits.
    let long = issue("long", "ec.key", "/CN=a.keystore-studio.org", "900", &format!("keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth,emailProtection\n{ids_ids}"), &[]);
    assert!(!text("long").contains("Subject Alternative Name"));
    let found = ids(&long, "web");
    for id in ["server_without_san", "web_validity", "web_eku_extra", "web_client_auth"] {
        assert!(found.contains(&id), "{id}: {found:?}");
    }
    assert!(ids(&long, "private").contains(&"private_validity"));

    // A weak key signed with SHA-1, a short serial.
    let weak = issue("weak", "small.key", "/CN=a.keystore-studio.org", "90", &leaf("DNS:a.keystore-studio.org"), &["-sha1", "-set_serial", "5"]);
    assert!(text("weak").contains("1024 bit") && text("weak").contains("sha1WithRSAEncryption"), "{}", text("weak"));
    let found = ids(&weak, "web");
    for id in ["weak_key", "weak_signature", "serial_short"] {
        assert!(found.contains(&id), "{id}: {found:?}");
    }

    // An empty subject needs a critical SAN.
    let empty = issue("empty", "ec.key", "/", "90", &leaf("DNS:a.keystore-studio.org"), &[]);
    assert!(ids(&empty, "private").contains(&"empty_subject_san_not_critical"));
    // OpenSSL accepts this one; its text shows the property: no subject, and no "critical" on the name.
    assert!(text("empty").contains("Subject: \n") && text("empty").contains("X509v3 Subject Alternative Name: \n"), "{}", text("empty"));

    // CA mistakes, one certificate each, which strict verification refuses as an issuer.
    for (name, extensions, id, openssl_says) in [
        ("bc", "basicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n", "basic_constraints_not_critical", ""),
        (
            "nocertsign",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n",
            "ca_without_cert_sign",
            "key usage does not include certificate signing",
        ),
        (
            "noski",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=none\nauthorityKeyIdentifier=keyid\n",
            "ca_subject_key_id_missing",
            "Missing Subject Key Identifier",
        ),
        ("noku", "basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n", "ca_without_key_usage", "CA cert does not include key usage extension"),
    ] {
        let sub_ca = issue(name, "ec.key", &format!("/CN=Sub {name}"), "900", extensions, &[]);
        let found = ids(&sub_ca, "private");
        assert!(found.contains(&id), "{name}: {found:?}");
        // A leaf under it, so openssl judges it as the CA it claims to be.
        // OpenSSL 3.0 refuses `keyid` under an issuer without a key identifier; later versions omit it.
        let mut under = leaf("DNS:u.keystore-studio.org");
        if name == "noski" {
            under = under.replace("authorityKeyIdentifier=keyid", "authorityKeyIdentifier=none");
        }
        write(dir, "under.ext", under.as_bytes());
        must(dir, "openssl", &["req", "-new", "-key", "ec.key", "-subj", "/CN=u.keystore-studio.org", "-out", "under.csr"]);
        must(dir, "openssl", &["x509", "-req", "-in", "under.csr", "-CA", &format!("{name}.pem"), "-CAkey", "ec.key", "-days", "30", "-extfile", "under.ext", "-out", "under.pem", "-set_serial", "7"]);
        let (ok, output) = run(dir, "openssl", &["verify", "-x509_strict", "-CAfile", "ca.pem", "-untrusted", &format!("{name}.pem"), "under.pem"]);
        if openssl_says.is_empty() {
            // OpenSSL does not enforce this one; its text shows the property.
            assert!(text(name).contains("X509v3 Basic Constraints: \n"), "{}", text(name));
        } else {
            assert!(!ok && output.contains(openssl_says), "{name}: {output}");
        }
    }

    // What this app issues by default passes.
    let p = pki();
    for entry in [&p.rsa, &p.ec, &p.inter, &p.root] {
        let der = entry::chain_der(entry).unwrap().remove(0);
        let report = lint::lint(&der, "private").unwrap();
        let errors: Vec<_> = report.findings.iter().filter(|f| f.severity == "error").collect();
        assert!(errors.is_empty(), "{}: {errors:?}", entry.alias);
    }
}

/// The names and contents of a ZIP's entries.
type ZipEntries = Vec<(String, Vec<u8>)>;

/// Writes a ZIP of these entries.
fn write_zip(path: &Path, entries: &[(String, Vec<u8>)]) {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    for (name, data) in entries {
        w.start_file(name.as_str(), zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap();
}

fn read_zip(path: &Path) -> Vec<(String, Vec<u8>)> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
    (0..archive.len())
        .map(|i| {
            let mut f = archive.by_index(i).unwrap();
            let name = String::from_utf8_lossy(f.name_raw()).to_string();
            let mut data = Vec::new();
            f.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

/// JAR verification against `jarsigner -verify` and `keytool -printcert -jarfile`, on archives
/// jarsigner signed (and this app), then tampered with in each of the ways that matter.
#[test]
fn jar_verification_agrees_with_jarsigner() {
    if !have("jarsigner") || !have("keytool") {
        eprintln!("skipping: jarsigner or keytool not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let long = format!("assets/{}/résumé.txt", "very-long-directory-name".repeat(4));
    let content: Vec<(String, Vec<u8>)> = vec![
        ("com/example/App.class".into(), vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]),
        (long.clone(), b"hello".to_vec()),
        ("META-INF/services/com.example.Service".into(), b"com.example.Impl\n".to_vec()),
        ("big.bin".into(), (0..300_000u32).map(|i| (i * 7) as u8).collect()),
    ];
    write_zip(&dir.join("app.jar"), &content);
    let genkey = |alias: &str, algorithm: &[&str]| {
        let mut args = vec!["-genkeypair", "-alias", alias, "-dname", "CN=Signer", "-validity", "30", "-keystore", "s.p12", "-storetype", "PKCS12", "-storepass", "interop-pw"];
        args.extend_from_slice(algorithm);
        must(dir, "keytool", &args);
    };
    genkey("rsa", &["-keyalg", "RSA", "-keysize", "2048"]);
    genkey("ec", &["-keyalg", "EC", "-groupname", "secp384r1"]);
    let sign = |input: &str, output: &str, alias: &str, extra: &[&str]| {
        let mut args = vec!["-keystore", "s.p12", "-storepass", "interop-pw", "-signedjar", output];
        args.extend_from_slice(extra);
        args.extend([input, alias]);
        must(dir, "jarsigner", &args);
    };
    sign("app.jar", "rsa.jar", "rsa", &[]);
    sign("app.jar", "ec.jar", "ec", &["-sectionsonly", "-digestalg", "SHA-384"]);
    sign("rsa.jar", "two.jar", "ec", &[]);
    let verify = |name: &str| jarverify::verify(dir.join(name).to_str().unwrap(), None).unwrap();
    let jarsigner = |name: &str| run(dir, "jarsigner", &["-verify", "-verbose", name]);

    for (name, signers) in [("rsa.jar", 1), ("ec.jar", 1), ("two.jar", 2)] {
        assert!(jarsigner(name).1.contains("jar verified"), "{}", jarsigner(name).1);
        let r = verify(name);
        assert_eq!((r.status, r.signed, r.total_files, r.signers.len()), ("verified", 4, 4, signers), "{name}: {r:?}");
        assert!(r.signers.iter().all(|s| s.valid && s.entries_covered == 4), "{r:?}");
        // The signer certificates keytool prints from the JAR.
        let printed = must(dir, "keytool", &["-printcert", "-jarfile", name]);
        for s in &r.signers {
            assert!(printed.contains(&s.certificates[0].sha256_fingerprint), "{name}: {}\n{printed}", s.certificates[0].sha256_fingerprint);
        }
    }

    // This app's own signature reads back too.
    let p = pki();
    jar::sign_jar(dir.join("app.jar").to_str().unwrap(), dir.join("ours.jar").to_str().unwrap(), &p.ed).unwrap();
    let r = verify("ours.jar");
    assert_eq!((r.status, r.signed), ("verified", 4), "{r:?}");

    let unsigned = verify("app.jar");
    assert_eq!((unsigned.status, unsigned.unsigned.count), ("unsigned", 4));
    assert!(jarsigner("app.jar").1.contains("jar is unsigned"));

    for base in ["rsa.jar", "ec.jar"] {
        let original = read_zip(&dir.join(base));
        let change = |name: &str, f: &dyn Fn(&mut ZipEntries)| {
            let mut entries = original.clone();
            f(&mut entries);
            write_zip(&dir.join(name), &entries);
        };
        let edit = |entries: &mut Vec<(String, Vec<u8>)>, name: &str, from: &str, to: &str| {
            let e = entries.iter_mut().find(|e| e.0.ends_with(name)).unwrap();
            let text = String::from_utf8(e.1.clone()).unwrap();
            assert!(text.contains(from), "{from} not in {text}");
            e.1 = text.replacen(from, to, 1).into_bytes();
        };

        change("changed.jar", &|e| e.iter_mut().find(|e| e.0 == "big.bin").unwrap().1[1234] ^= 1);
        let (ok, out) = jarsigner("changed.jar");
        assert!(!ok && out.contains("SHA") && out.contains("digest error"), "{base}: {out}");
        let r = verify("changed.jar");
        assert_eq!((r.status, r.modified.names.clone()), ("failed", vec!["big.bin".to_string()]), "{base}: {r:?}");

        change("added.jar", &|e| e.push(("extra.class".into(), b"added later".to_vec())));
        assert!(jarsigner("added.jar").1.contains("unsigned entries"), "{}", jarsigner("added.jar").1);
        let r = verify("added.jar");
        assert_eq!((r.status, r.unsigned.names.clone()), ("incomplete", vec!["extra.class".to_string()]), "{base}: {r:?}");

        change("removed.jar", &|e| e.retain(|e| e.0 != long));
        let r = verify("removed.jar");
        assert_eq!((r.missing.names.clone(), r.signed), (vec![long.clone()], 3), "{base}: {r:?}");

        // A new digest in the manifest to match changed content: the .SF no longer agrees.
        change("remanifested.jar", &|e| {
            e.iter_mut().find(|e| e.0 == "com/example/App.class").unwrap().1 = b"evil".to_vec();
            let digest = if base == "ec.jar" { keystore_studio_lib::pbe::HashAlg::Sha384.digest(b"evil") } else { keystore_studio_lib::util::sha256(b"evil") };
            let manifest = e.iter_mut().find(|e| e.0 == "META-INF/MANIFEST.MF").unwrap();
            let text = String::from_utf8(manifest.1.clone()).unwrap();
            let at = text.find("Name: com/example/App.class").unwrap();
            let value = text[at..].find("-Digest: ").unwrap() + at + "-Digest: ".len();
            let end = value + text[value..].find("\r\n\r\n").unwrap();
            manifest.1 = format!("{}{}{}", &text[..value], keystore_studio_lib::util::b64(&digest), &text[end..]).into_bytes();
        });
        let r = verify("remanifested.jar");
        assert_eq!(r.status, "failed", "{base}: {r:?}");
        assert_eq!(r.modified.names, ["com/example/App.class"], "{base}: {r:?}");
        assert!(!jarsigner("remanifested.jar").1.contains("jar verified.") || !jarsigner("remanifested.jar").0, "{}", jarsigner("remanifested.jar").1);

        change("sf.jar", &|e| edit(e, ".SF", "Created-By: ", "Created-By: x"));
        let r = verify("sf.jar");
        assert!(r.status == "failed" && !r.signers[0].valid, "{base}: {r:?}");
        assert!(!jarsigner("sf.jar").1.contains("jar verified."), "{}", jarsigner("sf.jar").1);
    }

    // Two entries of one name, and a local header that names another file than the directory.
    let bytes = std::fs::read(dir.join("rsa.jar")).unwrap();
    let mut entries = read_zip(&dir.join("rsa.jar"));
    entries.push(("bug.bin".into(), b"second".to_vec()));
    write_zip(&dir.join("dup.jar"), &entries);
    let patch = |data: &mut Vec<u8>, from: &[u8], to: &[u8], only_first: bool| {
        let mut i = 0;
        while i + from.len() <= data.len() {
            if &data[i..i + from.len()] == from {
                data[i..i + from.len()].copy_from_slice(to);
                if only_first {
                    break;
                }
            }
            i += 1;
        }
    };
    let mut dup = std::fs::read(dir.join("dup.jar")).unwrap();
    patch(&mut dup, b"bug.bin", b"big.bin", false);
    std::fs::write(dir.join("dup.jar"), &dup).unwrap();
    let r = verify("dup.jar");
    assert_eq!((r.status, r.ambiguous.names.clone()), ("failed", vec!["big.bin".to_string()]), "{r:?}");
    let mut local = bytes;
    patch(&mut local, b"big.bin", b"bug.bin", true);
    // The first occurrence of the name is the local header (the manifest is compressed).
    std::fs::write(dir.join("local.jar"), &local).unwrap();
    let r = verify("local.jar");
    assert_eq!((r.status, r.ambiguous.count), ("failed", 1), "{r:?}");
}

/// Tokens signed by `openssl dgst` verify with the pasted public key, certificate, JWK and JWK
/// set, in every asymmetric algorithm; this app's PS signatures verify in openssl.
#[test]
fn jwt_signatures_interop_with_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
    let d = tmp();
    let dir = d.path();
    must(dir, "openssl", &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "rsa.key"]);
    for (name, curve) in [("p256", "P-256"), ("p384", "P-384"), ("p521", "P-521")] {
        must(dir, "openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", &format!("ec_paramgen_curve:{curve}"), "-out", &format!("{name}.key")]);
    }
    must(dir, "openssl", &["genpkey", "-algorithm", "ED25519", "-out", "ed.key"]);
    for name in ["rsa", "p256", "p384", "p521", "ed"] {
        let key = format!("{name}.key");
        must(dir, "openssl", &["pkey", "-in", &key, "-pubout", "-out", &format!("{name}.pub")]);
        must(dir, "openssl", &["req", "-x509", "-new", "-key", &key, "-subj", &format!("/CN=jwt-{name}"), "-days", "5", "-out", &format!("{name}.crt")]);
    }
    let exp = keystore_studio_lib::util::now_ts() + 600;
    // An ECDSA signature from openssl is DER; JWS wants r and s side by side.
    let raw_ecdsa = |der: &[u8], width: usize| -> Vec<u8> {
        let (r, s) = yasna::parse_der(der, |reader| reader.read_sequence(|s| Ok((s.next().read_bigint_bytes()?.0, s.next().read_bigint_bytes()?.0)))).unwrap();
        [r, s]
            .iter()
            .flat_map(|v| {
                let v = keystore_studio_lib::util::trim_leading_zeros(v);
                [vec![0u8; width - v.len()], v.to_vec()].concat()
            })
            .collect()
    };
    let keys_by_alg =
        [("RS256", "rsa"), ("RS384", "rsa"), ("RS512", "rsa"), ("PS256", "rsa"), ("PS384", "rsa"), ("PS512", "rsa"), ("ES256", "p256"), ("ES384", "p384"), ("ES512", "p521"), ("EdDSA", "ed")];
    for (alg, name) in keys_by_alg {
        let input = format!("{}.{}", B64URL.encode(format!(r#"{{"alg":"{alg}"}}"#)), B64URL.encode(format!(r#"{{"sub":"x","exp":{exp}.5}}"#)));
        write(dir, "input", input.as_bytes());
        let key = format!("{name}.key");
        let digest = format!("-sha{}", &alg[alg.len() - 3..]);
        match &alg[..2] {
            "RS" | "ES" => {
                must(dir, "openssl", &["dgst", &digest, "-sign", &key, "-out", "sig", "input"]);
            }
            "PS" => {
                must(dir, "openssl", &["dgst", &digest, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", "-sign", &key, "-out", "sig", "input"]);
            }
            _ => {
                must(dir, "openssl", &["pkeyutl", "-sign", "-rawin", "-inkey", &key, "-in", "input", "-out", "sig"]);
            }
        }
        let mut sig = std::fs::read(dir.join("sig")).unwrap();
        if alg.starts_with("ES") {
            sig = raw_ecdsa(
                &sig,
                match alg {
                    "ES256" => 32,
                    "ES384" => 48,
                    _ => 66,
                },
            );
        }
        let token = format!("{input}.{}", B64URL.encode(&sig));
        let public = std::fs::read(dir.join(format!("{name}.pub"))).unwrap();
        let certificate = std::fs::read(dir.join(format!("{name}.crt"))).unwrap();
        let spki = keystore_studio_lib::util::pem_blocks(&String::from_utf8_lossy(&public)).remove(0).der;
        let jwk = keystore_studio_lib::keys::public_jwk_from_spki(&spki).unwrap();
        let other = keystore_studio_lib::keys::PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap().public_jwk().unwrap();
        let set = serde_json::json!({ "keys": [other, jwk] }).to_string();
        for material in [public.clone(), certificate, jwk.to_string().into_bytes(), set.into_bytes()] {
            let r = jwt::verify_with_key(&token, &material).unwrap();
            assert!(r.valid, "{alg}: {} / {}", r.message, String::from_utf8_lossy(&material));
        }
        // Tampered payload, a different key, and an HMAC forgery made from the public key.
        let tampered = format!("{}.{}.{}", token.split('.').next().unwrap(), B64URL.encode(r#"{"sub":"y"}"#), token.split('.').nth(2).unwrap());
        assert!(!jwt::verify_with_key(&tampered, &public).unwrap().valid);
        assert!(!jwt::verify_with_key(&token, other.to_string().as_bytes()).unwrap().valid);
        let forged_input = format!("{}.{}", B64URL.encode(r#"{"alg":"HS256"}"#), B64URL.encode(r#"{"sub":"x"}"#));
        for material in [public.clone(), jwk.to_string().into_bytes()] {
            let mac = keystore_studio_lib::pbe::HashAlg::Sha256.hmac(&material, forged_input.as_bytes());
            let r = jwt::verify_with_key(&format!("{forged_input}.{}", B64URL.encode(mac)), &material).unwrap();
            assert!(!r.valid && r.message.contains("shared-secret"), "{}", r.message);
        }
    }

    // A PS256 token from one key size of curve must not pass as another algorithm.
    let entry = ops::generate_key_pair(&kp_input("ps", "RSA", "", false), None).unwrap();
    write(dir, "ps.pub", entry.public_key_pem.as_ref().unwrap().as_bytes());
    for alg in ["PS256", "PS384", "PS512"] {
        let claims = jwt::JwtClaims { issuer: "i", subject: "s", audience: "a", validity_minutes: 5, custom_claims_json: "" };
        let token = jwt::sign(&claims, &entry, Some(alg)).unwrap();
        let (input, sig) = token.rsplit_once('.').unwrap();
        write(dir, "input", input.as_bytes());
        write(dir, "sig", &B64URL.decode(sig).unwrap());
        let digest = format!("-sha{}", &alg[2..]);
        let out = must(dir, "openssl", &["dgst", &digest, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", "-verify", "ps.pub", "-signature", "sig", "input"]);
        assert!(out.contains("Verified OK"), "{out}");
        assert!(jwt::verify(&token, &entry).unwrap().valid);
    }
}

/// File checksums and detached signatures against `openssl dgst` and `pkeyutl`, in both
/// directions.
#[test]
fn file_signatures_interop_with_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
    write(dir, "data.bin", &data);
    let file = dir.join("data.bin");
    let file = file.to_str().unwrap();
    let digests = filesign::digests(file).unwrap();
    assert_eq!(digests.size, data.len() as u64);
    for (flag, value) in [("-md5", &digests.md5), ("-sha1", &digests.sha1), ("-sha256", &digests.sha256), ("-sha384", &digests.sha384), ("-sha512", &digests.sha512)] {
        let out = must(dir, "openssl", &["dgst", flag, "-r", "data.bin"]);
        assert!(out.starts_with(value.as_str()), "{flag}: {out}");
    }
    for (name, algorithm) in [
        ("rsa", vec!["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
        ("p256", vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        ("p521", vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
        ("ed", vec!["-algorithm", "ED25519"]),
    ] {
        let (key, public) = (format!("{name}.key"), format!("{name}.pub"));
        let mut args = vec!["genpkey"];
        args.extend(&algorithm);
        args.extend(["-out", key.as_str()]);
        must(dir, "openssl", &args);
        must(dir, "openssl", &["pkey", "-in", &key, "-pubout", "-out", &public]);
        let private = keystore_studio_lib::keys::PrivateKey::from_bytes(&std::fs::read(dir.join(&key)).unwrap(), None).unwrap();
        let public_bytes = std::fs::read(dir.join(&public)).unwrap();
        let paddings: &[bool] = if name == "rsa" { &[false, true] } else { &[false] };
        for hash in ["SHA-256", "SHA-512"] {
            let flag = format!("-{}", hash.to_ascii_lowercase().replace('-', ""));
            for &pss in paddings {
                // Ours, checked by openssl.
                let out = dir.join("ours.sig");
                filesign::sign(file, out.to_str().unwrap(), &private, hash, pss, false).unwrap();
                let mut check = if name == "ed" {
                    vec!["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public.as_str(), "-sigfile", "ours.sig", "-in", "data.bin"]
                } else {
                    vec!["dgst", flag.as_str(), "-verify", public.as_str(), "-signature", "ours.sig", "data.bin"]
                };
                if pss {
                    check.splice(2..2, ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"]);
                }
                let output = must(dir, "openssl", &check);
                assert!(output.contains("Verified OK") || output.contains("Signature Verified Successfully"), "{name} {hash} {pss}: {output}");
                // openssl's, checked here. With PSS openssl picks the longest salt by default.
                let mut args = if name == "ed" {
                    vec!["pkeyutl", "-sign", "-rawin", "-inkey", key.as_str(), "-in", "data.bin", "-out", "theirs.sig"]
                } else {
                    vec!["dgst", flag.as_str(), "-sign", key.as_str(), "-out", "theirs.sig", "data.bin"]
                };
                if pss {
                    args.splice(2..2, ["-sigopt", "rsa_padding_mode:pss"]);
                }
                must(dir, "openssl", &args);
                let signature = std::fs::read(dir.join("theirs.sig")).unwrap();
                let r = filesign::verify(file, &signature, &public_bytes, hash, pss).unwrap();
                assert!(r.valid, "{name} {hash} {pss}: {}", r.message);
                let base64 = keystore_studio_lib::util::b64(&signature);
                assert!(filesign::verify(file, base64.as_bytes(), &public_bytes, hash, pss).unwrap().valid);
                write(dir, "other.bin", &data[..data.len() - 1]);
                assert!(!filesign::verify(dir.join("other.bin").to_str().unwrap(), &signature, &public_bytes, hash, pss).unwrap().valid);
            }
        }
    }
}

/// OpenSSH certificates decoded as `ssh-keygen -L` prints them, for every key and CA type.
#[test]
fn ssh_certificates_match_ssh_keygen() {
    if !have("ssh-keygen") {
        eprintln!("skipping: ssh-keygen not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let list = |file: &str| {
        let out = Command::new("ssh-keygen").args(["-L", "-f", file]).env("TZ", "UTC").current_dir(dir).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let keygen = |file: &str, kind: &[&str]| {
        let mut args = vec!["-q", "-N", "", "-C", "someone@host", "-f", file];
        args.extend_from_slice(kind);
        must(dir, "ssh-keygen", &args);
    };
    let kinds: [(&str, &[&str]); 5] =
        [("ed", &["-t", "ed25519"]), ("rsa", &["-t", "rsa", "-b", "2048"]), ("p256", &["-t", "ecdsa", "-b", "256"]), ("p384", &["-t", "ecdsa", "-b", "384"]), ("p521", &["-t", "ecdsa", "-b", "521"])];
    for (name, kind) in kinds {
        keygen(&format!("ca_{name}"), kind);
    }
    for (index, (name, kind)) in kinds.iter().enumerate() {
        keygen(name, kind);
        // Sign each key with a CA of another type.
        let ca = format!("ca_{}", kinds[(index + 1) % kinds.len()].0);
        let host = index % 2 == 1;
        let serial = if index == 0 { "18446744073709551615".to_string() } else { (index * 1000).to_string() };
        let public = format!("{name}.pub");
        let mut args = vec!["-q", "-s", ca.as_str(), "-I", "id for test", "-z", serial.as_str()];
        if host {
            args.extend(["-h", "-n", "web.example.test", "-V", "20260101000000Z:20360101000000Z"]);
        } else {
            args.extend(["-n", "alice,bob", "-O", "force-command=/bin/true", "-O", "source-address=10.0.0.0/8", "-O", "no-agent-forwarding", "-V", "20200101000000Z:20200201000000Z"]);
        }
        if ca == "ca_rsa" {
            args.extend(["-t", "rsa-sha2-256"]);
        }
        args.push(public.as_str());
        must(dir, "ssh-keygen", &args);
        let file = format!("{name}-cert.pub");
        let line = std::fs::read_to_string(dir.join(&file)).unwrap();
        let theirs = list(&file);
        let ours = sshcert::parse_line(line.trim()).unwrap();
        assert!(theirs.contains(&format!("Type: {} {} certificate", ours.key_type, ours.certificate_type)), "{theirs}");
        assert!(theirs.contains(&ours.public_key_fingerprint), "{} {theirs}", ours.public_key_fingerprint);
        assert!(theirs.contains(&ours.ca_fingerprint) && theirs.contains(&format!("(using {})", ours.signature_algorithm)), "{ours:?}\n{theirs}");
        assert!(theirs.contains(&format!("Key ID: \"{}\"", ours.key_id)), "{theirs}");
        assert!(theirs.contains(&format!("Serial: {}\n", ours.serial)), "{theirs}");
        assert_eq!(ours.serial, serial);
        // "2020-01-01T00:00:00" there, "2020-01-01 00:00:00 UTC" here.
        for time in [&ours.valid_after, &ours.valid_before] {
            assert!(theirs.contains(&time.replacen(' ', "T", 1).replace(" UTC", "")), "{time} {theirs}");
        }
        let section = |from: &str, to: &str| -> Vec<String> {
            let start = theirs.find(from).unwrap() + from.len();
            let end = if to.is_empty() { theirs.len() } else { theirs.find(to).unwrap() };
            theirs[start..end].lines().map(str::trim).filter(|l| !l.is_empty() && *l != "(none)").map(String::from).collect()
        };
        assert_eq!(ours.principals, section("Principals:", "Critical Options:"), "{theirs}");
        let join = |o: &sshcert::CertOption| if o.value.is_empty() { o.name.clone() } else { format!("{} {}", o.name, o.value) };
        assert_eq!(ours.critical_options.iter().map(join).collect::<Vec<_>>(), section("Critical Options:", "Extensions:"), "{theirs}");
        assert_eq!(ours.extensions.iter().map(join).collect::<Vec<_>>(), section("Extensions:", ""), "{theirs}");
        assert_eq!(ours.validity, if host { "current" } else { "expired" });
        assert_eq!(ours.signature_valid, Some(true), "{ours:?}");
        assert_eq!(ours.comment, "someone@host");
        // One flipped bit in the signed data and the signature no longer verifies.
        let mut words = line.split_whitespace();
        let (kind_word, data) = (words.next().unwrap(), words.next().unwrap());
        let mut blob = keystore_studio_lib::util::unb64(data).unwrap();
        let at = blob.windows(11).position(|w| w == b"id for test").unwrap();
        blob[at] ^= 1;
        let altered = format!("{kind_word} {}", keystore_studio_lib::util::b64(&blob));
        assert_eq!(sshcert::parse_line(&altered).unwrap().signature_valid, Some(false));
        // Examine shows it, and truncated data is an error rather than a panic.
        let examined = keystore_studio_lib::detect::examine(line.as_bytes(), None).unwrap();
        assert!(examined.ssh_certificate.is_some() && examined.title == "OpenSSH certificate", "{examined:?}");
        for end in (0..blob.len()).step_by(5) {
            assert!(sshcert::parse_blob(&blob[..end]).is_err());
        }
    }
    // A certificate that never expires.
    must(dir, "ssh-keygen", &["-q", "-s", "ca_ed", "-I", "forever", "ed.pub"]);
    let ours = sshcert::parse_line(std::fs::read_to_string(dir.join("ed-cert.pub")).unwrap().trim()).unwrap();
    assert!(list("ed-cert.pub").contains("Valid: forever"));
    assert_eq!((ours.valid_after.as_str(), ours.valid_before.as_str()), ("always", "forever"));
    assert!(ours.principals.is_empty());
}

/// Embedded SCTs read as `openssl x509 -text` prints them.
#[test]
fn scts_match_openssl_text() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let vector = |bytes: &[u8]| [(bytes.len() as u16).to_be_bytes().to_vec(), bytes.to_vec()].concat();
    // SerializedSCT: version, log id, timestamp, extensions, hash, signature algorithm, signature.
    let sct = |log: u8, millis: u64, hash: u8, algorithm: u8, signature: &[u8]| {
        let mut out = vec![0u8];
        out.extend((0..32).map(|i| log.wrapping_add(i)));
        out.extend(millis.to_be_bytes());
        out.extend(vector(&[]));
        out.extend([hash, algorithm]);
        out.extend(vector(signature));
        vector(&out)
    };
    let list = [sct(0x10, 1_700_000_000_123, 4, 3, &[0xAB; 70]), sct(0x90, 1_767_225_599_007, 4, 1, &[0xCD; 256])].concat();
    let list = vector(&list);
    // The extension value is an OCTET STRING holding the list.
    let value = yasna::construct_der(|w| w.write_bytes(&list));
    let extension = format!("1.3.6.1.4.1.11129.2.4.2=DER:{}", hex::encode(value));
    must(
        dir,
        "openssl",
        &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "k.pem", "-subj", "/CN=sct.test", "-days", "5", "-addext", &extension, "-out", "c.pem"],
    );
    let text = must(dir, "openssl", &["x509", "-in", "c.pem", "-noout", "-text"]);
    let der = keystore_studio_lib::util::pem_blocks(&std::fs::read_to_string(dir.join("c.pem")).unwrap()).remove(0).der;
    let certificate = x509::parse_certificate(&der).unwrap();
    let ext = certificate.extensions.iter().find(|x| x.oid == "1.3.6.1.4.1.11129.2.4.2").unwrap();
    assert_eq!(ext.scts.len(), text.matches("Signed Certificate Timestamp:").count(), "{text}");
    assert_eq!(ext.scts.len(), 2);
    // openssl wraps hex across indented lines.
    let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for s in &ext.scts {
        assert_eq!(s.version, 1);
        assert!(flat.contains(&format!("LogID:{}", s.log_id)), "{}\n{text}", s.log_id);
        assert!(flat.contains(&format!("Signature:{}{}", s.signature_algorithm, s.signature)), "{s:?}\n{text}");
        assert_eq!(s.extensions, "");
    }
    // "Nov 14 22:13:20.123 2023 GMT" there.
    for (ours, theirs) in [(&ext.scts[0].timestamp, "Nov 14 22:13:20.123 2023 GMT"), (&ext.scts[1].timestamp, "Dec 31 23:59:59.007 2025 GMT")] {
        assert!(text.contains(theirs), "{text}");
        let time = theirs.split_whitespace().nth(2).unwrap();
        assert!(ours.contains(time) && ours.contains(theirs.split_whitespace().nth(3).unwrap()), "{ours} {theirs}");
    }
}

/// Name constraints, policies, otherName and directory names, must-staple and custom extensions,
/// read by `openssl x509 -text` and enforced by `openssl verify`.
#[test]
fn issuance_extensions_read_and_enforced_by_openssl() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let root = ops::generate_key_pair(&kp_input("ext-root", "ECDSA", "P-384", true), None).unwrap();
    let mut ca_input = kp_input("constrained", "ECDSA", "P-256", true);
    ca_input.path_len = Some(0);
    ca_input.extra = IssueExtensions {
        permitted_names: vec!["DNS:corp.example".into(), "IP:10.0.0.0/8".into(), "email:corp.example".into(), "dirName:O=Keystore Studio, C=US".into(), "URI:.corp.example".into()],
        excluded_names: vec!["DNS:secret.corp.example".into(), "IP:10.9.0.0/16".into()],
        policies: vec!["1.3.6.1.4.1.99999.1 https://pki.corp.example/cps".into(), "anyPolicy".into()],
        custom: vec![CustomExtension { oid: "1.3.6.1.4.1.99999.2".into(), critical: false, der_hex: "0c 06 63 75 73 74 6f 6d".into() }],
        must_staple: false,
    };
    let ca = ops::generate_key_pair(&ca_input, Some(&root)).unwrap();
    let write_pem = |name: &str, entry: &KeystoreEntry| {
        write(dir, name, entry.certificate_chain[0].pem.as_bytes());
    };
    write_pem("root.pem", &root);
    write_pem("ca.pem", &ca);
    let text = must(dir, "openssl", &["x509", "-in", "ca.pem", "-noout", "-text"]);
    for needle in [
        "X509v3 Name Constraints: critical",
        "DNS:corp.example",
        "IP:10.0.0.0/255.0.0.0",
        "email:corp.example",
        "DirName:C = US, O = Keystore Studio",
        "URI:.corp.example",
        "DNS:secret.corp.example",
        "IP:10.9.0.0/255.255.0.0",
        "Policy: 1.3.6.1.4.1.99999.1",
        "CPS: https://pki.corp.example/cps",
        "Policy: X509v3 Any Policy",
        "1.3.6.1.4.1.99999.2",
        "..custom",
    ] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
    // OpenSSL 3.0 writes a Microsoft UPN as `UPN::value`, later versions as `UPN:value`.
    let openssl_text = |name: &str| must(dir, "openssl", &["x509", "-in", name, "-noout", "-text"]).replace("UPN::", "UPN:");
    let parsed = &ca.certificate_chain[0];
    let value = |oid: &str| parsed.extensions.iter().find(|x| x.oid == oid).unwrap_or_else(|| panic!("{oid}")).value.clone();
    assert!(value("2.5.29.32").contains("1.3.6.1.4.1.99999.1 (CPS: https://pki.corp.example/cps)"), "{}", value("2.5.29.32"));

    let verify = |name: &str| run(dir, "openssl", &["verify", "-CAfile", "root.pem", "-untrusted", "ca.pem", name]);
    let leaf = |alias: &str, sans: &[&str], staple: bool| {
        let mut input = kp_input(alias, "ECDSA", "P-256", false);
        input.subject_dn = format!("CN={alias}, O=Keystore Studio, C=US");
        input.sans = sans.iter().map(|s| s.to_string()).collect();
        input.extra.must_staple = staple;
        let e = ops::generate_key_pair(&input, Some(&ca)).unwrap();
        write_pem(&format!("{alias}.pem"), &e);
        e
    };
    let good = leaf("good", &["web.corp.example", "10.1.2.3", "ops@corp.example", "otherName:1.3.6.1.4.1.311.20.2.3;UTF8:alice@corp.example", "dirName:CN=Device 7, O=Keystore Studio, C=US"], true);
    let text = openssl_text("good.pem");
    for needle in ["UPN:alice@corp.example", "DirName:/C=US/O=Keystore Studio/CN=Device 7", "DNS:web.corp.example", "TLS Feature", "status_request"] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
    let sans = good.certificate_chain[0].sans.join(", ");
    assert!(sans.contains("othername:1.3.6.1.4.1.311.20.2.3:alice@corp.example") && sans.contains("DirName:"), "{sans}");
    assert!(good.certificate_chain[0].extensions.iter().any(|x| x.value == "status_request (OCSP must-staple)"));
    assert!(verify("good.pem").0, "{}", verify("good.pem").1);
    // Each constraint is enforced by openssl and by this app alike.
    for (alias, san, needle) in [
        ("outside", "www.other.example", "permitted subtree violation"),
        ("excluded", "db.secret.corp.example", "excluded subtree violation"),
        ("badip", "192.168.1.1", "permitted subtree violation"),
        ("exip", "10.9.1.1", "excluded subtree violation"),
        ("badmail", "x@other.example", "permitted subtree violation"),
        ("baddir", "dirName:CN=x, O=Else, C=US", "permitted subtree violation"),
    ] {
        let e = leaf(alias, &[san], false);
        let (ok, output) = verify(&format!("{alias}.pem"));
        assert!(!ok && output.contains(needle), "{alias}: {output}");
        let chain = entry::chain_der(&e).unwrap();
        let problems = x509::validate_chain(&chain[0], &chain[1..chain.len() - 1], &chain[chain.len() - 1..], None);
        assert!(!problems.is_empty(), "{alias} passed here");
    }

    // The same through a CSR, with the extensions set by the issuer.
    let requester = ops::generate_key_pair(&kp_input("requester", "RSA", "", false), None).unwrap();
    let csr = ops::generate_csr(
        &requester,
        &CsrOptions { subject_dn: Some("CN=req, O=Keystore Studio, C=US".into()), sans: Some(vec!["req.corp.example".into()]), signature_hash: None, challenge_password: None },
    )
    .unwrap();
    let mut input: SignCsrInput = serde_json::from_value(serde_json::json!({
        "csr_pem": csr.csr_pem, "subject_override": null, "validity_days": 30, "is_ca": false, "path_len": null,
        "sans": ["upn:bob@corp.example"],
        "extra": { "policies": ["1.3.6.1.4.1.99999.3"], "must_staple": true, "custom": [{ "oid": "1.3.6.1.4.1.99999.4", "critical": true, "der_hex": "0500" }] }
    }))
    .unwrap();
    let issued = ops::sign_csr(&input, &ca).unwrap();
    write(dir, "csr.pem", issued.certificate.pem.as_bytes());
    let text = openssl_text("csr.pem");
    for needle in ["UPN:bob@corp.example", "Policy: 1.3.6.1.4.1.99999.3", "status_request", "1.3.6.1.4.1.99999.4: critical"] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
    // The critical unknown extension makes openssl refuse it, as it should.
    assert!(verify("csr.pem").1.contains("unhandled critical extension"));
    // Mistakes are refused, not issued.
    input.extra.permitted_names = vec!["DNS:corp.example".into()];
    assert!(ops::sign_csr(&input, &ca).unwrap_err().contains("CA certificate only"));
    input.extra = IssueExtensions { custom: vec![CustomExtension { oid: "2.5.29.17".into(), critical: false, der_hex: "3000".into() }], ..Default::default() };
    assert!(ops::sign_csr(&input, &ca).unwrap_err().contains("already set"));
}

/// A template read off a certificate openssl made issues one whose extensions `openssl x509
/// -text` prints the same way.
#[test]
fn templates_from_openssl_certificates_reissue_the_same_extensions() {
    if !have("openssl") {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let d = tmp();
    let dir = d.path();
    let ext = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n\
        nameConstraints=critical,permitted;DNS:corp.example,permitted;IP:10.0.0.0/255.0.0.0,excluded;DNS:no.corp.example\n\
        certificatePolicies=1.3.6.1.4.1.99999.1,@pol\ncrlDistributionPoints=URI:http://crl.example/ca.crl\n\
        authorityInfoAccess=OCSP;URI:http://ocsp.example,caIssuers;URI:http://ca.example/ca.crt\n\
        1.3.6.1.4.1.99999.7=ASN1:UTF8String:kept\nsubjectKeyIdentifier=hash\n\
        [pol]\npolicyIdentifier=1.3.6.1.4.1.99999.2\nCPS.1=https://pki.example/cps\n";
    // The extensions in a section of their own, before the section the policy refers to.
    write(dir, "ca.cnf", format!("[v3]\n{ext}").as_bytes());
    must(dir, "openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "k.pem"]);
    must(dir, "openssl", &["req", "-new", "-key", "k.pem", "-subj", "/CN=Source CA/O=Org/OU=PKI/C=US", "-out", "source.csr"]);
    must(dir, "openssl", &["x509", "-req", "-in", "source.csr", "-signkey", "k.pem", "-days", "1825", "-extfile", "ca.cnf", "-extensions", "v3", "-out", "source.pem"]);
    let read = templates::from_certificate(&std::fs::read(dir.join("source.pem")).unwrap()).unwrap();
    let t = &read.template;
    assert_eq!((t.key.as_str(), t.validity_days, t.is_ca, t.path_len), ("ECDSA:P-384", 1825, true, Some(0)), "{t:?}");
    assert_eq!((t.organization.as_str(), t.organizational_unit.as_str(), t.country.as_str()), ("Org", "PKI", "US"));
    assert_eq!(t.extra.permitted_names, ["DNS:corp.example", "IP:10.0.0.0/8"]);
    assert_eq!(t.extra.policies, ["1.3.6.1.4.1.99999.1", "1.3.6.1.4.1.99999.2 https://pki.example/cps"]);
    assert_eq!(t.extra.custom.len(), 1, "{t:?} {:?}", read.notes);

    let input: GenerateKeyPairInput = serde_json::from_value(serde_json::json!({
        "alias": "copy", "algorithm": "ECDSA", "key_size": 0, "curve": "P-384", "signature_hash": null,
        "subject_dn": "CN=Source CA, OU=PKI, O=Org, C=US", "validity_days": t.validity_days, "is_ca": t.is_ca, "path_len": t.path_len,
        "key_usage": t.key_usage, "extended_key_usage": t.extended_key_usage, "labels": [],
        "crl_distribution_points": t.crl_distribution_points, "ocsp_urls": t.ocsp_urls, "ca_issuer_urls": t.ca_issuer_urls,
        "extra": t.extra,
    }))
    .unwrap();
    let copy = ops::generate_key_pair(&input, None).unwrap();
    write(dir, "copy.pem", copy.certificate_chain[0].pem.as_bytes());
    // Every extension block of the source, apart from the key identifiers, in the copy's text.
    let blocks = |file: &str| -> Vec<String> {
        let text = must(dir, "openssl", &["x509", "-in", file, "-noout", "-text"]);
        let start = text.find("X509v3 extensions:").unwrap();
        let end = text[start..].find("Signature Algorithm").unwrap() + start;
        let mut out: Vec<String> = Vec::new();
        for line in text[start..end].lines().skip(1) {
            let indent = line.len() - line.trim_start().len();
            if indent <= 12 {
                out.push(line.trim().to_string());
            } else if let Some(last) = out.last_mut() {
                last.push('\n');
                last.push_str(line.trim());
            }
        }
        out.retain(|b| !b.contains("Key Identifier"));
        out.sort();
        out
    };
    assert_eq!(blocks("copy.pem"), blocks("source.pem"));
}
