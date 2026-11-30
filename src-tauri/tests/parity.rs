//! PVK, SPKAC, stored passwords, re-issuing and the text form, against openssl and keytool.

mod common;

use common::openssl;
use keystore_studio_lib::keys::PrivateKey;
use keystore_studio_lib::model::*;
use keystore_studio_lib::{certtext, convert, detect, keystore, ops, pvk, spkac, x509};
use std::path::Path;
use std::process::Command;

fn write(dir: &Path, name: &str, data: impl AsRef<[u8]>) {
    std::fs::write(dir.join(name), data).unwrap();
}

/// openssl's PVK writer and reader, whose key derivation lives in the legacy provider.
fn pvk_openssl(dir: &Path, args: &[&str]) -> String {
    let mut all = vec!["rsa", "-provider", "legacy", "-provider", "default"];
    all.extend(args);
    openssl(dir, &all)
}

#[test]
fn pvk_files_are_byte_identical_to_openssls() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    for bits in ["2048", "3072"] {
        openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", &format!("rsa_keygen_bits:{bits}"), "-out", "k.pem"]);
        let key = PrivateKey::from_bytes(&std::fs::read(dir.join("k.pem")).unwrap(), None).unwrap();
        let public = openssl(dir, &["pkey", "-in", "k.pem", "-pubout"]);
        pvk_openssl(dir, &["-in", "k.pem", "-outform", "PVK", "-pvk-none", "-out", "none.pvk"]);
        let theirs = std::fs::read(dir.join("none.pvk")).unwrap();
        assert_eq!(pvk::encode(&key, None).unwrap(), theirs, "unencrypted");
        assert_eq!(pvk::decode(&theirs, None).unwrap().to_pkcs8_der().unwrap(), key.to_pkcs8_der().unwrap());
        for (flag, strong) in [("-pvk-strong", true), ("-pvk-weak", false)] {
            pvk_openssl(dir, &["-in", "k.pem", "-outform", "PVK", flag, "-passout", "pass:s3cret", "-out", "enc.pvk"]);
            let theirs = std::fs::read(dir.join("enc.pvk")).unwrap();
            assert!(pvk::is_encrypted(&theirs));
            assert_eq!(pvk::decode(&theirs, Some("s3cret")).unwrap().to_pkcs8_der().unwrap(), key.to_pkcs8_der().unwrap(), "{flag}");
            assert_eq!(pvk::decode(&theirs, Some("wrong")).err().unwrap(), "incorrect private key password");
            assert!(pvk::decode(&theirs, None).err().unwrap().contains("enter its password"));
            if strong {
                assert_eq!(pvk::encode_with(&key, Some("s3cret"), &theirs[24..40]).unwrap(), theirs, "{flag}");
            }
        }
        // A fresh encrypted file of ours opens in openssl.
        write(dir, "ours.pvk", convert::private_key(&std::fs::read(dir.join("k.pem")).unwrap(), None, "pvk", Some("other pw"), "").unwrap().bytes);
        assert_eq!(pvk_openssl(dir, &["-inform", "PVK", "-in", "ours.pvk", "-passin", "pass:other pw", "-pubout"]), public);
        assert_eq!(convert::public_key(&std::fs::read(dir.join("ours.pvk")).unwrap(), Some("other pw"), "pem", "").unwrap().bytes, public.replace("\r\n", "\n").into_bytes());
    }
    // Damaged input is an error, never a panic.
    let good = std::fs::read(dir.join("none.pvk")).unwrap();
    for end in 0..good.len() {
        assert!(pvk::decode(&good[..end], None).is_err());
    }
    for i in 0..64 {
        let mut bad = good.clone();
        bad[i] ^= 0xFF;
        let _ = pvk::decode(&bad, Some("x"));
    }
    let ec = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
    assert!(pvk::encode(&ec, None).unwrap_err().contains("RSA"));
}

#[test]
fn spkac_is_decoded_as_openssl_writes_it() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "k.pem"]);
    let public = openssl(dir, &["pkey", "-in", "k.pem", "-pubout"]);
    for (digest, name) in [(None, "MD5withRSA"), (Some("sha256"), "SHA256withRSA")] {
        let mut args = vec!["spkac", "-key", "k.pem", "-challenge", "a challenge 42", "-out", "s.txt"];
        if let Some(digest) = digest {
            args.extend(["-digest", digest]);
        }
        openssl(dir, &args);
        openssl(dir, &["spkac", "-in", "s.txt", "-verify", "-noout"]);
        let text = std::fs::read_to_string(dir.join("s.txt")).unwrap();
        let s = spkac::parse_text(&text).unwrap();
        assert_eq!((s.challenge.as_str(), s.signature_algorithm.as_str(), s.signature_valid), ("a challenge 42", name, Some(true)));
        assert_eq!(keystore_studio_lib::util::to_pem("PUBLIC KEY", &s.spki).trim(), public.trim());
        let r = detect::examine(text.as_bytes(), None).unwrap();
        assert_eq!(r.title, "Netscape SPKAC");
        assert!(r.summary.contains("a challenge 42") && r.summary.contains("signature valid"), "{}", r.summary);
        assert_eq!(r.warnings.iter().any(|w| w.contains("MD5")), digest.is_none());
        // The bare base64 and the DER are recognised too.
        let b64 = spkac::base64_of(&text).unwrap();
        for input in [b64.clone().into_bytes(), keystore_studio_lib::util::unb64(&b64).unwrap()] {
            assert_eq!(detect::examine(&input, None).unwrap().title, "Netscape SPKAC");
        }
        // A changed challenge breaks the signature.
        let mut der = keystore_studio_lib::util::unb64(&b64).unwrap();
        let at = der.windows(9).position(|w| w == b"challenge").unwrap();
        der[at] = b'C';
        assert_eq!(spkac::parse(&der).unwrap().signature_valid, Some(false));
    }
}

#[test]
fn stored_passwords_interop_with_keytool() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    // Reads a SecretKey entry with the JDK and prints its algorithm and bytes.
    write(
        dir,
        "Read.java",
        "import java.security.*; import java.io.*;
public class Read { public static void main(String[] a) throws Exception {
  KeyStore ks = KeyStore.getInstance(a[1]); ks.load(new FileInputStream(a[0]), \"changeit\".toCharArray());
  Key k = ks.getKey(a[2], \"changeit\".toCharArray()); System.out.print(k.getAlgorithm()+\"|\"+new String(k.getEncoded(),\"US-ASCII\"));
}}",
    );
    let secret = "S3cr3t Pass!~ {with} \"quotes\"";
    let input: GenerateSecretKeyInput = serde_json::from_value(serde_json::json!({ "alias": "mypw", "algorithm": "PBEWithMD5AndDES", "key_size": 0, "custom_hex": hex::encode(secret) })).unwrap();
    let entry = ops::generate_secret_key(&input).unwrap();
    for (format, kind, file) in [(keystore::Format::Pkcs12, "PKCS12", "o.p12"), (keystore::Format::Jceks, "JCEKS", "o.jceks")] {
        let path = dir.join(file);
        let ks = KeystoreFile { entries: vec![entry.clone()], ..Default::default() };
        keystore::save(&ks, path.to_str().unwrap(), "changeit", format).unwrap();
        let out = Command::new("java").current_dir(dir).args(["Read.java", file, kind, "mypw"]).env("JAVA_TOOL_OPTIONS", "").output().expect("java runs");
        assert_eq!(String::from_utf8_lossy(&out.stdout), format!("PBEWithMD5AndDES|{secret}"), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let listed = Command::new("keytool").current_dir(dir).args(["-list", "-keystore", file, "-storetype", kind, "-storepass", "changeit"]).output().unwrap();
        assert!(String::from_utf8_lossy(&listed.stdout).contains("SecretKeyEntry"));
        // And what keytool stores reads back here.
        let theirs = format!("k-{file}");
        let mut child = Command::new("keytool")
            .current_dir(dir)
            .args(["-importpass", "-alias", "theirs", "-keystore", &theirs, "-storetype", kind, "-storepass", "changeit", "-keypass", "changeit"])
            .env("JAVA_TOOL_OPTIONS", "")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(b"from-keytool-9\nfrom-keytool-9\n").unwrap();
        }
        let done = child.wait_with_output().unwrap();
        assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
        let opened = keystore::open(dir.join(&theirs).to_str().unwrap(), "changeit", &Default::default()).unwrap();
        let e = &opened.entries[0];
        assert_eq!(e.algorithm, "PBEWithMD5AndDES", "{kind}");
        assert_eq!(hex::decode(e.secret_key_hex.as_ref().unwrap()).unwrap(), b"from-keytool-9");
    }
    let bad: GenerateSecretKeyInput = serde_json::from_value(serde_json::json!({ "alias": "x", "algorithm": "PBEWithMD5AndDES", "key_size": 0, "custom_hex": hex::encode("naïve") })).unwrap();
    assert!(ops::generate_secret_key(&bad).unwrap_err().contains("ASCII"));
}

fn kp(alias: &str, algorithm: &str, is_ca: bool, issuer: Option<&KeystoreEntry>) -> KeystoreEntry {
    let input: GenerateKeyPairInput = serde_json::from_value(serde_json::json!({
        "alias": alias, "algorithm": algorithm, "key_size": 2048, "curve": "P-256", "common_name": format!("{alias}.test"),
        "validity_days": 400, "is_ca": is_ca, "path_len": null, "sans": if is_ca { vec![] } else { vec![format!("{alias}.test")] },
        "crl_distribution_points": ["http://old.test/old.crl"],
    }))
    .unwrap();
    ops::generate_key_pair(&input, issuer).unwrap()
}

#[test]
fn cross_signed_and_reissued_certificates_verify_with_openssl() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let old_root = kp("old-root", "ECDSA", true, None);
    let new_root = kp("new-root", "RSA", true, None);
    let sub = kp("sub", "ECDSA", true, Some(&old_root));
    let leaf = kp("leaf", "ECDSA", false, Some(&sub));
    let cross: CrossSignInput =
        serde_json::from_value(serde_json::json!({ "certificate_pem": sub.certificate_chain[0].pem, "signature_hash": "SHA256-PSS", "crl_distribution_points": ["http://new.test/new.crl"] })).unwrap();
    let signed = ops::cross_sign(&cross, &new_root).unwrap();
    let (old, new) = (&sub.certificate_chain[0], &signed.certificate);
    assert_eq!((&new.subject, &new.spki_sha256, &new.subject_key_id, new.not_before, new.not_after), (&old.subject, &old.spki_sha256, &old.subject_key_id, old.not_before, old.not_after));
    assert_eq!(new.issuer, new_root.certificate_chain[0].subject);
    assert_eq!(new.crl_distribution_points, ["http://new.test/new.crl"]);
    assert_ne!(new.serial_number, old.serial_number);
    write(dir, "new.pem", &new_root.certificate_chain[0].pem);
    write(dir, "oldroot.pem", &old_root.certificate_chain[0].pem);
    write(dir, "cross.pem", &new.pem);
    write(dir, "sub.pem", &old.pem);
    write(dir, "leaf.pem", &leaf.certificate_chain[0].pem);
    // The same leaf now chains to both roots.
    openssl(dir, &["verify", "-x509_strict", "-CAfile", "new.pem", "-untrusted", "cross.pem", "leaf.pem"]);
    openssl(dir, &["verify", "-CAfile", "oldroot.pem", "-untrusted", "sub.pem", "leaf.pem"]);
    // A certificate openssl made, given new dates.
    openssl(dir, &["req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", "f.key", "-subj", "/CN=foreign", "-days", "2", "-addext", "subjectAltName=DNS:foreign.test", "-out", "f.pem"]);
    let again: CrossSignInput = serde_json::from_value(serde_json::json!({ "certificate_pem": std::fs::read_to_string(dir.join("f.pem")).unwrap(), "validity_days": 30, "path_len": null })).unwrap();
    let reissued = ops::cross_sign(&CrossSignInput { path_len: Some(0), ..again }, &new_root).unwrap();
    write(dir, "re.pem", &reissued.certificate.pem);
    openssl(dir, &["verify", "-CAfile", "new.pem", "re.pem"]);
    let text = openssl(dir, &["x509", "-in", "re.pem", "-noout", "-text"]);
    assert!(text.contains("DNS:foreign.test") && text.contains("pathlen:0") && !text.contains("old.test"), "{text}");
    assert!((reissued.certificate.not_after - reissued.certificate.not_before) / 86_400 == 30);
    // An issuer that is not a CA cannot cross-sign.
    assert!(ops::cross_sign(&cross, &leaf).is_err());
}

#[test]
fn text_form_matches_openssl_x509_text() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    // The layout followed is OpenSSL 4's.
    if !openssl(dir, &["version"]).starts_with("OpenSSL 4") {
        eprintln!("skipping: needs OpenSSL 4");
        return;
    }
    write(
        dir,
        "ext.cnf",
        "basicConstraints=critical,CA:TRUE,pathlen:2\nkeyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyAgreement,keyCertSign,cRLSign\nextendedKeyUsage=codeSigning,serverAuth,clientAuth,emailProtection,timeStamping,OCSPSigning,1.2.3.9\nsubjectAltName=DNS:a.test,DNS:b.test,IP:10.0.0.1,IP:2001:db8::1,email:x@a.test,URI:https://a.test/x\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\ncrlDistributionPoints=URI:http://a.test/c.crl\nauthorityInfoAccess=OCSP;URI:http://ocsp.test,caIssuers;URI:http://a.test/ca.crt\n1.2.3.4=ASN1:UTF8String:hello\n",
    );
    let keys: [(&str, &[&str]); 7] = [
        ("rsa", &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
        ("rsa3072", &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]),
        ("p256", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        ("p384", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]),
        ("p521", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
        ("k1", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"]),
        ("ed", &["-algorithm", "ED25519"]),
    ];
    let mut compared = 0;
    let mut check = |dir: &Path, file: &str| {
        let theirs = openssl(dir, &["x509", "-in", file, "-noout", "-text"]);
        let der = x509::certificates_from_bytes(&std::fs::read(dir.join(file)).unwrap()).unwrap().remove(0);
        assert_eq!(certtext::render(&der).unwrap(), theirs, "{file}");
        compared += 1;
    };
    for (name, args) in keys {
        let mut all = vec!["genpkey"];
        all.extend(args);
        all.extend(["-out", "k.pem"]);
        openssl(dir, &all);
        openssl(dir, &["req", "-new", "-key", "k.pem", "-subj", "/C=US/ST=CA/L=Town/O=Org, Inc./OU=Unit/CN=a.test/emailAddress=a@a.test", "-out", "r.csr"]);
        openssl(dir, &["x509", "-req", "-in", "r.csr", "-key", "k.pem", "-days", "30", "-extfile", "ext.cnf", "-out", "c.pem"]);
        check(dir, "c.pem");
        // Short serial, a date past 2050, non-ASCII and multi-valued names.
        openssl(dir, &["req", "-x509", "-new", "-key", "k.pem", "-utf8", "-multivalue-rdn", "-subj", &format!("/CN=Zoë {name}+OU=two/O=x"), "-set_serial", "4660", "-days", "30000", "-out", "s.pem"]);
        check(dir, "s.pem");
    }
    openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "k.pem"]);
    openssl(dir, &["req", "-x509", "-new", "-key", "k.pem", "-subj", "/CN=pss", "-days", "3", "-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48", "-out", "pss.pem"]);
    assert_eq!(compared, 14);
    // RSASSA-PSS parameters are indented differently by openssl: the same lines are there.
    let theirs = openssl(dir, &["x509", "-in", "pss.pem", "-noout", "-text"]);
    let der = x509::certificates_from_bytes(&std::fs::read(dir.join("pss.pem")).unwrap()).unwrap().remove(0);
    let ours = certtext::render(&der).unwrap();
    for line in ["Signature Algorithm: rsassaPss", "Hash Algorithm: sha384", "Mask Algorithm: mgf1 with sha384", "Salt Length: 0x30", "Trailer Field: 0x01 (default)"] {
        assert!(theirs.contains(line) && ours.contains(line), "{line}\n{ours}");
    }
    // Other extensions are still listed, and the export and converter give the same text.
    openssl(dir, &["req", "-x509", "-new", "-key", "k.pem", "-subj", "/CN=nc", "-days", "3", "-addext", "nameConstraints=critical,permitted;DNS:a.test", "-out", "nc.pem"]);
    let pem = std::fs::read(dir.join("nc.pem")).unwrap();
    let out = convert::certificates(&pem, "text", false).unwrap();
    let text = String::from_utf8(out.bytes).unwrap();
    assert!(text.contains("Name Constraints") && text.contains("a.test") && out.extension == "txt", "{text}");
}
