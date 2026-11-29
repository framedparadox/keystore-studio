//! CMS EnvelopedData and AuthEnvelopedData against `openssl cms`, in both directions.

mod common;

use common::openssl;
use keystore_studio_lib::cmsenc::{self, EncryptOptions};
use keystore_studio_lib::keys::PrivateKey;
use keystore_studio_lib::x509;
use std::path::Path;
use std::process::Command;

/// `<name>.key` and a self-signed `<name>.pem`.
fn identity(dir: &Path, name: &str, algorithm: &[&str]) -> (PrivateKey, Vec<u8>) {
    let (key, cert) = (format!("{name}.key"), format!("{name}.pem"));
    let mut args = vec!["genpkey"];
    args.extend(algorithm);
    args.extend(["-out", key.as_str()]);
    openssl(dir, &args);
    openssl(dir, &["req", "-x509", "-new", "-key", &key, "-subj", &format!("/CN={name}"), "-days", "5", "-addext", "subjectKeyIdentifier=hash", "-out", &cert]);
    let key = PrivateKey::from_bytes(&std::fs::read(dir.join(key)).unwrap(), None).unwrap();
    let cert = x509::certificates_from_bytes(&std::fs::read(dir.join(cert)).unwrap()).unwrap().remove(0);
    (key, cert)
}

const KINDS: [(&str, &[&str]); 4] = [
    ("rsa", &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
    ("p256", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
    ("p384", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]),
    ("p521", &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
];

fn payload() -> Vec<u8> {
    (0..300_001u32).map(|i| (i * 7 % 256) as u8).collect()
}

#[test]
fn openssl_decrypts_what_is_encrypted_here() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let ids: Vec<_> = KINDS.iter().map(|(name, args)| (*name, identity(dir, name, args))).collect();
    let content = payload();
    for cipher in ["aes-256-cbc", "aes-128-cbc", "aes-256-gcm", "aes-128-gcm"] {
        for oaep in [true, false] {
            let all: Vec<Vec<u8>> = ids.iter().map(|(_, (_, c))| c.clone()).collect();
            let out = cmsenc::encrypt(&content, &all, &EncryptOptions { cipher: cipher.into(), oaep }).unwrap();
            assert_eq!(out.info.recipients.len(), 4);
            assert_eq!(out.info.authenticated, cipher.ends_with("gcm"));
            std::fs::write(dir.join("m.der"), &out.bytes).unwrap();
            for (name, (key, cert)) in &ids {
                openssl(dir, &["cms", "-decrypt", "-binary", "-inform", "DER", "-in", "m.der", "-recip", &format!("{name}.pem"), "-inkey", &format!("{name}.key"), "-out", "plain"]);
                assert_eq!(std::fs::read(dir.join("plain")).unwrap(), content, "{cipher} oaep={oaep} {name}");
                assert_eq!(*cmsenc::decrypt(&out.bytes, key, Some(cert)).unwrap(), content);
            }
        }
    }
    // S/MIME as openssl reads it, and PEM.
    let out = cmsenc::encrypt(b"mail body\r\n", &[ids[0].1.1.clone()], &EncryptOptions::default()).unwrap();
    std::fs::write(dir.join("m.eml"), cmsenc::to_smime(&out.bytes, false)).unwrap();
    openssl(dir, &["cms", "-decrypt", "-binary", "-in", "m.eml", "-recip", "rsa.pem", "-inkey", "rsa.key", "-out", "plain"]);
    assert_eq!(std::fs::read(dir.join("plain")).unwrap(), b"mail body\r\n");
    for form in [cmsenc::to_smime(&out.bytes, false), cmsenc::to_cms_pem(&out.bytes), keystore_studio_lib::util::b64(&out.bytes)] {
        assert_eq!(cmsenc::input_der(form.as_bytes()).unwrap(), out.bytes);
    }
}

#[test]
fn messages_openssl_encrypts_open_here() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let content = payload();
    std::fs::write(dir.join("data"), &content).unwrap();
    let ids: Vec<_> = KINDS.iter().map(|(name, args)| (*name, identity(dir, name, args))).collect();
    let mut cases = 0;
    for (name, (key, cert)) in &ids {
        let variants: &[&[&str]] = if *name == "rsa" {
            &[&[], &["-keyopt", "rsa_padding_mode:oaep"], &["-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha384", "-keyopt", "rsa_mgf1_md:sha256"], &["-keyid"]]
        } else {
            &[&[], &["-keyopt", "ecdh_kdf_md:sha256"], &["-keyopt", "ecdh_kdf_md:sha512", "-aes128-wrap"], &["-keyid"]]
        };
        for variant in variants {
            for cipher in ["-aes-128-cbc", "-aes-192-cbc", "-aes-256-cbc", "-aes-128-gcm", "-aes-256-gcm", "-des-ede3-cbc"] {
                // Definite DER, openssl's indefinite-length streaming form, and S/MIME.
                for form in [&["-outform", "DER"][..], &["-outform", "DER", "-stream", "-indef"], &["-outform", "SMIME"]] {
                    let recipient = format!("{name}.pem");
                    let mut args = vec!["cms", "-encrypt", "-binary", "-in", "data", "-out", "m", cipher];
                    args.extend(form);
                    // -keyopt applies to the recipient named before it.
                    args.extend(["-recip", recipient.as_str()]);
                    args.extend(*variant);
                    // For 3DES content openssl would wrap the key with 3DES too, which is not
                    // supported here: ask for AES key wrap.
                    if cipher == "-des-ede3-cbc" && *name != "rsa" && !variant.contains(&"-aes128-wrap") {
                        args.push("-aes256-wrap");
                    }
                    openssl(dir, &args);
                    let message = cmsenc::input_der(&std::fs::read(dir.join("m")).unwrap()).unwrap();
                    let plain = cmsenc::decrypt(&message, key, Some(cert)).unwrap_or_else(|e| panic!("{name} {variant:?} {cipher} {form:?}: {e}"));
                    assert_eq!(*plain, content, "{name} {variant:?} {cipher} {form:?}");
                    // Without the certificate every recipient is tried.
                    assert_eq!(*cmsenc::decrypt(&message, key, None).unwrap(), content);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 4 * 4 * 6 * 3);
    // Several recipients, each opens it; a stranger does not.
    openssl(dir, &["cms", "-encrypt", "-binary", "-in", "data", "-out", "m", "-outform", "DER", "-aes-256-cbc", "rsa.pem", "p256.pem", "p384.pem"]);
    let message = std::fs::read(dir.join("m")).unwrap();
    let info = cmsenc::inspect(&message).unwrap();
    assert_eq!((info.content_cipher.as_str(), info.recipients.len()), ("AES-256-CBC", 3));
    let printed = openssl(dir, &["cms", "-cmsout", "-print", "-inform", "DER", "-in", "m"]);
    for r in &info.recipients {
        assert!(r.serial_number.is_some() && printed.contains("keyEncryptionAlgorithm"), "{r:?}");
    }
    for (key, cert) in ids.iter().take(3).map(|(_, i)| (&i.0, &i.1)) {
        assert_eq!(*cmsenc::decrypt(&message, key, Some(cert)).unwrap(), content);
    }
    let (stranger, cert) = identity(dir, "stranger", KINDS[0].1);
    assert!(cmsenc::decrypt(&message, &stranger, Some(&cert)).is_err());
    assert!(cmsenc::decrypt(&message, &ids[3].1.0, Some(&ids[3].1.1)).is_err());
}

#[test]
fn altered_and_hostile_messages_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let (key, cert) = identity(dir, "p256", KINDS[1].1);
    let content = b"short secret message".to_vec();
    for cipher in ["aes-256-gcm", "aes-256-cbc"] {
        let out = cmsenc::encrypt(&content, std::slice::from_ref(&cert), &EncryptOptions { cipher: cipher.into(), oaep: true }).unwrap();
        for i in 0..out.bytes.len() {
            let mut bytes = out.bytes.clone();
            bytes[i] ^= 0x40;
            // An authenticated message never opens to anything but the original.
            if let Ok(plain) = cmsenc::decrypt(&bytes, &key, Some(&cert))
                && cipher.ends_with("gcm")
            {
                assert_eq!(*plain, content, "byte {i}");
            }
        }
        for end in 0..out.bytes.len() {
            assert!(cmsenc::decrypt(&out.bytes[..end], &key, Some(&cert)).is_err(), "truncated at {end}");
        }
    }
    // A signed message is not an encrypted one.
    openssl(dir, &["cms", "-sign", "-signer", "p256.pem", "-inkey", "p256.key", "-in", "p256.pem", "-outform", "DER", "-out", "s"]);
    assert!(cmsenc::inspect(&std::fs::read(dir.join("s")).unwrap()).unwrap_err().contains("not a CMS EnvelopedData"));
    // A password recipient is named, not opened.
    let out = Command::new("openssl").current_dir(dir).args(["cms", "-encrypt", "-binary", "-in", "p256.pem", "-pwri_password", "x", "-aes-256-cbc", "-outform", "DER", "-out", "p"]).output().unwrap();
    if out.status.success() {
        let info = cmsenc::inspect(&std::fs::read(dir.join("p")).unwrap()).unwrap();
        assert!(info.recipients[0].kind.starts_with("password"), "{info:?}");
    }
    assert!(cmsenc::encrypt(b"x", &[], &EncryptOptions::default()).is_err());
}
