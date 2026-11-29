//! PuTTY key files against files written by PuTTY.
//!
//! `tests/fixtures/ppk/` holds the test keys of the RustCrypto `ssh-key` crate (Apache-2.0 or MIT):
//! each `.ppk` (version 3) or `.ppk2` (version 2) file beside the same key in OpenSSH or PKCS#8 DER format.
//! The two vectors below are from `testPPKLoadSave` in PuTTY's `test/cryptsuite.py` (MIT licence).
//! `puttygen` itself is not needed: writing is checked by reproducing those files byte for byte.

use keystore_studio_lib::keys::PrivateKey;
use keystore_studio_lib::{convert, detect, keys, ppk};
use std::path::PathBuf;

const PUTTY_CLEAR: &str = "PuTTY-User-Key-File-2: ssh-ed25519
Encryption: none
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
AAAAIGvvIpl8jyqn8Xufkw6v3FnEGtXF3KWw55AP3/AGEBpY
Private-MAC: 2a629acfcfbe28488a1ba9b6948c36406bc28422
";
const PUTTY_ENCRYPTED: &str = "PuTTY-User-Key-File-2: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
4/jKlTgC652oa9HLVGrMjHZw7tj0sKRuZaJPOuLhGTvb25Jzpcqpbi+Uf+y+uo+Z
Private-MAC: 5b1f6f4cc43eb0060d2c3e181bc0129343adba2b
";

/// (PPK file, matching private-key fixture, password)
const FIXTURES: &[(&str, &str, Option<&str>)] = &[
    ("id_dsa_1024.ppk", "id_dsa_1024", None),
    ("id_dsa_1024_enc.ppk", "id_dsa_1024", Some("123")),
    ("id_ecdsa_p256.ppk", "id_ecdsa_p256", None),
    ("id_ecdsa_p256_enc.ppk", "id_ecdsa_p256", Some("123")),
    ("id_ed25519.ppk", "id_ed25519.der", None),
    ("id_ed25519_enc.ppk", "id_ed25519.der", Some("123")),
    ("id_rsa_3072.ppk", "id_rsa_3072", None),
    ("id_rsa_3072_enc.ppk", "id_rsa_3072", Some("123")),
    ("id_rsa_3072.ppk2", "id_rsa_3072", None),
    ("id_rsa_3072_enc.ppk2", "id_rsa_3072", Some("123")),
];

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ppk").join(name)).unwrap()
}

fn fixture(name: &str) -> String {
    String::from_utf8(fixture_bytes(name)).unwrap().replace("\r\n", "\n")
}

#[test]
fn putty_files_open_and_hold_the_same_keys_as_their_private_key_forms() {
    for (file, key_file, password) in FIXTURES {
        let opened = ppk::decode(fixture(file).as_bytes(), *password).unwrap_or_else(|e| panic!("{file}: {e}"));
        let expected_bytes = fixture_bytes(key_file);
        let expected = PrivateKey::from_bytes(&expected_bytes, None).unwrap_or_else(|e| panic!("{key_file}: {e}"));
        assert_eq!(opened.comment, "user@example.com", "{file}");
        assert_eq!(opened.key.public_key_der().unwrap(), expected.public_key_der().unwrap(), "{file}");
        // The private halves agree as well, not only the public ones.
        assert_eq!(*opened.key.to_pkcs8_der().map(zeroize::Zeroizing::new).unwrap(), expected.to_pkcs8_der().unwrap(), "{file}");
    }
}

#[test]
fn writing_reproduces_putty_files_byte_for_byte() {
    for (file, key_file, password) in FIXTURES {
        let original = fixture(file);
        let envelope = ppk::Envelope::parse(&original).unwrap();
        // From the independent key fixture, so nothing read from the file under test is written back.
        let key = PrivateKey::from_bytes(&fixture_bytes(key_file), None).unwrap();
        let written = ppk::encode_with(&key, "user@example.com", *password, envelope.version, envelope.kdf.clone()).unwrap();
        assert_eq!(written.trim_end(), original.trim_end(), "{file}");
    }
    for (text, password) in [(PUTTY_CLEAR, None), (PUTTY_ENCRYPTED, Some("test-passphrase"))] {
        let opened = ppk::decode(text.as_bytes(), password).unwrap();
        assert_eq!(opened.comment, "ed25519-key-20200105");
        assert_eq!(ppk::encode_with(&opened.key, &opened.comment, password, 2, None).unwrap(), text);
        // Line endings as Windows writes them.
        assert!(ppk::decode(text.replace('\n', "\r\n").as_bytes(), password).is_ok());
    }
}

#[test]
fn new_files_of_every_key_type_read_back() {
    for (algorithm, curve) in [("RSA", None), ("EC", Some("P-256")), ("EC", Some("P-384")), ("EC", Some("P-521")), ("Ed25519", None)] {
        let key = PrivateKey::generate(algorithm, 2048, curve).unwrap();
        for version in [2, 3] {
            for password in [None, Some("pw with spaces and ü")] {
                let text = ppk::encode(&key, "me@host\nsecond line", password, version).unwrap();
                let opened = ppk::decode(text.as_bytes(), password).unwrap();
                assert_eq!(opened.comment, "me@host second line");
                // Compared as JWK: for RSA, PuTTY keeps the larger prime first, so p and q may swap.
                let (ours, theirs) = (opened.key.private_jwk().unwrap(), key.private_jwk().unwrap());
                for field in ["n", "x", "y", "d"] {
                    assert_eq!(ours.get(field), theirs.get(field), "{algorithm} {curve:?} v{version} {field}");
                }
                // The public blob is the one ssh-keygen would print.
                let line = keys::openssh_public_key(&key.public_key_der().unwrap(), "").unwrap().0;
                let blob = keystore_studio_lib::util::unb64(line.split(' ').nth(1).unwrap()).unwrap();
                assert_eq!(ppk::Envelope::parse(&text).unwrap().public_blob, blob);
            }
        }
    }
    let ed448 = "-----BEGIN PRIVATE KEY-----\nMEcCAQAwBQYDK2VxBDsEOWyCpWLLgI0Q1jK+ichRPr9skp803fqMn2PJlg7240ij\nUoyKP8wvBE45o/xblEkvjwMudUmiAJj5Ww==\n-----END PRIVATE KEY-----\n";
    let key = PrivateKey::from_bytes(ed448.as_bytes(), None).unwrap();
    assert!(ppk::encode(&key, "", None, 3).unwrap_err().contains("Ed448"));
}

#[test]
fn wrong_passwords_alterations_and_hostile_settings_are_refused() {
    let encrypted = fixture("id_ed25519_enc.ppk");
    assert_eq!(ppk::decode(encrypted.as_bytes(), Some("1234")).err().unwrap(), "incorrect private key password");
    assert!(ppk::decode(encrypted.as_bytes(), None).err().unwrap().contains("enter its password"));
    let clear = fixture("id_ed25519.ppk");
    assert!(ppk::decode(clear.replace("user@example.com", "someone@else").as_bytes(), None).err().unwrap().contains("integrity"));
    for (find, replace, expected) in [
        ("Argon2-Memory: 8192", "Argon2-Memory: 4000000000", "more than this app will spend"),
        ("Argon2-Passes: 34", "Argon2-Passes: 4000000", "more than this app will spend"),
        ("Argon2-Parallelism: 1", "Argon2-Parallelism: 5000", "more than this app will spend"),
        ("Argon2-Memory: 8192", "Argon2-Memory: 1", "Argon2"),
        ("Public-Lines: 2", "Public-Lines: 999999999", "line count"),
        ("PuTTY-User-Key-File-3: ssh-ed25519", "PuTTY-User-Key-File-3: ssh-rsa", "key type"),
        ("PuTTY-User-Key-File-3", "PuTTY-User-Key-File-4", "newer"),
        ("PuTTY-User-Key-File-3", "PuTTY-User-Key-File-1", "version 1"),
    ] {
        assert!(encrypted.contains(find), "{find}");
        let err = ppk::decode(encrypted.replace(find, replace).as_bytes(), Some("123")).err().unwrap();
        assert!(err.contains(expected), "{replace}: {err}");
    }
    // Every truncation and a changed byte at every position: an error or the right key, never a panic.
    let text = fixture("id_ecdsa_p256.ppk");
    let right = ppk::decode(text.as_bytes(), None).unwrap().key.to_pkcs8_der().unwrap();
    for end in 0..text.len() {
        if let Ok(k) = ppk::decode(&text.as_bytes()[..end], None) {
            assert_eq!(k.key.to_pkcs8_der().unwrap(), right);
        }
    }
    for i in 0..text.len() {
        let mut bytes = text.clone().into_bytes();
        bytes[i] ^= 1;
        if let Ok(k) = ppk::decode(&bytes, None) {
            assert_eq!(k.key.to_pkcs8_der().unwrap(), right);
        }
    }
}

#[test]
fn ppk_files_work_wherever_keys_are_read() {
    let encrypted = fixture("id_rsa_3072_enc.ppk");
    // Without the password: identified, with the public key.
    let locked = detect::examine(encrypted.as_bytes(), None).unwrap();
    assert_eq!((locked.kind.as_str(), locked.format.as_str()), ("private_key", "PuTTY PPK"));
    let info = locked.key.unwrap();
    assert!(info.encrypted && info.public_key_pem.is_some() && info.key_size == 3072);
    assert!(locked.summary.contains("Argon2id"), "{}", locked.summary);
    let open = detect::examine(encrypted.as_bytes(), Some("123")).unwrap();
    assert!(open.summary.contains("decrypted"), "{}", open.summary);
    let wrong = detect::examine(encrypted.as_bytes(), Some("nope")).unwrap();
    assert!(wrong.warnings.iter().any(|w| w.contains("password")));
    assert!(detect::examine(fixture("id_rsa_3072_enc.ppk2").as_bytes(), None).unwrap().warnings.iter().any(|w| w.contains("version 2")));
    // Convert both ways.
    let public = convert::public_key(encrypted.as_bytes(), None, "openssh", "c").unwrap().text_or_panic();
    let expected = keys::openssh_public_key(&PrivateKey::from_bytes(&fixture_bytes("id_rsa_3072"), None).unwrap().public_key_der().unwrap(), "c").unwrap().0;
    assert_eq!(public.trim(), expected);
    let pkcs8 = convert::private_key(encrypted.as_bytes(), Some("123"), "pkcs8_pem", None, "").unwrap().bytes;
    let back = convert::private_key(&pkcs8, None, "ppk", Some("again"), "back").unwrap();
    assert!(back.sensitive && back.extension == "ppk");
    assert!(ppk::decode(&back.bytes, Some("again")).is_ok());
    assert!(convert::private_key(&pkcs8, None, "ppk2", None, "").unwrap().bytes.starts_with(b"PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none"));
}

trait Text {
    fn text_or_panic(self) -> String;
}
impl Text for convert::Output {
    fn text_or_panic(self) -> String {
        String::from_utf8(self.bytes).unwrap()
    }
}
