//! RSA-PSS and DSA signing and issuing, secp256k1 and X25519, judged by openssl and jarsigner.

mod common;

use common::openssl;
use keystore_studio_lib::keys::{self, PrivateKey, SigAlg};
use keystore_studio_lib::model::*;
use keystore_studio_lib::pbe::HashAlg;
use keystore_studio_lib::{cms, entry, filesign, jar, ops, x509};
use std::path::Path;
use std::process::Command;

fn input(alias: &str, algorithm: &str, bits: u32, curve: &str, is_ca: bool, signature: Option<&str>) -> GenerateKeyPairInput {
    serde_json::from_value(serde_json::json!({
        "alias": alias, "algorithm": algorithm, "key_size": bits, "curve": curve, "signature_hash": signature,
        "common_name": format!("{alias}.test"), "validity_days": 30, "is_ca": is_ca, "path_len": null,
    }))
    .unwrap()
}

fn write(dir: &Path, name: &str, data: impl AsRef<[u8]>) {
    std::fs::write(dir.join(name), data).unwrap();
}

/// A CA of the given kind signs a leaf, a CSR and a CRL; openssl checks all of them.
fn ca_signs_everything(dir: &Path, ca: &KeystoreEntry, signature: Option<&str>, expected_text: &[&str]) {
    let leaf = ops::generate_key_pair(&input("leaf", "ECDSA", 0, "P-256", false, signature), Some(ca)).unwrap();
    write(dir, "ca.pem", &ca.certificate_chain[0].pem);
    write(dir, "leaf.pem", &leaf.certificate_chain[0].pem);
    // -x509_strict and signature checks on the root as well.
    openssl(dir, &["verify", "-check_ss_sig", "-CAfile", "ca.pem", "leaf.pem"]);
    for file in ["ca.pem", "leaf.pem"] {
        let text = openssl(dir, &["x509", "-in", file, "-noout", "-text"]);
        for needle in expected_text {
            assert!(text.contains(needle), "{file} lacks {needle}:\n{text}");
        }
    }
    let csr = ops::generate_csr(ca, &CsrOptions { subject_dn: None, sans: None, signature_hash: signature.map(String::from), challenge_password: None }).unwrap();
    write(dir, "ca.csr", &csr.csr_pem);
    openssl(dir, &["req", "-in", "ca.csr", "-noout", "-verify"]);
    assert!(x509::parse_csr(&x509::csr_der_from_bytes(csr.csr_pem.as_bytes()).unwrap()).unwrap().signature_valid);
    let signed: SignCsrInput =
        serde_json::from_value(serde_json::json!({ "csr_pem": csr.csr_pem, "subject_override": "CN=issued.test", "validity_days": 5, "is_ca": false, "signature_hash": signature })).unwrap();
    let issued = ops::sign_csr(&signed, ca).unwrap();
    write(dir, "issued.pem", &issued.certificate.pem);
    openssl(dir, &["verify", "-CAfile", "ca.pem", "issued.pem"]);
    let crl = ops::generate_crl(ca, 7, 3, &[], signature).unwrap();
    assert_eq!(crl.signature_valid, Some(true));
    write(dir, "ca.crl", &crl.pem);
    let out = Command::new("openssl").current_dir(dir).args(["crl", "-in", "ca.crl", "-CAfile", "ca.pem", "-noout"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("verify OK"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn rsa_pss_issuing_verifies_with_openssl() {
    let d = tempfile::tempdir().unwrap();
    for (choice, hash, salt) in [("SHA256-PSS", "sha256", "0x20"), ("SHA384-PSS", "sha384", "0x30"), ("SHA512-PSS", "sha512", "0x40")] {
        let ca = ops::generate_key_pair(&input("pss-ca", "RSA", 2048, "", true, Some(choice)), None).unwrap();
        ca_signs_everything(
            d.path(),
            &ca,
            Some(choice),
            &["Signature Algorithm: rsassaPss", &format!("Hash Algorithm: {hash}"), &format!("Mask Algorithm: mgf1 with {hash}"), &format!("Salt Length: {salt}")],
        );
        // A renewal that says nothing about the signature keeps PSS.
        let csr = ops::generate_csr(&ca, &CsrOptions { subject_dn: None, sans: None, signature_hash: None, challenge_password: None }).unwrap();
        let renew: SignCsrInput = serde_json::from_value(serde_json::json!({ "csr_pem": csr.csr_pem, "validity_days": 5, "is_ca": true, "renew_from_pem": ca.certificate_chain[0].pem })).unwrap();
        let renewed = ops::sign_csr(&renew, &ca).unwrap();
        assert_eq!(renewed.certificate.signature_algorithm, format!("{}withRSA/PSS", hash.to_uppercase()));
        let rotated = ops::rotate_key(&ca, "RSA", 2048, None, None).unwrap();
        assert!(rotated.certificate_chain[0].signature_algorithm.ends_with("withRSA/PSS"));
    }
    // The PKCS#1 v1.5 choice is unchanged.
    let ca = ops::generate_key_pair(&input("v15", "RSA", 2048, "", true, Some("SHA384")), None).unwrap();
    assert_eq!(ca.certificate_chain[0].signature_algorithm, "SHA384withRSA");
}

#[test]
fn dsa_signing_and_issuing_verify_with_openssl() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    // A generated key and one openssl made (q of 224 bits).
    let ca = ops::generate_key_pair(&input("dsa-ca", "DSA", 2048, "", true, None), None).unwrap();
    assert_eq!((ca.algorithm.as_str(), ca.key_size), ("DSA", 2048));
    ca_signs_everything(dir, &ca, None, &["Signature Algorithm: dsa_with_SHA256"]);
    write(dir, "ca.key", ca.private_key_pem.as_ref().unwrap());
    assert!(openssl(dir, &["pkey", "-in", "ca.key", "-noout", "-check"]).contains("valid"));

    openssl(dir, &["genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048", "-pkeyopt", "dsa_paramgen_q_bits:224", "-out", "param.pem"]);
    openssl(dir, &["genpkey", "-paramfile", "param.pem", "-out", "ossl.key"]);
    openssl(dir, &["req", "-x509", "-new", "-key", "ossl.key", "-subj", "/CN=ossl dsa", "-days", "5", "-addext", "basicConstraints=critical,CA:TRUE", "-out", "ossl.pem"]);
    let imported = ops::import_key_pair("ossl", &std::fs::read(dir.join("ossl.key")).unwrap(), None, Some(&std::fs::read(dir.join("ossl.pem")).unwrap())).unwrap();
    ca_signs_everything(dir, &imported, None, &[]);

    // Detached file signatures, many times: DSA r and s vary in length.
    openssl(dir, &["pkey", "-in", "ossl.key", "-pubout", "-out", "ossl.pub"]);
    let key = entry::private_key(&imported).unwrap();
    for i in 0..40 {
        write(dir, "data", format!("message {i}"));
        for hash in ["sha256", "sha384", "sha512"] {
            filesign::sign(dir.join("data").to_str().unwrap(), dir.join("sig").to_str().unwrap(), &key, hash, false, false).unwrap();
            openssl(dir, &["dgst", &format!("-{hash}"), "-verify", "ossl.pub", "-signature", "sig", "data"]);
        }
    }
    assert!(key.sign(SigAlg::Dsa(HashAlg::Sha1), b"x").is_err(), "no new SHA-1 signatures");

    // CMS.
    let chain = entry::chain_der(&imported).unwrap();
    write(dir, "att.der", cms::sign(b"dsa payload", &key, &chain, false).unwrap());
    let out = openssl(dir, &["cms", "-verify", "-in", "att.der", "-inform", "DER", "-noverify", "-binary"]);
    assert!(out.contains("dsa payload"), "{out}");
}

#[test]
fn dsa_signed_jars_verify_with_jarsigner() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let signer = ops::generate_key_pair(&input("dsasign", "DSA", 2048, "", false, None), None).unwrap();
    {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::fs::File::create(dir.join("a.jar")).unwrap());
        w.start_file("a.txt", zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(b"payload").unwrap();
        w.finish().unwrap();
    }
    jar::sign_jar(dir.join("a.jar").to_str().unwrap(), dir.join("signed.jar").to_str().unwrap(), &signer).unwrap();
    let out = Command::new("jarsigner").current_dir(dir).args(["-verify", "-verbose", "-certs", "signed.jar"]).env("JAVA_TOOL_OPTIONS", "").output().expect("jarsigner runs");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("jar verified") && text.contains("dsasign.test"), "{text}");
}

#[test]
fn secp256k1_keys_interop_with_openssl() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let ca = ops::generate_key_pair(&input("k1-ca", "ECDSA", 0, "secp256k1", true, None), None).unwrap();
    assert_eq!(ca.curve.as_deref(), Some("secp256k1"));
    ca_signs_everything(dir, &ca, None, &["ecdsa-with-SHA256"]);
    for (genpkey, traditional) in [(true, false), (false, true)] {
        if genpkey {
            openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1", "-out", "o.key"]);
        } else {
            openssl(dir, &["ecparam", "-genkey", "-noout", "-name", "secp256k1", "-out", "o.key"]);
        }
        openssl(dir, &["pkey", "-in", "o.key", "-pubout", "-out", "o.pub"]);
        let key = PrivateKey::from_bytes(&std::fs::read(dir.join("o.key")).unwrap(), None).unwrap();
        assert_eq!(key.curve().as_deref(), Some("secp256k1"), "traditional={traditional}");
        let spki = keystore_studio_lib::util::pem_blocks(&std::fs::read_to_string(dir.join("o.pub")).unwrap()).remove(0).der;
        assert_eq!(key.public_key_der().unwrap(), spki);
        write(dir, "back.key", key.to_traditional_pem().unwrap());
        assert_eq!(openssl(dir, &["pkey", "-in", "back.key", "-pubout"]), std::fs::read_to_string(dir.join("o.pub")).unwrap());
        // JWK round trip.
        let jwk = key.private_jwk().unwrap().to_string();
        assert_eq!(PrivateKey::from_jwk(&jwk).unwrap().public_key_der().unwrap(), spki);
        // openssl signs with either half of s; every one verifies. Ours verify there.
        for i in 0..40 {
            write(dir, "data", format!("message {i}"));
            openssl(dir, &["dgst", "-sha256", "-sign", "o.key", "-out", "sig", "data"]);
            let sig = std::fs::read(dir.join("sig")).unwrap();
            assert!(keys::verify(&spki, SigAlg::Ecdsa(HashAlg::Sha256), format!("message {i}").as_bytes(), &sig).unwrap(), "openssl signature {i}");
            assert!(!keys::verify(&spki, SigAlg::Ecdsa(HashAlg::Sha256), b"other", &sig).unwrap());
            write(dir, "sig", key.sign(SigAlg::Ecdsa(HashAlg::Sha256), format!("message {i}").as_bytes()).unwrap());
            openssl(dir, &["dgst", "-sha256", "-verify", "o.pub", "-signature", "sig", "data"]);
        }
    }
}

/// A `EC PRIVATE KEY` export has to name its curve, or nothing else can read it.
#[test]
fn traditional_ec_exports_are_read_by_openssl() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    for curve in ["P-256", "P-384", "P-521", "secp256k1"] {
        let key = PrivateKey::generate("ECDSA", 0, Some(curve)).unwrap();
        write(dir, "ec.key", key.to_traditional_pem().unwrap());
        let public = keystore_studio_lib::util::to_pem("PUBLIC KEY", &key.public_key_der().unwrap());
        assert_eq!(openssl(dir, &["pkey", "-in", "ec.key", "-pubout"]).trim(), public.trim(), "{curve}");
        assert_eq!(PrivateKey::from_bytes(&std::fs::read(dir.join("ec.key")).unwrap(), None).unwrap().public_key_der().unwrap(), key.public_key_der().unwrap());
    }
}

#[test]
fn x25519_keys_match_openssl() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    assert!(ops::generate_key_pair(&input("x", "X25519", 0, "", false, None), None).unwrap_err().contains("cannot sign"));
    let ca = ops::generate_key_pair(&input("ca", "ECDSA", 0, "P-256", true, None), None).unwrap();
    assert!(ops::generate_key_pair(&input("x", "X25519", 0, "", true, None), Some(&ca)).is_err());
    let e = ops::generate_key_pair(&input("agree", "X25519", 0, "", false, None), Some(&ca)).unwrap();
    assert_eq!(e.algorithm, "X25519");
    write(dir, "ca.pem", &ca.certificate_chain[0].pem);
    write(dir, "x.pem", &e.certificate_chain[0].pem);
    write(dir, "x.key", e.private_key_pem.as_ref().unwrap());
    openssl(dir, &["verify", "-CAfile", "ca.pem", "x.pem"]);
    let text = openssl(dir, &["x509", "-in", "x.pem", "-noout", "-text"]);
    assert!(text.contains("Public Key Algorithm: X25519") && text.contains("Key Agreement") && !text.contains("Digital Signature") && !text.contains("TLS Web Server"), "{text}");
    // The key, the certificate and what openssl derives from the key agree.
    let derived = openssl(dir, &["pkey", "-in", "x.key", "-pubout"]);
    assert_eq!(derived, openssl(dir, &["x509", "-in", "x.pem", "-noout", "-pubkey"]));
    assert_eq!(derived.trim(), e.public_key_pem.as_ref().unwrap().trim());
    // A key openssl generated gets the same public half from us.
    openssl(dir, &["genpkey", "-algorithm", "X25519", "-out", "o.key"]);
    let key = PrivateKey::from_bytes(&std::fs::read(dir.join("o.key")).unwrap(), None).unwrap();
    assert_eq!(keystore_studio_lib::util::to_pem("PUBLIC KEY", &key.public_key_der().unwrap()).trim(), openssl(dir, &["pkey", "-in", "o.key", "-pubout"]).trim());
    assert!(!key.is_usable());
}

#[test]
fn a_self_signed_ed448_certificate_is_labelled_so_without_being_called_verified() {
    let d = tempfile::tempdir().unwrap();
    let d = d.path();
    openssl(d, &["req", "-x509", "-newkey", "ed448", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "30", "-subj", "/CN=ed448 root"]);
    let parse = |file: &str| x509::parse_certificate(&x509::certificates_from_bytes(&std::fs::read(d.join(file)).unwrap()).unwrap()[0]).unwrap();
    let root = parse("root.pem");
    assert!(root.self_signature_unverified && !root.self_signed, "{root:?}");
    // Same name, but the authority key id names the signing CA's other key: self-issued only.
    openssl(d, &["req", "-new", "-newkey", "ed448", "-nodes", "-keyout", "next.key", "-out", "next.csr", "-subj", "/CN=ed448 root"]);
    std::fs::write(d.join("next.ext"), "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n").unwrap();
    openssl(d, &["x509", "-req", "-in", "next.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "30", "-extfile", "next.ext", "-out", "next.pem"]);
    let next = parse("next.pem");
    assert!(!next.self_signature_unverified && !next.self_signed, "{next:?}");
}
