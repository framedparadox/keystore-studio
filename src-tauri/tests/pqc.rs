//! Post-quantum verification and inspection against OpenSSL 3.5 or later.

mod common;

use common::openssl;
use keystore_studio_lib::{cms, detect, filesign, keys, pqc, x509};
use std::path::Path;

fn openssl_has_pqc(dir: &Path) -> bool {
    openssl(dir, &["list", "-signature-algorithms"]).contains("ML-DSA-44")
}

fn der(dir: &Path, name: &str) -> Vec<u8> {
    x509::certificates_from_bytes(&std::fs::read(dir.join(name)).unwrap()).unwrap().remove(0)
}

fn signing_sets() -> Vec<&'static str> {
    pqc::ALL.iter().filter(|p| p.signature_len > 0).map(|p| p.name).collect()
}

#[test]
fn every_signature_parameter_set_verifies_what_openssl_signs() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    if !openssl_has_pqc(dir) {
        eprintln!("skipping: this openssl has no post-quantum algorithms");
        return;
    }
    assert_eq!(signing_sets().len(), 15);
    for name in signing_sets() {
        openssl(dir, &["genpkey", "-algorithm", name, "-out", "k.pem"]);
        openssl(dir, &["pkey", "-in", "k.pem", "-pubout", "-out", "pub.pem"]);
        openssl(dir, &["req", "-x509", "-new", "-key", "k.pem", "-subj", "/CN=pq ca", "-days", "5", "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature", "-out", "ca.pem"]);
        openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "l.key"]);
        openssl(dir, &["req", "-new", "-key", "l.key", "-subj", "/CN=pq leaf", "-out", "l.csr"]);
        openssl(dir, &["x509", "-req", "-in", "l.csr", "-CA", "ca.pem", "-CAkey", "k.pem", "-days", "3", "-out", "leaf.pem"]);
        let (ca, leaf) = (der(dir, "ca.pem"), der(dir, "leaf.pem"));
        let info = x509::parse_certificate(&ca).unwrap();
        assert_eq!((info.public_key_algorithm.as_str(), info.signature_algorithm.as_str(), info.self_signed), (name, name, true));
        assert!(x509::issued_by(&leaf, &ca), "{name}");
        assert!(x509::issued_by(&ca, &ca), "{name}");
        // One changed bit in the signed part or the signature breaks it.
        for at in [leaf.len() / 8, leaf.len() - 5] {
            let mut bad = leaf.clone();
            bad[at] ^= 1;
            assert!(!x509::issued_by(&bad, &ca), "{name} at {at}");
        }
        let problems = x509::validate_chain(&leaf, &[], std::slice::from_ref(&ca), None);
        assert!(problems.is_empty(), "{name}: {problems:?}");
        // A request signed with the key itself.
        openssl(dir, &["req", "-new", "-key", "k.pem", "-subj", "/CN=pq request", "-out", "pq.csr"]);
        let csr = x509::parse_csr(&x509::csr_der_from_bytes(&std::fs::read(dir.join("pq.csr")).unwrap()).unwrap()).unwrap();
        assert!(csr.signature_checked && csr.signature_valid, "{name}");
        // CRL.
        std::fs::write(dir.join("index.txt"), "").unwrap();
        std::fs::write(dir.join("crl.cnf"), "[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\ndefault_md=default\n").unwrap();
        openssl(dir, &["ca", "-config", "crl.cnf", "-gencrl", "-keyfile", "k.pem", "-cert", "ca.pem", "-crldays", "3", "-out", "crl.pem"]);
        let crl_der = keystore_studio_lib::util::pem_blocks(&std::fs::read_to_string(dir.join("crl.pem")).unwrap()).remove(0).der;
        let spki = x509::cert_summary(&ca).unwrap().spki;
        assert_eq!(x509::parse_crl(&crl_der, Some(&spki)).unwrap().signature_valid, Some(true), "{name}");
        // A detached file signature.
        std::fs::write(dir.join("data"), format!("signed with {name}")).unwrap();
        openssl(dir, &["pkeyutl", "-sign", "-rawin", "-inkey", "k.pem", "-in", "data", "-out", "sig"]);
        let (data, sig, public) = (dir.join("data"), std::fs::read(dir.join("sig")).unwrap(), std::fs::read(dir.join("pub.pem")).unwrap());
        let verified = filesign::verify(data.to_str().unwrap(), &sig, &public, "sha256", false).unwrap();
        assert!(verified.valid && verified.algorithm == name, "{name}: {}", verified.message);
        let text = keystore_studio_lib::util::b64(&sig);
        assert!(filesign::verify(data.to_str().unwrap(), text.as_bytes(), &public, "sha256", false).unwrap().valid);
        std::fs::write(dir.join("data"), "something else").unwrap();
        assert!(!filesign::verify(data.to_str().unwrap(), &sig, &public, "sha256", false).unwrap().valid);
        // CMS.
        openssl(dir, &["cms", "-sign", "-signer", "ca.pem", "-inkey", "k.pem", "-in", "data", "-binary", "-nodetach", "-outform", "DER", "-out", "m.der"]);
        let r = cms::verify(&std::fs::read(dir.join("m.der")).unwrap(), None, &[]).unwrap();
        assert!(r.valid, "{name} CMS: {}", r.message);
        // The private key is identified and carried, never used.
        let key = keys::PrivateKey::from_bytes(&std::fs::read(dir.join("k.pem")).unwrap(), None).unwrap();
        assert_eq!(key.algorithm(), name);
        assert!(!key.is_usable() && key.default_sig_alg(None).is_err());
    }
}

#[test]
fn ml_kem_keys_and_certificates_are_identified() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    if !openssl_has_pqc(dir) {
        eprintln!("skipping: this openssl has no post-quantum algorithms");
        return;
    }
    openssl(dir, &["genpkey", "-algorithm", "ML-DSA-65", "-out", "ca.key"]);
    openssl(dir, &["req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=pq ca", "-days", "5", "-out", "ca.pem"]);
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        openssl(dir, &["genpkey", "-algorithm", name, "-out", "k.pem"]);
        openssl(dir, &["pkey", "-in", "k.pem", "-pubout", "-out", "pub.pem"]);
        openssl(dir, &["x509", "-new", "-force_pubkey", "pub.pem", "-subj", "/CN=kem", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "3", "-out", "kem.pem"]);
        let cert = der(dir, "kem.pem");
        let info = x509::parse_certificate(&cert).unwrap();
        let parameters = pqc::ALL.iter().find(|p| p.name == name).unwrap();
        assert_eq!((info.public_key_algorithm.as_str(), info.signature_algorithm.as_str(), info.key_size as usize), (name, "ML-DSA-65", parameters.public_key_len * 8));
        assert!(x509::issued_by(&cert, &der(dir, "ca.pem")));
        let public = detect::examine(&std::fs::read(dir.join("pub.pem")).unwrap(), None).unwrap();
        assert!(public.summary.contains(name) && public.summary.contains(&format!("{} bytes", parameters.public_key_len)), "{}", public.summary);
        let private = detect::examine(&std::fs::read(dir.join("k.pem")).unwrap(), None).unwrap();
        assert!(private.summary.contains(name), "{}", private.summary);
        assert!(pqc::verify(parameters, &[0; 800], b"x", b"y").is_err());
    }
}
