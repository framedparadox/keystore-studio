//! The weak-key checks against other people's test keys: `roca-*` are the test data of
//! crocs-muni/roca (MIT), `badkeys-*` of badkeys/badkeys (MIT). openssl makes the keys that must
//! pass, and confirms the factorisations used to build the close-prime ones.

mod common;

use common::openssl;
use keystore_studio_lib::{convert, detect, entry, lint, weakkey, x509};
use num_bigint_dig::BigUint;
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/weakkeys").join(name)).unwrap()
}

fn ids(found: &[weakkey::Weakness]) -> Vec<&'static str> {
    found.iter().map(|w| w.id).collect()
}

fn of_file(name: &str) -> Vec<&'static str> {
    let data = fixture(name);
    if name.ends_with(".txt") && name.starts_with("roca-") {
        let text = String::from_utf8(data).unwrap();
        let n = BigUint::parse_bytes(text.trim().trim_start_matches("0x").as_bytes(), 16).unwrap();
        return ids(&weakkey::check_modulus(&n));
    }
    let (spki, _) = convert::spki_from_any(&data, None).unwrap_or_else(|e| panic!("{name}: {e}"));
    ids(&weakkey::check_spki(&spki))
}

#[test]
fn roca_vectors_are_classified_as_the_reference_detector_does() {
    for name in
        ["roca-cert04.pem", "roca-cert05.pem", "roca-mod01.txt", "roca-mod02.txt", "roca-mod03.txt", "roca-mod08.txt", "roca-mod09.txt", "roca-pubkey03.pem", "roca-ssh06.pub", "badkeys-rsa-roca.key"]
    {
        assert_eq!(of_file(name), ["rsa_roca"], "{name}");
    }
    for name in ["roca-cert01.pem", "roca-cert03.pem", "roca-cert06.pem", "roca-mod04.txt", "roca-mod05.txt", "badkeys-rsa-ok.key"] {
        assert!(of_file(name).is_empty(), "{name}: {:?}", of_file(name));
    }
}

#[test]
fn fermat_vectors_are_found_everywhere_they_are_shown() {
    for name in ["badkeys-rsa-fermat.crt", "badkeys-rsa-fermat.csr", "badkeys-rsa-fermat-pkcs8.key", "badkeys-rsa-fermat-pkcs1.key"] {
        assert_eq!(of_file(name), ["rsa_fermat"], "{name}");
        let examined = detect::examine(&fixture(name), None).unwrap();
        assert!(examined.warnings.iter().any(|w| w.contains("Fermat")), "{name}: {:?}", examined.warnings);
    }
    let cert = fixture("badkeys-rsa-fermat.crt");
    let der = x509::certificates_from_bytes(&cert).unwrap().remove(0);
    assert!(x509::parse_certificate(&der).unwrap().key_weaknesses[0].contains("Fermat"));
    // The audit: an entry holding it is weak.
    let trusted = entry::trusted_cert_entry("fermat", &der, None).unwrap();
    assert!(trusted.is_weak && trusted.weak_reasons.iter().any(|r| r.contains("Fermat")), "{:?}", trusted.weak_reasons);
    // The certificate checks.
    for profile in ["web", "private"] {
        let report = lint::lint_all(&cert, profile).unwrap().remove(0);
        assert!(report.findings.iter().any(|f| f.id == "rsa_fermat" && f.severity == "error"), "{profile}");
    }
    let roca = lint::lint_all(&fixture("roca-cert04.pem"), "private").unwrap().remove(0);
    assert!(roca.findings.iter().any(|f| f.id == "rsa_roca"));
}

#[test]
fn close_and_small_primes_are_found_and_fresh_keys_pass() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let prime = |args: &[&str]| -> BigUint {
        let mut all = vec!["prime", "-generate"];
        all.extend(args);
        BigUint::parse_bytes(openssl(dir, &all).trim().as_bytes(), 10).unwrap()
    };
    let is_prime = |n: &BigUint| openssl(dir, &["prime", &n.to_str_radix(10)]).contains("is prime");
    // q is the first prime after p: Fermat's case.
    let p = prime(&["-bits", "1024"]);
    let mut q = &p + BigUint::from(2u8);
    while !is_prime(&q) {
        q += BigUint::from(2u8);
    }
    assert_eq!(ids(&weakkey::check_modulus(&(&p * &q))), ["rsa_fermat"]);
    // The square of a prime.
    assert_eq!(ids(&weakkey::check_modulus(&(&p * &p))), ["rsa_fermat"]);
    // Unrelated primes pass; a small factor does not.
    let r = prime(&["-bits", "1024"]);
    assert!(weakkey::check_modulus(&(&p * &r)).is_empty());
    assert_eq!(ids(&weakkey::check_modulus(&(BigUint::from(9973u32) * &r))), ["rsa_small_factor"]);
    assert_eq!(ids(&weakkey::check_modulus(&(BigUint::from(2u32) * &r))), ["rsa_small_factor"]);
    // Keys openssl makes raise nothing.
    for i in 0..6 {
        let bits = if i % 2 == 0 { "2048" } else { "3072" };
        openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", &format!("rsa_keygen_bits:{bits}"), "-out", "k.pem"]);
        let (spki, _) = convert::spki_from_any(&std::fs::read(dir.join("k.pem")).unwrap(), None).unwrap();
        assert!(weakkey::check_spki(&spki).is_empty());
    }
}
