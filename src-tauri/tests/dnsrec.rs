//! TLSA records against digests computed by openssl, and the CAA wire form against RFC 8659.

mod common;

use common::*;
use keystore_studio_lib::dnsrec::{self, CaaEntry, TlsaInput};
use std::path::Path;

fn digest(dir: &Path, file: &str, hash: &str) -> String {
    openssl(dir, &["dgst", hash, "-r", file]).split_whitespace().next().unwrap().to_string()
}

#[test]
fn tlsa_associations_match_openssl() {
    let dir = pki();
    let d = dir.path();
    openssl(d, &["x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der"]);
    openssl(d, &["x509", "-in", "leaf.pem", "-noout", "-pubkey", "-out", "pub.pem"]);
    openssl(d, &["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER", "-out", "spki.der"]);
    let both = format!("{}{}", read(d, "leaf.pem"), read(d, "ca.pem"));
    for (selector, file) in [(0, "leaf.der"), (1, "spki.der")] {
        for (matching, expected) in [(0, hex::encode(std::fs::read(d.join(file)).unwrap())), (1, digest(d, file, "-sha256")), (2, digest(d, file, "-sha512"))] {
            let input = TlsaInput { host: "Mail.Example.COM.".into(), port: 25, protocol: "tcp".into(), usage: 3, selector, matching };
            let records = dnsrec::tlsa(both.as_bytes(), &input).unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].zone, format!("_25._tcp.mail.example.com. IN TLSA 3 {selector} {matching} {expected}"));
            assert_eq!(records[0].note, "CN=localhost");
            let wire = format!("03{selector:02x}{matching:02x}{expected}");
            assert_eq!(records[0].generic, format!("_25._tcp.mail.example.com. IN TYPE52 \\# {} {wire}", wire.len() / 2));
        }
    }
    // DER input works too, and bad choices are refused.
    let ok = TlsaInput { host: "example.com".into(), port: 443, protocol: "tcp".into(), usage: 2, selector: 1, matching: 1 };
    assert_eq!(dnsrec::tlsa(&std::fs::read(d.join("leaf.der")).unwrap(), &ok).unwrap().len(), 1);
    for bad in [
        TlsaInput { usage: 4, ..ok.clone() },
        TlsaInput { selector: 2, ..ok.clone() },
        TlsaInput { matching: 3, ..ok.clone() },
        TlsaInput { port: 0, ..ok.clone() },
        TlsaInput { protocol: "icmp".into(), ..ok.clone() },
        TlsaInput { host: "a b.com\n".into(), ..ok.clone() },
    ] {
        assert!(dnsrec::tlsa(both.as_bytes(), &bad).is_err(), "{bad:?}");
    }
    assert!(dnsrec::tlsa(b"not a certificate", &ok).is_err());
}

#[test]
fn caa_records_follow_rfc_8659() {
    let entry = |critical, tag: &str, value: &str| CaaEntry { critical, tag: tag.into(), value: value.into() };
    let records = dnsrec::caa(
        "example.com",
        &[entry(false, "issue", "ca1.example.net"), entry(true, "issuewild", ""), entry(false, "iodef", "mailto:security@example.com"), entry(false, "issue", "ca.example.net; account=230123")],
    )
    .unwrap();
    assert_eq!(records[0].zone, "example.com. IN CAA 0 issue \"ca1.example.net\"");
    // RFC 8659 §4.1: flags, tag length, tag, value.
    assert_eq!(records[0].generic, format!("example.com. IN TYPE257 \\# 22 0005{}{}", hex::encode("issue"), hex::encode("ca1.example.net")));
    assert_eq!(records[1].zone, "example.com. IN CAA 128 issuewild \";\"");
    assert_eq!(records[3].zone, "example.com. IN CAA 0 issue \"ca.example.net; account=230123\"");
    for bad in [
        entry(false, "issue", "not a domain"),
        entry(false, "issue", "ca.example.net\" ; evil"),
        entry(false, "issue", "ca.example.net\n@ IN A 1.2.3.4"),
        entry(false, "iodef", "security@example.com"),
        entry(false, "other", "x"),
        entry(false, "issue", "ca.example.net; nonsense"),
    ] {
        assert!(dnsrec::caa("example.com", std::slice::from_ref(&bad)).is_err(), "{bad:?}");
    }
    assert!(dnsrec::caa("example.com", &[]).is_err());
    assert!(dnsrec::caa("bad domain", &[entry(false, "issue", "")]).is_err());
}
