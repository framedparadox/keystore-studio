//! The OCSP client against a real responder: a local HTTP server that hands each request to
//! `openssl ocsp` and returns its answer. Skipped (with a message) if openssl is missing.

use keystore_studio_lib::{ocsp, x509};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn openssl(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("openssl").args(args).current_dir(dir).output().expect("cannot run openssl");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "openssl {args:?} failed:\n{text}");
    text
}

fn make(dir: &Path, name: &str, subject: &str, issuer: Option<&str>, extensions: &str) {
    let (key, csr, pem, ext) = (format!("{name}.key"), format!("{name}.csr"), format!("{name}.pem"), format!("{name}.ext"));
    openssl(dir, &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", &key]);
    openssl(dir, &["req", "-new", "-key", &key, "-subj", subject, "-out", &csr]);
    std::fs::write(dir.join(&ext), extensions).unwrap();
    let mut args = vec!["x509", "-req", "-sha256", "-in", &csr, "-days", "30", "-extfile", &ext, "-out", &pem];
    let (ca_pem, ca_key);
    match issuer {
        Some(ca) => {
            ca_pem = format!("{ca}.pem");
            ca_key = format!("{ca}.key");
            args.extend(["-CA", &ca_pem, "-CAkey", &ca_key, "-CAcreateserial"]);
        }
        None => args.extend(["-signkey", &key]),
    }
    openssl(dir, &args);
}

fn der(dir: &Path, name: &str) -> Vec<u8> {
    x509::certificates_from_bytes(&std::fs::read(dir.join(format!("{name}.pem"))).unwrap()).unwrap().remove(0)
}

/// Answers one OCSP request with `openssl ocsp`, signing as `signer`.
fn respond_once(dir: PathBuf, signer: &str, extra: &[&str]) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let signer = signer.to_string();
    let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        let body = loop {
            let n = sock.read(&mut chunk).unwrap();
            assert!(n > 0, "the request ended early");
            data.extend_from_slice(&chunk[..n]);
            let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
            if data.len() >= end + 4 + length {
                break data[end + 4..end + 4 + length].to_vec();
            }
        };
        std::fs::write(dir.join("req.der"), body).unwrap();
        let (cert, key) = (format!("{signer}.pem"), format!("{signer}.key"));
        let mut args = vec!["ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", &cert, "-rkey", &key, "-reqin", "req.der", "-respout", "resp.der"];
        args.extend(extra.iter().map(String::as_str));
        openssl(&dir, &args);
        let response = std::fs::read(dir.join("resp.der")).unwrap();
        write!(sock, "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
        sock.write_all(&response).unwrap();
    });
    url
}

#[test]
fn only_the_issuer_or_its_delegate_is_believed() {
    if !Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: openssl not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    make(d, "ca", "/CN=OCSP CA", None, "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");
    make(d, "leaf", "/CN=leaf.test", Some("ca"), "extendedKeyUsage=serverAuth\n");
    make(d, "delegate", "/CN=OCSP responder", Some("ca"), "extendedKeyUsage=OCSPSigning\n");
    make(d, "web", "/CN=www.test", Some("ca"), "extendedKeyUsage=serverAuth\n");
    make(d, "impostor", "/CN=OCSP CA", None, "extendedKeyUsage=OCSPSigning\n");
    let serial = openssl(d, &["x509", "-in", "leaf.pem", "-noout", "-serial"]).trim().trim_start_matches("serial=").to_string();
    let good = format!("V\t350101000000Z\t\t{serial}\tunknown\t/CN=leaf.test\n");
    let revoked = format!("R\t350101000000Z\t260101000000Z,keyCompromise\t{serial}\tunknown\t/CN=leaf.test\n");
    let (ca, leaf) = (der(d, "ca"), der(d, "leaf"));
    let ask = |index: &str, signer: &str, extra: &[&str]| {
        std::fs::write(d.join("index.txt"), index).unwrap();
        let url = respond_once(d.to_path_buf(), signer, extra);
        ocsp::check(&url, &leaf, &ca).unwrap()
    };

    for (signer, extra) in [("ca", &["-ndays", "1"][..]), ("delegate", &["-ndays", "1"]), ("ca", &[])] {
        let r = ask(&good, signer, extra);
        assert_eq!((r.status.as_str(), r.signature_valid), ("good", true), "{signer} {extra:?}: {r:#?}");
        assert!(r.freshness_warning.is_none(), "{r:#?}");
    }
    let r = ask(&revoked, "delegate", &["-ndays", "1"]);
    assert_eq!(r.status, "revoked", "{r:#?}");
    assert_eq!(r.revocation_reason.as_deref(), Some("keyCompromise"));
    for signer in ["impostor", "web"] {
        let r = ask(&good, signer, &["-ndays", "1"]);
        assert_eq!((r.status.as_str(), r.signature_valid), ("unknown", false), "{signer}: {r:#?}");
    }
}
