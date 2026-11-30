//! Chain repair against a local HTTP server, judged by `openssl verify`.

mod common;

use common::*;
use keystore_studio_lib::aia::{self, Policy};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

struct Web {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

/// Serves `<dir>/<path>`; `/redirect?to` answers 302; `/huge` sends more than the limit.
fn web(dir: std::path::PathBuf) -> Web {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let port = stub(move |mut sock| {
        let Some(request) = read_line(&mut sock) else { return };
        let mut headers = Vec::new();
        while let Some(line) = read_line(&mut sock) {
            if line.is_empty() {
                break;
            }
            headers.push(line);
        }
        seen.lock().unwrap().push(format!("{request}\n{}", headers.join("\n")));
        let path = request.split(' ').nth(1).unwrap_or("/").to_string();
        let reply = |sock: &mut std::net::TcpStream, status: &str, extra: &str, body: &[u8]| {
            send(sock, format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n", body.len()).as_bytes());
            send(sock, body);
        };
        if let Some(to) = path.strip_prefix("/redirect?") {
            reply(&mut sock, "302 Found", &format!("Location: {to}\r\n"), b"");
        } else if path == "/huge" {
            reply(&mut sock, "200 OK", "", &vec![b'A'; 600 * 1024]);
        } else {
            match std::fs::read(dir.join(path.trim_start_matches('/'))) {
                Ok(body) => reply(&mut sock, "200 OK", "", &body),
                Err(_) => reply(&mut sock, "404 Not Found", "", b"nothing"),
            }
        }
    });
    Web { port, requests }
}

fn aia(url: &str) -> String {
    format!("authorityInfoAccess=caIssuers;URI:{url}\n")
}

/// root -> upper -> lower -> leaf, each naming its issuer's address.
fn chain_with(dir: &Path, port: u16, upper_url: &str, lower_url: &str) {
    make(dir, "root", "/CN=AIA Root", None, CA_EXT);
    make(dir, "upper", "/CN=AIA Upper", Some("root"), CA_EXT);
    make(dir, "lower", "/CN=AIA Lower", Some("upper"), &format!("{CA_EXT}{}", aia(&format!("http://127.0.0.1:{port}/{upper_url}"))));
    make(dir, "leaf", "/CN=localhost", Some("lower"), &format!("{}{}", leaf_ext("DNS:localhost"), aia(&format!("http://127.0.0.1:{port}/{lower_url}"))));
}

const ALLOW: Policy = Policy { allow_private: true };

#[test]
fn missing_intermediates_are_fetched_and_openssl_agrees() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_path_buf();
    let server = web(d.clone());
    // One issuer served as DER, the other as a PKCS#7 bundle behind a redirect.
    chain_with(&d, server.port, "redirect?/upper.p7c", "lower.der");
    openssl(&d, &["x509", "-in", "lower.pem", "-outform", "DER", "-out", "lower.der"]);
    openssl(&d, &["crl2pkcs7", "-nocrl", "-certfile", "upper.pem", "-outform", "DER", "-out", "upper.p7c"]);
    let (leaf, root) = (read(&d, "leaf.pem"), read(&d, "root.pem"));
    let r = aia::repair(&leaf, "", &root, ALLOW).unwrap();
    assert!(r.complete && r.problems.is_empty(), "{r:?}");
    assert_eq!(r.chain.iter().map(|c| c.subject.as_str()).collect::<Vec<_>>(), ["CN=localhost", "CN=AIA Lower", "CN=AIA Upper"]);
    assert_eq!(r.anchor.as_deref(), Some("CN=AIA Root"));
    assert_eq!(r.downloaded, [fingerprint(&d, "lower.pem"), fingerprint(&d, "upper.pem")]);
    assert!(r.fetches.iter().all(|f| f.status == "added"));
    // openssl verify accepts the repaired chain, and not the leaf alone.
    std::fs::write(d.join("repaired.pem"), r.chain[1..].iter().map(|c| c.pem.as_str()).collect::<String>()).unwrap();
    assert!(openssl(&d, &["verify", "-CAfile", "root.pem", "-untrusted", "repaired.pem", "leaf.pem"]).contains("OK"));
    assert!(!Command::new("openssl").current_dir(&d).args(["verify", "-CAfile", "root.pem", "leaf.pem"]).output().unwrap().status.success());
    // Nothing personal goes out.
    let requests = server.requests.lock().unwrap().join("\n").to_lowercase();
    assert!(requests.contains("user-agent: keystore-studio/") && !requests.contains("cookie") && !requests.contains("authorization"), "{requests}");

    // With the intermediates already at hand, nothing is fetched.
    let count = server.requests.lock().unwrap().len();
    let others = format!("{}{}", read(&d, "upper.pem"), read(&d, "lower.pem"));
    let r = aia::repair(&leaf, &others, &root, ALLOW).unwrap();
    assert!(r.complete && r.fetches.is_empty() && r.downloaded.is_empty());
    assert_eq!(server.requests.lock().unwrap().len(), count);
}

#[test]
fn private_addresses_need_permission_and_bad_replies_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_path_buf();
    let server = web(d.clone());
    chain_with(&d, server.port, "upper.pem", "lower.pem");
    let leaf = read(&d, "leaf.pem");
    let root = read(&d, "root.pem");
    let r = aia::repair(&leaf, "", &root, Policy::default()).unwrap();
    assert!(!r.complete && r.chain.len() == 1 && !r.problems.is_empty(), "{r:?}");
    assert_eq!(r.fetches[0].status, "blocked");
    assert!(server.requests.lock().unwrap().is_empty(), "a refused address is never contacted");

    let outcome = |url: &str| {
        let other = tempfile::tempdir().unwrap();
        let o = other.path();
        make(o, "root", "/CN=R", None, CA_EXT);
        make(o, "leaf", "/CN=L", Some("root"), &format!("{}{}", leaf_ext("DNS:l.test"), aia(url)));
        let r = aia::repair(&read(o, "leaf.pem"), "", "", ALLOW).unwrap();
        assert!(!r.complete && r.chain.len() == 1, "{url}");
        (r.fetches[0].status.clone(), r.fetches[0].detail.clone())
    };
    let base = format!("http://127.0.0.1:{}", server.port);
    // Another CA's certificate is not accepted as this one's issuer.
    assert_eq!(outcome(&format!("{base}/upper.pem")).0, "rejected");
    assert!(outcome(&format!("{base}/absent")).1.contains("404"));
    assert!(outcome(&format!("{base}/huge")).1.contains("limit"), "{:?}", outcome(&format!("{base}/huge")));
    assert!(outcome(&format!("{base}/redirect?/redirect?/redirect?/redirect?/upper.pem")).1.contains("too many redirects"));
    assert_eq!(outcome(&format!("{base}/redirect?http://169.254.169.254/latest")).0, "blocked");
    assert_eq!(outcome(&format!("{base}/redirect?file:///etc/hosts")).0, "blocked");
    assert_eq!(outcome("ldap://directory.test/cn=ca").0, "blocked");
}
