//! The TLS configuration scan against `openssl s_server` (each accepted suite confirmed with
//! `openssl s_client`), and against stubs for what current OpenSSL no longer speaks.

mod common;

use common::*;
use keystore_studio_lib::tlsscan::{self, CLASSIC, ScanOptions, TLS13, VERSIONS, VersionResult};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

fn fast() -> ScanOptions {
    ScanOptions { delay_ms: Some(100), timeout_secs: Some(5), ..Default::default() }
}

fn rsa_server_files() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    openssl(dir.path(), &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rsa.key", "-out", "rsa.pem", "-days", "5", "-subj", "/CN=localhost"]);
    openssl(dir.path(), &["dhparam", "-out", "dh.pem", "1024"]);
    dir
}

/// IANA name to OpenSSL name, from openssl itself.
fn openssl_names(dir: &Path) -> std::collections::HashMap<String, (u16, String)> {
    openssl(dir, &["ciphers", "-V", "-stdname", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"])
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let code = f.next()?;
            let (hi, lo) = code.split_once(',')?;
            let code = u16::from_str_radix(&format!("{}{}", &hi[2..], &lo[2..]), 16).ok()?;
            let _dash = f.next()?;
            let iana = f.next()?.to_string();
            let _dash = f.next()?;
            Some((iana, (code, f.next()?.to_string())))
        })
        .collect()
}

#[test]
fn suite_codes_and_names_match_openssl() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = openssl_names(dir.path());
    let mut compared = 0;
    for (code, name) in CLASSIC.iter().chain(TLS13) {
        for (iana, (their_code, _)) in &theirs {
            if iana == name || their_code == code {
                assert_eq!((iana.as_str(), their_code), (*name, code));
                compared += 1;
                break;
            }
        }
    }
    assert!(compared > 60, "only {compared} suites could be compared");
}

/// Whether `openssl s_client` completes a handshake with exactly this suite.
fn openssl_accepts(dir: &Path, port: u16, flag: &str, name: &str) -> bool {
    let cipher = if flag == "-tls1_3" { ["-ciphersuites", name] } else { ["-cipher", name] };
    let mut args = vec!["s_client".to_string(), "-connect".into(), format!("127.0.0.1:{port}"), flag.into()];
    args.extend(cipher.iter().map(|s| s.to_string()));
    if flag != "-tls1_3" {
        let last = args.last_mut().unwrap();
        last.push_str(":@SECLEVEL=0");
    }
    let out = Command::new("openssl").current_dir(dir).args(&args).stdin(Stdio::null()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    out.status.success() && !text.contains("Cipher is (NONE)")
}

#[test]
fn accepted_versions_and_suites_are_the_ones_openssl_can_negotiate() {
    let dir = rsa_server_files();
    let d = dir.path();
    let names = openssl_names(d);
    let offered = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA:AES128-SHA256:AES256-SHA:@SECLEVEL=0";
    let server = SServer::start(
        d,
        &[
            "-cert",
            "rsa.pem",
            "-key",
            "rsa.key",
            "-dhparam",
            "dh.pem",
            "-cipher",
            offered,
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
            "-min_protocol",
            "TLSv1",
            "-serverpref",
            "-www",
        ],
    );
    let mut results = Vec::new();
    for (id, _, _) in VERSIONS {
        let r = tlsscan::scan_version("127.0.0.1", server.port, id, &fast()).unwrap();
        assert!(r.complete, "{id}: {r:?}");
        results.push(r);
    }
    let by = |id: &str| results.iter().find(|r| r.version == id).unwrap();
    assert_eq!(by("ssl3").status, "not-supported", "{:?}", by("ssl3"));
    for (id, flag) in [("tls1.0", "-tls1"), ("tls1.1", "-tls1_1"), ("tls1.2", "-tls1_2"), ("tls1.3", "-tls1_3")] {
        let r = by(id);
        assert_eq!(r.status, "supported", "{r:?}");
        // Every suite openssl could offer for this version: the scan and s_client agree on each.
        let candidates = tlsscan::suites_for(VERSIONS.iter().find(|v| v.0 == id).unwrap().1);
        let mut agreed = 0;
        for (iana, (code, openssl_name)) in &names {
            let relevant = ["AES_128", "AES_256", "CHACHA20"].iter().any(|p| iana.contains(p)) && !iana.contains("PSK") && !iana.contains("SRP") && !iana.contains("CCM") && !iana.contains("anon");
            if !relevant || !candidates.contains(code) {
                continue;
            }
            let name = if flag == "-tls1_3" { iana } else { openssl_name };
            let scanned = r.suites.iter().any(|s| &s.name == iana);
            assert_eq!(scanned, openssl_accepts(d, server.port, flag, name), "{id} {iana}");
            agreed += 1;
        }
        assert!(agreed >= 3, "{id}: only {agreed} compared");
        assert!(r.suites.iter().all(|s| names.contains_key(&s.name)), "{r:?}");
        assert!(r.connections <= r.suites.len() + 5, "{id}: {} connections for {} suites", r.connections, r.suites.len());
    }
    let tls12 = by("tls1.2");
    assert_eq!(tls12.suites.len(), 5, "{tls12:?}");
    assert_eq!(tls12.server_preference, Some(true));
    assert_eq!(tls12.dh_bits, Some(1024), "{tls12:?}");
    assert!(tls12.curve.is_some() && tls12.secure_renegotiation == Some(true) && !tls12.compression);
    assert_eq!(by("tls1.3").suites.len(), 2);
    let assessment = tlsscan::assess(&results);
    assert_eq!(assessment.grade, "C", "{assessment:?}");
    let titles: Vec<&str> = assessment.findings.iter().map(|f| f.title.as_str()).collect();
    for want in ["TLS 1.0 accepted", "TLS 1.1 accepted", "Small Diffie-Hellman group", "Suites without forward secrecy", "CBC suites with SHA-1"] {
        assert!(titles.contains(&want), "{want} missing from {titles:?}");
    }
}

#[test]
fn a_server_that_follows_the_client_order_is_told_apart() {
    let dir = rsa_server_files();
    let server = SServer::start(dir.path(), &["-cert", "rsa.pem", "-key", "rsa.key", "-tls1_2", "-no_comp", "-www"]);
    let r = tlsscan::scan_version("localhost", server.port, "tls1.2", &fast()).unwrap();
    assert!(r.suites.len() > 5, "{r:?}");
    // openssl s_server prefers the client's order unless -serverpref is given.
    assert_eq!(r.server_preference, Some(false), "{r:?}");
    let r = tlsscan::scan_version("localhost", server.port, "tls1.3", &fast()).unwrap();
    assert_eq!(r.status, "not-supported", "{r:?}");
    assert!(r.detail.contains("the server"), "{r:?}");
}

/// A stub that speaks only hellos: it accepts `accepted` at `version`, choosing the client's
/// first match, and compression when told to.
fn hello_stub(version: u16, accepted: &'static [u16], compress: bool) -> u16 {
    stub(move |mut sock| {
        let mut header = [0u8; 5];
        if sock.read_exact(&mut header).is_err() {
            return;
        }
        let mut hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
        if sock.read_exact(&mut hello).is_err() {
            return;
        }
        let offered_version = u16::from_be_bytes([hello[4], hello[5]]);
        let session = hello[38] as usize;
        let at = 39 + session;
        let length = u16::from_be_bytes([hello[at], hello[at + 1]]) as usize;
        let offered: Vec<u16> = hello[at + 2..at + 2 + length].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        let offers_compression = hello[at + 2 + length] > 1;
        let choice = offered.iter().find(|c| accepted.contains(c));
        let reply = match choice {
            Some(suite) if offered_version == version => {
                let mut body = version.to_be_bytes().to_vec();
                body.extend([9; 32]);
                body.push(0);
                body.extend(suite.to_be_bytes());
                body.push(u8::from(compress && offers_compression));
                let mut m = vec![2, 0, 0, body.len() as u8];
                m.extend(body);
                m.extend([14, 0, 0, 0]);
                let mut r = vec![22, 3, version as u8, 0, m.len() as u8];
                r.extend(m);
                r
            }
            _ => vec![21, 3, version as u8, 0, 2, 2, 40],
        };
        send(&mut sock, &reply);
    })
}

#[test]
fn ssl3_null_and_anonymous_suites_and_compression_are_found() {
    let port = hello_stub(0x0300, &[0x000A, 0x0004, 0x0002, 0x0018], true);
    let results: Vec<VersionResult> = VERSIONS.iter().map(|(id, _, _)| tlsscan::scan_version("127.0.0.1", port, id, &fast()).unwrap()).collect();
    let ssl3 = &results[0];
    assert_eq!((ssl3.status.as_str(), ssl3.compression, ssl3.secure_renegotiation), ("supported", true, Some(false)), "{ssl3:?}");
    let mut codes: Vec<&str> = ssl3.suites.iter().map(|s| s.code.as_str()).collect();
    codes.sort_unstable();
    assert_eq!(codes, ["0x0002", "0x0004", "0x000A", "0x0018"]);
    assert!(results[1..].iter().all(|r| r.status == "not-supported"), "{results:?}");
    let assessment = tlsscan::assess(&results);
    assert_eq!(assessment.grade, "F");
    for want in ["SSL 3.0 accepted", "Suites without encryption", "Anonymous suites", "RC4 suites", "TLS compression accepted", "No TLS 1.2 or 1.3"] {
        assert!(assessment.findings.iter().any(|f| f.title == want), "{want}: {assessment:?}");
    }
}

#[test]
fn silence_and_non_tls_replies_are_not_reported_as_disabled() {
    let silent = stub(|sock| {
        std::thread::sleep(std::time::Duration::from_secs(5));
        drop(sock);
    });
    let o = ScanOptions { timeout_secs: Some(1), delay_ms: Some(100), ..Default::default() };
    let r = tlsscan::scan_version("127.0.0.1", silent, "tls1.2", &o).unwrap();
    assert_eq!((r.status.as_str(), r.complete), ("inconclusive", false), "{r:?}");
    assert_eq!(tlsscan::assess(&[r]).grade, "?");
    let web = stub(|mut sock| {
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        send(&mut sock, b"HTTP/1.1 400 Bad Request\r\n\r\n");
    });
    let r = tlsscan::scan_version("127.0.0.1", web, "tls1.2", &o).unwrap();
    assert_eq!(r.status, "not-supported");
    assert!(r.detail.contains("not a TLS reply"), "{r:?}");
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    assert!(tlsscan::scan_version("127.0.0.1", closed, "tls1.2", &o).unwrap_err().contains("cannot connect"));
    assert!(tlsscan::scan_version("127.0.0.1", closed, "tls9", &o).unwrap_err().contains("unknown protocol version"));
}

#[test]
fn a_cancelled_scan_opens_no_more_connections() {
    let port = hello_stub(0x0303, &[0xC02F, 0x009C], false);
    let o = ScanOptions { scan_id: Some(41), ..fast() };
    tlsscan::cancel(41);
    let r = tlsscan::scan_version("127.0.0.1", port, "tls1.2", &o).unwrap();
    assert_eq!((r.connections, r.complete), (0, false), "{r:?}");
    // A later run is not affected.
    let r = tlsscan::scan_version("127.0.0.1", port, "tls1.2", &ScanOptions { scan_id: Some(42), ..fast() }).unwrap();
    assert_eq!((r.suites.len(), r.complete), (2, true), "{r:?}");
}

#[test]
fn starttls_scans_work() {
    let port = stub(|mut sock| {
        send(&mut sock, b"+OK stub\r\n");
        read_line(&mut sock);
        send(&mut sock, b"+OK\r\n");
        let mut header = [0u8; 5];
        if sock.read_exact(&mut header).is_ok() {
            let mut hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            let _ = sock.read_exact(&mut hello);
            send(&mut sock, &[21, 3, 3, 0, 2, 2, 70]);
        }
    });
    let o = ScanOptions { starttls: Some("pop3".into()), ..fast() };
    let r = tlsscan::scan_version("127.0.0.1", port, "tls1.2", &o).unwrap();
    assert_eq!(r.status, "not-supported");
    assert!(r.detail.contains("protocol_version"), "{r:?}");
}
