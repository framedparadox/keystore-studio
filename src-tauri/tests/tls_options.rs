//! TLS inspection options against `openssl s_server`, and STARTTLS against local stubs, with
//! `openssl s_client` as the reference for what each server presents.

mod common;

use common::*;
use keystore_studio_lib::model::KeystoreEntry;
use keystore_studio_lib::tls::{self, ClientIdentity, TlsOptions};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::io::Read;
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

fn options(dir: &Path) -> TlsOptions {
    TlsOptions { trust_anchors_pem: Some(read(dir, "ca.pem")), timeout_secs: Some(10), ..Default::default() }
}

fn client_entry(dir: &Path, name: &str) -> KeystoreEntry {
    let key = std::fs::read(dir.join(format!("{name}.key"))).unwrap();
    let chain = std::fs::read(dir.join(format!("{name}.pem"))).unwrap();
    let key = keystore_studio_lib::keys::PrivateKey::from_bytes(&key, None).unwrap();
    let certs = keystore_studio_lib::x509::certificates_from_bytes(&chain).unwrap();
    keystore_studio_lib::entry::key_pair_entry(name, &key.to_pkcs8_der().unwrap(), &certs, None).unwrap()
}

#[test]
fn sni_override_selects_the_certificate_and_is_what_gets_checked() {
    let dir = pki();
    let d = dir.path();
    make(d, "other", "/CN=other.test", Some("ca"), &leaf_ext("DNS:other.test"));
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-servername", "other.test", "-cert2", "other.pem", "-key2", "other.key", "-www"]);

    let plain = tls::inspect_with("localhost", server.port, &options(d), None).unwrap();
    assert!(plain.trusted && plain.hostname_matches, "{:?}", plain.verification_error);
    assert_eq!(plain.certificates[0].sha256_fingerprint, fingerprint(d, "leaf.pem"));
    assert_eq!(plain.sni_sent.as_deref(), Some("localhost"));

    let sni = TlsOptions { server_name: Some("other.test".into()), ..options(d) };
    let r = tls::inspect_with("127.0.0.1", server.port, &sni, None).unwrap();
    assert!(r.trusted && r.hostname_matches, "{:?}", r.verification_error);
    assert_eq!(r.certificates[0].sha256_fingerprint, fingerprint(d, "other.pem"));
    assert_eq!((r.server_name.as_str(), r.sni_sent.as_deref(), r.host.as_str()), ("other.test", Some("other.test"), "127.0.0.1"));

    // The same name without SNI: the default certificate, which does not name it.
    let silent = TlsOptions { no_sni: true, ..sni };
    let r = tls::inspect_with("127.0.0.1", server.port, &silent, None).unwrap();
    assert_eq!(r.certificates[0].sha256_fingerprint, fingerprint(d, "leaf.pem"));
    assert!(r.sni_sent.is_none() && !r.trusted && !r.hostname_matches);
}

#[test]
fn trust_anchors_and_the_chosen_address_are_used() {
    let dir = pki();
    let d = dir.path();
    make(d, "stranger", "/CN=Unrelated Root", None, CA_EXT);
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-www"]);
    // A name that resolves nowhere, sent to the chosen address.
    let chosen = TlsOptions { address: Some("127.0.0.1".into()), server_name: Some("localhost".into()), ..options(d) };
    let r = tls::inspect_with("no-such-host.invalid", server.port, &chosen, None).unwrap();
    assert!(r.trusted, "{:?}", r.verification_error);
    assert_eq!(r.addresses, vec!["127.0.0.1".to_string()]);
    assert!(r.trust_source.contains("only the 1 anchor"), "{}", r.trust_source);
    assert!(tls::inspect_with("localhost", server.port, &TlsOptions { address: Some("localhost".into()), ..options(d) }, None).unwrap_err().contains("not an IP address"));

    // The wrong anchor, and the system store alone: not trusted, chain still shown.
    for o in [TlsOptions { trust_anchors_pem: Some(read(d, "stranger.pem")), ..options(d) }, TlsOptions::default()] {
        let r = tls::inspect_with("localhost", server.port, &o, None).unwrap();
        assert!(!r.trusted && r.hostname_matches && !r.certificates.is_empty());
    }
    // openssl agrees on both.
    for (ca, ok) in [("ca.pem", true), ("stranger.pem", false)] {
        let out = Command::new("openssl")
            .current_dir(d)
            .args(["s_client", "-connect", &format!("127.0.0.1:{}", server.port), "-CAfile", ca, "-no-CApath", "-no-CAstore", "-verify_return_error"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(tls::inspect_with("localhost", server.port, &TlsOptions { trust_anchors_pem: Some("nonsense".into()), ..Default::default() }, None).is_err());
}

#[test]
fn a_client_certificate_is_sent_only_when_chosen() {
    let dir = pki();
    let d = dir.path();
    for version in ["-tls1_3", "-tls1_2"] {
        let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-Verify", "2", "-CAfile", "ca.pem", "-verify_return_error", "-www", version]);
        let without = tls::inspect_with("localhost", server.port, &options(d), None).unwrap();
        assert!(without.client_auth.requested && !without.client_auth.offered && without.client_auth.sent_subject.is_none(), "{:?}", without.client_auth);
        assert!(without.client_auth.rejected.is_some(), "{version}: the refusal is reported: {:?}", without.client_auth);
        assert!(!without.certificates.is_empty());

        let identity = ClientIdentity::from_entry(&client_entry(d, "client")).unwrap();
        let with = tls::inspect_with("localhost", server.port, &options(d), Some(&identity)).unwrap();
        assert!(with.client_auth.offered && with.client_auth.requested, "{:?}", with.client_auth);
        assert!(with.client_auth.sent_subject.as_deref().unwrap().contains("Test Client"));
        assert_eq!(with.client_auth.rejected, None, "{version}");
        assert!(with.trusted, "{version}: {:?}", with.verification_error);
        assert!(with.client_auth.acceptable_issuers.iter().any(|n| n.contains("Batch B Test Root")), "{:?}", with.client_auth.acceptable_issuers);
        let log = server.output_containing("Test Client");
        assert!(log.contains("Test Client"), "the server saw the client certificate:\n{log}");
    }
    // A server that asks but sends nothing afterwards (no session tickets) does not stall the check.
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-verify", "2", "-CAfile", "ca.pem", "-num_tickets", "0", "-tls1_3"]);
    let identity = ClientIdentity::from_entry(&client_entry(d, "client")).unwrap();
    let started = std::time::Instant::now();
    let r = tls::inspect_with("localhost", server.port, &options(d), Some(&identity)).unwrap();
    assert!(r.client_auth.requested && r.client_auth.rejected.is_none(), "{:?}", r.client_auth);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    drop(server);
    // A server that does not ask never receives it.
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-www"]);
    let identity = ClientIdentity::from_entry(&client_entry(d, "client")).unwrap();
    let r = tls::inspect_with("localhost", server.port, &options(d), Some(&identity)).unwrap();
    assert!(!r.client_auth.requested && r.client_auth.offered && r.client_auth.sent_subject.is_none());

    // An entry without a key, or with someone else's, is refused before connecting.
    let mut broken = client_entry(d, "client");
    broken.private_key_pem = None;
    assert!(ClientIdentity::from_entry(&broken).is_err());
    broken.private_key_pem = client_entry(d, "leaf").private_key_pem;
    assert!(ClientIdentity::from_entry(&broken).err().unwrap().contains("does not match"));
}

#[test]
fn alpn_and_version_choices_are_honoured() {
    let dir = pki();
    let d = dir.path();
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-alpn", "xmpp-client,h2"]);
    let o = TlsOptions { alpn: Some(vec!["xmpp-client".into()]), version: Some("1.2".into()), ..options(d) };
    let r = tls::inspect_with("localhost", server.port, &o, None).unwrap();
    assert_eq!((r.protocol.as_str(), r.alpn.as_deref()), ("TLS 1.2", Some("xmpp-client")));
    drop(server);
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-alpn", "h2", "-tls1_2", "-www"]);
    let none = TlsOptions { alpn: Some(vec![]), ..options(d) };
    let r = tls::inspect_with("localhost", server.port, &none, None).unwrap();
    assert!(r.alpn.is_none() && r.alpn_offered.is_empty());
    let only13 = TlsOptions { version: Some("1.3".into()), ..options(d) };
    assert!(tls::inspect_with("localhost", server.port, &only13, None).unwrap_err().contains("handshake"));
    assert!(tls::inspect_with("localhost", server.port, &TlsOptions { version: Some("1.0".into()), ..options(d) }, None).unwrap_err().contains("TLS scan"));
}

#[test]
fn a_stapled_ocsp_response_is_shown_and_judged() {
    let dir = pki();
    let d = dir.path();
    let serial = openssl(d, &["x509", "-in", "leaf.pem", "-noout", "-serial"]).trim().split('=').nth(1).unwrap().to_string();
    for (state, line) in
        [("good", format!("V\t300101000000Z\t\t{serial}\tunknown\t/CN=localhost\n")), ("revoked", format!("R\t300101000000Z\t250101000000Z,keyCompromise\t{serial}\tunknown\t/CN=localhost\n"))]
    {
        std::fs::write(d.join("index.txt"), line).unwrap();
        openssl(d, &["ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ca.pem", "-rkey", "ca.key", "-issuer", "ca.pem", "-cert", "leaf.pem", "-ndays", "3", "-respout", "resp.der"]);
        for version in ["-tls1_3", "-tls1_2"] {
            let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-status_file", "resp.der", "-www", version]);
            let r = tls::inspect_with("localhost", server.port, &options(d), None).unwrap();
            let staple = r.stapled_ocsp.unwrap_or_else(|| panic!("{state} {version}: no staple"));
            assert_eq!(staple.byte_length, std::fs::metadata(d.join("resp.der")).unwrap().len() as usize);
            let info = staple.info.unwrap_or_else(|| panic!("{:?}", staple.error));
            assert_eq!(info.status, state, "{version}: {:?} {:?}", info.signature_warning, info.freshness_warning);
            assert!(info.signature_valid);
        }
    }
    // Every truncation and many mutations of a genuine response end in an answer or an error,
    // never a panic, and never turn "revoked" into "good".
    {
        let response = std::fs::read(d.join("resp.der")).unwrap();
        let der = |file: &str| keystore_studio_lib::x509::certificates_from_bytes(read(d, file).as_bytes()).unwrap().remove(0);
        let (leaf, ca) = (der("leaf.pem"), der("ca.pem"));
        assert_eq!(keystore_studio_lib::ocsp::evaluate_stapled(&response, &leaf, &ca).unwrap().status, "revoked");
        for cut in 0..response.len() {
            let _ = keystore_studio_lib::ocsp::evaluate_stapled(&response[..cut], &leaf, &ca);
        }
        for i in 0..response.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                let mut m = response.clone();
                m[i] ^= flip;
                if let Ok(r) = keystore_studio_lib::ocsp::evaluate_stapled(&m, &leaf, &ca) {
                    assert_ne!(r.status, "good", "byte {i} flipped by {flip:#x}");
                }
            }
        }
    }
    // Garbage in place of a response is reported, not believed.
    for bytes in [vec![0u8; 40], vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 1], vec![0x30, 0x03, 0x0A, 0x01, 0x00]] {
        let leaf = keystore_studio_lib::x509::certificates_from_bytes(read(d, "leaf.pem").as_bytes()).unwrap().remove(0);
        let ca = keystore_studio_lib::x509::certificates_from_bytes(read(d, "ca.pem").as_bytes()).unwrap().remove(0);
        assert!(keystore_studio_lib::ocsp::evaluate_stapled(&bytes, &leaf, &ca).is_err());
    }
    // No staple: nothing to show.
    let server = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-www"]);
    assert!(tls::inspect_with("localhost", server.port, &options(d), None).unwrap().stapled_ocsp.is_none());
}

// -------------------------------------------------------------------------------------- STARTTLS

/// The plaintext side of a server for `protocol`: lenient enough for this app and `s_client`.
/// Returns what the client sent, once the client has asked for TLS.
fn plaintext(protocol: &str, sock: &mut TcpStream) -> Option<String> {
    let mut seen = String::new();
    let mut line = |sock: &mut TcpStream| {
        let l = read_line(sock)?;
        seen.push_str(&l);
        seen.push('\n');
        Some(l)
    };
    match protocol {
        "smtp" | "ftp" => {
            send(sock, if protocol == "smtp" { b"220-stub ESMTP\r\n220 ready\r\n" } else { b"220 stub FTP\r\n" });
            loop {
                let l = line(sock)?.to_ascii_uppercase();
                if l.starts_with("EHLO") {
                    send(sock, b"250-stub\r\n250-STARTTLS\r\n250 HELP\r\n");
                } else if l == "STARTTLS" {
                    send(sock, b"220 go ahead\r\n");
                    break;
                } else if l == "AUTH TLS" {
                    send(sock, b"234 go ahead\r\n");
                    break;
                } else {
                    send(sock, b"502 no\r\n");
                }
            }
        }
        "imap" => {
            send(sock, b"* OK stub IMAP4rev1\r\n");
            loop {
                let l = line(sock)?;
                let (tag, command) = l.split_once(' ')?;
                if command.eq_ignore_ascii_case("CAPABILITY") {
                    send(sock, format!("* CAPABILITY IMAP4rev1 STARTTLS\r\n{tag} OK done\r\n").as_bytes());
                } else {
                    send(sock, format!("{tag} OK begin TLS\r\n").as_bytes());
                    break;
                }
            }
        }
        "pop3" => {
            send(sock, b"+OK stub POP3\r\n");
            loop {
                if line(sock)?.eq_ignore_ascii_case("STLS") {
                    send(sock, b"+OK begin TLS\r\n");
                    break;
                }
                send(sock, b"+OK\r\nSTLS\r\n.\r\n");
            }
        }
        "ldap" => {
            let mut head = [0u8; 2];
            sock.read_exact(&mut head).ok()?;
            let mut body = vec![0u8; head[1] as usize];
            sock.read_exact(&mut body).ok()?;
            seen = format!("{head:02x?}{}", String::from_utf8_lossy(&body));
            send(sock, &[0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
        }
        "postgres" => {
            let mut request = [0u8; 8];
            sock.read_exact(&mut request).ok()?;
            assert_eq!(request, [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]);
            send(sock, b"S");
        }
        "mysql" => {
            let mut payload = vec![10];
            payload.extend_from_slice(b"8.4.0-stub\0");
            payload.extend_from_slice(&[7, 0, 0, 0]);
            payload.extend_from_slice(b"abcdefgh\0");
            payload.extend_from_slice(&0xFFFFu16.to_le_bytes());
            payload.extend_from_slice(&[33, 2, 0, 0xFF, 0x00, 21]);
            payload.extend_from_slice(&[0; 10]);
            payload.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
            let mut packet = vec![payload.len() as u8, 0, 0, 0];
            packet.extend(payload);
            send(sock, &packet);
            let mut request = [0u8; 36];
            sock.read_exact(&mut request).ok()?;
            assert_eq!(&request[..4], &[32, 0, 0, 1], "an SSLRequest, not a login packet");
        }
        "xmpp" | "xmpp-server" => {
            let mut until = |sock: &mut TcpStream, end: &str| {
                let mut text = Vec::new();
                let mut b = [0u8];
                while sock.read(&mut b).ok()? == 1 {
                    text.push(b[0]);
                    let t = String::from_utf8_lossy(&text);
                    if t.ends_with(end) && (end != ">" || t.contains("<stream:stream")) {
                        seen.push_str(&t);
                        return Some(());
                    }
                }
                None
            };
            until(sock, ">")?;
            // openssl sends no XML declaration; this app does, and its '>' comes first.
            send(sock, b"<?xml version='1.0'?><stream:stream from='localhost' id='1' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>");
            until(sock, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")?;
            send(sock, b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        }
        _ => unreachable!(),
    }
    Some(seen)
}

#[test]
fn starttls_reaches_the_same_certificate_openssl_does() {
    let dir = pki();
    let d = dir.path();
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(d.join("leaf.pem")).unwrap().map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_file(d.join("leaf.key")).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let expected = fingerprint(d, "leaf.pem");
    for (protocol, _) in keystore_studio_lib::starttls::PROTOCOLS {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (config, record) = (config.clone(), sent.clone());
        let port = stub(move |mut sock| {
            let Some(said) = plaintext(protocol, &mut sock) else { return };
            record.lock().unwrap().push(said);
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            // Wait for the client to close.
            while conn.complete_io(&mut sock).is_ok_and(|(r, w)| r + w > 0) {}
        });
        let o = TlsOptions { starttls: Some(protocol.to_string()), server_name: Some("localhost".into()), ..options(d) };
        let r = tls::inspect_with("127.0.0.1", port, &o, None).unwrap_or_else(|err| panic!("{protocol}: {err}"));
        assert!(r.trusted, "{protocol}: {:?}", r.verification_error);
        assert_eq!(r.certificates[0].sha256_fingerprint, expected, "{protocol}");
        assert_eq!(r.starttls.as_deref(), Some(*protocol));
        assert!(!r.starttls_transcript.is_empty() && r.alpn_offered.is_empty(), "{protocol}");
        let said = sent.lock().unwrap().join("\n").to_ascii_uppercase();
        for secret in ["AUTH PLAIN", "AUTH LOGIN", "USER ", "PASS ", "LOGIN ", "<AUTH"] {
            assert!(!said.contains(secret), "{protocol} sent {secret}: {said}");
        }

        let out = Command::new("openssl")
            .args(["s_client", "-connect", &format!("127.0.0.1:{port}"), "-starttls", protocol, "-servername", "localhost"])
            .args(if protocol.starts_with("xmpp") { vec!["-xmpphost", "localhost"] } else { vec![] })
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let pem = text.find("-----BEGIN CERTIFICATE-----").and_then(|a| text.find("-----END CERTIFICATE-----").map(|b| text[a..b + 25].to_string()));
        let pem = pem.unwrap_or_else(|| panic!("openssl s_client -starttls {protocol} got no certificate: {}", String::from_utf8_lossy(&out.stderr)));
        std::fs::write(d.join("seen.pem"), format!("{pem}\n")).unwrap();
        assert_eq!(fingerprint(d, "seen.pem"), expected, "openssl saw another certificate over {protocol}");
    }
}

#[test]
fn starttls_failures_say_what_the_server_answered() {
    let port = stub(|mut sock| {
        send(&mut sock, b"220 stub\r\n");
        read_line(&mut sock);
        send(&mut sock, b"250 stub\r\n");
    });
    let o = TlsOptions { starttls: Some("smtp".into()), timeout_secs: Some(3), ..Default::default() };
    assert!(tls::inspect_with("127.0.0.1", port, &o, None).unwrap_err().contains("does not offer STARTTLS"));
    // A server that never speaks times out.
    let port = stub(|sock| {
        std::thread::sleep(std::time::Duration::from_secs(6));
        drop(sock);
    });
    assert!(tls::inspect_with("127.0.0.1", port, &o, None).unwrap_err().contains("timed out"));
    assert!(tls::inspect_with("127.0.0.1", port, &TlsOptions { starttls: Some("gopher".into()), ..Default::default() }, None).unwrap_err().contains("unknown STARTTLS"));
}

// --------------------------------------------------------------------------------- batch expiry

#[test]
fn a_list_of_endpoints_is_checked_like_openssl_reads_them() {
    use keystore_studio_lib::monitor::{self, Endpoint};
    let dir = pki();
    let d = dir.path();
    make(d, "selfsigned", "/CN=elsewhere.test", None, &leaf_ext("DNS:elsewhere.test"));
    let good = SServer::start(d, &["-cert", "leaf.pem", "-key", "leaf.key", "-cert_chain", "ca.pem", "-www"]);
    let bad = SServer::start(d, &["-cert", "selfsigned.pem", "-key", "selfsigned.key", "-www"]);
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut list: Vec<Endpoint> =
        [("good", good.port), ("bad", bad.port), ("closed", closed)].iter().map(|(id, port)| Endpoint { id: id.to_string(), host: "localhost".into(), port: *port, starttls: None }).collect();
    // More endpoints than workers: every one answers, in order.
    for i in 0..12 {
        list.push(Endpoint { id: format!("more-{i}"), host: "localhost".into(), port: closed, starttls: None });
    }
    let results = monitor::check_all(&list, Some(&read(d, "ca.pem")), 5).unwrap();
    assert_eq!(results.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), list.iter().map(|e| e.id.as_str()).collect::<Vec<_>>());
    let ok = &results[0];
    assert_eq!((ok.trusted, ok.hostname_matches, ok.error.as_deref()), (Some(true), Some(true), None), "{ok:?}");
    // The server certificate (10 days) expires before its CA (20 days), so the chain adds nothing.
    assert!(ok.chain_first_expiry.is_none() && (8..=10).contains(&ok.days_remaining.unwrap()), "{ok:?}");
    let end = openssl(d, &["x509", "-in", "leaf.pem", "-noout", "-enddate", "-dateopt", "iso_8601"]);
    let date = end.trim().split('=').nth(1).unwrap().split(' ').next().unwrap().to_string();
    assert!(ok.not_after.as_deref().unwrap().starts_with(&date), "{:?} vs {end}", ok.not_after);
    let wrong = &results[1];
    assert_eq!((wrong.trusted, wrong.hostname_matches), (Some(false), Some(false)), "{wrong:?}");
    assert_eq!(wrong.sha256.as_deref(), Some(fingerprint(d, "selfsigned.pem").as_str()));
    assert!(results[2..].iter().all(|r| r.error.as_deref().is_some_and(|e| e.contains("cannot connect")) && r.not_after.is_none()));

    assert!(monitor::check_all(&list, Some("not a certificate"), 5).is_err());
    let many: Vec<Endpoint> = (0..=monitor::MAX_ENDPOINTS).map(|i| Endpoint { id: i.to_string(), host: "localhost".into(), port: closed, starttls: None }).collect();
    assert!(monitor::check_all(&many, None, 2).is_err());
    assert!(monitor::check_all(&[], None, 2).unwrap().is_empty());
}

/// Needs the internet: `cargo test --test tls_options public -- --ignored --nocapture`. One
/// ordinary inspection of example.com, and its missing intermediates fetched from the leaf alone.
#[test]
#[ignore]
fn smoke_test_against_a_public_server() {
    let r = tls::inspect("example.com", 443, 10).unwrap();
    println!("trusted={} {} {} chain={} staple={}", r.trusted, r.protocol, r.cipher_suite, r.certificates.len(), r.stapled_ocsp.is_some());
    assert!(r.trusted && r.hostname_matches);
    let anchors = tls::system_trust_anchors_pem();
    let repaired = keystore_studio_lib::aia::repair(&r.certificates[0].pem, "", &anchors, Default::default()).unwrap();
    println!("{:#?} complete={} anchor={:?} problems={:?}", repaired.fetches, repaired.complete, repaired.anchor, repaired.problems);
    assert!(repaired.complete, "{repaired:?}");
}
