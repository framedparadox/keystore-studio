//! Certificate Transparency search against a reply recorded from crt.sh for example.com
//! (2026-11-28), served by a local stub. Nothing here contacts crt.sh.

mod common;

use common::*;
use keystore_studio_lib::ct;
use std::sync::{Arc, Mutex};

const RECORDED: &[u8] = include_bytes!("fixtures/crtsh-example.com.json");
/// 2026-11-28 00:00:00 UTC.
const NOW: i64 = 1_795_824_000;

#[test]
fn the_recorded_reply_is_merged_and_sorted() {
    let (entries, rows, truncated) = ct::parse_reply(RECORDED, NOW).unwrap();
    assert_eq!((rows, entries.len(), truncated), (10, 8, false));
    assert!(entries.windows(2).all(|w| w[0].not_before >= w[1].not_before));
    let wildcard = entries.iter().find(|e| e.serial.starts_with("01eee6aabb")).unwrap();
    assert_eq!(wildcard.names, ["*.example.com", "example.com"]);
    assert_eq!(wildcard.not_after, "2026-12-25 22:56:35");
    assert!(!wildcard.expired);
    assert!(entries.iter().find(|e| e.serial.starts_with("0624d0ab31")).unwrap().expired);
    assert!(entries.iter().filter(|e| e.not_after.starts_with("2011")).all(|e| e.expired));
}

#[test]
fn only_a_domain_name_is_sent_and_failures_are_explained() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let port = stub(move |mut sock| {
        let Some(request) = read_line(&mut sock) else { return };
        let mut all = vec![request.clone()];
        while let Some(l) = read_line(&mut sock) {
            if l.is_empty() {
                break;
            }
            all.push(l);
        }
        record.lock().unwrap().push(all.join("\n"));
        let (status, body): (&str, &[u8]) = if request.contains("q=busy.test") {
            ("502 Bad Gateway", b"<html>")
        } else if request.contains("q=limit.test") {
            ("429 Too Many Requests", b"")
        } else if request.contains("q=html.test") {
            ("200 OK", b"<html>sorry</html>")
        } else if request.contains("q=moved.test") {
            ("302 Found", b"")
        } else {
            ("200 OK", RECORDED)
        };
        send(&mut sock, format!("HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes());
        send(&mut sock, body);
    });
    let base = format!("http://127.0.0.1:{port}");
    let found = ct::search_at(&base, " Example.COM. ", false).unwrap();
    assert_eq!((found.domain.as_str(), found.entries.len()), ("example.com", 8));
    let request = seen.lock().unwrap()[0].clone();
    assert!(request.starts_with("GET /?q=example.com&output=json&exclude=expired HTTP/1.1"), "{request}");
    let lower = request.to_lowercase();
    assert!(lower.contains("user-agent: keystore-studio/") && !lower.contains("cookie") && !lower.contains("authorization"), "{request}");
    assert!(ct::search_at(&base, "example.com", true).unwrap().query_url.ends_with("q=example.com&output=json"));
    for (domain, want) in [("busy.test", "overloaded"), ("limit.test", "few per minute"), ("html.test", "did not return"), ("moved.test", "HTTP 302")] {
        let err = ct::search_at(&base, domain, true).unwrap_err();
        assert!(err.contains(want), "{domain}: {err}");
    }
    let before = seen.lock().unwrap().len();
    for bad in ["", "localhost", "exa mple.com", "example.com/x", "a&b=1.com", "%.example.com", "-a.com", "10.0.0.1", "user@example.com", "bücher.example"] {
        assert!(ct::search_at(&base, bad, true).is_err(), "{bad}");
    }
    assert_eq!(seen.lock().unwrap().len(), before, "a refused input sends nothing");
}

#[test]
fn hostile_replies_are_bounded() {
    for body in [&b""[..], b"{}", b"[", b"[1,2]", b"[{\"id\":-1}]", b"null"] {
        let _ = ct::parse_reply(body, NOW).map(|r| r.1);
    }
    let deep = [b'['; 100_000];
    assert!(ct::parse_reply(&deep, NOW).is_err());
    let long = "x".repeat(100_000);
    let names = (0..5000).map(|i| format!("n{i}.test")).collect::<Vec<_>>().join("\\n");
    let rows: Vec<String> = (0..1500).map(|i| format!("{{\"id\":{i},\"serial_number\":\"{i}\",\"issuer_name\":\"{}\",\"name_value\":\"a\\u0007b\"}}", &long[..400])).collect();
    let (entries, count, truncated) = ct::parse_reply(format!("[{}]", rows.join(",")).as_bytes(), NOW).unwrap();
    assert_eq!((entries.len(), count, truncated), (1000, 1500, true));
    assert!(entries[0].issuer.len() <= 300 && entries[0].names == ["ab"]);
    let (entries, ..) = ct::parse_reply(format!("[{{\"id\":1,\"name_value\":\"{names}\",\"not_after\":\"zz\"}}]").as_bytes(), NOW).unwrap();
    assert_eq!(entries[0].names.len(), 100);
    // Truncations of the real reply never panic.
    for cut in (0..RECORDED.len()).step_by(37) {
        let _ = ct::parse_reply(&RECORDED[..cut], NOW);
    }
}
