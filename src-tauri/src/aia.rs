//! Chain repair: fetches missing intermediate certificates from the "CA Issuers" addresses in a
//! certificate's Authority Information Access extension. Only when the user asks.
//!
//! Those addresses come from the certificate, so they are untrusted input:
//!
//! * only `http` and `https`, without credentials in the address;
//! * the name is resolved here and the connection goes to exactly the addresses that were checked,
//!   so a second lookup cannot point somewhere else;
//! * private, loopback and other special addresses are refused unless the user allows private
//!   networks, link-local and cloud metadata addresses always, and a redirect from a public
//!   address to a private one always;
//! * no proxy, a size limit, a time limit and limits on redirects, depth and requests;
//! * a fetched certificate is used only if its key really signed the certificate below it.
//!
//! Nothing fetched is added to any trust store.

use crate::model::CertificateInfo;
use crate::util::*;
use crate::x509;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

const MAX_RESPONSE: u64 = 256 * 1024;
const MAX_DEPTH: usize = 6;
const MAX_REQUESTS: usize = 10;
const MAX_REDIRECTS: usize = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(45);
const USER_AGENT: &str = concat!("keystore-studio/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    Public,
    /// Loopback, private and other special-purpose ranges: only with the user's permission.
    Private,
    /// Never contacted.
    Forbidden,
}

fn reach_v4(ip: Ipv4Addr) -> Reach {
    let [a, b, c, _] = ip.octets();
    // Link-local (which holds the usual cloud metadata address), "this network", multicast,
    // reserved and broadcast; and the metadata address one provider puts in shared space.
    if a == 0 || (a == 169 && b == 254) || a >= 224 || ip == Ipv4Addr::new(100, 100, 100, 200) || ip == Ipv4Addr::new(168, 63, 129, 16) {
        return Reach::Forbidden;
    }
    let special = a == 10
        || a == 127
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    if special { Reach::Private } else { Reach::Public }
}

/// How far from this computer an address is.
pub fn reach(ip: IpAddr) -> Reach {
    match ip {
        IpAddr::V4(v4) => reach_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let tail = |i: usize| Ipv4Addr::from((u32::from(s[i]) << 16) | u32::from(s[i + 1]));
            if v6 == Ipv6Addr::LOCALHOST {
                return Reach::Private;
            }
            if v6.is_unspecified() || (s[0] & 0xFF00) == 0xFF00 || (s[0] & 0xFFC0) == 0xFE80 || v6 == Ipv6Addr::new(0xFD00, 0x0EC2, 0, 0, 0, 0, 0, 0x0254) {
                return Reach::Forbidden;
            }
            // Addresses that carry an IPv4 address are judged by it: mapped, compatible,
            // translated (NAT64) and 6to4.
            if s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0xFFFF || s[5] == 0) {
                return reach_v4(tail(6));
            }
            if s[..4] == [0, 0, 0, 0] && s[4] == 0xFFFF && s[5] == 0 {
                return reach_v4(tail(6));
            }
            if s[0] == 0x0064 && s[1] == 0xFF9B {
                return if s[2..6] == [0, 0, 0, 0] { reach_v4(tail(6)) } else { Reach::Private };
            }
            if s[0] == 0x2002 {
                return reach_v4(tail(1)).max(Reach::Public);
            }
            // Global unicast is 2000::/3; documentation and special blocks inside it are not.
            if (s[0] & 0xE000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0DB8 || s[1] < 0x0200)) { Reach::Public } else { Reach::Private }
        }
    }
}

/// Connects only to the addresses that were checked.
#[derive(Debug)]
struct Pinned(Vec<SocketAddr>);

impl Resolver for Pinned {
    fn resolve(&self, _: &Uri, _: &ureq::config::Config, _: NextTimeout) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for a in self.0.iter().take(8) {
            out.push(*a);
        }
        if out.is_empty() { Err(ureq::Error::HostNotFound) } else { Ok(out) }
    }
}

enum Refusal {
    Blocked(String),
    Failed(String),
}

/// The addresses of an `http(s)` URL that may be contacted. `reached_public` is set once a hop has
/// gone to a public address; later hops may not then turn inwards.
fn vet(url: &str, allow_private: bool, reached_public: &mut bool) -> Result<(Uri, Vec<SocketAddr>), Refusal> {
    let uri: Uri = url.trim().parse().map_err(|_| Refusal::Blocked("not a usable web address".into()))?;
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") => 443,
        _ => return Err(Refusal::Blocked("only http and https addresses are fetched".into())),
    };
    let authority = uri.authority().ok_or_else(|| Refusal::Blocked("the address names no host".into()))?;
    if authority.as_str().contains('@') {
        return Err(Refusal::Blocked("addresses with a user name are not fetched".into()));
    }
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    let port = authority.port_u16().unwrap_or(default_port);
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|err| Refusal::Failed(format!("cannot resolve {host}: {err}")))?.collect();
    if addrs.is_empty() {
        return Err(Refusal::Failed(format!("{host} did not resolve to an address")));
    }
    // One address that may not be contacted refuses the whole name.
    let furthest = addrs.iter().map(|a| reach(a.ip())).max().unwrap_or(Reach::Forbidden);
    match furthest {
        Reach::Forbidden => Err(Refusal::Blocked(format!("{host} resolves to an address that is never contacted (link-local, metadata, multicast or reserved)"))),
        Reach::Private if *reached_public => Err(Refusal::Blocked(format!("a public address redirected to the private address of {host}"))),
        Reach::Private if !allow_private => Err(Refusal::Blocked(format!("{host} is on a private network or this computer; allow private addresses if this is your own CA"))),
        reach => {
            *reached_public |= reach == Reach::Public;
            Ok((uri, addrs))
        }
    }
}

/// The next address of a redirect, resolved against the current one.
fn redirect_target(current: &Uri, location: &str) -> Option<String> {
    if location.contains("://") {
        return Some(location.to_string());
    }
    let scheme = current.scheme_str()?;
    let authority = current.authority()?.as_str();
    if let Some(rest) = location.strip_prefix("//") {
        Some(format!("{scheme}://{rest}"))
    } else if location.starts_with('/') {
        Some(format!("{scheme}://{authority}{location}"))
    } else {
        let base = current.path().rsplit_once('/').map(|(b, _)| b).unwrap_or("");
        Some(format!("{scheme}://{authority}{base}/{location}"))
    }
}

fn download(url: &str, allow_private: bool, deadline: Instant) -> Result<Vec<u8>, Refusal> {
    let mut url = url.to_string();
    let mut reached_public = false;
    for _ in 0..=MAX_REDIRECTS {
        let (uri, addrs) = vet(&url, allow_private, &mut reached_public)?;
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| Refusal::Failed("the time limit was reached".into()))?;
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(left.min(REQUEST_TIMEOUT)))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .proxy(None)
            .user_agent(USER_AGENT)
            .build();
        let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), Pinned(addrs));
        let mut response = agent.get(uri.clone()).call().map_err(|err| Refusal::Failed(err.to_string()))?;
        let status = response.status();
        if status.is_redirection() {
            let location = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or_else(|| Refusal::Failed(format!("HTTP {status} without a destination")))?;
            url = redirect_target(&uri, location).ok_or_else(|| Refusal::Failed("unreadable redirect".into()))?;
            continue;
        }
        if !status.is_success() {
            return Err(Refusal::Failed(format!("the server answered HTTP {status}")));
        }
        return response.body_mut().with_config().limit(MAX_RESPONSE).read_to_vec().map_err(|err| Refusal::Failed(format!("cannot read the reply (limit {} KB): {err}", MAX_RESPONSE / 1024)));
    }
    Err(Refusal::Failed("too many redirects".into()))
}

/// Certificates in a caIssuers reply: DER, PEM or a PKCS#7 "certs-only" bundle.
pub fn parse_reply(bytes: &[u8]) -> Res<Vec<Vec<u8>>> {
    if !looks_textual(bytes) {
        check_der_lengths(bytes)?;
    }
    let mut certs = x509::certificates_from_bytes(bytes)?;
    certs.truncate(16);
    Ok(certs)
}

#[derive(Debug, Clone, Serialize)]
pub struct Fetch {
    pub url: String,
    /// The certificate whose issuer was wanted.
    pub wanted_by: String,
    /// "added", "rejected", "blocked" or "failed".
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainRepair {
    /// Leaf first, each followed by the certificate that signed it.
    pub chain: Vec<CertificateInfo>,
    /// SHA-256 fingerprints of the certificates that were downloaded.
    pub downloaded: Vec<String>,
    pub fetches: Vec<Fetch>,
    /// The chain ends at a self-signed certificate or at one a trust anchor signed.
    pub complete: bool,
    /// The trust anchor that closes the chain, when it is not part of the chain itself.
    pub anchor: Option<String>,
    /// What checking the result against the trust anchors found; empty means trusted.
    pub problems: Vec<String>,
}

/// Where a request is allowed to go.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policy {
    pub allow_private: bool,
}

/// Completes the chain of `leaf_pem`: first from the certificates in `others_pem` and the trust
/// anchors, then by downloading what is still missing.
pub fn repair(leaf_pem: &str, others_pem: &str, anchors_pem: &str, policy: Policy) -> Res<ChainRepair> {
    let leaf = x509::certificates_from_bytes(leaf_pem.as_bytes())?.remove(0);
    let others = if others_pem.trim().is_empty() { vec![] } else { x509::certificates_from_bytes(others_pem.as_bytes())? };
    let anchors = if anchors_pem.trim().is_empty() { vec![] } else { x509::certificates_from_bytes(anchors_pem.as_bytes())? };
    let mut chain = vec![leaf.clone()];
    chain.extend(x509::issuer_path(&leaf, &others));
    let mut fetches = Vec::new();
    let mut downloaded = Vec::new();
    let mut anchor = None;
    let mut visited = std::collections::HashSet::new();
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    let mut requests = 0;
    let complete = loop {
        let top = chain.last().expect("the leaf is always there").clone();
        let info = x509::parse_certificate(&top)?;
        if info.self_signed {
            break true;
        }
        if let Some(root) = anchors.iter().find(|a| x509::issued_by(&top, a)) {
            let root = x509::parse_certificate(root)?;
            if root.self_signed {
                anchor = Some(root.subject);
                break true;
            }
        }
        if chain.len() > MAX_DEPTH {
            break false;
        }
        let mut found = None;
        for url in info.ca_issuer_urls.iter().take(4) {
            if found.is_some() || requests >= MAX_REQUESTS || !visited.insert(url.clone()) {
                continue;
            }
            requests += 1;
            let mut record = |status: &str, detail: String| fetches.push(Fetch { url: url.clone(), wanted_by: info.subject.clone(), status: status.into(), detail });
            match download(url, policy.allow_private, deadline) {
                Err(Refusal::Blocked(why)) => record("blocked", why),
                Err(Refusal::Failed(why)) => record("failed", why),
                Ok(bytes) => match parse_reply(&bytes) {
                    Err(err) => record("rejected", format!("the reply is not a certificate: {err}")),
                    Ok(certs) => match certs.iter().find(|c| !chain.contains(c) && x509::issued_by(&top, c)) {
                        Some(issuer) => {
                            let subject = x509::parse_certificate(issuer)?.subject;
                            record("added", format!("{subject} signed it"));
                            found = Some(issuer.clone());
                        }
                        None => record("rejected", "the certificate returned did not sign the one below it".into()),
                    },
                },
            }
        }
        match found {
            Some(issuer) => {
                downloaded.push(colon_hex(&sha256(&issuer)));
                chain.push(issuer);
            }
            None => break false,
        }
    };
    let problems = if anchors.is_empty() { vec!["no trust anchors were given to check against".to_string()] } else { x509::validate_chain(&leaf, &chain[1..], &anchors, None) };
    Ok(ChainRepair { chain: chain.iter().map(|c| x509::parse_certificate(c)).collect::<Res<_>>()?, downloaded, fetches, complete, anchor, problems })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_sorted_by_how_far_they_reach() {
        use Reach::*;
        for (ip, want) in [
            ("8.8.8.8", Public),
            ("93.184.215.14", Public),
            ("127.0.0.1", Private),
            ("127.1.2.3", Private),
            ("10.1.1.1", Private),
            ("172.16.0.1", Private),
            ("172.31.255.255", Private),
            ("172.32.0.1", Public),
            ("192.168.1.1", Private),
            ("100.64.0.1", Private),
            ("100.100.100.200", Forbidden),
            ("169.254.169.254", Forbidden),
            ("168.63.129.16", Forbidden),
            ("0.0.0.0", Forbidden),
            ("224.0.0.1", Forbidden),
            ("255.255.255.255", Forbidden),
            ("2606:4700::1111", Public),
            ("::1", Private),
            ("::", Forbidden),
            ("fe80::1", Forbidden),
            ("ff02::1", Forbidden),
            ("fc00::1", Private),
            ("fd12:3456::1", Private),
            ("fd00:ec2::254", Forbidden),
            ("::ffff:127.0.0.1", Private),
            ("::ffff:169.254.169.254", Forbidden),
            ("::ffff:8.8.8.8", Public),
            ("::127.0.0.1", Private),
            ("64:ff9b::a9fe:a9fe", Forbidden),
            ("64:ff9b::808:808", Public),
            ("64:ff9b:1::1", Private),
            ("2002:a9fe:a9fe::1", Forbidden),
            ("2002:7f00:1::1", Private),
            ("2001:db8::1", Private),
            ("2001::1", Private),
            ("fec0::1", Private),
        ] {
            assert_eq!(reach(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn a_redirect_may_not_turn_from_public_to_private() {
        // IP literals need no lookup.
        let mut reached = false;
        assert!(vet("http://8.8.8.8/ca.der", false, &mut reached).is_ok());
        assert!(reached);
        for inward in ["http://127.0.0.1/x", "http://10.0.0.1/x", "http://[::1]/x", "http://localhost/x"] {
            assert!(matches!(vet(inward, true, &mut reached), Err(Refusal::Blocked(why)) if why.contains("redirected")), "{inward}");
        }
        // Staying private is allowed only with permission; metadata never.
        assert!(vet("http://127.0.0.1/x", true, &mut false).is_ok());
        assert!(matches!(vet("http://127.0.0.1/x", false, &mut false), Err(Refusal::Blocked(_))));
        for never in [
            "http://169.254.169.254/latest",
            "http://[fe80::1]/x",
            "http://0.0.0.0/x",
            "file:///etc/passwd",
            "ldap://example.test/cn=x",
            "ftp://8.8.8.8/x",
            "http://user@8.8.8.8/x",
            "//8.8.8.8/x",
            "garbage",
        ] {
            assert!(matches!(vet(never, true, &mut false), Err(Refusal::Blocked(_))), "{never}");
        }
        // Obfuscated spellings of loopback resolve to what they are, or not at all.
        for odd in ["http://2130706433/x", "http://0x7f.1/x", "http://127.1/x"] {
            assert!(vet(odd, false, &mut false).is_err(), "{odd}");
        }
    }

    #[test]
    fn relative_redirects_resolve_against_the_current_address() {
        let at: Uri = "http://ca.test:8080/a/b.der".parse().unwrap();
        assert_eq!(redirect_target(&at, "/c.der").unwrap(), "http://ca.test:8080/c.der");
        assert_eq!(redirect_target(&at, "c.der").unwrap(), "http://ca.test:8080/a/c.der");
        assert_eq!(redirect_target(&at, "//other.test/c").unwrap(), "http://other.test/c");
        assert_eq!(redirect_target(&at, "https://other.test/c").unwrap(), "https://other.test/c");
    }

    #[test]
    fn hostile_replies_are_refused_without_panicking() {
        for bytes in [&b""[..], b"<html>404</html>", &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], &[0x30, 0x80, 0x30, 0x80], &[0u8; 100], b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"] {
            assert!(parse_reply(bytes).is_err());
        }
        let mut nested = vec![0x30u8; 1];
        for _ in 0..2000 {
            let mut outer = vec![0x30, 0x80];
            outer.extend(&nested);
            nested = outer;
        }
        assert!(parse_reply(&nested).is_err());
    }
}
