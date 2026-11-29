//! TLS configuration scan: which protocol versions and cipher suites one server accepts.
//!
//! rustls cannot offer old versions or weak suites, so each probe is a ClientHello built here.
//! Only the server's reply is read: the chosen version and suite, and for older versions the key
//! exchange parameters it volunteers. The handshake is never completed, no key material is
//! produced, and nothing is sent after the hello. These are negotiation checks only; there are no
//! exploit probes (Heartbleed, ROBOT, padding oracles and the like).
//!
//! A scan is started by the user, covers one host and port, opens one connection at a time and
//! pauses between connections.

use crate::starttls;
use crate::tls::{self, parse_target};
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod suites {
    include!("tlsscan_suites.rs");
}
pub use suites::{CLASSIC, TLS13};

/// Versions that can be probed, oldest first.
pub const VERSIONS: &[(&str, u16, &str)] = &[("ssl3", 0x0300, "SSL 3.0"), ("tls1.0", 0x0301, "TLS 1.0"), ("tls1.1", 0x0302, "TLS 1.1"), ("tls1.2", 0x0303, "TLS 1.2"), ("tls1.3", 0x0304, "TLS 1.3")];

const MIN_DELAY_MS: u64 = 100;
const DEFAULT_DELAY_MS: u64 = 200;
/// Most connections one version's scan may open.
const MAX_PROBES: usize = 180;
/// Suites offered per hello: some old servers mishandle very large ones.
const CHUNK: usize = 80;
const VERSION_BUDGET: Duration = Duration::from_secs(150);
const MAX_RECORD: usize = 16 * 1024 + 2048;
const MAX_REPLY: usize = 96 * 1024;
/// SHA-256 of "HelloRetryRequest", the random value that marks one (RFC 8446 §4.1.3).
const HELLO_RETRY: [u8; 32] =
    [0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C];

/// Runs numbered up to this value are to stop.
static CANCELLED: AtomicU64 = AtomicU64::new(0);

/// Asks the run `scan_id` (and any older one) to stop before its next connection.
pub fn cancel(scan_id: u64) {
    CANCELLED.fetch_max(scan_id, Ordering::SeqCst);
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    pub server_name: Option<String>,
    pub address: Option<String>,
    pub starttls: Option<String>,
    /// Pause between connections, in milliseconds (at least 100).
    pub delay_ms: Option<u64>,
    pub timeout_secs: Option<u64>,
    /// A number identifying this run, for [`cancel`].
    pub scan_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Suite {
    pub code: String,
    pub name: String,
    /// "good", "legacy", "weak" or "insecure".
    pub rating: String,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VersionResult {
    /// One of the [`VERSIONS`] ids.
    pub version: String,
    pub label: String,
    /// "supported", "not-supported" or "inconclusive".
    pub status: String,
    /// What the server did, when it matters for reading the status.
    pub detail: String,
    /// Accepted suites, in the order the server chose them.
    pub suites: Vec<Suite>,
    /// False when the run stopped before every suite had been tried.
    pub complete: bool,
    /// Whether the server keeps its own preference order; unknown with fewer than two suites.
    pub server_preference: Option<bool>,
    pub secure_renegotiation: Option<bool>,
    pub compression: bool,
    /// Size of the Diffie-Hellman prime the server sent, for DHE suites.
    pub dh_bits: Option<u32>,
    /// The elliptic curve group the server chose for ECDHE.
    pub curve: Option<String>,
    pub connections: usize,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanFinding {
    /// "critical", "high", "medium", "low" or "info".
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    /// "A" (nothing found) to "F" (critical findings), or "?" when the scan says too little.
    pub grade: String,
    pub findings: Vec<ScanFinding>,
}

pub fn suite_name(code: u16) -> Option<&'static str> {
    TLS13.iter().chain(CLASSIC).find(|(c, _)| *c == code).map(|(_, n)| *n)
}

/// How a suite is rated, and why, from the parts its name spells out.
pub fn rate_suite(name: &str) -> (&'static str, Vec<&'static str>) {
    let mut insecure = Vec::new();
    let mut weak = Vec::new();
    let mut legacy = Vec::new();
    if name.contains("WITH_NULL") {
        insecure.push("no encryption");
    }
    if name.contains("_anon_") {
        insecure.push("no server authentication");
    }
    if name.contains("EXPORT") {
        insecure.push("export-grade key size");
    }
    if name.contains("WITH_DES_CBC") {
        insecure.push("single DES (56-bit)");
    }
    if name.contains("RC4") {
        weak.push("RC4 is broken");
    }
    if name.contains("RC2") {
        weak.push("RC2 is broken");
    }
    if name.ends_with("_MD5") {
        weak.push("MD5 MAC");
    }
    if name.contains("3DES") || name.contains("IDEA") {
        weak.push("64-bit block cipher");
    }
    let tls13 = !name.contains("_WITH_");
    if !tls13 {
        if !name.starts_with("TLS_ECDHE_") && !name.starts_with("TLS_DHE_") && !name.contains("_anon_") {
            legacy.push("no forward secrecy");
        }
        if !name.contains("_GCM_") && !name.contains("_CCM") && !name.contains("CHACHA20") && !name.contains("WITH_NULL") && !name.contains("RC4") {
            legacy.push(if name.ends_with("_SHA") { "CBC mode with SHA-1" } else { "CBC mode" });
        }
        if name.contains("_DSS_") {
            legacy.push("DSA authentication");
        }
        if name.contains("SEED") {
            legacy.push("SEED is rarely used");
        }
    }
    let rating = if !insecure.is_empty() {
        "insecure"
    } else if !weak.is_empty() {
        "weak"
    } else if !legacy.is_empty() {
        "legacy"
    } else {
        "good"
    };
    insecure.extend(weak);
    insecure.extend(legacy);
    (rating, insecure)
}

fn suite(code: u16) -> Suite {
    let name = suite_name(code).map(String::from).unwrap_or_else(|| format!("unknown suite 0x{code:04X}"));
    let (rating, problems) = rate_suite(&name);
    Suite { code: format!("0x{code:04X}"), name, rating: rating.into(), problems: problems.into_iter().map(String::from).collect() }
}

// ------------------------------------------------------------------------------------- the hello

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    push_u16(out, kind);
    push_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn list16(values: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, (values.len() * 2) as u16);
    for v in values {
        push_u16(&mut out, *v);
    }
    out
}

/// A ClientHello record offering `version` with `suites`.
pub fn client_hello(version: u16, suites: &[u16], server_name: Option<&str>, compression: bool) -> Vec<u8> {
    let tls13 = version == 0x0304;
    let mut hello = Vec::new();
    push_u16(&mut hello, version.min(0x0303));
    hello.extend(random_bytes(32));
    if tls13 {
        hello.push(32);
        hello.extend(random_bytes(32));
    } else {
        hello.push(0);
    }
    let mut offered = suites.to_vec();
    if !tls13 {
        // TLS_EMPTY_RENEGOTIATION_INFO_SCSV: asks whether secure renegotiation is supported.
        offered.push(0x00FF);
    }
    hello.extend(list16(&offered));
    if compression {
        hello.extend([2, 1, 0]);
    } else {
        hello.extend([1, 0]);
    }
    if version > 0x0300 {
        let mut ext = Vec::new();
        if let Some(name) = server_name {
            let mut sni = Vec::new();
            push_u16(&mut sni, name.len() as u16 + 3);
            sni.push(0);
            push_u16(&mut sni, name.len() as u16);
            sni.extend_from_slice(name.as_bytes());
            extension(&mut ext, 0, &sni);
        }
        // Elliptic curve groups. Finite-field groups are left out so a server shows its own
        // Diffie-Hellman parameters.
        let groups: &[u16] = if tls13 { &[0x11EC, 29, 23, 24, 25, 30, 256, 257, 258] } else { &[29, 23, 24, 25, 30, 26, 27, 28, 22, 21, 19] };
        extension(&mut ext, 10, &list16(groups));
        extension(&mut ext, 11, &[1, 0]);
        if version >= 0x0303 {
            extension(
                &mut ext,
                13,
                &list16(&[0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0203, 0x0201, 0x0202, 0x0402]),
            );
        }
        if tls13 {
            extension(&mut ext, 43, &[2, 0x03, 0x04]);
            // No key shares: the server answers with the suite and the group it wants.
            extension(&mut ext, 51, &[0, 0]);
        }
        push_u16(&mut hello, ext.len() as u16);
        hello.extend(ext);
    }
    let mut handshake = vec![1, 0];
    push_u16(&mut handshake, hello.len() as u16);
    handshake.extend(hello);
    let mut record = vec![22];
    push_u16(&mut record, version.min(0x0301));
    push_u16(&mut record, handshake.len() as u16);
    record.extend(handshake);
    record
}

// -------------------------------------------------------------------------------- reading a reply

/// A bounded cursor over bytes from the server.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerHello {
    pub version: u16,
    pub suite: u16,
    pub compression: u8,
    pub secure_renegotiation: bool,
    pub hello_retry: bool,
    /// The group named by a TLS 1.3 key share or retry request.
    pub group: Option<u16>,
}

/// The body of a ServerHello handshake message.
pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut b = Bytes(body);
    let mut version = b.u16()?;
    let random = b.take(32)?;
    let hello_retry = random == HELLO_RETRY;
    let session = b.u8()? as usize;
    if session > 32 {
        return None;
    }
    b.take(session)?;
    let suite = b.u16()?;
    let compression = b.u8()?;
    let mut secure_renegotiation = false;
    let mut group = None;
    if !b.0.is_empty() {
        let length = b.u16()? as usize;
        let mut ext = Bytes(b.take(length)?);
        while !ext.0.is_empty() {
            let kind = ext.u16()?;
            let length = ext.u16()? as usize;
            let mut data = Bytes(ext.take(length)?);
            match kind {
                43 => version = data.u16()?,
                51 => group = data.u16(),
                0xFF01 => secure_renegotiation = true,
                _ => {}
            }
        }
    }
    Some(ServerHello { version, suite, compression, secure_renegotiation, hello_retry, group })
}

/// What a ServerKeyExchange reveals about an ephemeral exchange.
pub fn parse_key_exchange(body: &[u8], suite_name: &str) -> (Option<u32>, Option<u16>) {
    let mut b = Bytes(body);
    if suite_name.starts_with("TLS_DHE_") || suite_name.starts_with("TLS_DH_anon") {
        let bits = (|| {
            let length = b.u16()? as usize;
            let prime = b.take(length)?;
            let start = prime.iter().position(|x| *x != 0)?;
            Some(((prime.len() - start) as u32) * 8 - prime[start].leading_zeros())
        })();
        (bits, None)
    } else if suite_name.starts_with("TLS_ECDHE_") || suite_name.starts_with("TLS_ECDH_anon") {
        // curve_type 3 is "named_curve".
        let group = if b.u8() == Some(3) { b.u16() } else { None };
        (None, group)
    } else {
        (None, None)
    }
}

pub fn group_name(id: u16) -> String {
    match id {
        19 => "secp192r1".into(),
        21 => "secp224r1".into(),
        22 => "secp256k1".into(),
        23 => "secp256r1 (P-256)".into(),
        24 => "secp384r1 (P-384)".into(),
        25 => "secp521r1 (P-521)".into(),
        26 => "brainpoolP256r1".into(),
        27 => "brainpoolP384r1".into(),
        28 => "brainpoolP512r1".into(),
        29 => "x25519".into(),
        30 => "x448".into(),
        256 => "ffdhe2048".into(),
        257 => "ffdhe3072".into(),
        258 => "ffdhe4096".into(),
        0x11EC => "X25519MLKEM768".into(),
        other => format!("group {other}"),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Hello(ServerHello, Option<u32>, Option<u16>),
    Alert(u8),
    /// The connection ended without a hello or an alert.
    Closed,
    /// Nothing complete arrived in time.
    Silent,
    NotTls,
}

/// Reads records until a ServerHello (and, when `want_key_exchange`, the rest of that flight up to
/// the key exchange) or an alert has arrived.
pub fn read_reply(source: &mut impl FnMut(&mut [u8]) -> std::io::Result<usize>, want_key_exchange: bool) -> Reply {
    fn fill(source: &mut impl FnMut(&mut [u8]) -> std::io::Result<usize>, buf: &mut [u8]) -> Result<(), Reply> {
        let mut at = 0;
        while at < buf.len() {
            match source(&mut buf[at..]) {
                Ok(0) => return Err(Reply::Closed),
                Ok(n) => at += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err(Reply::Silent),
                Err(_) => return Err(Reply::Closed),
            }
        }
        Ok(())
    }
    let mut handshake: Vec<u8> = Vec::new();
    let mut hello: Option<ServerHello> = None;
    let mut parsed = 0usize;
    let mut total = 0usize;
    // Once a hello has arrived, whatever ends the reading, the hello stands.
    let finish = |hello: Option<ServerHello>, otherwise: Reply| match hello {
        Some(h) => Reply::Hello(h, None, None),
        None => otherwise,
    };
    // Certificate chains can be split over many small records; the byte limit bounds the work.
    for _ in 0..1024 {
        let mut header = [0u8; 5];
        if let Err(r) = fill(source, &mut header) {
            return finish(hello, r);
        }
        let kind = header[0];
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        if !(20..=23).contains(&kind) || header[1] != 3 || length > MAX_RECORD || length == 0 {
            return finish(hello, Reply::NotTls);
        }
        total += length;
        if total > MAX_REPLY {
            return finish(hello, Reply::NotTls);
        }
        let mut body = vec![0u8; length];
        if let Err(r) = fill(source, &mut body) {
            return finish(hello, r);
        }
        match kind {
            21 => return finish(hello, Reply::Alert(*body.get(1).unwrap_or(&0))),
            22 => handshake.extend(body),
            _ => return finish(hello, Reply::NotTls),
        }
        while handshake.len() >= parsed + 4 {
            let message = handshake[parsed];
            let size = u32::from_be_bytes([0, handshake[parsed + 1], handshake[parsed + 2], handshake[parsed + 3]]) as usize;
            if size > MAX_REPLY {
                return finish(hello, Reply::NotTls);
            }
            let Some(data) = handshake.get(parsed + 4..parsed + 4 + size) else { break };
            match (&hello, message) {
                (None, 2) => {
                    let Some(h) = parse_server_hello(data) else { return Reply::NotTls };
                    if !want_key_exchange || h.version == 0x0304 {
                        return Reply::Hello(h, None, None);
                    }
                    hello = Some(h);
                }
                (None, _) => return Reply::NotTls,
                (Some(h), 12) => {
                    let (bits, group) = parse_key_exchange(data, suite_name(h.suite).unwrap_or(""));
                    return Reply::Hello(h.clone(), bits, group);
                }
                // ServerHelloDone: there was no key exchange message.
                (Some(h), 14) => return Reply::Hello(h.clone(), None, None),
                _ => {}
            }
            parsed += 4 + size;
        }
    }
    finish(hello, Reply::NotTls)
}

// ------------------------------------------------------------------------------------ the scan

struct Scanner<'a> {
    address: SocketAddr,
    server_name: Option<String>,
    starttls: Option<&'a str>,
    domain: String,
    timeout: Duration,
    delay: Duration,
    scan_id: u64,
    connections: usize,
}

enum Probe {
    Reply(Reply),
    /// The connection (or STARTTLS) could not be made at all.
    Unreachable(String),
    Stopped,
}

impl Scanner<'_> {
    fn cancelled(&self) -> bool {
        self.scan_id != 0 && CANCELLED.load(Ordering::SeqCst) >= self.scan_id
    }

    fn probe(&mut self, hello: &[u8], want_key_exchange: bool) -> Probe {
        if self.cancelled() {
            return Probe::Stopped;
        }
        if self.connections > 0 {
            std::thread::sleep(self.delay);
        }
        self.connections += 1;
        let mut sock = match TcpStream::connect_timeout(&self.address, self.timeout) {
            Ok(s) => s,
            Err(err) => return Probe::Unreachable(format!("cannot connect to {}: {err}", self.address)),
        };
        sock.set_write_timeout(Some(self.timeout)).ok();
        if let Some(protocol) = self.starttls
            && let Err(err) = starttls::negotiate(&mut sock, protocol, &self.domain, self.timeout)
        {
            return Probe::Unreachable(format!("STARTTLS failed: {err}"));
        }
        if sock.write_all(hello).is_err() {
            return Probe::Reply(Reply::Closed);
        }
        let deadline = Instant::now() + self.timeout;
        let mut source = |buf: &mut [u8]| {
            let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(std::io::Error::from(std::io::ErrorKind::TimedOut))?;
            sock.set_read_timeout(Some(left)).ok();
            sock.read(buf)
        };
        Probe::Reply(read_reply(&mut source, want_key_exchange))
    }
}

fn alert_name(code: u8) -> String {
    match code {
        0 => "close_notify".into(),
        10 => "unexpected_message".into(),
        40 => "handshake_failure".into(),
        47 => "illegal_parameter".into(),
        50 => "decode_error".into(),
        70 => "protocol_version".into(),
        71 => "insufficient_security".into(),
        80 => "internal_error".into(),
        86 => "inappropriate_fallback".into(),
        109 => "missing_extension".into(),
        112 => "unrecognized_name".into(),
        other => format!("alert {other}"),
    }
}

/// The suites worth offering for a version: newer ones are not defined for older versions.
pub fn suites_for(version: u16) -> Vec<u16> {
    if version == 0x0304 {
        return TLS13.iter().map(|(c, _)| *c).collect();
    }
    CLASSIC
        .iter()
        .filter(|(_, name)| {
            let tls12_only = name.contains("_GCM_") || name.contains("_CCM") || name.contains("CHACHA20") || name.ends_with("SHA256") || name.ends_with("SHA384");
            (version == 0x0303 || !tls12_only) && (version != 0x0300 || !name.starts_with("TLS_ECDH"))
        })
        .map(|(c, _)| *c)
        .collect()
}

/// Probes one protocol version: which suites the server accepts, one connection at a time.
pub fn scan_version(target: &str, port: u16, version: &str, options: &ScanOptions) -> Res<VersionResult> {
    let &(id, wire, label) = VERSIONS.iter().find(|(id, _, _)| *id == version).ok_or_else(|| format!("unknown protocol version '{version}'"))?;
    let (host, port) = parse_target(target, port)?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    let timeout = Duration::from_secs(options.timeout_secs.unwrap_or(6).clamp(1, 30));
    let starttls_protocol = options.starttls.as_deref().filter(|p| !p.is_empty());
    if let Some(p) = starttls_protocol
        && starttls::default_port(p).is_none()
    {
        return Err(format!("unknown STARTTLS protocol '{p}'"));
    }
    let name = options.server_name.as_deref().map(str::trim).filter(|n| !n.is_empty()).unwrap_or(&host).to_string();
    if name.len() > 253 {
        return Err("the server name is too long".into());
    }
    // One address for the whole scan, so every answer comes from the same server.
    let addrs = tls::target_addresses(&host, port, options.address.as_deref())?;
    let (_, address) = tls::connect_any(&addrs, timeout).map_err(|err| format!("cannot connect to {host}:{port} ({err})"))?;
    std::thread::sleep(Duration::from_millis(MIN_DELAY_MS));
    let mut scanner = Scanner {
        address,
        server_name: name.parse::<IpAddr>().is_err().then(|| name.trim_end_matches('.').to_string()),
        starttls: starttls_protocol,
        domain: name,
        timeout,
        delay: Duration::from_millis(options.delay_ms.unwrap_or(DEFAULT_DELAY_MS).clamp(MIN_DELAY_MS, 5000)),
        scan_id: options.scan_id.unwrap_or(0),
        connections: 0,
    };
    let mut result = VersionResult { version: id.into(), label: label.into(), address: address.ip().to_string(), complete: true, ..Default::default() };
    let sni = scanner.server_name.clone();
    let started = Instant::now();
    let mut accepted: Vec<u16> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    let mut troubles: Vec<String> = Vec::new();

    let all = suites_for(wire);
    'chunks: for chunk in all.chunks(CHUNK) {
        let mut remaining = chunk.to_vec();
        let mut silent = 0;
        while !remaining.is_empty() {
            if scanner.connections >= MAX_PROBES || started.elapsed() > VERSION_BUDGET {
                troubles.push("stopped at the connection or time limit".into());
                break 'chunks;
            }
            let ephemeral_unknown = result.dh_bits.is_none() || result.curve.is_none();
            let hello = client_hello(wire, &remaining, sni.as_deref(), false);
            match scanner.probe(&hello, ephemeral_unknown) {
                Probe::Stopped => {
                    troubles.push("stopped before finishing".into());
                    break 'chunks;
                }
                Probe::Unreachable(err) => {
                    silent += 1;
                    if silent >= 2 {
                        troubles.push(err);
                        break 'chunks;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                Probe::Reply(Reply::Silent) => {
                    silent += 1;
                    if silent >= 2 {
                        troubles.push("the server did not answer in time".into());
                        break 'chunks;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                Probe::Reply(Reply::Hello(h, dh, group)) if h.version == wire && remaining.contains(&h.suite) => {
                    silent = 0;
                    remaining.retain(|c| *c != h.suite);
                    accepted.push(h.suite);
                    result.dh_bits = match (result.dh_bits, dh) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    if let Some(g) = group.or(h.group) {
                        result.curve.get_or_insert_with(|| group_name(g));
                    }
                    if wire < 0x0304 {
                        result.secure_renegotiation = Some(result.secure_renegotiation.unwrap_or(false) || h.secure_renegotiation);
                    }
                }
                Probe::Reply(reply) => {
                    refusals.push(match reply {
                        Reply::Alert(code) => format!("sent the alert {}", alert_name(code)),
                        Reply::Closed => "closed the connection".into(),
                        Reply::NotTls => "sent something that is not a TLS reply".into(),
                        Reply::Hello(h, ..) if h.version != wire => format!("answered with another version (0x{:04X})", h.version),
                        Reply::Hello(h, ..) => format!("chose a suite that was not offered (0x{:04X})", h.suite),
                        Reply::Silent => unreachable!("handled above"),
                    });
                    break;
                }
            }
        }
    }

    // Preference: offer the accepted suites backwards and see whether the choice moves.
    if accepted.len() >= 2 && troubles.is_empty() {
        let reversed: Vec<u16> = accepted.iter().rev().copied().collect();
        if let Probe::Reply(Reply::Hello(h, ..)) = scanner.probe(&client_hello(wire, &reversed, sni.as_deref(), false), false)
            && h.version == wire
        {
            if h.suite == accepted[0] {
                result.server_preference = Some(true);
            } else if h.suite == reversed[0] {
                result.server_preference = Some(false);
            }
        }
    }
    if !accepted.is_empty() && wire < 0x0304 && troubles.is_empty() {
        let offer: Vec<u16> = accepted.iter().take(CHUNK).copied().collect();
        if let Probe::Reply(Reply::Hello(h, ..)) = scanner.probe(&client_hello(wire, &offer, sni.as_deref(), true), false) {
            result.compression = h.version == wire && h.compression != 0;
        }
    }

    result.connections = scanner.connections;
    result.complete = troubles.is_empty();
    result.suites = accepted.into_iter().map(suite).collect();
    (result.status, result.detail) = if !result.suites.is_empty() {
        ("supported".into(), troubles.join("; "))
    } else if troubles.is_empty() && !refusals.is_empty() {
        refusals.dedup();
        ("not-supported".into(), format!("the server {}", refusals.join(", ")))
    } else {
        ("inconclusive".into(), if troubles.is_empty() { "nothing was tried".into() } else { troubles.join("; ") })
    };
    Ok(result)
}

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

/// Findings and an overall grade for the versions scanned. These are this app's own rules, not
/// another scanner's score, and say nothing about certificates or implementation flaws.
pub fn assess(versions: &[VersionResult]) -> Assessment {
    let mut findings = Vec::new();
    let mut add = |severity: &str, title: &str, detail: String| findings.push(ScanFinding { severity: severity.into(), title: title.into(), detail });
    let supported: Vec<&VersionResult> = versions.iter().filter(|v| v.status == "supported").collect();
    let status = |id: &str| versions.iter().find(|v| v.version == id).map(|v| v.status.as_str());
    let labels = |list: &[&VersionResult]| list.iter().map(|v| v.label.as_str()).collect::<Vec<_>>().join(", ");

    for v in &supported {
        match v.version.as_str() {
            "ssl3" => add("high", "SSL 3.0 accepted", "SSL 3.0 is broken (POODLE) and prohibited by RFC 7568.".into()),
            "tls1.0" => add("medium", "TLS 1.0 accepted", "Deprecated by RFC 8996.".into()),
            "tls1.1" => add("medium", "TLS 1.1 accepted", "Deprecated by RFC 8996.".into()),
            _ => {}
        }
    }
    if status("tls1.2") == Some("not-supported") && status("tls1.3") == Some("not-supported") {
        add("high", "No TLS 1.2 or 1.3", "Current clients cannot connect securely.".into());
    } else if status("tls1.3") == Some("not-supported") {
        add("low", "No TLS 1.3", "TLS 1.3 is faster and removes the weak options of earlier versions.".into());
    }
    // One finding per problem, naming the suites and versions it was seen with.
    let rules: [(&str, &str, &str); 10] = [
        ("no encryption", "critical", "Suites without encryption"),
        ("no server authentication", "critical", "Anonymous suites"),
        ("export-grade key size", "critical", "Export-grade suites"),
        ("single DES (56-bit)", "critical", "Single DES suites"),
        ("RC4 is broken", "high", "RC4 suites"),
        ("RC2 is broken", "high", "RC2 suites"),
        ("MD5 MAC", "high", "Suites with an MD5 MAC"),
        ("64-bit block cipher", "medium", "3DES or IDEA suites"),
        ("no forward secrecy", "low", "Suites without forward secrecy"),
        ("CBC mode with SHA-1", "low", "CBC suites with SHA-1"),
    ];
    for (problem, severity, title) in rules {
        let mut names: Vec<&str> = Vec::new();
        let mut seen: Vec<&VersionResult> = Vec::new();
        for v in &supported {
            for s in v.suites.iter().filter(|s| s.problems.iter().any(|p| p == problem)) {
                if !names.contains(&s.name.as_str()) {
                    names.push(&s.name);
                }
                if !seen.iter().any(|x| x.version == v.version) {
                    seen.push(v);
                }
            }
        }
        if !names.is_empty() {
            let shown = names.iter().take(6).copied().collect::<Vec<_>>().join(", ");
            let more = if names.len() > 6 { format!(" and {} more", names.len() - 6) } else { String::new() };
            add(severity, title, format!("{} accepted with {}: {shown}{more}.", names.len(), labels(&seen)));
        }
    }
    if let Some(bits) = supported.iter().filter_map(|v| v.dh_bits).min() {
        if bits < 1024 {
            add("critical", "Very small Diffie-Hellman group", format!("{bits} bits."));
        } else if bits < 2048 {
            add("medium", "Small Diffie-Hellman group", format!("{bits} bits; 2048 or more is expected."));
        }
    }
    let compressing: Vec<&VersionResult> = supported.iter().filter(|v| v.compression).copied().collect();
    if !compressing.is_empty() {
        add("medium", "TLS compression accepted", format!("With {}. Compression leaks secrets (CRIME).", labels(&compressing)));
    }
    let insecure_renegotiation: Vec<&VersionResult> = supported.iter().filter(|v| v.secure_renegotiation == Some(false)).copied().collect();
    if !insecure_renegotiation.is_empty() {
        add("medium", "Secure renegotiation not announced", format!("With {} (RFC 5746).", labels(&insecure_renegotiation)));
    }
    let unsure: Vec<&VersionResult> = versions.iter().filter(|v| v.status == "inconclusive" || !v.complete).collect();
    if !unsure.is_empty() {
        add("info", "Part of the scan is inconclusive", format!("{} could not be tested completely; run the scan again, perhaps with a longer pause.", labels(&unsure)));
    }
    findings.sort_by_key(|f| SEVERITIES.iter().position(|s| *s == f.severity));
    let has = |s: &str| findings.iter().any(|f| f.severity == s);
    // Without any accepted version, or with versions left untested, a clean result means nothing.
    let grade = if supported.is_empty() {
        "?"
    } else if has("critical") {
        "F"
    } else if has("high") {
        "D"
    } else if has("medium") {
        "C"
    } else if !unsure.is_empty() || versions.len() < VERSIONS.len() {
        "?"
    } else if has("low") {
        "B"
    } else {
        "A"
    };
    Assessment { grade: grade.into(), findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_hello(version: u16, suite: u16, ext: &[u8]) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([7; 32]);
        body.push(0);
        body.extend(suite.to_be_bytes());
        body.push(0);
        if !ext.is_empty() {
            body.extend((ext.len() as u16).to_be_bytes());
            body.extend(ext);
        }
        body
    }

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![kind, 3, 3];
        r.extend((body.len() as u16).to_be_bytes());
        r.extend(body);
        r
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![kind];
        m.extend(&(body.len() as u32).to_be_bytes()[1..]);
        m.extend(body);
        m
    }

    fn reply_of(bytes: &[u8], want: bool) -> Reply {
        let mut rest = bytes;
        read_reply(&mut |buf| rest.read(buf), want)
    }

    #[test]
    fn replies_are_read_across_records() {
        let hello = message(2, &server_hello(0x0303, 0x009E, &[0xFF, 0x01, 0, 1, 0]));
        // A DH prime whose top byte is 0x7F: 1023 bits.
        let mut ske = vec![0, 128, 0x7F];
        ske.extend([1; 127]);
        let mut flight = hello.clone();
        flight.extend(message(11, &[0; 300]));
        flight.extend(message(12, &ske));
        // Split in awkward places.
        let mut bytes = Vec::new();
        for part in flight.chunks(7) {
            bytes.extend(record(22, part));
        }
        let Reply::Hello(h, bits, _) = reply_of(&bytes, true) else { panic!() };
        assert_eq!((h.version, h.suite, h.secure_renegotiation, bits), (0x0303, 0x009E, true, Some(1023)));
        // The hello stands even if the connection closes before the key exchange.
        let Reply::Hello(_, None, None) = reply_of(&record(22, &hello), true) else { panic!() };
        assert_eq!(reply_of(&record(21, &[2, 40]), false), Reply::Alert(40));
        assert_eq!(reply_of(b"HTTP/1.1 400 Bad Request\r\n\r\n", false), Reply::NotTls);
        assert_eq!(reply_of(&[], false), Reply::Closed);
        let supported = server_hello(0x0303, 0x1301, &[0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 29]);
        let h = parse_server_hello(&supported).unwrap();
        assert_eq!((h.version, h.group), (0x0304, Some(29)));
    }

    #[test]
    fn hostile_replies_never_panic_or_loop() {
        let mut flight = message(2, &server_hello(0x0303, 0x0033, &[0, 43, 0, 2, 3, 3]));
        flight.extend(message(12, &[0, 64, 0xFF, 1, 2, 3]));
        let base = record(22, &flight);
        for cut in 0..base.len() {
            let _ = reply_of(&base[..cut], true);
        }
        let mut seed = 0x2545F4914F6CDD1Du64;
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut m = base.clone();
            for k in 0..1 + (seed % 4) {
                let at = (seed.rotate_left(k as u32 * 13) as usize) % m.len();
                m[at] = (seed >> (k * 8)) as u8;
            }
            let _ = reply_of(&m, true);
            let _ = parse_server_hello(&m);
            let _ = parse_key_exchange(&m, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA");
            let _ = parse_key_exchange(&m, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");
        }
        // An endless stream of empty-looking handshake records ends.
        let endless = record(22, &message(0, &[])).repeat(1000);
        assert_eq!(reply_of(&endless, true), Reply::NotTls);
    }

    #[test]
    fn suites_are_rated_from_their_names() {
        for (name, rating) in [
            ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "good"),
            ("TLS_AES_128_GCM_SHA256", "good"),
            ("TLS_RSA_WITH_AES_128_GCM_SHA256", "legacy"),
            ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "legacy"),
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "weak"),
            ("TLS_RSA_WITH_RC4_128_SHA", "weak"),
            ("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "insecure"),
            ("TLS_RSA_WITH_NULL_SHA256", "insecure"),
            ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "insecure"),
            ("TLS_DHE_RSA_WITH_DES_CBC_SHA", "insecure"),
        ] {
            assert_eq!(rate_suite(name).0, rating, "{name}");
        }
        assert!(!suites_for(0x0301).contains(&0xC02F) && suites_for(0x0303).contains(&0xC02F));
        assert!(!suites_for(0x0300).contains(&0xC013) && suites_for(0x0300).contains(&0x000A));
    }

    fn version(id: &str, status: &str, codes: &[u16]) -> VersionResult {
        VersionResult { version: id.into(), label: id.into(), status: status.into(), suites: codes.iter().map(|c| suite(*c)).collect(), complete: status != "inconclusive", ..Default::default() }
    }

    #[test]
    fn grades_follow_the_worst_finding() {
        let clean = vec![
            version("ssl3", "not-supported", &[]),
            version("tls1.0", "not-supported", &[]),
            version("tls1.1", "not-supported", &[]),
            version("tls1.2", "supported", &[0xC02F]),
            version("tls1.3", "supported", &[0x1301]),
        ];
        assert_eq!(assess(&clean).grade, "A");
        let with = |index: usize, v: VersionResult| {
            let mut list = clean.clone();
            list[index] = v;
            assess(&list)
        };
        assert_eq!(with(1, version("tls1.0", "supported", &[0xC013])).grade, "C");
        assert_eq!(with(0, version("ssl3", "supported", &[0x000A])).grade, "D");
        assert_eq!(with(3, version("tls1.2", "supported", &[0x0002])).grade, "F");
        assert_eq!(with(3, version("tls1.2", "supported", &[0xC02F, 0x009C])).grade, "B");
        assert_eq!(with(4, version("tls1.3", "not-supported", &[])).grade, "B");
        // Not claiming a clean bill for what was not tested.
        assert_eq!(with(0, version("ssl3", "inconclusive", &[])).grade, "?");
        assert_eq!(assess(&clean[3..]).grade, "?");
        assert_eq!(assess(&[]).grade, "?");
    }
}
