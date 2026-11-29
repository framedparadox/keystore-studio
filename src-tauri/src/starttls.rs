//! STARTTLS: the plaintext exchange that asks a server to switch a connection to TLS, for the
//! protocols that start in the clear. Only the commands needed to reach the TLS handshake are
//! sent: no user name, password or mail content, ever.
//!
//! Replies are read one byte at a time so that nothing past the go-ahead is consumed or silently
//! buffered, and every read is bounded in length, count and time.

use crate::util::Res;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Protocol ids accepted by [`negotiate`], with their usual port.
pub const PROTOCOLS: &[(&str, u16)] = &[("smtp", 25), ("imap", 143), ("pop3", 110), ("ftp", 21), ("ldap", 389), ("postgres", 5432), ("mysql", 3306), ("xmpp", 5222), ("xmpp-server", 5269)];

const MAX_LINE: usize = 4096;
const MAX_LINES: usize = 200;
const MAX_XML: usize = 32 * 1024;
const MAX_PACKET: usize = 64 * 1024;
const LDAP_START_TLS: &[u8] = b"1.3.6.1.4.1.1466.20037";

pub fn default_port(protocol: &str) -> Option<u16> {
    PROTOCOLS.iter().find(|(id, _)| *id == protocol).map(|(_, port)| *port)
}

/// A plaintext connection with one deadline for the whole exchange.
struct Wire<'a> {
    sock: &'a mut TcpStream,
    deadline: Instant,
    /// What was sent ("C: …") and received ("S: …"), for display.
    transcript: Vec<String>,
}

impl Wire<'_> {
    fn remaining(&self) -> Res<Duration> {
        self.deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| "timed out waiting for the server".to_string())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Res<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let left = self.remaining()?;
            self.sock.set_read_timeout(Some(left)).ok();
            match self.sock.read(&mut buf[filled..]) {
                Ok(0) => return Err("the server closed the connection".into()),
                Ok(n) => filled += n,
                Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err("timed out waiting for the server".into()),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.to_string()),
            }
        }
        Ok(())
    }

    fn byte(&mut self) -> Res<u8> {
        let mut b = [0u8];
        self.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn line(&mut self) -> Res<String> {
        let mut line = Vec::new();
        loop {
            let b = self.byte()?;
            if b == b'\n' {
                break;
            }
            if line.len() >= MAX_LINE {
                return Err("the server sent an over-long line".into());
            }
            line.push(b);
        }
        let text = printable(String::from_utf8_lossy(&line).trim_end());
        self.transcript.push(format!("S: {text}"));
        Ok(text)
    }

    fn send(&mut self, bytes: &[u8], shown: &str) -> Res<()> {
        let left = self.remaining()?;
        self.sock.set_write_timeout(Some(left)).ok();
        self.sock.write_all(bytes).and_then(|_| self.sock.flush()).map_err(|err| format!("cannot send to the server: {err}"))?;
        self.transcript.push(format!("C: {shown}"));
        Ok(())
    }

    fn command(&mut self, command: &str) -> Res<()> {
        self.send(format!("{command}\r\n").as_bytes(), command)
    }

    /// An SMTP or FTP reply: "250-..." lines ending with "250 ...". Returns the code and the lines.
    fn numbered_reply(&mut self) -> Res<(u16, Vec<String>)> {
        let first = self.line()?;
        let code: u16 = first.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| format!("unexpected reply: {first}"))?;
        let mut lines = vec![first.clone()];
        if first.as_bytes().get(3) == Some(&b'-') {
            let end = format!("{code} ");
            loop {
                if lines.len() >= MAX_LINES {
                    return Err("the server sent too many lines".into());
                }
                let next = self.line()?;
                let done = next.starts_with(&end) || next == code.to_string();
                lines.push(next);
                if done {
                    break;
                }
            }
        }
        Ok((code, lines))
    }

    fn expect_code(&mut self, want: u16, what: &str) -> Res<Vec<String>> {
        let (code, lines) = self.numbered_reply()?;
        if code != want {
            return Err(format!("{what}: {}", lines.last().cloned().unwrap_or_default()));
        }
        Ok(lines)
    }

    /// Reads XML until `done` is satisfied by what has arrived.
    fn xml_until(&mut self, done: impl Fn(&str) -> bool) -> Res<String> {
        let mut data = Vec::new();
        loop {
            if data.len() >= MAX_XML {
                return Err("the server sent too much data".into());
            }
            let b = self.byte()?;
            data.push(b);
            if b == b'>' {
                let text = String::from_utf8_lossy(&data);
                if done(&text) {
                    let text = text.into_owned();
                    self.transcript.push(format!("S: {}", printable(&text)));
                    return Ok(text);
                }
            }
        }
    }
}

/// Server text made safe to show: control characters replaced, length bounded.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect()
}

/// Runs the STARTTLS exchange for `protocol` on a connected socket. On success the next bytes on
/// the wire are the TLS handshake. `domain` is the XMPP domain. Returns the exchange as text.
pub fn negotiate(sock: &mut TcpStream, protocol: &str, domain: &str, timeout: Duration) -> Res<Vec<String>> {
    let mut wire = Wire { sock, deadline: Instant::now() + timeout, transcript: Vec::new() };
    match protocol {
        "smtp" => smtp(&mut wire),
        "imap" => imap(&mut wire),
        "pop3" => pop3(&mut wire),
        "ftp" => ftp(&mut wire),
        "ldap" => ldap(&mut wire),
        "postgres" => postgres(&mut wire),
        "mysql" => mysql(&mut wire),
        "xmpp" => xmpp(&mut wire, domain, "jabber:client"),
        "xmpp-server" => xmpp(&mut wire, domain, "jabber:server"),
        other => return Err(format!("unknown STARTTLS protocol '{other}'")),
    }
    .map_err(|err| {
        let seen = wire.transcript.iter().rev().find(|l| l.starts_with("S: ")).map(|l| format!(" (last reply: {})", &l[3..])).unwrap_or_default();
        if err.contains(": ") { err } else { format!("{err}{seen}") }
    })?;
    Ok(wire.transcript)
}

fn smtp(w: &mut Wire) -> Res<()> {
    w.expect_code(220, "the SMTP server did not greet")?;
    w.command("EHLO client.invalid")?;
    let features = w.expect_code(250, "the SMTP server refused EHLO")?;
    if !features.iter().any(|l| l.get(4..).is_some_and(|f| f.trim().eq_ignore_ascii_case("STARTTLS"))) {
        return Err("the SMTP server does not offer STARTTLS".into());
    }
    w.command("STARTTLS")?;
    w.expect_code(220, "the SMTP server refused STARTTLS")?;
    Ok(())
}

fn ftp(w: &mut Wire) -> Res<()> {
    w.expect_code(220, "the FTP server did not greet")?;
    w.command("AUTH TLS")?;
    w.expect_code(234, "the FTP server refused AUTH TLS")?;
    Ok(())
}

fn imap(w: &mut Wire) -> Res<()> {
    let greeting = w.line()?;
    if !greeting.starts_with("* OK") {
        return Err(format!("the IMAP server did not greet: {greeting}"));
    }
    w.command("a1 STARTTLS")?;
    for _ in 0..MAX_LINES {
        let line = w.line()?;
        if let Some(rest) = line.strip_prefix("a1 ") {
            return if rest.to_ascii_uppercase().starts_with("OK") { Ok(()) } else { Err(format!("the IMAP server refused STARTTLS: {line}")) };
        }
    }
    Err("the server sent too many lines".into())
}

fn pop3(w: &mut Wire) -> Res<()> {
    let greeting = w.line()?;
    if !greeting.starts_with("+OK") {
        return Err(format!("the POP3 server did not greet: {greeting}"));
    }
    w.command("STLS")?;
    let reply = w.line()?;
    if !reply.starts_with("+OK") {
        return Err(format!("the POP3 server refused STLS: {reply}"));
    }
    Ok(())
}

/// An RFC 4511 StartTLS extended request with message id 1.
fn ldap_request() -> Vec<u8> {
    let mut name = vec![0x80, LDAP_START_TLS.len() as u8];
    name.extend_from_slice(LDAP_START_TLS);
    let mut op = vec![0x77, name.len() as u8];
    op.extend(name);
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(op);
    let mut message = vec![0x30, body.len() as u8];
    message.extend(body);
    message
}

/// One BER header at the start of `data`: tag, content, and what follows.
fn ber(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 0x80 {
        first as usize
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (digits, after) = rest.split_at(count);
        rest = after;
        digits.iter().fold(0usize, |n, b| (n << 8) | *b as usize)
    };
    (length <= rest.len()).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The result code and diagnostic text of an LDAP extended response (the whole message).
pub fn parse_ldap_response(message: &[u8]) -> Res<(u32, String)> {
    const BAD: &str = "the server's reply is not an LDAP extended response";
    let (tag, body, _) = ber(message).ok_or(BAD)?;
    if tag != 0x30 {
        return Err(BAD.into());
    }
    let (id_tag, _, rest) = ber(body).ok_or(BAD)?;
    let (op_tag, op, _) = ber(rest).ok_or(BAD)?;
    // ExtendedResponse is [APPLICATION 24].
    if id_tag != 0x02 || op_tag != 0x78 {
        return Err(BAD.into());
    }
    let (code_tag, code, rest) = ber(op).ok_or(BAD)?;
    if code_tag != 0x0A || code.is_empty() || code.len() > 4 {
        return Err(BAD.into());
    }
    let code = code.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
    let diagnostic = ber(rest).and_then(|(_, _, rest)| ber(rest)).map(|(_, text, _)| printable(&String::from_utf8_lossy(text))).unwrap_or_default();
    Ok((code, diagnostic))
}

fn ldap(w: &mut Wire) -> Res<()> {
    w.send(&ldap_request(), "LDAP StartTLS extended request (1.3.6.1.4.1.1466.20037)")?;
    let mut message = vec![w.byte()?, w.byte()?];
    if message[0] != 0x30 {
        return Err("the server's reply is not an LDAP message".into());
    }
    let length = if message[1] < 0x80 {
        message[1] as usize
    } else {
        let count = (message[1] & 0x7F) as usize;
        if count == 0 || count > 4 {
            return Err("the server's reply is not an LDAP message".into());
        }
        let mut length = 0usize;
        for _ in 0..count {
            let b = w.byte()?;
            message.push(b);
            length = (length << 8) | b as usize;
        }
        length
    };
    if length > MAX_PACKET {
        return Err("the server's reply is too large".into());
    }
    let start = message.len();
    message.resize(start + length, 0);
    w.read_exact(&mut message[start..])?;
    let (code, diagnostic) = parse_ldap_response(&message)?;
    w.transcript.push(format!("S: LDAP result code {code}{}", if diagnostic.is_empty() { String::new() } else { format!(" ({diagnostic})") }));
    if code != 0 {
        return Err(format!("the LDAP server refused StartTLS: result code {code} {diagnostic}"));
    }
    Ok(())
}

fn postgres(w: &mut Wire) -> Res<()> {
    // SSLRequest: length 8, then the code 80877103.
    w.send(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F], "PostgreSQL SSLRequest")?;
    match w.byte()? {
        b'S' => {
            w.transcript.push("S: S (TLS accepted)".into());
            Ok(())
        }
        b'N' => Err("the PostgreSQL server does not accept TLS on this port: it answered N".into()),
        b'E' => Err("the PostgreSQL server answered with an error: it may be too old to understand SSLRequest".into()),
        other => Err(format!("this does not look like a PostgreSQL server: it answered byte 0x{other:02X}")),
    }
}

const MYSQL_PROTOCOL_41: u32 = 0x0200;
const MYSQL_SSL: u32 = 0x0800;
const MYSQL_SECURE_CONNECTION: u32 = 0x8000;

/// The server version and lower capability flags of a MySQL initial handshake packet.
pub fn parse_mysql_greeting(payload: &[u8]) -> Res<(String, u32)> {
    const BAD: &str = "this does not look like a MySQL server greeting";
    let (&protocol, rest) = payload.split_first().ok_or(BAD)?;
    if protocol == 0xFF {
        let text = printable(&String::from_utf8_lossy(rest.get(2..).unwrap_or_default()));
        return Err(format!("the MySQL server refused the connection: {text}"));
    }
    if protocol != 10 {
        return Err(BAD.into());
    }
    let end = rest.iter().position(|b| *b == 0).ok_or(BAD)?;
    let version = printable(&String::from_utf8_lossy(&rest[..end]));
    // Thread id (4), first part of the scramble (8), filler (1), then the capability flags.
    let flags = rest.get(end + 1 + 13..end + 1 + 15).ok_or(BAD)?;
    Ok((version, u32::from(u16::from_le_bytes([flags[0], flags[1]]))))
}

fn mysql(w: &mut Wire) -> Res<()> {
    let mut header = [0u8; 4];
    w.read_exact(&mut header)?;
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if length == 0 || length > MAX_PACKET {
        return Err("this does not look like a MySQL server greeting".into());
    }
    let mut payload = vec![0u8; length];
    w.read_exact(&mut payload)?;
    let (version, capabilities) = parse_mysql_greeting(&payload)?;
    w.transcript.push(format!("S: MySQL greeting, version {version}"));
    if capabilities & MYSQL_SSL == 0 {
        return Err("the MySQL server does not offer TLS".into());
    }
    // SSLRequest: the start of a login packet, with no user name or password.
    let mut packet = vec![32, 0, 0, header[3].wrapping_add(1)];
    packet.extend_from_slice(&(MYSQL_PROTOCOL_41 | MYSQL_SSL | MYSQL_SECURE_CONNECTION).to_le_bytes());
    packet.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    packet.push(33);
    packet.extend_from_slice(&[0; 23]);
    w.send(&packet, "MySQL SSLRequest")
}

fn xmpp(w: &mut Wire, domain: &str, namespace: &str) -> Res<()> {
    if domain.is_empty() || domain.chars().any(|c| c.is_control() || c.is_whitespace() || "<>&'\"".contains(c)) {
        return Err("enter the XMPP domain as a plain host name".into());
    }
    let open = format!("<?xml version='1.0'?><stream:stream to='{domain}' xmlns='{namespace}' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>");
    w.send(open.as_bytes(), &open)?;
    let features = w.xml_until(|t| t.contains("</stream:features>") || t.contains("<stream:features/>") || t.contains("</stream:error>") || t.contains("</stream:stream>"))?;
    if !features.contains("urn:ietf:params:xml:ns:xmpp-tls") {
        return Err("the XMPP server does not offer STARTTLS for this domain".into());
    }
    let start = "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>";
    w.send(start.as_bytes(), start)?;
    let reply = w.xml_until(|t| {
        let t = t.trim_start();
        // <proceed .../> or <proceed ...></proceed>; anything that closes a failure or the stream.
        (t.starts_with("<proceed") && (t.ends_with("/>") || t.ends_with("</proceed>"))) || t.contains("</stream:stream>") || t.contains("<failure") && t.ends_with('>')
    })?;
    if !reply.trim_start().starts_with("<proceed") {
        return Err("the XMPP server refused STARTTLS".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Runs `negotiate` against a server that writes `replies` in turn, reading something between.
    fn against(protocol: &str, replies: Vec<Vec<u8>>, speaks_first: bool) -> (Res<Vec<String>>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            for (i, reply) in replies.iter().enumerate() {
                if (i > 0 || !speaks_first)
                    && let Ok(n) = sock.read(&mut buf)
                {
                    received.extend_from_slice(&buf[..n]);
                }
                if sock.write_all(reply).is_err() {
                    break;
                }
            }
            while let Ok(n) = sock.read(&mut buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });
        let mut sock = TcpStream::connect(address).unwrap();
        let result = negotiate(&mut sock, protocol, "example.test", Duration::from_secs(2));
        drop(sock);
        (result, server.join().unwrap())
    }

    fn lines(text: &[&str]) -> Vec<Vec<u8>> {
        text.iter().map(|t| t.as_bytes().to_vec()).collect()
    }

    #[test]
    fn a_server_that_does_not_offer_tls_is_reported() {
        let (r, sent) = against("smtp", lines(&["220 mail\r\n", "250-mail\r\n250 SIZE 100\r\n"]), true);
        assert!(r.unwrap_err().contains("does not offer STARTTLS"));
        assert!(!String::from_utf8_lossy(&sent).contains("AUTH"), "nothing else is sent");
        let (r, _) = against("pop3", lines(&["+OK hi\r\n", "-ERR no\r\n"]), true);
        assert!(r.unwrap_err().contains("-ERR no"));
        let (r, _) = against("imap", lines(&["* OK hi\r\n", "a1 BAD unknown\r\n"]), true);
        assert!(r.unwrap_err().contains("BAD unknown"));
        let (r, _) = against("ftp", lines(&["220 ftp\r\n", "502 not implemented\r\n"]), true);
        assert!(r.unwrap_err().contains("502"));
        let (r, _) = against("postgres", lines(&["N"]), false);
        assert!(r.unwrap_err().contains("does not accept TLS"));
        let (r, _) = against("xmpp", lines(&["<stream:stream><stream:features></stream:features>"]), false);
        assert!(r.unwrap_err().contains("does not offer STARTTLS"));
        let (r, _) = against("xmpp", lines(&["<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>", "<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"]), false);
        assert!(r.unwrap_err().contains("refused"));
    }

    #[test]
    fn hostile_replies_end_in_an_error_without_hanging() {
        for (protocol, speaks_first) in [("smtp", true), ("imap", true), ("pop3", true), ("ftp", true), ("ldap", false), ("postgres", false), ("mysql", true), ("xmpp", false)] {
            for reply in [vec![], vec![0xFF; 70_000], b"220-never ends\r\n".repeat(500), b"* OK\r\n".repeat(500), vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], vec![10, 0, 0, 0, 10], b"\r\n".to_vec()] {
                let started = Instant::now();
                let (r, _) = against(protocol, vec![reply], speaks_first);
                assert!(r.is_err(), "{protocol}");
                assert!(started.elapsed() < Duration::from_secs(8), "{protocol}");
            }
        }
    }

    #[test]
    fn packet_parsers_accept_valid_replies_and_survive_mutation() {
        // ExtendedResponse, success, empty DN and message.
        let ok = [0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
        assert_eq!(parse_ldap_response(&ok).unwrap().0, 0);
        let mut greeting = vec![10];
        greeting.extend_from_slice(b"8.4.0\0");
        greeting.extend_from_slice(&[1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x00, 0x08]);
        let (version, flags) = parse_mysql_greeting(&greeting).unwrap();
        assert_eq!(version, "8.4.0");
        assert_ne!(flags & MYSQL_SSL, 0);
        for base in [ok.to_vec(), greeting] {
            for cut in 0..base.len() {
                let _ = parse_ldap_response(&base[..cut]);
                let _ = parse_mysql_greeting(&base[..cut]);
            }
            for i in 0..base.len() {
                for value in [0u8, 1, 0x7F, 0x80, 0x84, 0xFF] {
                    let mut m = base.clone();
                    m[i] = value;
                    let _ = parse_ldap_response(&m);
                    let _ = parse_mysql_greeting(&m);
                }
            }
        }
    }

    #[test]
    fn an_xmpp_domain_cannot_inject_markup() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sock = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(negotiate(&mut sock, "xmpp", "a' x='<y>", Duration::from_secs(1)).unwrap_err().contains("plain host name"));
    }
}
