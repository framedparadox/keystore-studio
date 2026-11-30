//! Live TLS inspection: performs a real handshake with rustls, records the presented chain and
//! reports whether it validates against the operating system's trust store (falling back to
//! Mozilla's roots), including hostname checks. Untrusted chains are still shown.
//!
//! "Trusted" means three separate things all succeeded: the chain verified, the server proved it
//! holds the certificate's private key, and the handshake completed. The hostname verdict is
//! computed on its own, so an untrusted or expired chain still says whether the name matches.
//!
//! The caller may override the server name (SNI), pick the address, restrict the protocol version
//! and ALPN list, replace or extend the trust anchors, speak STARTTLS first, and offer a client
//! certificate. A client certificate is only ever sent when the caller passes one for that run.

use crate::keys::PrivateKey;
use crate::model::{ClientAuthInfo, KeystoreEntry, StapledOcsp, TlsInspectionResult};
use crate::util::*;
use crate::{ocsp, starttls, x509};
use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Recorder {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    chain: Mutex<Vec<Vec<u8>>>,
    error: Mutex<Option<String>>,
    /// The OCSP response the server stapled to the handshake; empty when it sent none.
    ocsp: Mutex<Vec<u8>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.to_vec()];
        chain.extend(intermediates.iter().map(|c| c.to_vec()));
        *self.chain.lock().unwrap() = chain;
        *self.ocsp.lock().unwrap() = ocsp.to_vec();
        if let Err(err) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            *self.error.lock().unwrap() = Some(describe_error(&err));
        }
        // Continue the handshake so untrusted servers can still be inspected; nothing is sent.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss).inspect_err(|err| self.record_key_proof_failure(err))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss).inspect_err(|err| self.record_key_proof_failure(err))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl Recorder {
    /// The handshake signature is the server's only proof that it holds the private key of the
    /// certificate it presented; without it a public chain proves nothing. It replaces any chain
    /// error as the verdict.
    fn record_key_proof_failure(&self, err: &rustls::Error) {
        *self.error.lock().unwrap() = Some(format!("the server did not prove that it holds the certificate's private key: {}", describe_error(err)));
    }
}

fn describe_error(err: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match err {
        rustls::Error::InvalidCertificate(c) => match c {
            C::UnknownIssuer => "the chain does not lead to a trusted root (unknown issuer / self-signed)".into(),
            C::Expired | C::ExpiredContext { .. } => "the server certificate has expired".into(),
            C::NotValidYet | C::NotValidYetContext { .. } => "the server certificate is not valid yet".into(),
            C::NotValidForName | C::NotValidForNameContext { .. } => "the certificate is not valid for this hostname".into(),
            C::Revoked => "the certificate has been revoked".into(),
            C::BadSignature => "a signature does not verify".into(),
            C::InvalidPurpose | C::InvalidPurposeContext { .. } => "the certificate is not valid for TLS server authentication".into(),
            other => {
                // webpki errors arrive wrapped as Other(OtherError(Name)); show a sentence.
                let raw = format!("{other:?}");
                let name = raw.trim_start_matches("Other(OtherError(").trim_end_matches(')');
                match name {
                    "CaUsedAsEndEntity" => "the server presented a CA certificate as its own certificate".into(),
                    "EndEntityUsedAsCa" => "an end-entity certificate is used as an issuing CA in the chain".into(),
                    "UnsupportedSignatureAlgorithm" | "UnsupportedSignatureAlgorithmForPublicKey" => "the chain uses a signature algorithm that is not accepted".into(),
                    "PathLenConstraintViolated" => "the chain violates a CA path length constraint".into(),
                    "NameConstraintViolation" => "the certificate violates its issuer's name constraints".into(),
                    "UnknownIssuer" => "the chain does not lead to a trusted root (unknown issuer / self-signed)".into(),
                    n => format!("certificate rejected ({n})"),
                }
            }
        },
        other => other.to_string(),
    }
}

fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
}

/// The operating system's trust anchors as concatenated PEM, for checking a certificate chain
/// found elsewhere (Examine's Decode panel) against the same roots a live TLS handshake trusts.
/// Unlike `root_store`, this has no Mozilla-roots fallback: `webpki-roots` only carries bare
/// `subject`/SPKI trust anchors, not whole certificates, so there is nothing to render as PEM when
/// the OS store cannot be read.
pub fn system_trust_anchors_pem() -> String {
    rustls_native_certs::load_native_certs().certs.into_iter().map(|c| to_pem("CERTIFICATE", &c)).collect()
}

/// Splits "https://host:8443/path", "host:443", "[::1]:443" or "host" into (host, port).
pub fn parse_target(input: &str, default_port: u16) -> Res<(String, u16)> {
    let mut s = input.trim();
    for prefix in ["https://", "http://", "ldaps://", "tls://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit('@').next().unwrap_or(s);
    if s.is_empty() {
        return Err("enter a hostname".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("invalid IPv6 address")?;
        let port = after.strip_prefix(':').map(|p| p.parse::<u16>().map_err(|_| "invalid port")).transpose()?.unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }
    if s.matches(':').count() == 1 {
        let (host, port) = s.split_once(':').unwrap();
        let port = port.parse::<u16>().map_err(|_| format!("'{port}' is not a valid port"))?;
        return Ok((host.to_string(), port));
    }
    Ok((s.to_string(), default_port))
}

/// Most addresses tried before giving up, so a host with many records cannot stall the check.
const MAX_ADDRESSES: usize = 8;

/// Connects to the first address that accepts, so an unreachable first record (commonly IPv6)
/// does not hide a server that answers on another.
pub(crate) fn connect_any(addrs: &[SocketAddr], timeout: Duration) -> Result<(TcpStream, SocketAddr), String> {
    let mut failures = Vec::new();
    for addr in addrs.iter().take(MAX_ADDRESSES) {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(sock) => return Ok((sock, *addr)),
            Err(err) => failures.push(format!("{addr}: {err}")),
        }
    }
    Err(failures.join("; "))
}

/// Every address `host` resolves to, in the resolver's order, without duplicates.
pub fn resolve(host: &str, port: u16) -> Res<Vec<SocketAddr>> {
    let found = (host, port).to_socket_addrs().map_err(|err| format!("cannot resolve {host}: {err}"))?;
    let mut addrs = Vec::new();
    for a in found {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    if addrs.is_empty() {
        return Err(format!("{host} did not resolve to an address"));
    }
    Ok(addrs)
}

/// The addresses of a typed target (host, host:port or URL), for choosing one.
pub fn resolve_target(target: &str, port: u16) -> Res<Vec<String>> {
    let (host, port) = parse_target(target, port)?;
    Ok(resolve(&host, port)?.into_iter().map(|a| a.ip().to_string()).collect())
}

/// Where to connect: the chosen address when there is one, else everything the name resolves to.
pub(crate) fn target_addresses(host: &str, port: u16, chosen: Option<&str>) -> Res<Vec<SocketAddr>> {
    match chosen.map(str::trim).filter(|a| !a.is_empty()) {
        Some(a) => {
            let ip: IpAddr = a.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| format!("'{a}' is not an IP address"))?;
            Ok(vec![SocketAddr::new(ip, port)])
        }
        None => resolve(host, port),
    }
}

/// Whether the certificate names `server_name`, regardless of whether it is trusted or current.
fn names_host(end_entity: &[u8], server_name: &ServerName<'_>) -> bool {
    let der = CertificateDer::from(end_entity);
    ParsedCertificate::try_from(&der).and_then(|cert| rustls::client::verify_server_name(&cert, server_name)).is_ok()
}

/// How to inspect a server. Everything is optional; the default is what a browser would do.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TlsOptions {
    /// Name to send as SNI and to check the certificate against, instead of the host.
    pub server_name: Option<String>,
    /// Send no server name indication at all.
    pub no_sni: bool,
    /// IP address to connect to instead of what the host resolves to.
    pub address: Option<String>,
    /// Trust anchors (PEM) to check the chain against.
    pub trust_anchors_pem: Option<String>,
    /// With `trust_anchors_pem`: also trust this computer's roots.
    pub include_system_roots: bool,
    /// ALPN protocols to offer. None offers h2 and http/1.1 (nothing after STARTTLS); an empty
    /// list offers none.
    pub alpn: Option<Vec<String>>,
    /// "1.2" or "1.3" to offer only that version.
    pub version: Option<String>,
    /// A [`starttls::PROTOCOLS`] id to speak before the handshake.
    pub starttls: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// A client certificate and its key, offered only to a server that asks for one.
pub struct ClientIdentity {
    key: PrivateKey,
    chain: Vec<Vec<u8>>,
    subject: String,
}

impl ClientIdentity {
    /// From an unlocked key pair entry of an open keystore.
    pub fn from_entry(entry: &KeystoreEntry) -> Res<ClientIdentity> {
        let pem = entry.private_key_pem.as_deref().ok_or_else(|| format!("'{}' has no usable private key; unlock it first", entry.alias))?;
        let key = PrivateKey::from_bytes(pem.as_bytes(), None)?;
        let chain: Vec<Vec<u8>> = entry.certificate_chain.iter().map(|c| x509::certificates_from_bytes(c.pem.as_bytes()).map(|mut v| v.remove(0))).collect::<Res<_>>()?;
        let leaf = chain.first().ok_or_else(|| format!("'{}' has no certificate", entry.alias))?;
        if !crate::keys::key_matches_spki(&key, &x509::cert_summary(leaf)?.spki) {
            return Err(format!("the private key of '{}' does not match its certificate", entry.alias));
        }
        let subject = entry.certificate_chain[0].subject.clone();
        Ok(ClientIdentity { key, chain, subject })
    }

    fn certified(&self, provider: &rustls::crypto::CryptoProvider) -> Res<CertifiedKey> {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.to_pkcs8_der()?));
        let signer =
            provider.key_provider.load_private_key(der).map_err(|err| format!("TLS cannot sign with this {} key (RSA, ECDSA P-256 and P-384, and Ed25519 work): {err}", self.key.describe()))?;
        Ok(CertifiedKey::new(self.chain.iter().map(|c| CertificateDer::from(c.clone())).collect(), signer))
    }
}

/// Notes whether the server asked for a client certificate, and answers with the chosen one.
#[derive(Debug, Default)]
struct ClientAuth {
    identity: Option<Arc<CertifiedKey>>,
    /// The acceptable CA names of the server's request; None until it asks.
    asked: Mutex<Option<Vec<Vec<u8>>>>,
    sent: Mutex<bool>,
}

impl ResolvesClientCert for ClientAuth {
    fn resolve(&self, root_hint_subjects: &[&[u8]], sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        *self.asked.lock().unwrap() = Some(root_hint_subjects.iter().take(100).map(|s| s.to_vec()).collect());
        let identity = self.identity.clone()?;
        identity.key.choose_scheme(sigschemes)?;
        *self.sent.lock().unwrap() = true;
        Some(identity)
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A CA name from a certificate request (a DER distinguished name).
fn issuer_name(der: &[u8]) -> String {
    use x509_parser::prelude::{FromDer, X509Name};
    check_der_lengths(der)
        .ok()
        .and_then(|_| X509Name::from_der(der).ok())
        .filter(|(rest, _)| rest.is_empty())
        .map(|(_, name)| x509::name_to_string(&name))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "(unreadable name)".into())
}

fn trust_roots(options: &TlsOptions) -> Res<(RootCertStore, String)> {
    let Some(pem) = options.trust_anchors_pem.as_deref().filter(|p| !p.trim().is_empty()) else {
        return Ok((root_store(), "this computer's trust store".into()));
    };
    let mut roots = if options.include_system_roots { root_store() } else { RootCertStore::empty() };
    let anchors = x509::certificates_from_bytes(pem.as_bytes()).map_err(|err| format!("invalid trust anchor certificate(s): {err}"))?;
    let count = anchors.len();
    for der in anchors {
        roots.add(CertificateDer::from(der)).map_err(|err| format!("a trust anchor cannot be used: {err}"))?;
    }
    let plural = if count == 1 { "" } else { "s" };
    let source = if options.include_system_roots { format!("this computer's trust store and {count} added anchor{plural}") } else { format!("only the {count} anchor{plural} you chose") };
    Ok((roots, source))
}

/// The stapled OCSP response, judged for the server certificate against its issuer.
fn stapled_ocsp(response: &[u8], chain: &[Vec<u8>], anchors_pem: &str) -> Option<StapledOcsp> {
    if response.is_empty() {
        return None;
    }
    let leaf = &chain[0];
    let issuer =
        chain.iter().skip(1).find(|c| x509::issued_by(leaf, c)).cloned().or_else(|| x509::certificates_from_bytes(anchors_pem.as_bytes()).ok()?.into_iter().find(|c| x509::issued_by(leaf, c)));
    let result = match issuer {
        None => Err("the issuer certificate is not in the chain or the trust anchors, so the response cannot be verified".to_string()),
        Some(issuer) => ocsp::evaluate_stapled(response, leaf, &issuer),
    };
    Some(match result {
        Ok(r) => StapledOcsp { byte_length: response.len(), info: Some(r.info()), error: None },
        Err(error) => StapledOcsp { byte_length: response.len(), info: None, error: Some(error) },
    })
}

pub fn inspect(target: &str, port: u16, timeout_secs: u64) -> Res<TlsInspectionResult> {
    inspect_with(target, port, &TlsOptions { timeout_secs: Some(timeout_secs), ..Default::default() }, None)
}

pub fn inspect_with(target: &str, port: u16, options: &TlsOptions, identity: Option<&ClientIdentity>) -> Res<TlsInspectionResult> {
    let (host, port) = parse_target(target, port)?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    let (roots, trust_source) = trust_roots(options)?;
    let timeout = Duration::from_secs(options.timeout_secs.unwrap_or(10).clamp(2, 60));
    let checked_name = options.server_name.as_deref().map(str::trim).filter(|n| !n.is_empty()).unwrap_or(&host).to_string();
    let server_name = ServerName::try_from(checked_name.clone()).map_err(|_| format!("'{checked_name}' is not a valid hostname or IP address"))?;
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = match options.version.as_deref() {
        None | Some("") => vec![&rustls::version::TLS13, &rustls::version::TLS12],
        Some("1.3") => vec![&rustls::version::TLS13],
        Some("1.2") => vec![&rustls::version::TLS12],
        Some(other) => return Err(format!("TLS {other} cannot be inspected here (1.2 or 1.3); use the TLS scan for older versions")),
    };
    let starttls_protocol = options.starttls.as_deref().filter(|p| !p.is_empty());
    let offered: Vec<String> = match &options.alpn {
        Some(list) => list.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
        None if starttls_protocol.is_some() => vec![],
        None => vec!["h2".into(), "http/1.1".into()],
    };
    if offered.iter().any(|p| p.len() > 255) || offered.len() > 20 {
        return Err("an ALPN protocol name is at most 255 characters, and at most 20 can be offered".into());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let identity_key = identity.map(|i| i.certified(&provider)).transpose()?.map(Arc::new);
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|err| format!("cannot initialise TLS verifier: {err}"))?;
    let recorder = Arc::new(Recorder { inner, chain: Mutex::new(vec![]), error: Mutex::new(None), ocsp: Mutex::new(vec![]) });
    let client_auth = Arc::new(ClientAuth { identity: identity_key, ..Default::default() });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(e)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_client_cert_resolver(client_auth.clone());
    config.alpn_protocols = offered.iter().map(|p| p.as_bytes().to_vec()).collect();
    config.enable_sni = !options.no_sni;
    // A resumed session would skip the certificate; every run is a full handshake.
    config.resumption = rustls::client::Resumption::disabled();

    let addrs = target_addresses(&host, port, options.address.as_deref())?;
    let (mut sock, addr) = connect_any(&addrs, timeout).map_err(|err| format!("cannot connect to {host}:{port} ({err})"))?;
    // The handshake gets the full timeout; time spent on addresses that failed is not counted.
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let transcript = match starttls_protocol {
        Some(protocol) => starttls::negotiate(&mut sock, protocol, &checked_name, timeout).map_err(|err| format!("STARTTLS with {host}:{port} failed: {err}"))?,
        None => vec![],
    };
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let started = Instant::now();
    let mut conn = ClientConnection::new(Arc::new(config), server_name.clone()).map_err(e)?;
    let mut handshake_error = None;
    while conn.is_handshaking() {
        if let Err(err) = conn.complete_io(&mut sock) {
            let chain_seen = !recorder.chain.lock().unwrap().is_empty();
            let hint = if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut {
                "timed out waiting for the server (is this a TLS port?)".to_string()
            } else {
                err.to_string()
            };
            if !chain_seen {
                return Err(format!("TLS handshake with {host}:{port} failed: {hint}"));
            }
            handshake_error = Some(hint);
            break;
        }
        if started.elapsed() > timeout {
            return Err(format!("TLS handshake with {host}:{port} timed out"));
        }
    }
    if handshake_error.is_none() && conn.is_handshaking() {
        handshake_error = Some("the connection ended early".into());
    }
    let handshake_ms = started.elapsed().as_millis() as u64;
    let protocol = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        Some(v) => format!("{v:?}"),
        None => "unknown".into(),
    };
    let cipher_suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_else(|| "unknown".into());
    let alpn = conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string());
    let asked = client_auth.asked.lock().unwrap().clone();
    // In TLS 1.3 a server judges the client certificate after the client has finished, so its
    // refusal arrives as an alert just afterwards. Wait briefly for it.
    let mut rejected = if asked.is_some() { handshake_error.clone() } else { None };
    if asked.is_some() && handshake_error.is_none() && conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
        rejected = late_alert(&mut conn, &mut sock);
    }
    conn.send_close_notify();
    let _ = conn.write_tls(&mut sock);
    let _ = sock.flush();

    let chain = recorder.chain.lock().unwrap().clone();
    if chain.is_empty() {
        return Err(format!("{host}:{port} did not present a certificate"));
    }
    let certificates = chain.iter().map(|c| x509::parse_certificate(c)).collect::<Res<Vec<_>>>()?;
    let mut verification_error = recorder.error.lock().unwrap().clone();
    if let Some(err) = handshake_error {
        // A chain that verified is not enough when the handshake then failed.
        verification_error.get_or_insert(format!("the handshake did not complete: {err}"));
    }
    let hostname_matches = names_host(&chain[0], &server_name);
    let response = recorder.ocsp.lock().unwrap().clone();
    let anchors_pem = options.trust_anchors_pem.clone().unwrap_or_default();
    let stapled = stapled_ocsp(&response, &chain, &anchors_pem);
    let sent = *client_auth.sent.lock().unwrap();
    let client_auth = ClientAuthInfo {
        requested: asked.is_some(),
        acceptable_issuers: asked.unwrap_or_default().iter().map(|n| issuer_name(n)).collect(),
        sent_subject: identity.filter(|_| sent).map(|i| i.subject.clone()),
        offered: identity.is_some(),
        rejected,
    };
    let sni_sent = (!options.no_sni && matches!(server_name, ServerName::DnsName(_))).then(|| checked_name.clone());
    Ok(TlsInspectionResult {
        host,
        port,
        address: addr.to_string(),
        addresses: addrs.iter().map(|a| a.ip().to_string()).collect(),
        server_name: checked_name,
        sni_sent,
        starttls: starttls_protocol.map(String::from),
        starttls_transcript: transcript,
        protocol,
        cipher_suite,
        alpn,
        alpn_offered: offered,
        trusted: verification_error.is_none(),
        verification_error,
        trust_source,
        hostname_matches,
        certificates,
        client_auth,
        stapled_ocsp: stapled,
        handshake_ms,
        inspected_at: fmt_ts(now_ts()),
    })
}

/// A fatal alert (or a close) arriving within a moment of the handshake, in words.
fn late_alert(conn: &mut ClientConnection, sock: &mut TcpStream) -> Option<String> {
    while conn.wants_write() {
        if conn.write_tls(sock).is_err() {
            break;
        }
    }
    let deadline = Instant::now() + Duration::from_millis(1000);
    loop {
        let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        sock.set_read_timeout(Some(left)).ok();
        match conn.read_tls(sock) {
            Ok(0) => return Some("the server closed the connection straight after the handshake".into()),
            Ok(_) => {
                if let Err(err) = conn.process_new_packets() {
                    return Some(describe_error(&err));
                }
            }
            Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return None,
            Err(err) => return Some(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_parsing() {
        assert_eq!(parse_target("https://example.com:8443/x?y", 443).unwrap(), ("example.com".into(), 8443));
        assert_eq!(parse_target("example.com", 443).unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_target("[::1]:9443", 443).unwrap(), ("::1".into(), 9443));
        assert_eq!(parse_target("::1", 443).unwrap(), ("::1".into(), 443));
        assert!(parse_target("host:notaport", 443).is_err());
        assert!(parse_target("  ", 443).is_err());
    }

    use crate::keys::PrivateKey;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;

    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);

    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A server certificate for the given names from a private root, which the returned root
    /// store trusts.
    fn inspect_with_roots(target: &str, port: u16, timeout: u64, root_der: &[u8]) -> Res<TlsInspectionResult> {
        let options = TlsOptions { trust_anchors_pem: Some(to_pem("CERTIFICATE", root_der)), timeout_secs: Some(timeout), ..Default::default() };
        inspect_with(target, port, &options, None)
    }

    fn issued_server(sans: &[x509::San]) -> (Vec<u8>, PrivateKey, Vec<u8>) {
        let key = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        let ca_key = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        let ca_name = x509::encode_dn(&x509::parse_dn("CN=TLS Test Root").unwrap());
        let sign = |t, cert_der| x509::build_certificate(t, &x509::Signer { key: &ca_key, cert_der, sig_alg: ca_key.default_sig_alg(None).unwrap() }).unwrap();
        let now = now_ts();
        let ca = sign(
            x509::CertTemplate {
                serial: random_serial(),
                subject_der: ca_name,
                not_before: now - 3600,
                not_after: now + 86_400,
                spki_der: ca_key.public_key_der().unwrap(),
                extensions: vec![x509::ext_basic_constraints(true, None), x509::ext_key_usage(&["keyCertSign".into()]).unwrap().unwrap()],
            },
            None,
        );
        let leaf = sign(
            x509::CertTemplate {
                serial: random_serial(),
                subject_der: x509::encode_dn(&x509::parse_dn("CN=localhost").unwrap()),
                not_before: now - 3600,
                not_after: now + 86_400,
                spki_der: key.public_key_der().unwrap(),
                extensions: vec![x509::ext_subject_alt_name(sans).unwrap()],
            },
            Some(&ca),
        );
        (leaf, key, ca)
    }

    fn loopback() -> Vec<x509::San> {
        vec![x509::San::Dns("localhost".into()), x509::San::Ip("127.0.0.1".parse().unwrap())]
    }

    /// One-connection TLS server presenting `cert` and signing the handshake with `signing_key`.
    fn serve(cert: Vec<u8>, signing_key: &PrivateKey, version: &'static rustls::SupportedProtocolVersion) -> u16 {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.to_pkcs8_der().unwrap()));
        let signer = provider.key_provider.load_private_key(der).unwrap();
        let resolver = Arc::new(Fixed(Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert)], signer))));
        let config = Arc::new(rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[version]).unwrap().with_no_client_auth().with_cert_resolver(resolver));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    break;
                }
            }
            let _ = conn.complete_io(&mut sock);
        });
        port
    }

    #[test]
    fn a_server_without_the_private_key_is_never_trusted() {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let (leaf, key, roots) = issued_server(&loopback());
            // The genuine server: trusted.
            let port = serve(leaf.clone(), &key, version);
            let good = inspect_with_roots("127.0.0.1", port, 5, &roots).unwrap();
            assert!(good.trusted && good.hostname_matches, "{version:?}: {:?}", good.verification_error);
            // The same public certificate, handshake signed with another key.
            let thief = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
            let port = serve(leaf, &thief, version);
            let bad = inspect_with_roots("127.0.0.1", port, 5, &roots).unwrap();
            assert!(!bad.trusted, "{version:?}");
            assert!(bad.verification_error.as_deref().is_some_and(|m| m.contains("private key")), "{version:?}: {:?}", bad.verification_error);
        }
    }

    #[test]
    fn the_hostname_verdict_does_not_depend_on_trust() {
        for (sans, matches) in [(loopback(), true), (vec![x509::San::Dns("other.example".into())], false)] {
            let (leaf, key, _) = issued_server(&sans);
            // A root store that does not hold this chain's root, so the chain fails first.
            let (_, _, unrelated) = issued_server(&loopback());
            let port = serve(leaf, &key, &rustls::version::TLS13);
            let r = inspect_with_roots("127.0.0.1", port, 5, &unrelated).unwrap();
            assert!(!r.trusted && r.verification_error.is_some());
            assert_eq!(r.hostname_matches, matches, "{sans_len} names", sans_len = r.certificates[0].sans.len());
        }
    }

    #[test]
    fn the_next_address_is_tried_when_the_first_refuses() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let (_, used) = connect_any(&[closed, open], Duration::from_secs(2)).unwrap();
        assert_eq!(used, open);
        assert!(connect_any(&[closed], Duration::from_secs(2)).unwrap_err().contains(&closed.to_string()));
    }
}
