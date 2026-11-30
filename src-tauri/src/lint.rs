//! Selected checks on one certificate: mistakes in RFC 5280 and the key algorithm profiles that
//! software rejects, and for public TLS certificates some CA/Browser Forum rules.
//!
//! This is a short list of checks, not a compliance test. A certificate with no findings has
//! passed these checks and no others.

use crate::keys;
use crate::oids;
use crate::util::Res;
use serde::Serialize;
use std::net::IpAddr;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    /// `error` (breaks a requirement), `warning` (a "should", or likely to cause trouble) or
    /// `notice`.
    pub severity: &'static str,
    pub title: &'static str,
    pub detail: String,
    /// Where the rule comes from.
    pub reference: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// `web` or `private`, after `auto` was resolved.
    pub profile: &'static str,
    pub subject: String,
    /// "CA certificate" or "end-entity certificate".
    pub kind: &'static str,
    pub findings: Vec<Finding>,
}

const RFC5280: &str = "RFC 5280";
const BR: &str = "CA/Browser Forum Baseline Requirements";

/// Maximum validity, in days, of a publicly trusted TLS certificate whose validity starts at
/// `not_before` (Unix seconds). The same table as `publicTlsLifetimeCap` in src/lib/metrics.ts.
pub fn public_tls_lifetime_cap(not_before: i64) -> i64 {
    // 15 March 2029, 2027 and 2026, UTC.
    [(1_868_227_200, 47), (1_805_068_800, 100), (1_773_532_800, 200)].into_iter().find(|(from, _)| not_before >= *from).map_or(398, |(_, days)| days)
}

fn dns_problem(name: &str) -> Option<&'static str> {
    let bare = name.strip_prefix("*.").unwrap_or(name);
    if bare.contains('*') {
        return Some("a wildcard is only allowed as the whole leftmost label");
    }
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return Some("it is empty, longer than 253 characters, or ends with a dot");
    }
    for label in bare.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Some("it has an empty label or one longer than 63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Some("a label holds a character other than letters, digits and inner hyphens");
        }
    }
    None
}

fn internal_name(name: &str) -> bool {
    let n = name.trim_start_matches("*.").to_ascii_lowercase();
    !n.contains('.') || [".local", ".localhost", ".internal", ".lan", ".home.arpa", ".test", ".invalid", ".example", ".corp"].iter().any(|s| n.ends_with(s))
}

fn reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || (a.octets()[0] == 100 && a.octets()[1] & 0xC0 == 64)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.segments()[0] & 0xFE00) == 0xFC00
                || (a.segments()[0] & 0xFFC0) == 0xFE80
                || (a.segments()[0] == 0x2001 && a.segments()[1] == 0x0DB8)
        }
    }
}

fn ip_of(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

fn dotted(oid: &x509_parser::der_parser::oid::Oid) -> String {
    oid.to_id_string()
}

/// Runs the checks on a DER certificate. `profile` is `web`, `private` or `auto`, which means
/// web when the certificate carries Certificate Transparency timestamps, as public ones do.
pub fn lint(der: &[u8], profile: &str) -> Res<Report> {
    crate::util::check_der_lengths(der)?;
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    let has_sct = cert.extensions().iter().any(|x| dotted(&x.oid) == oids::oid_str(oids::EXT_SCT_LIST));
    let web = match profile {
        "web" => true,
        "private" => false,
        "auto" | "" => has_sct,
        other => return Err(format!("unknown lint profile '{other}' (web, private or auto)")),
    };
    let mut findings = Vec::new();
    macro_rules! add {
        ($id:literal, $severity:literal, $title:literal, $reference:expr, $($detail:tt)*) => {
            findings.push(Finding { id: $id, severity: $severity, title: $title, detail: format!($($detail)*), reference: $reference })
        };
    }

    let mut basic = None;
    let mut key_usage = None;
    let mut eku = None;
    let mut san = None;
    let mut name_constraints = None;
    let (mut ski, mut aki, mut policies, mut crl_points, mut aia) = (None, None, false, false, None);
    let mut seen: Vec<String> = Vec::new();
    for ext in cert.extensions() {
        let id = dotted(&ext.oid);
        if seen.contains(&id) {
            add!("duplicate_extension", "error", "Extension appears twice", "RFC 5280 §4.2", "Extension {id} is present more than once.");
        }
        seen.push(id.clone());
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(b) => basic = Some((b.ca, b.path_len_constraint, ext.critical)),
            ParsedExtension::KeyUsage(k) => key_usage = Some((k.flags, ext.critical)),
            ParsedExtension::ExtendedKeyUsage(e) => eku = Some((e, ext.critical)),
            ParsedExtension::SubjectAlternativeName(s) => san = Some((&s.general_names, ext.critical)),
            ParsedExtension::NameConstraints(_) => name_constraints = Some(ext.critical),
            ParsedExtension::SubjectKeyIdentifier(_) => ski = Some(ext.critical),
            ParsedExtension::AuthorityKeyIdentifier(a) => aki = Some((a.key_identifier.is_some(), ext.critical)),
            ParsedExtension::CertificatePolicies(_) => policies = true,
            ParsedExtension::CRLDistributionPoints(_) => crl_points = true,
            ParsedExtension::AuthorityInfoAccess(a) => aia = Some(a.accessdescs.iter().map(|d| dotted(&d.access_method)).collect::<Vec<_>>()),
            ParsedExtension::ParseError { error } => add!("unreadable_extension", "error", "Extension does not parse", RFC5280, "Extension {id} cannot be decoded: {error}."),
            _ => {}
        }
    }
    let is_ca = basic.is_some_and(|(ca, _, _)| ca);
    let subject_empty = cert.subject().iter_rdn().next().is_none();
    let self_issued = cert.subject().as_raw() == cert.issuer().as_raw();

    // ---- structure -------------------------------------------------------------------------
    if !cert.extensions().is_empty() && cert.version() != X509Version::V3 {
        add!("version", "error", "Extensions outside version 3", "RFC 5280 §4.1.2.1", "A certificate with extensions must be version 3.");
    }
    let serial = cert.raw_serial();
    if serial.first().is_some_and(|b| b & 0x80 != 0) || serial.iter().all(|b| *b == 0) {
        add!("serial_not_positive", "error", "Serial number is not positive", "RFC 5280 §4.1.2.2", "The serial number must be a positive integer.");
    }
    if serial.len() > 20 {
        add!("serial_too_long", "error", "Serial number too long", "RFC 5280 §4.1.2.2", "The serial number is {} octets; the limit is 20.", serial.len());
    }
    if web && !is_ca && serial.len() < 8 {
        add!("serial_short", "error", "Serial number too short", "Baseline Requirements §7.1 (64 random bits)", "A {}-octet serial number cannot hold 64 bits of randomness.", serial.len());
    }
    if cert.issuer().iter_rdn().next().is_none() {
        add!("issuer_empty", "error", "Issuer name is empty", "RFC 5280 §4.1.2.4", "The issuer must be a non-empty distinguished name.");
    }
    for attr in cert.subject().iter_country() {
        if let Ok(c) = attr.as_str()
            && (c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()))
        {
            add!("country_code", "error", "Country is not a two-letter code", "RFC 5280 Appendix A / ISO 3166", "The subject country is '{c}'.");
        }
    }
    let (not_before, not_after) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    if not_after < not_before {
        add!("validity_reversed", "error", "Expires before it starts", RFC5280, "notAfter is earlier than notBefore.");
    }

    // ---- key and signature -----------------------------------------------------------------
    let spki = cert.public_key().raw;
    let key = keys::public_key_info(spki).ok();
    let algorithm = key.as_ref().map(|k| k.algorithm.as_str()).unwrap_or("");
    if let Some(k) = &key {
        if (algorithm == "RSA" || algorithm == "RSASSA-PSS" || algorithm == "DSA") && k.key_size > 0 && k.key_size < 2048 {
            add!("weak_key", "error", "Key shorter than 2048 bits", "NIST SP 800-131A", "The {algorithm} key is {} bits.", k.key_size);
        }
        if algorithm == "RSA"
            && let Ok(rsa) = keys::rsa_public_from_spki(spki)
        {
            use rsa::traits::PublicKeyParts;
            let e = rsa.e();
            if e < &rsa::BigUint::from(3u8) || e.to_bytes_be().last().is_some_and(|b| b & 1 == 0) {
                add!("rsa_exponent_invalid", "error", "Invalid RSA public exponent", "RFC 8017 §3.1", "The exponent must be odd and at least 3.");
            } else if web && e < &rsa::BigUint::from(65537u32) {
                add!("rsa_exponent_small", "warning", "Small RSA public exponent", "Baseline Requirements §6.1.6", "The exponent should be at least 65537.");
            }
        }
        if web && !matches!((algorithm, k.curve.as_deref()), ("RSA", _) | ("ECDSA", Some("P-256" | "P-384" | "P-521"))) {
            add!("web_key_algorithm", "error", "Key type public CAs may not certify", "Baseline Requirements §6.1.5", "Public TLS certificates use RSA or ECDSA on a NIST curve, not {algorithm}.");
        }
    }
    for weakness in crate::weakkey::check_spki(spki) {
        findings.push(Finding { id: weakness.id, severity: "error", title: weakness.title, detail: weakness.detail, reference: "Public key check" });
    }
    let signature = cert.signature_algorithm.algorithm.to_id_string();
    let weak_signature = [oids::MD2_WITH_RSA, oids::MD5_WITH_RSA, oids::SHA1_WITH_RSA, oids::ECDSA_SHA1, oids::DSA_SHA1].iter().any(|o| oids::oid_str(o) == signature);
    if weak_signature {
        // A root's own signature is never relied on.
        let severity: &'static str = if self_issued && is_ca { "notice" } else { "error" };
        findings.push(Finding { id: "weak_signature", severity, title: "MD2, MD5 or SHA-1 signature", detail: "The signature uses a hash that is no longer secure.".into(), reference: BR });
    }
    if cert.signature_algorithm.algorithm != cert.tbs_certificate.signature.algorithm {
        add!("signature_algorithm_mismatch", "error", "Signature algorithms disagree", "RFC 5280 §4.1.1.2", "The outer signature algorithm differs from the one inside the signed data.");
    }

    // ---- names -----------------------------------------------------------------------------
    if subject_empty {
        match san {
            None => add!("empty_subject_without_san", "error", "No subject and no alternative name", "RFC 5280 §4.2.1.6", "A certificate with an empty subject needs a subject alternative name."),
            Some((_, false)) => {
                add!("empty_subject_san_not_critical", "error", "Alternative name must be critical", "RFC 5280 §4.2.1.6", "The subject is empty, so the subject alternative name must be critical.")
            }
            _ => {}
        }
    } else if san.is_some_and(|(_, critical)| critical) {
        add!("san_critical", "warning", "Alternative name marked critical", "RFC 5280 §4.2.1.6", "With a non-empty subject the subject alternative name should not be critical.");
    }
    if san.is_some_and(|(names, _)| names.is_empty()) {
        add!("san_empty", "error", "Empty subject alternative name", "RFC 5280 §4.2.1.6", "The extension must hold at least one name.");
    }

    // ---- extensions ------------------------------------------------------------------------
    if let Some((ca, path_len, critical)) = basic {
        if ca && !critical {
            add!("basic_constraints_not_critical", "error", "Basic constraints of a CA not critical", "RFC 5280 §4.2.1.9", "A CA certificate must mark basic constraints critical.");
        }
        if !ca && path_len.is_some() {
            add!("path_length_without_ca", "error", "Path length on a non-CA", "RFC 5280 §4.2.1.9", "A path length is only allowed on a CA certificate.");
        }
    }
    let usage = |bit: u16| key_usage.is_some_and(|(flags, _)| flags & (1 << bit) != 0);
    const DIGITAL_SIGNATURE: u16 = 0;
    const NON_REPUDIATION: u16 = 1;
    const KEY_ENCIPHERMENT: u16 = 2;
    const DATA_ENCIPHERMENT: u16 = 3;
    const KEY_AGREEMENT: u16 = 4;
    const CERT_SIGN: u16 = 5;
    const CRL_SIGN: u16 = 6;
    match key_usage {
        Some((0, _)) => add!("key_usage_empty", "error", "Key usage with no bit set", "RFC 5280 §4.2.1.3", "At least one usage must be asserted."),
        Some((_, false)) => add!("key_usage_not_critical", "warning", "Key usage not critical", "RFC 5280 §4.2.1.3", "The key usage extension should be critical."),
        _ => {}
    }
    if usage(CERT_SIGN) && !is_ca {
        add!("cert_sign_without_ca", "error", "Certificate signing without being a CA", "RFC 5280 §4.2.1.3", "keyCertSign is set, but basic constraints do not say this is a CA.");
    }
    if is_ca {
        if key_usage.is_none() {
            add!("ca_without_key_usage", "error", "CA without key usage", "RFC 5280 §4.2.1.3", "A CA certificate must include the key usage extension.");
        } else if !usage(CERT_SIGN) {
            add!("ca_without_cert_sign", "error", "CA cannot sign certificates", "RFC 5280 §4.2.1.3", "A CA's key usage must include keyCertSign.");
        } else if web && !usage(CRL_SIGN) {
            add!("ca_without_crl_sign", "notice", "CA cannot sign CRLs", BR, "cRLSign is not set, so this CA cannot sign its own revocation list.");
        }
    }
    if key_usage.is_some() {
        match algorithm {
            "RSA" if usage(KEY_AGREEMENT) => add!("rsa_key_agreement", "error", "Key agreement on an RSA key", "RFC 3279 §2.3.1", "An RSA key cannot do key agreement."),
            "ECDSA" if usage(KEY_ENCIPHERMENT) || usage(DATA_ENCIPHERMENT) => {
                add!("ec_encipherment", "error", "Encipherment on an EC key", "RFC 5480 §3 / RFC 8813", "keyEncipherment and dataEncipherment are not valid for elliptic curve keys.")
            }
            "Ed25519" | "Ed448" if usage(KEY_ENCIPHERMENT) || usage(DATA_ENCIPHERMENT) || usage(KEY_AGREEMENT) => {
                add!("eddsa_usage", "error", "Encryption usage on a signature key", "RFC 8410 §5", "An {algorithm} key can only sign.")
            }
            _ => {}
        }
    }
    let (server, client) = eku.map_or((false, false), |(e, _)| (e.server_auth, e.client_auth));
    if let Some((e, critical)) = eku {
        let others = [e.code_signing, e.email_protection, e.time_stamping, e.ocsp_signing].iter().filter(|b| **b).count() + e.other.len();
        if e.any && critical {
            add!("any_eku_critical", "warning", "anyExtendedKeyUsage in a critical extension", "RFC 5280 §4.2.1.12", "A critical extended key usage with anyExtendedKeyUsage restricts nothing.");
        }
        if key_usage.is_some() {
            let consistent: [(bool, &str, &[u16]); 6] = [
                (e.server_auth, "serverAuth", &[DIGITAL_SIGNATURE, KEY_ENCIPHERMENT, KEY_AGREEMENT]),
                (e.client_auth, "clientAuth", &[DIGITAL_SIGNATURE, KEY_AGREEMENT]),
                (e.code_signing, "codeSigning", &[DIGITAL_SIGNATURE]),
                (e.email_protection, "emailProtection", &[DIGITAL_SIGNATURE, NON_REPUDIATION, KEY_ENCIPHERMENT, KEY_AGREEMENT]),
                (e.time_stamping, "timeStamping", &[DIGITAL_SIGNATURE, NON_REPUDIATION]),
                (e.ocsp_signing, "OCSPSigning", &[DIGITAL_SIGNATURE, NON_REPUDIATION]),
            ];
            for (_, name, _) in consistent.iter().filter(|(on, _, bits)| *on && !bits.iter().any(|b| usage(*b))) {
                add!("eku_key_usage", "error", "Purpose the key usage forbids", "RFC 5280 §4.2.1.12", "{name} needs a key usage that this certificate does not assert.");
            }
        }
        if e.time_stamping && !is_ca && (!critical || others + usize::from(e.server_auth) + usize::from(e.client_auth) > 1) {
            add!("time_stamping_eku", "error", "Time-stamping certificate badly formed", "RFC 3161 §2.3", "timeStamping must be the only extended key usage, in a critical extension.");
        }
        if web && !is_ca && server && (others > 0 || e.any) {
            add!("web_eku_extra", "error", "Extra purposes on a TLS certificate", "Baseline Requirements §7.1.2", "A public TLS certificate may only be for server and client authentication.");
        }
        if web && !is_ca && server && client {
            add!(
                "web_client_auth",
                "notice",
                "clientAuth on a public TLS certificate",
                "Browser root program policies",
                "Root programs are removing client authentication from public TLS certificates; do not rely on it for mutual TLS."
            );
        }
    }
    if name_constraints.is_some() && !is_ca {
        add!("name_constraints_on_non_ca", "error", "Name constraints on a non-CA", "RFC 5280 §4.2.1.10", "Name constraints are only meaningful on a CA certificate.");
    }
    if name_constraints == Some(false) {
        let severity: &'static str = if web { "warning" } else { "error" };
        findings.push(Finding {
            id: "name_constraints_not_critical",
            severity,
            title: "Name constraints not critical",
            detail: "RFC 5280 requires critical name constraints; clients that do not know them may otherwise ignore the limits.".into(),
            reference: "RFC 5280 §4.2.1.10",
        });
    }
    match aki {
        None if !self_issued => {
            add!("authority_key_id_missing", "error", "No authority key identifier", "RFC 5280 §4.2.1.1", "Every certificate that is not self-signed needs one, to find its issuer.")
        }
        Some((false, _)) if !self_issued => add!("authority_key_id_no_keyid", "error", "Authority key identifier without a key id", "RFC 5280 §4.2.1.1", "The extension must carry keyIdentifier."),
        Some((_, true)) => add!("authority_key_id_critical", "error", "Authority key identifier critical", "RFC 5280 §4.2.1.1", "This extension must not be critical."),
        _ => {}
    }
    match ski {
        None if is_ca => add!("ca_subject_key_id_missing", "error", "CA without a subject key identifier", "RFC 5280 §4.2.1.2", "A CA certificate must include a subject key identifier."),
        None => add!("subject_key_id_missing", "notice", "No subject key identifier", "RFC 5280 §4.2.1.2", "End-entity certificates should include one."),
        Some(true) => add!("subject_key_id_critical", "error", "Subject key identifier critical", "RFC 5280 §4.2.1.2", "This extension must not be critical."),
        _ => {}
    }

    // ---- end-entity TLS certificates -------------------------------------------------------
    // For the web profile every end-entity certificate is judged as a TLS server certificate
    // unless it clearly is something else.
    let tls_server = !is_ca && (server || (web && eku.is_none()));
    if web && !is_ca && eku.is_none() {
        add!("web_eku_missing", "error", "No extended key usage", "Baseline Requirements §7.1.2", "A public TLS certificate must name serverAuth.");
    }
    if tls_server {
        let names: &[GeneralName] = san.map_or(&[], |(n, _)| n.as_slice());
        let hosts: Vec<&str> = names.iter().filter_map(|n| if let GeneralName::DNSName(d) = n { Some(*d) } else { None }).collect();
        let ips: Vec<IpAddr> = names.iter().filter_map(|n| if let GeneralName::IPAddress(b) = n { ip_of(b) } else { None }).collect();
        if hosts.is_empty() && ips.is_empty() {
            add!("server_without_san", "error", "No DNS or IP alternative name", "RFC 9525 §2", "TLS clients match the server name against the subject alternative name only.");
        }
        for cn in cert.subject().iter_common_name().filter_map(|a| a.as_str().ok()) {
            let in_san = hosts.iter().any(|h| h.eq_ignore_ascii_case(cn)) || cn.parse::<IpAddr>().is_ok_and(|ip| ips.contains(&ip));
            // A CN that is not a name at all ("My Server") matters only to public certificates.
            let looks_like_name = cn.contains('.') && !cn.contains(' ');
            if !in_san && (web || looks_like_name) {
                let severity: &'static str = if web { "error" } else { "warning" };
                findings.push(Finding {
                    id: "common_name_not_in_san",
                    severity,
                    title: "Common name missing from the alternative names",
                    detail: format!("'{cn}' is not among the subject alternative names, so clients will not accept it."),
                    reference: "Baseline Requirements §7.1.4",
                });
            }
        }
        for host in &hosts {
            if let Some(why) = dns_problem(host) {
                let severity: &'static str = if web { "error" } else { "warning" };
                findings.push(Finding { id: "dns_name_syntax", severity, title: "Invalid DNS name", detail: format!("'{host}': {why}."), reference: "RFC 5280 §4.2.1.6 / RFC 1123" });
            } else if web && internal_name(host) {
                add!("web_internal_name", "error", "Internal name", "Baseline Requirements §7.1.2", "'{host}' is not a public DNS name, which a public CA may not certify.");
            }
        }
        for ip in &ips {
            if web && reserved_ip(*ip) {
                add!("web_reserved_ip", "error", "Reserved IP address", "Baseline Requirements §7.1.2", "{ip} is a private or reserved address.");
            }
        }
        let seconds = not_after - not_before;
        let days = (seconds + 86_399) / 86_400;
        if web {
            let cap = public_tls_lifetime_cap(not_before);
            // notAfter is inclusive: 398 days is 398 × 86 400 seconds less one.
            if seconds + 1 > cap * 86_400 {
                add!("web_validity", "error", "Valid for too long", "Baseline Requirements §6.3.2", "Valid for {days} days; a public TLS certificate issued then may be valid for at most {cap}.");
            }
            if !policies {
                add!("web_policies_missing", "error", "No certificate policies", "Baseline Requirements §7.1.2", "A public TLS certificate must state its policy.");
            }
            if !crl_points && !aia.as_ref().is_some_and(|m| m.contains(&oids::oid_str(oids::AD_OCSP))) {
                add!(
                    "web_no_revocation",
                    "warning",
                    "No revocation information",
                    "Baseline Requirements §7.1.2",
                    "Neither a CRL distribution point nor an OCSP responder is named (allowed only for short-lived certificates)."
                );
            }
            if !aia.as_ref().is_some_and(|m| m.contains(&oids::oid_str(oids::AD_CA_ISSUERS))) {
                add!("web_no_ca_issuers", "notice", "No issuer certificate URL", "Baseline Requirements §7.1.2", "Without a caIssuers address clients cannot fetch a missing intermediate.");
            }
        } else if seconds > 825 * 86_400 {
            add!(
                "private_validity",
                "warning",
                "Longer than Apple platforms accept",
                "Apple: requirements for trusted certificates (825 days)",
                "Valid for {days} days; Apple platforms refuse TLS server certificates valid for more than 825 days, private CAs included."
            );
        }
        if web && server && key_usage.is_none() {
            add!("web_key_usage_missing", "notice", "No key usage", "Baseline Requirements §7.1.2", "A key usage extension is recommended for TLS certificates.");
        }
    }

    let order = |s: &str| match s {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    };
    findings.sort_by_key(|f| order(f.severity));
    Ok(Report {
        profile: if web { "web" } else { "private" },
        subject: crate::x509::name_der_to_string(cert.subject().as_raw()),
        kind: if is_ca { "CA certificate" } else { "end-entity certificate" },
        findings,
    })
}

/// Most certificates one request checks.
const MAX_CERTIFICATES: usize = 100;

/// [`lint`] for every certificate in a file: PEM, DER or PKCS#7.
pub fn lint_all(data: &[u8], profile: &str) -> Res<Vec<Report>> {
    let certs = crate::x509::certificates_from_bytes(data)?;
    if certs.len() > MAX_CERTIFICATES {
        return Err(format!("the file holds {} certificates; check at most {MAX_CERTIFICATES} at a time", certs.len()));
    }
    certs.iter().map(|der| lint(der, profile)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_cap_dates() {
        let at = |s: &str| crate::util::parse_rfc3339(s).unwrap();
        for (date, cap) in
            [("2026-03-14T23:59:59Z", 398), ("2026-03-15T00:00:00Z", 200), ("2027-03-14T23:59:59Z", 200), ("2027-03-15T00:00:00Z", 100), ("2029-03-14T23:59:59Z", 100), ("2029-03-15T00:00:00Z", 47)]
        {
            assert_eq!(public_tls_lifetime_cap(at(date)), cap, "{date}");
        }
    }

    #[test]
    fn names() {
        for ok in ["a.example.com", "*.example.com", "xn--nxasmq6b.com", "localhost"] {
            assert_eq!(dns_problem(ok), None, "{ok}");
        }
        for bad in ["a_b.example.com", "foo.*.com", "-a.com", "a..com", "a.com.", "", "*a.com"] {
            assert!(dns_problem(bad).is_some(), "{bad}");
        }
        assert!(internal_name("host") && internal_name("db.internal") && !internal_name("www.example.com"));
        assert!(reserved_ip("10.1.2.3".parse().unwrap()) && reserved_ip("::1".parse().unwrap()) && !reserved_ip("8.8.8.8".parse().unwrap()));
        assert!(lint(b"junk", "web").is_err() && lint(&[0x30, 0x00], "nope").is_err());
    }
}
