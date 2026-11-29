//! X.509: distinguished names, certificate / CSR / CRL parsing into display models, and DER
//! builders for certificates, PKCS#10 requests and v2 CRLs signed with real keys.

use crate::keys::{self, PrivateKey, SigAlg};
use crate::model::{CertificateInfo, CrlInfo, CsrInfo, RevokedCertEntry, SctInfo, X509ExtensionInfo};
use crate::oids::{self, oid};
use crate::util::*;
use x509_parser::prelude::*;
use yasna::{DERWriter, Tag};

// =============================================================================================
// Distinguished names
// =============================================================================================

/// One attribute of an RDN: OID arcs and string value.
pub type DnAttr = (Vec<u64>, String);
/// RDNs in display (RFC 4514) order — most specific first, e.g. CN before C.
pub type Dn = Vec<Vec<DnAttr>>;

/// Parses an RFC 4514 / Java-style DN string ("CN=web, OU=Ops, O=Acme\, Inc., C=US").
pub fn parse_dn(input: &str) -> Res<Dn> {
    let input = input.trim();
    if input.is_empty() {
        return Err("the distinguished name is empty".into());
    }
    let mut rdns: Dn = Vec::new();
    let mut current_rdn: Vec<DnAttr> = Vec::new();
    let mut chars = input.chars().peekable();
    loop {
        // attribute type
        let mut attr_type = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' {
                break;
            }
            attr_type.push(c);
            chars.next();
        }
        if chars.next() != Some('=') {
            return Err(format!("expected '=' after '{}' in the distinguished name", attr_type.trim()));
        }
        let oid_arcs = oids::dn_attribute_oid(&attr_type).ok_or_else(|| format!("unknown DN attribute '{}'", attr_type.trim()))?;
        // value
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        let mut value = String::new();
        let mut trailing_spaces = 0usize;
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => value.push(chars.next().ok_or("unterminated escape in DN")?),
                    Some(c) => value.push(c),
                    None => return Err("unterminated quoted value in DN".into()),
                }
            }
            while chars.peek() == Some(&' ') {
                chars.next();
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' || c == ';' || c == '+' {
                    break;
                }
                chars.next();
                if c == '\\' {
                    let next = chars.next().ok_or("unterminated escape in DN")?;
                    if next.is_ascii_hexdigit() && chars.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                        // \XX hex escape: collect UTF-8 bytes.
                        let mut bytes = vec![u8::from_str_radix(&format!("{next}{}", chars.next().unwrap()), 16).unwrap()];
                        while chars.peek() == Some(&'\\') {
                            let mut look = chars.clone();
                            look.next();
                            match (look.next(), look.next()) {
                                (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                                    chars.next();
                                    chars.next();
                                    chars.next();
                                    bytes.push(u8::from_str_radix(&format!("{a}{b}"), 16).unwrap());
                                }
                                _ => break,
                            }
                        }
                        value.push_str(&String::from_utf8_lossy(&bytes));
                    } else {
                        value.push(next);
                    }
                    trailing_spaces = 0;
                } else {
                    value.push(c);
                    trailing_spaces = if c == ' ' { trailing_spaces + 1 } else { 0 };
                }
            }
            value.truncate(value.len() - trailing_spaces);
        }
        if value.is_empty() {
            return Err(format!("DN attribute '{}' has an empty value", attr_type.trim()));
        }
        if oid_arcs.as_slice() == oids::AT_C && (value.len() != 2 || !value.chars().all(|c| c.is_ascii_alphabetic())) {
            return Err(format!("country (C) must be a two-letter ISO code, got '{value}'"));
        }
        current_rdn.push((oid_arcs, value));
        match chars.next() {
            Some('+') => continue,
            Some(',') | Some(';') => {
                rdns.push(std::mem::take(&mut current_rdn));
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
            }
            None => {
                rdns.push(current_rdn);
                break;
            }
            Some(c) => return Err(format!("unexpected '{c}' in DN")),
        }
    }
    Ok(rdns)
}

/// Builds a DN from the classic form fields, skipping empty ones.
pub fn dn_from_fields(cn: &str, ou: &str, o: &str, l: &str, st: &str, c: &str, email: &str) -> Res<Dn> {
    let mut dn: Dn = Vec::new();
    for (arcs, v) in [(oids::AT_CN, cn), (oids::EMAIL_ADDRESS, email), (oids::AT_OU, ou), (oids::AT_O, o), (oids::AT_L, l), (oids::AT_ST, st), (oids::AT_C, c)] {
        let v = v.trim();
        if !v.is_empty() {
            if arcs == oids::AT_C && (v.len() != 2 || !v.chars().all(|c| c.is_ascii_alphabetic())) {
                return Err(format!("country (C) must be a two-letter ISO code, got '{v}'"));
            }
            dn.push(vec![(arcs.to_vec(), v.to_string())]);
        }
    }
    if dn.is_empty() {
        return Err("enter at least a common name (CN)".into());
    }
    Ok(dn)
}

fn write_attr_value(w: DERWriter, arcs: &[u64], value: &str) {
    let printable = value.chars().all(|c| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c));
    if arcs == oids::AT_C || (arcs == oids::AT_SERIAL_NUMBER && printable) {
        w.write_printable_string(value);
    } else if (arcs == oids::EMAIL_ADDRESS || arcs == oids::AT_DC) && value.is_ascii() {
        w.write_ia5_string(value);
    } else {
        w.write_utf8_string(value);
    }
}

/// DER `Name` for `dn` (written in ASN.1 order, i.e. reversed display order).
pub fn encode_dn(dn: &Dn) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for rdn in dn.iter().rev() {
                w.next().write_set_of(|w| {
                    for (arcs, value) in rdn {
                        w.next().write_sequence(|w| {
                            w.next().write_oid(&oid(arcs));
                            write_attr_value(w.next(), arcs, value);
                        });
                    }
                });
            }
        });
    })
}

fn escape_dn_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (i, c) in v.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i == v.chars().count() - 1 => out.push_str("\\ "),
            _ => out.push(c),
        }
    }
    out
}

/// Renders a parsed `X509Name` in RFC 4514 order ("CN=…, O=…, C=…").
pub fn name_to_string(name: &X509Name) -> String {
    let rdns: Vec<String> = name
        .iter()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let arcs: Vec<u64> = atv.attr_type().iter().map(|i| i.collect()).unwrap_or_default();
                    let key = oids::dn_attribute_name(&arcs);
                    let value = match atv.as_str() {
                        Ok(s) => escape_dn_value(s),
                        Err(_) => match atv.attr_value().as_bmpstring() {
                            Ok(s) => escape_dn_value(s.string().as_str()),
                            Err(_) => format!("#{}", hex::encode(atv.attr_value().data)),
                        },
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(", ")
}

pub fn name_der_to_string(der: &[u8]) -> String {
    match X509Name::from_der(der) {
        Ok((_, name)) => name_to_string(&name),
        Err(_) => format!("#{}", hex::encode(der)),
    }
}

/// Extracts the CN from an RFC 4514 string, falling back to the whole string.
pub fn cn_of(dn: &str) -> String {
    for part in dn.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("CN=") {
            return v.replace("\\", "");
        }
    }
    dn.to_string()
}

// =============================================================================================
// Subject alternative names
// =============================================================================================

pub enum San {
    Dns(String),
    Ip(std::net::IpAddr),
    Email(String),
    Uri(String),
    /// A directory name, as its DER and as written.
    Directory {
        der: Vec<u8>,
        text: String,
    },
    /// An otherName: its type and its DER value, and how it was written.
    Other {
        oid: Vec<u64>,
        value: Vec<u8>,
        text: String,
    },
}

/// The Microsoft user principal name, the otherName a smart card logon certificate carries.
const UPN: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 20, 2, 3];

/// `otherName:<oid>;UTF8:<text>` (also `IA5:` and `DER:<hex>`), as OpenSSL writes it.
fn parse_other_name(value: &str) -> Res<San> {
    let help = "write an otherName as otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com (UTF8, IA5 or DER:hex)";
    let (id, rest) = value.split_once(';').ok_or(help)?;
    let (kind, text) = rest.split_once(':').ok_or(help)?;
    let oid = crate::issueext::parse_oid(id)?;
    if text.is_empty() || text.len() > 4096 {
        return Err(help.into());
    }
    let value = match kind.trim().to_ascii_uppercase().as_str() {
        "UTF8" | "UTF8STRING" => yasna::construct_der(|w| w.write_utf8_string(text)),
        "IA5" | "IA5STRING" if text.is_ascii() => yasna::construct_der(|w| w.write_ia5_string(text)),
        "DER" => crate::issueext::parse_der_hex(text)?,
        _ => return Err(help.into()),
    };
    Ok(San::Other { text: format!("{};{}:{text}", oids::oid_str(&oid), kind.trim().to_ascii_uppercase()), oid, value })
}

pub fn parse_san(input: &str) -> Res<San> {
    let s = input.trim();
    if let Some((prefix, rest)) = s.split_once(':') {
        let rest = rest.trim();
        match prefix.to_ascii_lowercase().as_str() {
            "othername" => return parse_other_name(rest),
            "upn" if !rest.is_empty() => return parse_other_name(&format!("{};UTF8:{rest}", oids::oid_str(UPN))),
            "dirname" => return Ok(San::Directory { der: encode_dn(&parse_dn(rest)?), text: rest.to_string() }),
            "rid" => return Err(format!("'{s}' cannot be entered as a name: DNS, IP, email, URI, dirName, otherName and upn names can be written")),
            _ => {}
        }
    }
    let (kind, value) = match s.split_once(':') {
        Some((k, v)) if matches!(k.to_ascii_lowercase().as_str(), "dns" | "ip" | "email" | "uri" | "rfc822") => (k.to_ascii_lowercase(), v.trim()),
        _ => (String::new(), s),
    };
    if value.is_empty() {
        return Err("empty subject alternative name".into());
    }
    let check_ascii = |v: &str| -> Res<String> { if v.is_ascii() { Ok(v.to_string()) } else { Err(format!("'{v}' contains non-ASCII characters; use its punycode (xn--) form")) } };
    match kind.as_str() {
        "ip" => value.parse().map(San::Ip).map_err(|_| format!("'{value}' is not a valid IP address")),
        "email" | "rfc822" => Ok(San::Email(check_ascii(value)?)),
        "uri" => Ok(San::Uri(check_ascii(value)?)),
        "dns" => validate_dns(value).map(San::Dns),
        _ => {
            if let Ok(ip) = value.parse() {
                Ok(San::Ip(ip))
            } else if value.contains("://") {
                Ok(San::Uri(check_ascii(value)?))
            } else if value.contains('@') {
                Ok(San::Email(check_ascii(value)?))
            } else {
                validate_dns(value).map(San::Dns)
            }
        }
    }
}

fn validate_dns(v: &str) -> Res<String> {
    let ok = v.is_ascii()
        && !v.is_empty()
        && v.len() <= 253
        && v.split('.').enumerate().all(|(i, label)| (label == "*" && i == 0) || (!label.is_empty() && label.len() <= 63 && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')));
    if ok { Ok(v.to_ascii_lowercase()) } else { Err(format!("'{v}' is not a valid DNS name")) }
}

pub fn san_to_string(san: &San) -> String {
    match san {
        San::Dns(v) => format!("DNS:{v}"),
        San::Ip(v) => format!("IP:{v}"),
        San::Email(v) => format!("email:{v}"),
        San::Uri(v) => format!("URI:{v}"),
        San::Directory { text, .. } => format!("dirName:{text}"),
        San::Other { text, .. } => format!("otherName:{text}"),
    }
}

// =============================================================================================
// Extension builders
// =============================================================================================

pub struct Extension {
    pub oid: Vec<u64>,
    pub critical: bool,
    pub value: Vec<u8>,
}

impl Extension {
    fn new(arcs: &[u64], critical: bool, value: Vec<u8>) -> Self {
        Extension { oid: arcs.to_vec(), critical, value }
    }
}

pub fn ext_basic_constraints(is_ca: bool, path_len: Option<u32>) -> Extension {
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            if is_ca {
                w.next().write_bool(true);
                if let Some(p) = path_len {
                    w.next().write_u32(p);
                }
            }
        })
    });
    Extension::new(oids::EXT_BASIC_CONSTRAINTS, true, value)
}

const KEY_USAGE_BITS: &[(&str, usize)] = &[
    ("digitalSignature", 0),
    ("nonRepudiation", 1),
    ("contentCommitment", 1),
    ("keyEncipherment", 2),
    ("dataEncipherment", 3),
    ("keyAgreement", 4),
    ("keyCertSign", 5),
    ("cRLSign", 6),
    ("encipherOnly", 7),
    ("decipherOnly", 8),
];

pub fn ext_key_usage(usages: &[String]) -> Res<Option<Extension>> {
    let mut bits = [0u8; 2];
    let mut highest = None;
    for u in usages {
        let (_, bit) = KEY_USAGE_BITS.iter().find(|(n, _)| n.eq_ignore_ascii_case(u.trim())).ok_or_else(|| format!("unknown key usage '{u}'"))?;
        bits[bit / 8] |= 0x80 >> (bit % 8);
        highest = Some(highest.map_or(*bit, |h: usize| h.max(*bit)));
    }
    let Some(highest) = highest else { return Ok(None) };
    let bit_len = highest + 1;
    let value = yasna::construct_der(|w| w.write_bitvec_bytes(&bits[..bit_len.div_ceil(8)], bit_len));
    Ok(Some(Extension::new(oids::EXT_KEY_USAGE, true, value)))
}

pub fn ext_extended_key_usage(ids: &[String]) -> Res<Option<Extension>> {
    if ids.is_empty() {
        return Ok(None);
    }
    let mut arcs_list = Vec::new();
    for id in ids {
        let arcs = oids::eku_from_id(id).map(|a| a.to_vec()).or_else(|| oids::parse_oid_str(id)).ok_or_else(|| format!("unknown extended key usage '{id}'"))?;
        if !arcs_list.contains(&arcs) {
            arcs_list.push(arcs);
        }
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for a in &arcs_list {
                w.next().write_oid(&oid(a));
            }
        })
    });
    Ok(Some(Extension::new(oids::EXT_EXTENDED_KEY_USAGE, false, value)))
}

pub fn ext_subject_alt_name(sans: &[San]) -> Option<Extension> {
    if sans.is_empty() {
        return None;
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for san in sans {
                match san {
                    San::Email(v) => w.next().write_tagged_implicit(Tag::context(1), |w| w.write_ia5_string(v)),
                    San::Dns(v) => w.next().write_tagged_implicit(Tag::context(2), |w| w.write_ia5_string(v)),
                    San::Uri(v) => w.next().write_tagged_implicit(Tag::context(6), |w| w.write_ia5_string(v)),
                    // A Name is a CHOICE, so its tag is explicit.
                    San::Directory { der, .. } => w.next().write_tagged(Tag::context(4), |w| w.write_der(der)),
                    San::Other { oid: id, value, .. } => w.next().write_tagged_implicit(Tag::context(0), |w| {
                        w.write_sequence(|w| {
                            w.next().write_oid(&oid(id));
                            w.next().write_tagged(Tag::context(0), |w| w.write_der(value));
                        })
                    }),
                    San::Ip(ip) => {
                        let bytes = match ip {
                            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
                        };
                        w.next().write_tagged_implicit(Tag::context(7), |w| w.write_bytes(&bytes))
                    }
                }
            }
        })
    });
    Some(Extension::new(oids::EXT_SUBJECT_ALT_NAME, false, value))
}

/// RFC 5280 method 1 key identifier: SHA-1 of the subjectPublicKey BIT STRING contents.
pub fn key_identifier(spki: &[u8]) -> Res<Vec<u8>> {
    let (_, _, bits) = keys::split_spki(spki)?;
    Ok(sha1(&bits))
}

pub fn ext_subject_key_id(ski: &[u8]) -> Extension {
    Extension::new(oids::EXT_SUBJECT_KEY_ID, false, yasna::construct_der(|w| w.write_bytes(ski)))
}

pub fn ext_crl_distribution_points(urls: &[String]) -> Option<Extension> {
    let urls: Vec<&str> = urls.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if urls.is_empty() {
        return None;
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for url in &urls {
                w.next().write_sequence(|w| {
                    w.next().write_tagged(Tag::context(0), |w| {
                        w.write_tagged_implicit(Tag::context(0), |w| {
                            w.write_sequence(|w| {
                                w.next().write_tagged_implicit(Tag::context(6), |w| w.write_ia5_string(url));
                            });
                        });
                    });
                });
            }
        });
    });
    Some(Extension::new(oids::EXT_CRL_DISTRIBUTION_POINTS, false, value))
}

pub fn ext_authority_info_access(ocsp: &[String], ca_issuers: &[String]) -> Option<Extension> {
    let rows: Vec<(&[u64], &str)> = ocsp
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| (oids::AD_OCSP, s))
        .chain(ca_issuers.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| (oids::AD_CA_ISSUERS, s)))
        .collect();
    if rows.is_empty() {
        return None;
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for (method, url) in &rows {
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(method));
                    w.next().write_tagged_implicit(Tag::context(6), |w| w.write_ia5_string(url));
                });
            }
        });
    });
    Some(Extension::new(oids::EXT_AUTHORITY_INFO_ACCESS, false, value))
}

pub fn ext_authority_key_id(keyid: &[u8]) -> Extension {
    let value = yasna::construct_der(|w| w.write_sequence(|w| w.next().write_tagged_implicit(Tag::context(0), |w| w.write_bytes(keyid))));
    Extension::new(oids::EXT_AUTHORITY_KEY_ID, false, value)
}

fn write_extensions(w: DERWriter, exts: &[Extension]) {
    w.write_sequence(|w| {
        for ext in exts {
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid(&ext.oid));
                if ext.critical {
                    w.next().write_bool(true);
                }
                w.next().write_bytes(&ext.value);
            });
        }
    });
}

// =============================================================================================
// Certificate builder
// =============================================================================================

pub struct CertTemplate {
    pub serial: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_der: Vec<u8>,
    pub extensions: Vec<Extension>,
}

/// The CA that signs a certificate/CRL: its key and its own certificate (absent when self-signing).
pub struct Signer<'a> {
    pub key: &'a PrivateKey,
    pub cert_der: Option<&'a [u8]>,
    pub sig_alg: SigAlg,
}

impl Signer<'_> {
    /// (issuer Name DER, authority key identifier)
    fn issuer_name_and_keyid(&self, self_subject: &[u8], self_spki: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
        match self.cert_der {
            None => Ok((self_subject.to_vec(), key_identifier(self_spki)?)),
            Some(der) => {
                let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("invalid CA certificate: {err}"))?;
                let ski = cert
                    .iter_extensions()
                    .find_map(|ext| match ext.parsed_extension() {
                        ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                        _ => None,
                    })
                    .map(Ok)
                    .unwrap_or_else(|| key_identifier(cert.public_key().raw))?;
                Ok((cert.subject().as_raw().to_vec(), ski))
            }
        }
    }
}

/// Signs `tbs` (DER) and wraps it into the outer SIGNED{} structure.
fn sign_structure(tbs: &[u8], signer: &Signer) -> Res<Vec<u8>> {
    let signature = signer.key.sign(signer.sig_alg, tbs)?;
    Ok(yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_der(tbs);
            signer.sig_alg.write_algorithm_id(w.next());
            w.next().write_bitvec_bytes(&signature, signature.len() * 8);
        })
    }))
}

/// Builds and signs an X.509 v3 certificate. Adds SKI and AKI automatically.
pub fn build_certificate(t: CertTemplate, signer: &Signer) -> Res<Vec<u8>> {
    build_certificate_keeping_ski(t, signer, None)
}

/// [`build_certificate`], with the subject key identifier given instead of computed: a re-issued or
/// cross-signed certificate keeps the identifier its subject already goes by.
pub fn build_certificate_keeping_ski(mut t: CertTemplate, signer: &Signer, ski: Option<Vec<u8>>) -> Res<Vec<u8>> {
    if t.not_after <= t.not_before {
        return Err("validity must be at least one day".into());
    }
    let (issuer_der, aki) = signer.issuer_name_and_keyid(&t.subject_der, &t.spki_der)?;
    let ski = match ski {
        Some(ski) => ski,
        None => key_identifier(&t.spki_der)?,
    };
    t.extensions.retain(|e| e.oid != oids::EXT_SUBJECT_KEY_ID && e.oid != oids::EXT_AUTHORITY_KEY_ID);
    t.extensions.push(ext_subject_key_id(&ski));
    t.extensions.push(ext_authority_key_id(&aki));
    let tbs = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_tagged(Tag::context(0), |w| w.write_u8(2));
            w.next().write_bigint_bytes(&t.serial, true);
            signer.sig_alg.write_algorithm_id(w.next());
            w.next().write_der(&issuer_der);
            w.next().write_sequence(|w| {
                w.next().write_der(&asn1_time_der(t.not_before));
                w.next().write_der(&asn1_time_der(t.not_after));
            });
            w.next().write_der(&t.subject_der);
            w.next().write_der(&t.spki_der);
            w.next().write_tagged(Tag::context(3), |w| write_extensions(w, &t.extensions));
        })
    });
    sign_structure(&tbs, signer)
}

/// Builds a PKCS#10 certificate signing request.
pub fn build_csr(subject_der: &[u8], key: &PrivateKey, sig_alg: SigAlg, extensions: &[Extension]) -> Res<Vec<u8>> {
    build_csr_with_challenge(subject_der, key, sig_alg, extensions, None)
}

/// [`build_csr`], with the PKCS#9 `challengePassword` attribute some CAs ask for. The password is
/// written into the request in clear text.
pub fn build_csr_with_challenge(subject_der: &[u8], key: &PrivateKey, sig_alg: SigAlg, extensions: &[Extension], challenge: Option<&str>) -> Res<Vec<u8>> {
    if challenge.is_some_and(|c| c.chars().count() > 255) {
        return Err("a challenge password may be at most 255 characters".into());
    }
    let spki = key.public_key_der()?;
    let info = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_u8(0);
            w.next().write_der(subject_der);
            w.next().write_der(&spki);
            w.next().write_tagged_implicit(Tag::context(0), |w| {
                w.write_set_of(|w| {
                    if let Some(challenge) = challenge.filter(|c| !c.is_empty()) {
                        w.next().write_sequence(|w| {
                            w.next().write_oid(&oid(oids::CHALLENGE_PASSWORD));
                            w.next().write_set(|w| w.next().write_utf8string(challenge));
                        });
                    }
                    if !extensions.is_empty() {
                        w.next().write_sequence(|w| {
                            w.next().write_oid(&oid(oids::EXTENSION_REQUEST));
                            w.next().write_set(|w| write_extensions(w.next(), extensions));
                        });
                    }
                })
            });
        })
    });
    sign_structure(&info, &Signer { key, cert_der: None, sig_alg })
}

fn reason_code(reason: &str) -> Res<Option<i64>> {
    Ok(match reason.trim() {
        "" | "unspecified" => None,
        "keyCompromise" | "keycompromise" => Some(1),
        "cACompromise" | "cacompromise" => Some(2),
        "affiliationChanged" | "affiliationchanged" => Some(3),
        "superseded" => Some(4),
        "cessationOfOperation" | "cessationofoperation" => Some(5),
        "certificateHold" | "certificatehold" => Some(6),
        "removeFromCRL" | "removefromcrl" => Some(8),
        "privilegeWithdrawn" | "privilegewithdrawn" => Some(9),
        "aACompromise" | "aacompromise" => Some(10),
        other => return Err(format!("unknown revocation reason '{other}'")),
    })
}

pub fn reason_name(code: u8) -> &'static str {
    match code {
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => "unspecified",
    }
}

/// A calendar date or a UTC timestamp. Empty input is "not set".
pub fn parse_instant(date: &str) -> Res<Option<i64>> {
    let t = date.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if let Some(d) = parse_ymd(t) {
        return Ok(Some(d.ts()));
    }
    if let Some(ts) = parse_rfc3339(t) {
        return Ok(Some(ts));
    }
    if let Some(dt) = parse_naive_datetime(t) {
        return Ok(Some(dt.ts()));
    }
    Err(format!("'{date}' is not a YYYY-MM-DD date or a UTC timestamp"))
}

/// Builds and signs an X.509 v2 CRL with CRL Number and Authority Key Identifier extensions.
pub fn build_crl(signer: &Signer, this_update: i64, next_update: i64, crl_number: u64, revoked: &[RevokedCertEntry]) -> Res<Vec<u8>> {
    let ca_der = signer.cert_der.ok_or("a CRL must be signed by a CA certificate")?;
    let (issuer_der, aki) = signer.issuer_name_and_keyid(&[], &[])?;
    let _ = ca_der;
    let mut entries = Vec::new();
    for r in revoked {
        let serial = parse_hex_serial(&r.serial_number)?;
        let when = parse_instant(&r.revocation_date)?.ok_or_else(|| format!("revocation date for {} is missing", r.serial_number))?;
        entries.push((serial, when, reason_code(&r.reason)?));
    }
    let tbs = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_u8(1);
            signer.sig_alg.write_algorithm_id(w.next());
            w.next().write_der(&issuer_der);
            w.next().write_der(&asn1_time_der(this_update));
            w.next().write_der(&asn1_time_der(next_update));
            if !entries.is_empty() {
                w.next().write_sequence(|w| {
                    for (serial, when, reason) in &entries {
                        w.next().write_sequence(|w| {
                            w.next().write_bigint_bytes(serial, true);
                            w.next().write_der(&asn1_time_der(*when));
                            if let Some(code) = reason {
                                w.next().write_sequence(|w| {
                                    w.next().write_sequence(|w| {
                                        w.next().write_oid(&oid(oids::EXT_CRL_REASON));
                                        w.next().write_bytes(&yasna::construct_der(|w| w.write_enum(*code)));
                                    });
                                });
                            }
                        });
                    }
                });
            }
            w.next()
                .write_tagged(Tag::context(0), |w| write_extensions(w, &[ext_authority_key_id(&aki), Extension::new(oids::EXT_CRL_NUMBER, false, yasna::construct_der(|w| w.write_u64(crl_number)))]));
        })
    });
    sign_structure(&tbs, signer)
}

// =============================================================================================
// Parsing
// =============================================================================================

/// The extensions of a certificate that a replacement for it should carry unchanged: all of them,
/// including ones this app does not understand, because dropping a name constraint or a policy
/// widens what the new certificate may do. Left out are the key identifiers (rebuilt for the new
/// signature) and the Certificate Transparency entries that belong to one certificate only.
pub fn copyable_extensions(der: &[u8]) -> Res<Vec<Extension>> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    let skip = [oids::EXT_SUBJECT_KEY_ID, oids::EXT_AUTHORITY_KEY_ID, oids::EXT_SCT_LIST, oids::EXT_CT_POISON];
    Ok(cert.extensions().iter().map(|x| Extension { oid: arcs_of(&x.oid), critical: x.critical, value: x.value.to_vec() }).filter(|x| !skip.contains(&x.oid.as_slice())).collect())
}

fn arcs_of(oid: &x509_parser::der_parser::oid::Oid) -> Vec<u64> {
    oid.iter().map(|i| i.collect()).unwrap_or_default()
}

/// A name constraint. An IP subtree holds an address followed by a mask: shown as CIDR when the
/// mask is a prefix, which is how the issuance forms take it.
fn subtree_to_string(gn: &GeneralName) -> String {
    let GeneralName::IPAddress(b) = gn else { return general_name_to_string(gn) };
    let (address, mask) = b.split_at(b.len() / 2);
    let ip = |b: &[u8]| match b.len() {
        4 => <[u8; 4]>::try_from(b).ok().map(std::net::IpAddr::from),
        16 => <[u8; 16]>::try_from(b).ok().map(std::net::IpAddr::from),
        _ => None,
    };
    let (Some(address), Some(mask_ip)) = (ip(address), ip(mask)) else { return general_name_to_string(gn) };
    let bits: u32 = mask.iter().map(|m| m.count_ones()).sum();
    let leading = mask.iter().position(|&m| m != 0xff).map_or(mask.len() as u32 * 8, |i| i as u32 * 8 + mask[i].leading_ones());
    if leading == bits { format!("IP:{address}/{leading}") } else { format!("IP:{address}/{mask_ip}") }
}

fn general_name_to_string(gn: &GeneralName) -> String {
    match gn {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::IPAddress(b) => match b.len() {
            4 => format!("IP:{}", std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            16 => {
                let arr: [u8; 16] = (*b).try_into().unwrap();
                format!("IP:{}", std::net::Ipv6Addr::from(arr))
            }
            _ => format!("IP:{}", hex::encode(b)),
        },
        GeneralName::DirectoryName(n) => format!("DirName:{}", name_to_string(n)),
        GeneralName::RegisteredID(o) => format!("RID:{o}"),
        GeneralName::OtherName(o, value) => match other_name_text(value) {
            Some(text) => format!("othername:{o}:{text}"),
            None => format!("othername:{o}"),
        },
        other => format!("{other:?}"),
    }
}

/// The text of an otherName value that is a UTF8String or IA5String under its `[0]` tag.
fn other_name_text(value: &[u8]) -> Option<String> {
    check_der_lengths(value).ok()?;
    yasna::parse_der(value, |r| {
        r.read_tagged(Tag::context(0), |r| {
            let der = r.read_der()?;
            Ok(der)
        })
    })
    .ok()
    .and_then(|inner| match inner.first() {
        Some(0x0C) => yasna::parse_der(&inner, |r| r.read_utf8string()).ok(),
        Some(0x16) => yasna::parse_der(&inner, |r| r.read_ia5_string()).ok(),
        _ => None,
    })
    .filter(|t| !t.chars().any(char::is_control))
}

fn key_usage_names(ku: &KeyUsage) -> Vec<String> {
    key_usage_bits(ku).into_iter().map(|(_, name)| name.to_string()).collect()
}

/// `(id, display name)` for every bit set in `ku`. Ids are what the builders accept.
fn key_usage_bits(ku: &KeyUsage) -> Vec<(&'static str, &'static str)> {
    let pairs: [(bool, &str, &str); 9] = [
        (ku.digital_signature(), "digitalSignature", "Digital Signature"),
        (ku.non_repudiation(), "nonRepudiation", "Non Repudiation"),
        (ku.key_encipherment(), "keyEncipherment", "Key Encipherment"),
        (ku.data_encipherment(), "dataEncipherment", "Data Encipherment"),
        (ku.key_agreement(), "keyAgreement", "Key Agreement"),
        (ku.key_cert_sign(), "keyCertSign", "Certificate Sign"),
        (ku.crl_sign(), "cRLSign", "CRL Sign"),
        (ku.encipher_only(), "encipherOnly", "Encipher Only"),
        (ku.decipher_only(), "decipherOnly", "Decipher Only"),
    ];
    pairs.into_iter().filter(|(set, _, _)| *set).map(|(_, id, name)| (id, name)).collect()
}

/// Accepts either a builder id (`digitalSignature`) or the display name stored on a parsed certificate.
pub fn key_usage_id(name: &str) -> Option<&'static str> {
    match name.trim() {
        "digitalSignature" | "Digital Signature" => Some("digitalSignature"),
        "nonRepudiation" | "contentCommitment" | "Non Repudiation" => Some("nonRepudiation"),
        "keyEncipherment" | "Key Encipherment" => Some("keyEncipherment"),
        "dataEncipherment" | "Data Encipherment" => Some("dataEncipherment"),
        "keyAgreement" | "Key Agreement" => Some("keyAgreement"),
        "keyCertSign" | "Certificate Sign" => Some("keyCertSign"),
        "cRLSign" | "CRL Sign" => Some("cRLSign"),
        "encipherOnly" | "Encipher Only" => Some("encipherOnly"),
        "decipherOnly" | "Decipher Only" => Some("decipherOnly"),
        _ => None,
    }
}

/// Builder id for an extended key usage display name, id, or dotted OID.
pub fn eku_id(name: &str) -> Option<String> {
    let n = name.trim();
    if oids::eku_from_id(n).is_some() || oids::parse_oid_str(n).is_some() {
        return Some(n.to_string());
    }
    Some(
        match n {
            "TLS Web Server Authentication" => "serverAuth",
            "TLS Web Client Authentication" => "clientAuth",
            "Code Signing" => "codeSigning",
            "E-mail Protection" => "emailProtection",
            "Time Stamping" => "timeStamping",
            "OCSP Signing" => "OCSPSigning",
            "Any Extended Key Usage" => "anyExtendedKeyUsage",
            _ => return None,
        }
        .to_string(),
    )
}

fn eku_ids(eku: &ExtendedKeyUsage) -> Vec<String> {
    let mut v = Vec::new();
    if eku.any {
        v.push("anyExtendedKeyUsage".into());
    }
    for (set, id) in [
        (eku.server_auth, "serverAuth"),
        (eku.client_auth, "clientAuth"),
        (eku.code_signing, "codeSigning"),
        (eku.email_protection, "emailProtection"),
        (eku.time_stamping, "timeStamping"),
        (eku.ocsp_signing, "OCSPSigning"),
    ] {
        if set {
            v.push(id.into());
        }
    }
    for o in &eku.other {
        v.push(oids::oid_str(&arcs_of(o)));
    }
    v
}

fn eku_names(eku: &ExtendedKeyUsage) -> Vec<String> {
    let mut v = Vec::new();
    if eku.any {
        v.push(oids::eku_name(oids::ANY_EXTENDED_KEY_USAGE));
    }
    for (set, arcs) in [
        (eku.server_auth, oids::EKU_SERVER_AUTH),
        (eku.client_auth, oids::EKU_CLIENT_AUTH),
        (eku.code_signing, oids::EKU_CODE_SIGNING),
        (eku.email_protection, oids::EKU_EMAIL_PROTECTION),
        (eku.time_stamping, oids::EKU_TIME_STAMPING),
        (eku.ocsp_signing, oids::EKU_OCSP_SIGNING),
    ] {
        if set {
            v.push(oids::eku_name(arcs));
        }
    }
    for o in &eku.other {
        v.push(oids::eku_name(&arcs_of(o)));
    }
    v
}

fn describe_extension(ext: &X509Extension) -> X509ExtensionInfo {
    let arcs = arcs_of(&ext.oid);
    let mut scts = Vec::new();
    let value = match ext.parsed_extension() {
        ParsedExtension::BasicConstraints(bc) => {
            if bc.ca {
                match bc.path_len_constraint {
                    Some(p) => format!("CA:TRUE, pathlen:{p}"),
                    None => "CA:TRUE".into(),
                }
            } else {
                "CA:FALSE".into()
            }
        }
        ParsedExtension::KeyUsage(ku) => key_usage_names(ku).join(", "),
        ParsedExtension::ExtendedKeyUsage(eku) => eku_names(eku).join(", "),
        ParsedExtension::SubjectAlternativeName(san) => san.general_names.iter().map(general_name_to_string).collect::<Vec<_>>().join(", "),
        ParsedExtension::IssuerAlternativeName(ian) => ian.general_names.iter().map(general_name_to_string).collect::<Vec<_>>().join(", "),
        ParsedExtension::SubjectKeyIdentifier(k) => colon_hex(k.0),
        ParsedExtension::AuthorityKeyIdentifier(aki) => {
            let mut parts = Vec::new();
            if let Some(k) = &aki.key_identifier {
                parts.push(format!("keyid:{}", colon_hex(k.0)));
            }
            if let Some(names) = &aki.authority_cert_issuer {
                parts.push(names.iter().map(general_name_to_string).collect::<Vec<_>>().join(", "));
            }
            if let Some(serial) = aki.authority_cert_serial {
                parts.push(format!("serial:{}", colon_hex(serial)));
            }
            parts.join(", ")
        }
        ParsedExtension::CRLDistributionPoints(dps) => dps
            .points
            .iter()
            .flat_map(|p| match &p.distribution_point {
                Some(DistributionPointName::FullName(names)) => names.iter().map(general_name_to_string).collect::<Vec<_>>(),
                Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => vec!["(relative name)".into()],
                None => vec![],
            })
            .collect::<Vec<_>>()
            .join(", "),
        ParsedExtension::AuthorityInfoAccess(aia) => aia
            .accessdescs
            .iter()
            .map(|ad| {
                let method = match arcs_of(&ad.access_method).as_slice() {
                    [1, 3, 6, 1, 5, 5, 7, 48, 1] => "OCSP".to_string(),
                    [1, 3, 6, 1, 5, 5, 7, 48, 2] => "CA Issuers".to_string(),
                    other => oids::oid_str(other),
                };
                format!("{method} - {}", general_name_to_string(&ad.access_location))
            })
            .collect::<Vec<_>>()
            .join(", "),
        ParsedExtension::CertificatePolicies(policies) => policies
            .iter()
            .map(|p| {
                let cps: Vec<String> = p
                    .policy_qualifiers
                    .iter()
                    .flatten()
                    .filter(|q| arcs_of(&q.policy_qualifier_id) == [1, 3, 6, 1, 5, 5, 7, 2, 1])
                    .filter_map(|q| yasna::parse_der(q.qualifier, |r| r.read_ia5_string()).ok())
                    .collect();
                let id = oids::oid_str(&arcs_of(&p.policy_id));
                if cps.is_empty() { id } else { format!("{id} (CPS: {})", cps.join(" ")) }
            })
            .collect::<Vec<_>>()
            .join(", "),
        ParsedExtension::CRLNumber(n) => n.to_string(),
        ParsedExtension::ReasonCode(r) => reason_name(r.0).to_string(),
        ParsedExtension::NSCertType(t) => format!("{t}"),
        ParsedExtension::NsCertComment(c) => c.to_string(),
        ParsedExtension::SCT(list) => {
            scts = list.iter().map(sct_info).collect();
            format!("{} signed certificate timestamp(s): {}", scts.len(), scts.iter().map(|s| format!("log {} at {}", s.log_id_base64, s.timestamp)).collect::<Vec<_>>().join("; "))
        }
        ParsedExtension::NameConstraints(nc) => {
            let fmt = |subtrees: &Option<Vec<GeneralSubtree>>| subtrees.as_ref().map(|s| s.iter().map(|t| subtree_to_string(&t.base)).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            format!("Permitted: [{}] Excluded: [{}]", fmt(&nc.permitted_subtrees), fmt(&nc.excluded_subtrees))
        }
        _ if arcs == crate::issueext::EXT_TLS_FEATURE && check_der_lengths(ext.value).is_ok() => match yasna::parse_der(ext.value, |r| r.collect_sequence_of(|r| r.read_u64())) {
            Ok(features) => features
                .iter()
                .map(|f| match f {
                    5 => "status_request (OCSP must-staple)".to_string(),
                    17 => "status_request_v2".to_string(),
                    n => format!("TLS extension {n}"),
                })
                .collect::<Vec<_>>()
                .join(", "),
            Err(_) => colon_hex(ext.value),
        },
        _ => {
            let shown = &ext.value[..ext.value.len().min(48)];
            format!("{}{}", colon_hex(shown), if ext.value.len() > 48 { "…" } else { "" })
        }
    };
    X509ExtensionInfo { oid: oids::oid_str(&arcs), name: oids::extension_name(&arcs).to_string(), critical: ext.critical, value, scts }
}

fn sct_info(sct: &SignedCertificateTimestamp) -> SctInfo {
    let millis = sct.timestamp;
    // "2024-01-02 03:04:05 UTC" with the milliseconds put back.
    let seconds = i64::try_from(millis / 1000).unwrap_or(i64::MAX).min(253_402_300_799);
    let timestamp = fmt_ts(seconds).replace(" UTC", &format!(".{:03} UTC", millis % 1000));
    // TLS 1.2 SignatureAndHashAlgorithm (RFC 5246 §7.4.1.4.1).
    let signature_algorithm = match (sct.signature.hash_alg_id, sct.signature.sign_alg_id) {
        (4, 3) => "ecdsa-with-SHA256".to_string(),
        (4, 1) => "sha256WithRSAEncryption".to_string(),
        (5, 3) => "ecdsa-with-SHA384".to_string(),
        (6, 3) => "ecdsa-with-SHA512".to_string(),
        (hash, signature) => format!("hash {hash}, signature {signature}"),
    };
    SctInfo {
        version: u16::from(sct.version.0) + 1,
        log_id: colon_hex(sct.id.key_id),
        log_id_base64: b64(sct.id.key_id),
        timestamp,
        signature_algorithm,
        signature: colon_hex(sct.signature.data),
        extensions: hex::encode_upper(sct.extensions.0),
    }
}

/// One DER element with the given tag byte.
pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
    out.extend_from_slice(content);
    out
}

/// The signature algorithm of a certificate, CSR or CRL when it is one this app can check.
/// RSASSA-PSS keeps its hash and salt length in the parameters, so those are read too.
fn sig_alg_of(alg: &AlgorithmIdentifier) -> Option<SigAlg> {
    // Only a SEQUENCE is ever meaningful here; the NULL of the PKCS#1 v1.5 algorithms is not.
    let params = alg.parameters.as_ref().filter(|p| p.header.tag().0 == 16).map(|p| der_tlv(0x30, p.data));
    SigAlg::from_algorithm(&arcs_of(&alg.algorithm), params.as_deref())
}

/// The algorithm's display name. For RSASSA-PSS the digest comes from the parameters, because
/// the OID alone does not say whether the signature rests on SHA-1 or SHA-256.
fn sig_alg_name(alg: &AlgorithmIdentifier) -> String {
    let arcs = arcs_of(&alg.algorithm);
    match sig_alg_of(alg) {
        Some(parsed) if arcs == oids::RSASSA_PSS => parsed.name(),
        _ => oids::signature_algorithm_name(&arcs),
    }
}

/// The bytes of the one certificate at the start of `der`. OpenSSL's `TRUSTED CERTIFICATE`
/// appends its trust settings after the certificate; they are not part of it, and hashing them
/// along gives a fingerprint no other tool shows.
pub fn exact_certificate(der: &[u8]) -> Option<&[u8]> {
    let (rest, _) = X509Certificate::from_der(der).ok()?;
    Some(&der[..der.len() - rest.len()])
}

/// A Netscape certificate sequence, the `openssl nseq` format some CAs still deliver chains in:
/// `SEQUENCE { OID netscape-cert-sequence, [0] SEQUENCE OF Certificate }`.
fn netscape_cert_sequence(der: &[u8]) -> Option<Vec<Vec<u8>>> {
    check_der_lengths(der).ok()?;
    let certs = yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            if r.next().read_oid()?.components().as_slice() != [2, 16, 840, 1, 113730, 2, 5] {
                return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
            }
            r.next().read_tagged(Tag::context(0), |r| r.collect_sequence_of(|r| r.read_der()))
        })
    })
    .ok()?;
    (!certs.is_empty() && certs.iter().all(|c| X509Certificate::from_der(c).is_ok())).then_some(certs)
}

/// Parses a DER certificate into the display model, with real SHA-256 and SHA-1 fingerprints.
pub fn parse_certificate(der: &[u8]) -> Res<CertificateInfo> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    // Fingerprints and the PEM cover the certificate, not anything a container put after it.
    let der = &der[..der.len() - rest.len()];
    let spki = cert.public_key().raw;
    let pk = keys::public_key_info(spki).unwrap_or(keys::PublicKeyInfo { algorithm: "unknown".into(), key_size: 0, curve: None, is_post_quantum: false });
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let mut info = CertificateInfo {
        version: (cert.version().0 + 1) as u8,
        serial_number: upper_hex(cert.raw_serial()),
        signature_algorithm: sig_alg_name(&cert.signature_algorithm),
        subject: name_to_string(cert.subject()),
        issuer: name_to_string(cert.issuer()),
        valid_from: fmt_ts(not_before),
        valid_to: fmt_ts(not_after),
        not_before,
        not_after,
        days_remaining: (not_after - now_ts()).div_euclid(86_400),
        public_key_algorithm: pk.algorithm,
        key_size: pk.key_size,
        curve: pk.curve,
        sha256_fingerprint: colon_hex(&sha256(der)),
        sha1_fingerprint: colon_hex(&sha1(der)),
        spki_sha256: colon_hex(&sha256(spki)),
        key_weaknesses: crate::weakkey::check_spki(spki).into_iter().map(|w| format!("{}: {}", w.title, w.detail)).collect(),
        pem: to_pem("CERTIFICATE", der),
        ..Default::default()
    };
    for ext in cert.iter_extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                info.is_ca = bc.ca;
                info.path_len = bc.path_len_constraint;
            }
            ParsedExtension::KeyUsage(ku) => info.key_usage = key_usage_names(ku),
            ParsedExtension::ExtendedKeyUsage(eku) => info.extended_key_usage = eku_names(eku),
            ParsedExtension::SubjectAlternativeName(san) => {
                info.sans = san.general_names.iter().map(general_name_to_string).collect();
            }
            ParsedExtension::SubjectKeyIdentifier(k) => info.subject_key_id = Some(colon_hex(k.0)),
            ParsedExtension::AuthorityKeyIdentifier(aki) => info.authority_key_id = aki.key_identifier.as_ref().map(|k| colon_hex(k.0)),
            ParsedExtension::CRLDistributionPoints(dps) => {
                for p in &dps.points {
                    if let Some(DistributionPointName::FullName(names)) = &p.distribution_point {
                        for n in names {
                            if let GeneralName::URI(u) = n {
                                info.crl_distribution_points.push(u.to_string());
                            }
                        }
                    }
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for ad in &aia.accessdescs {
                    if let GeneralName::URI(u) = &ad.access_location {
                        match arcs_of(&ad.access_method).as_slice() {
                            [1, 3, 6, 1, 5, 5, 7, 48, 1] => info.ocsp_urls.push(u.to_string()),
                            [1, 3, 6, 1, 5, 5, 7, 48, 2] => info.ca_issuer_urls.push(u.to_string()),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
        info.extensions.push(describe_extension(ext));
    }
    // v1 certificates have no BasicConstraints; treat self-signed v1 roots as CAs.
    let same_name = cert.subject().as_raw() == cert.issuer().as_raw();
    let self_signature = same_name.then(|| verify_certificate_signature(der, spki));
    info.self_signed = matches!(self_signature, Some(Ok(true)));
    // An authority key id naming another key means another key signed it: self-issued only.
    let own_key = info.authority_key_id.is_none() || info.authority_key_id == info.subject_key_id;
    info.self_signature_unverified = matches!(self_signature, Some(Err(_))) && own_key;
    if info.version == 1 && info.self_signed {
        info.is_ca = true;
    }
    Ok(info)
}

/// Verifies that the certificate `der` was signed by the key in `issuer_spki`. An `Err` means
/// the check could not be made (an algorithm or curve this app does not compute), which is a
/// different answer from `Ok(false)`.
pub fn verify_certificate_signature(der: &[u8], issuer_spki: &[u8]) -> Res<bool> {
    let (_, cert) = X509Certificate::from_der(der).map_err(e)?;
    let alg = sig_alg_of(&cert.signature_algorithm).ok_or_else(|| format!("unsupported signature algorithm {}", sig_alg_name(&cert.signature_algorithm)))?;
    keys::verify(issuer_spki, alg, cert.tbs_certificate.as_ref(), &cert.signature_value.data)
}

pub struct CertSummary {
    pub subject_raw: Vec<u8>,
    pub issuer_raw: Vec<u8>,
    pub spki: Vec<u8>,
    pub serial: Vec<u8>,
}

pub fn cert_summary(der: &[u8]) -> Res<CertSummary> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    Ok(CertSummary { subject_raw: cert.subject().as_raw().to_vec(), issuer_raw: cert.issuer().as_raw().to_vec(), spki: cert.public_key().raw.to_vec(), serial: cert.raw_serial().to_vec() })
}

/// The subject key identifier a certificate carries.
pub fn subject_key_id_of(der: &[u8]) -> Option<Vec<u8>> {
    ski_and_aki(der).0
}

/// Subject key identifier and authority key identifier (key id only) from a certificate.
fn ski_and_aki(der: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return (None, None) };
    let mut ski = None;
    let mut aki = None;
    for ext in cert.iter_extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => ski = Some(k.0.to_vec()),
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                if let Some(k) = &a.key_identifier {
                    aki = Some(k.0.to_vec());
                }
            }
            _ => {}
        }
    }
    (ski, aki)
}

/// True when `parent` is the issuer of `child`.
///
/// The issuer name must match. When both the child's authority key id and the parent's subject
/// key id are present they must be equal, so two certificates with the same subject are not
/// interchangeable. The signature has to verify; an algorithm this process cannot check is not
/// treated as a match.
pub fn issued_by(child: &[u8], parent: &[u8]) -> bool {
    let (Ok(c), Ok(p)) = (cert_summary(child), cert_summary(parent)) else { return false };
    if c.issuer_raw != p.subject_raw {
        return false;
    }
    let (_, child_aki) = ski_and_aki(child);
    let (parent_ski, _) = ski_and_aki(parent);
    if let (Some(aki), Some(ski)) = (child_aki, parent_ski)
        && aki != ski
    {
        return false;
    }
    verify_certificate_signature(child, &p.spki).unwrap_or(false)
}

/// Orders a set of certificates into chains: picks the leaf (the cert that is nobody's issuer,
/// or the one matching `leaf_hint`), then walks issuers upward. Unused certs are returned too.
pub fn build_chain(leaf: &[u8], pool: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut chain = vec![leaf.to_vec()];
    let mut used = vec![false; pool.len()];
    loop {
        let current = chain.last().unwrap().clone();
        let Ok(cur) = cert_summary(&current) else { break };
        if cur.issuer_raw == cur.subject_raw {
            break; // self-signed root
        }
        let next = pool.iter().enumerate().find(|(i, c)| !used[*i] && c.as_slice() != current.as_slice() && !chain.contains(c) && issued_by(&current, c));
        match next {
            Some((i, c)) => {
                used[i] = true;
                chain.push(c.clone());
            }
            None => break,
        }
        if chain.len() > 16 {
            break;
        }
    }
    chain
}

/// Orders an unordered bundle so that it starts at the leaf.
pub fn order_bundle(certs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    if certs.len() <= 1 {
        return certs.to_vec();
    }
    let leaf = certs.iter().find(|c| !certs.iter().any(|other| other.as_slice() != c.as_slice() && issued_by(other, c))).unwrap_or(&certs[0]);
    let mut chain = build_chain(leaf, certs);
    for c in certs {
        if !chain.contains(c) {
            chain.push(c.clone());
        }
    }
    chain
}

/// The certificates in one DER blob: a certificate (or several back to back), a Netscape
/// certificate sequence or a PKCS#7 bundle. None when it is none of those.
fn certificates_from_der(der: &[u8]) -> Option<Vec<Vec<u8>>> {
    if let Some(first) = exact_certificate(der) {
        let mut out = vec![first.to_vec()];
        let mut rest = &der[first.len()..];
        // More certificates may follow directly. Anything else after the first one (OpenSSL's
        // trust settings, padding) is not ours to interpret.
        while let Some(next) = exact_certificate(rest) {
            out.push(next.to_vec());
            rest = &rest[next.len()..];
        }
        return Some(out);
    }
    if let Some(certs) = netscape_cert_sequence(der) {
        return Some(certs);
    }
    crate::cms::certificates_from_pkcs7(der).ok().filter(|c| !c.is_empty())
}

/// Extracts certificates from PEM text (one or many blocks), DER, a PKCS#7 bundle or a Netscape
/// certificate sequence. Every certificate returned has been parsed, and is exactly its own bytes.
pub fn certificates_from_bytes(data: &[u8]) -> Res<Vec<Vec<u8>>> {
    if looks_textual(data) {
        let text = String::from_utf8_lossy(data);
        let mut out = Vec::new();
        for block in pem_blocks(&text) {
            match block.tag.as_str() {
                "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                    // A block that claims to be a certificate and is not one is reported, not
                    // skipped: a chain with a link silently missing is worse than an error.
                    let certs = certificates_from_der(&block.der).ok_or_else(|| format!("certificate {} in the PEM data is not a valid X.509 certificate", out.len() + 1))?;
                    out.extend(certs);
                }
                "PKCS7" | "CMS" => out.extend(crate::cms::certificates_from_pkcs7(&block.der)?),
                _ => {}
            }
        }
        if out.is_empty() {
            // Bare base64 of a DER certificate or bundle.
            if let Some(certs) = unb64(text.trim()).ok().and_then(|der| certificates_from_der(&der)) {
                return Ok(certs);
            }
            return Err("no certificate found in the data".into());
        }
        return Ok(out);
    }
    certificates_from_der(data).ok_or_else(|| "no certificate found in the data".to_string())
}

/// Parses a PKCS#10 CSR (DER) and verifies its proof-of-possession signature.
pub fn parse_csr(der: &[u8]) -> Res<CsrInfo> {
    let (_, csr) = X509CertificationRequest::from_der(der).map_err(|err| format!("not a valid PKCS#10 request: {err}"))?;
    let info = &csr.certification_request_info;
    let spki = info.subject_pki.raw;
    let pk = keys::public_key_info(spki)?;
    // "Could not be checked" (an algorithm or curve this app does not compute) is kept apart
    // from "does not verify": only the second means the request was altered.
    let (signature_valid, signature_checked) = match sig_alg_of(&csr.signature_algorithm).map(|alg| keys::verify(spki, alg, info.raw, &csr.signature_value.data)) {
        Some(Ok(valid)) => (valid, true),
        _ => (false, false),
    };
    let mut sans = Vec::new();
    let mut key_usage = Vec::new();
    let mut extended_key_usage = Vec::new();
    let mut extensions = Vec::new();
    for attr in info.iter_attributes() {
        if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(req) = attr.parsed_attribute() {
            for ext in &req.extensions {
                match ext.parsed_extension() {
                    ParsedExtension::SubjectAlternativeName(san) => sans = san.general_names.iter().map(general_name_to_string).collect(),
                    ParsedExtension::KeyUsage(ku) => key_usage = key_usage_bits(ku).into_iter().map(|(id, _)| id.to_string()).collect(),
                    ParsedExtension::ExtendedKeyUsage(eku) => extended_key_usage = eku_ids(eku),
                    _ => {}
                }
                extensions.push(describe_extension(ext));
            }
        }
    }
    let challenge_password = info.iter_attributes().any(|a| arcs_of(&a.oid) == oids::CHALLENGE_PASSWORD);
    Ok(CsrInfo {
        challenge_password,
        subject: name_to_string(&info.subject),
        public_key_algorithm: pk.algorithm,
        key_size: pk.key_size,
        curve: pk.curve,
        signature_algorithm: sig_alg_name(&csr.signature_algorithm),
        signature_valid,
        signature_checked,
        sans,
        key_usage,
        extended_key_usage,
        extensions,
        public_key_sha256: colon_hex(&sha256(spki)),
        pem: to_pem("CERTIFICATE REQUEST", der),
    })
}

/// Raw pieces of a CSR needed to issue a certificate from it.
pub struct CsrParts {
    pub subject_der: Vec<u8>,
    pub spki: Vec<u8>,
    pub sans: Vec<String>,
    /// Builder ids (`digitalSignature`, …) requested in the CSR. Empty when the CSR asks for none.
    pub key_usage: Vec<String>,
    /// Builder ids (`serverAuth`, `codeSigning`, …) requested in the CSR.
    pub extended_key_usage: Vec<String>,
    /// Every other extension the CSR asks for, which issuing does not copy.
    pub other_extensions: Vec<X509ExtensionInfo>,
}

pub fn csr_parts(der: &[u8]) -> Res<CsrParts> {
    let info = parse_csr(der)?;
    if !info.signature_checked {
        return Err(format!(
            "the CSR is signed with {}, which Keystore Studio cannot verify, so it cannot prove the requester holds the key. Sign it with openssl or keytool instead.",
            info.signature_algorithm
        ));
    }
    if !info.signature_valid {
        return Err("the CSR signature is invalid (the request was altered or is corrupt)".into());
    }
    let (_, csr) = X509CertificationRequest::from_der(der).map_err(e)?;
    Ok(CsrParts {
        subject_der: csr.certification_request_info.subject.as_raw().to_vec(),
        spki: csr.certification_request_info.subject_pki.raw.to_vec(),
        sans: info.sans,
        key_usage: info.key_usage,
        extended_key_usage: info.extended_key_usage,
        other_extensions: info
            .extensions
            .into_iter()
            .filter(|x| {
                ![oids::EXT_SUBJECT_ALT_NAME, oids::EXT_KEY_USAGE, oids::EXT_EXTENDED_KEY_USAGE, oids::EXT_SUBJECT_KEY_ID, oids::EXT_AUTHORITY_KEY_ID].iter().any(|known| oids::oid_str(known) == x.oid)
            })
            .collect(),
    })
}

/// Accepts a CSR as PEM or DER bytes and returns the DER.
pub fn csr_der_from_bytes(data: &[u8]) -> Res<Vec<u8>> {
    if looks_textual(data) {
        let text = String::from_utf8_lossy(data);
        for block in pem_blocks(&text) {
            if block.tag.contains("CERTIFICATE REQUEST") {
                return Ok(block.der);
            }
        }
        if let Ok(der) = unb64(text.trim())
            && X509CertificationRequest::from_der(&der).is_ok()
        {
            return Ok(der);
        }
        return Err("no PKCS#10 certificate request found (expected -----BEGIN CERTIFICATE REQUEST-----)".into());
    }
    Ok(data.to_vec())
}

/// Parses a CRL; if `issuer_spki` is given its signature is verified.
pub fn parse_crl(der: &[u8], issuer_spki: Option<&[u8]>) -> Res<CrlInfo> {
    let (_, crl) = CertificateRevocationList::from_der(der).map_err(|err| format!("not a valid X.509 CRL: {err}"))?;
    let revoked = crl
        .iter_revoked_certificates()
        .map(|r| RevokedCertEntry {
            serial_number: upper_hex(r.raw_serial()),
            revocation_date: fmt_rfc3339z(r.revocation_date.timestamp()),
            reason: r.reason_code().map(|(_, c)| reason_name(c.0).to_string()).unwrap_or_else(|| "unspecified".into()),
        })
        .collect();
    let signature_valid =
        issuer_spki.map(|spki| sig_alg_of(&crl.signature_algorithm).map(|alg| keys::verify(spki, alg, crl.tbs_cert_list.as_ref(), &crl.signature_value.data).unwrap_or(false)).unwrap_or(false));
    Ok(CrlInfo {
        issuer: name_to_string(crl.issuer()),
        this_update: fmt_ts(crl.last_update().timestamp()),
        next_update: crl.next_update().map(|t| fmt_ts(t.timestamp())).unwrap_or_else(|| "—".into()),
        crl_number: crl.crl_number().map(|n| n.to_string()),
        signature_algorithm: sig_alg_name(&crl.signature_algorithm),
        revoked_entries: revoked,
        extensions: crl.extensions().iter().map(describe_extension).collect(),
        sha256_fingerprint: colon_hex(&sha256(der)),
        pem: to_pem("X509 CRL", der),
        signature_valid,
    })
}

fn host_matches(name: &str, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = name.strip_prefix("*.") { host.strip_suffix(&format!(".{rest}")).is_some_and(|head| !head.is_empty() && !head.contains('.')) } else { name == host }
}

fn san_matches_host(san: &str, host: &str) -> bool {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(host_ip) = clean_host.parse::<std::net::IpAddr>() {
        if let Some(ip_str) = san.strip_prefix("IP:").or_else(|| san.strip_prefix("ip:")) {
            return ip_str.trim().parse::<std::net::IpAddr>().is_ok_and(|san_ip| san_ip == host_ip);
        }
        return false;
    }
    let lower = san.to_ascii_lowercase();
    if let Some(name) = lower.strip_prefix("dns:") {
        return host_matches(name, clean_host);
    }
    false
}

fn dns_subtree_matches(name: &str, subtree: &str) -> bool {
    let candidate = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = subtree.trim().trim_end_matches('.').to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if let Some(suffix) = base.strip_prefix('.') { candidate.ends_with(&format!(".{suffix}")) } else { candidate == base || candidate.ends_with(&format!(".{base}")) }
}

fn ip_subtree_matches(ip: std::net::IpAddr, constraint: &[u8]) -> bool {
    match (ip, constraint.len()) {
        (std::net::IpAddr::V4(v4), 8) => {
            let addr = u32::from(v4);
            let net = u32::from_be_bytes([constraint[0], constraint[1], constraint[2], constraint[3]]);
            let mask = u32::from_be_bytes([constraint[4], constraint[5], constraint[6], constraint[7]]);
            (addr & mask) == (net & mask)
        }
        (std::net::IpAddr::V6(v6), 32) => {
            let addr = u128::from(v6);
            let net = u128::from_be_bytes(constraint[0..16].try_into().unwrap());
            let mask = u128::from_be_bytes(constraint[16..32].try_into().unwrap());
            (addr & mask) == (net & mask)
        }
        _ => false,
    }
}

/// One name of a certificate, or the base of one name constraint, as the text used in messages.
fn name_type(name: &GeneralName) -> &'static str {
    match name {
        GeneralName::DNSName(_) => "DNS",
        GeneralName::RFC822Name(_) => "email",
        GeneralName::URI(_) => "URI",
        GeneralName::IPAddress(_) => "IP",
        GeneralName::DirectoryName(_) => "directory name",
        GeneralName::OtherName(..) => "otherName",
        GeneralName::RegisteredID(_) => "registered ID",
        GeneralName::X400Address(_) => "X.400 address",
        GeneralName::EDIPartyName(_) => "EDI party name",
    }
}

/// A DNS-style constraint on a host: ".example.com" covers subdomains only, "example.com"
/// exactly that host.
fn host_within(host: &str, base: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let base = base.trim_end_matches('.').to_ascii_lowercase();
    if base.starts_with('.') { host.ends_with(&base) } else { host == base }
}

fn email_within(name: &str, base: &str) -> Option<bool> {
    let (local, host) = name.rsplit_once('@')?;
    Some(match base.rsplit_once('@') {
        Some((base_local, base_host)) => local == base_local && host.eq_ignore_ascii_case(base_host),
        None => host_within(host, base),
    })
}

/// The constraint applies to the URI's host. RFC 5280 requires rejecting a URI whose authority
/// has no host name (none, or an IP address), so that is "cannot be checked".
fn uri_within(uri: &str, base: &str) -> Option<bool> {
    let (_, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port.split(':').next()?;
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(host_within(host, base))
}

/// A name's relative distinguished names in a comparable form: string values without regard to
/// case, string type or extra white space.
fn canonical_rdns(name: &X509Name) -> Vec<Vec<(String, String)>> {
    name.iter_rdn()
        .map(|rdn| {
            let mut attrs: Vec<(String, String)> = rdn
                .iter()
                .map(|a| {
                    let value = match a.as_str() {
                        Ok(text) => text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase(),
                        Err(_) => format!("#{}", hex::encode(a.attr_value().data)),
                    };
                    (oids::oid_str(&arcs_of(a.attr_type())), value)
                })
                .collect();
            attrs.sort();
            attrs
        })
        .collect()
}

/// Whether `name` falls inside the subtree `base` of the same type. None when this app cannot tell.
fn within_subtree(name: &GeneralName, base: &GeneralName) -> Option<bool> {
    match (name, base) {
        (GeneralName::DNSName(n), GeneralName::DNSName(b)) => Some(dns_subtree_matches(n, b)),
        (GeneralName::RFC822Name(n), GeneralName::RFC822Name(b)) => email_within(n, b),
        (GeneralName::URI(n), GeneralName::URI(b)) => uri_within(n, b),
        (GeneralName::IPAddress(n), GeneralName::IPAddress(b)) => {
            let ip: std::net::IpAddr = match n.len() {
                4 => std::net::IpAddr::from(<[u8; 4]>::try_from(*n).ok()?),
                16 => std::net::IpAddr::from(<[u8; 16]>::try_from(*n).ok()?),
                _ => return None,
            };
            matches!(b.len(), 8 | 32).then(|| ip_subtree_matches(ip, b))
        }
        (GeneralName::DirectoryName(n), GeneralName::DirectoryName(b)) => Some(canonical_rdns(n).starts_with(&canonical_rdns(b))),
        _ => None,
    }
}

/// Whether the wildcard `name` could be presented for a host the excluded subtree `base` covers
/// one label below the wildcard's parent: `*.example.com` answers for `db.example.com`.
///
/// RFC 5280 §4.2.1.10 says nothing about wildcards, and OpenSSL accepts such a certificate,
/// comparing it with the constraint as an ordinary name. Accepting it would let it be used for
/// exactly the host the CA was forbidden to certify (Go fixed this as CVE-2025-61727), so it is
/// rejected here on purpose. An exclusion deeper than one label is out of a wildcard's reach and
/// is not affected.
fn wildcard_reaches(name: &GeneralName, base: &GeneralName) -> bool {
    let (GeneralName::DNSName(n), GeneralName::DNSName(b)) = (name, base) else { return false };
    let Some(parent) = n.strip_prefix("*.") else { return false };
    let base = b.trim_start_matches('.');
    base.split_once('.').is_some_and(|(_, rest)| rest.trim_end_matches('.').eq_ignore_ascii_case(parent.trim_end_matches('.')))
}

/// Applies the name constraints of the CA certificate `ca` to one certificate below it (RFC 5280
/// §4.2.1.10): the subject name, every subject alternative name and e-mail addresses in the
/// subject. `end_entity` also has its common name treated as a host name when it has no DNS name,
/// as TLS libraries that still read it do.
fn check_name_constraints(ca: &X509Certificate, ca_subject: &str, child: &X509Certificate, end_entity: bool, problems: &mut Vec<String>) {
    let child_subject = name_to_string(child.subject());
    let mut constraints = None;
    for ext in ca.iter_extensions() {
        match ext.parsed_extension() {
            ParsedExtension::NameConstraints(nc) => constraints = Some(nc),
            _ if arcs_of(&ext.oid) == oids::EXT_NAME_CONSTRAINTS => {
                problems.push(format!("{ca_subject} has a malformed NameConstraints extension"));
                return;
            }
            _ => {}
        }
    }
    let Some(constraints) = constraints else { return };
    if constraints.permitted_subtrees.as_ref().is_some_and(|s| s.is_empty()) || constraints.excluded_subtrees.as_ref().is_some_and(|s| s.is_empty()) {
        problems.push(format!("{ca_subject} has a malformed NameConstraints extension"));
    }

    let mut names: Vec<GeneralName> = Vec::new();
    if child.subject().iter_rdn().next().is_some() {
        names.push(GeneralName::DirectoryName(child.subject().clone()));
    }
    for ext in child.iter_extensions() {
        if arcs_of(&ext.oid) != oids::EXT_SUBJECT_ALT_NAME {
            continue;
        }
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => names.extend(san.general_names.iter().cloned()),
            _ => problems.push(format!("the subject alternative names of {child_subject} cannot be read, so the name constraints of {ca_subject} cannot be checked")),
        }
    }
    let has_dns = names.iter().any(|n| matches!(n, GeneralName::DNSName(_)));
    names.extend(child.subject().iter_email().filter_map(|a| a.as_str().ok()).map(GeneralName::RFC822Name));
    if end_entity && !has_dns {
        names.extend(child.subject().iter_common_name().filter_map(|a| a.as_str().ok()).filter(|cn| cn.contains('.') && !cn.contains(' ')).map(GeneralName::DNSName));
    }

    let permitted = constraints.permitted_subtrees.as_deref().unwrap_or_default();
    let excluded = constraints.excluded_subtrees.as_deref().unwrap_or_default();
    for name in &names {
        let same_type = |base: &&GeneralSubtree| std::mem::discriminant(&base.base) == std::mem::discriminant(name);
        let kind = name_type(name);
        let allowed: Vec<Option<bool>> = permitted.iter().filter(same_type).map(|t| within_subtree(name, &t.base)).collect();
        let denied: Vec<Option<bool>> = excluded.iter().filter(same_type).map(|t| if wildcard_reaches(name, &t.base) { Some(true) } else { within_subtree(name, &t.base) }).collect();
        if denied.contains(&Some(true)) {
            // Say why when only the wildcard rule rejects it: other tools may accept the chain.
            let wildcard_only = excluded.iter().filter(same_type).any(|t| wildcard_reaches(name, &t.base)) && !excluded.iter().filter(same_type).any(|t| within_subtree(name, &t.base) == Some(true));
            let why = if wildcard_only { " (a wildcard name there also covers a host the CA excludes)" } else { "" };
            problems.push(format!("{child_subject} violates excluded {kind} NameConstraints on {ca_subject}{why}"));
        } else if !allowed.is_empty() && !allowed.contains(&Some(true)) && !allowed.contains(&None) {
            problems.push(format!("{child_subject} violates permitted {kind} NameConstraints on {ca_subject}"));
        } else if denied.contains(&None) || (!allowed.is_empty() && !allowed.contains(&Some(true))) {
            problems.push(format!("{child_subject} has a {kind} name that cannot be checked against the NameConstraints on {ca_subject}"));
        }
    }
}

/// Extensions that may be marked critical in a path this app calls valid: it either enforces them
/// or they cannot make an otherwise good path bad when no particular certificate policy is
/// required. `policyConstraints` is not here, because it can require a policy and is not enforced.
const HANDLED_CRITICAL_EXTENSIONS: &[&[u64]] = &[
    oids::EXT_SUBJECT_KEY_ID,
    oids::EXT_KEY_USAGE,
    oids::EXT_SUBJECT_ALT_NAME,
    &[2, 5, 29, 18], // issuerAltName
    oids::EXT_BASIC_CONSTRAINTS,
    oids::EXT_NAME_CONSTRAINTS,
    oids::EXT_CRL_DISTRIBUTION_POINTS,
    oids::EXT_CERTIFICATE_POLICIES,
    &[2, 5, 29, 33], // policyMappings
    oids::EXT_AUTHORITY_KEY_ID,
    oids::EXT_EXTENDED_KEY_USAGE,
    &[2, 5, 29, 54], // inhibitAnyPolicy
    oids::EXT_AUTHORITY_INFO_ACCESS,
    &[1, 3, 6, 1, 5, 5, 7, 1, 11],    // subjectInfoAccess
    &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5], // OCSP no-check
    &[2, 16, 840, 1, 113730, 1, 1],   // Netscape certificate type
];

fn check_critical_extensions(cert: &X509Certificate, subject: &str, problems: &mut Vec<String>) {
    for ext in cert.iter_extensions().filter(|ext| ext.critical) {
        let arcs = arcs_of(&ext.oid);
        if !HANDLED_CRITICAL_EXTENSIONS.contains(&arcs.as_slice()) {
            problems.push(format!("{subject} has a critical extension this app does not check ({} {})", oids::extension_name(&arcs), oids::oid_str(&arcs)));
        } else if matches!(ext.parsed_extension(), ParsedExtension::ParseError { .. }) {
            problems.push(format!("{subject} has a malformed critical {} extension", oids::extension_name(&arcs)));
        }
    }
}

/// The name of a certificate's signature algorithm when it rests on a hash that no longer
/// protects against forgery.
fn weak_signature(cert: &X509Certificate) -> Option<String> {
    let name = sig_alg_name(&cert.signature_algorithm);
    let upper = name.to_ascii_uppercase();
    let sha1_rsa_oiw = arcs_of(&cert.signature_algorithm.algorithm) == [1, 3, 14, 3, 2, 29];
    (sha1_rsa_oiw || ["MD2WITH", "MD5WITH", "SHA1WITH"].iter().any(|weak| upper.contains(weak))).then_some(name)
}

/// Problems found while building a path from `leaf` to one of `anchors`.
/// An empty list means a path was built and the checks below passed: signatures, validity periods,
/// CA and key usage constraints, path length, name constraints, unhandled critical extensions and
/// MD5/SHA-1 signatures. Certificate policies are not evaluated and revocation is not fetched.
pub fn validate_chain(leaf: &[u8], intermediates: &[Vec<u8>], anchors: &[Vec<u8>], hostname: Option<&str>) -> Vec<String> {
    validate_chain_path(leaf, intermediates, anchors, hostname).0
}

/// Longest path followed, and most partial paths explored, so a hostile bundle of cross-signed
/// certificates cannot make the search run for ever.
const MAX_PATH_CERTS: usize = 16;
const MAX_PATH_STEPS: usize = 200;

struct PathSearch<'a> {
    anchors: &'a [Vec<u8>],
    /// Candidate issuers, trust anchors first.
    pool: Vec<&'a [u8]>,
    leaf_problems: Vec<String>,
    steps: usize,
    /// The best path so far: whether it reaches an anchor, its problems and its certificates.
    best: Option<(bool, Vec<String>, Vec<Vec<u8>>)>,
}

impl<'a> PathSearch<'a> {
    fn solved(&self) -> bool {
        matches!(&self.best, Some((true, problems, _)) if problems.is_empty())
    }

    /// Records a finished path if it beats the best: reaching an anchor first, then fewer
    /// problems. Ties keep the earlier one, which tried anchors first.
    fn offer(&mut self, path: &[&[u8]], reached: bool) {
        let mut problems = self.leaf_problems.clone();
        path_problems(path, reached, &mut problems);
        if !reached {
            problems.push("the chain does not reach one of the supplied trust anchors".into());
        }
        let better = match &self.best {
            None => true,
            Some((best_reached, best_problems, _)) => (reached && !best_reached) || (reached == *best_reached && problems.len() < best_problems.len()),
        };
        if better {
            self.best = Some((reached, problems, path.iter().map(|c| c.to_vec()).collect()));
        }
    }

    /// Depth-first over every certificate that could have issued the last one (RFC 4158): a
    /// cross-signed copy of a root must not hide the path to the root that is trusted.
    fn walk(&mut self, path: &mut Vec<&'a [u8]>) {
        self.steps += 1;
        let current = *path.last().expect("the path starts with the leaf");
        if self.anchors.iter().any(|a| a.as_slice() == current) {
            return self.offer(path, true);
        }
        let used: Vec<(Vec<u8>, Vec<u8>)> = path.iter().filter_map(|c| cert_summary(c).ok()).map(|s| (s.subject_raw, s.spki)).collect();
        let issuers: Vec<&'a [u8]> = if path.len() >= MAX_PATH_CERTS || cert_summary(current).is_ok_and(|s| s.subject_raw == s.issuer_raw && issued_by(current, current)) {
            vec![]
        } else {
            self.pool.iter().copied().filter(|c| !path.contains(c) && cert_summary(c).is_ok_and(|s| !used.contains(&(s.subject_raw, s.spki))) && issued_by(current, c)).collect()
        };
        if issuers.is_empty() {
            return self.offer(path, false);
        }
        for issuer in issuers {
            if self.solved() || (self.steps >= MAX_PATH_STEPS && self.best.is_some()) {
                return;
            }
            path.push(issuer);
            self.walk(path);
            path.pop();
        }
    }
}

/// The checks on one candidate path (leaf first), other than those on the leaf alone.
fn path_problems(path: &[&[u8]], reached: bool, problems: &mut Vec<String>) {
    let now = now_ts();
    let mut parsed = Vec::new();
    for der in path {
        match (parse_certificate(der), X509Certificate::from_der(der)) {
            (Ok(info), Ok((_, cert))) => parsed.push((info, cert)),
            _ => {
                problems.push("a certificate in the chain could not be parsed".into());
                return;
            }
        }
    }
    let leaf = &parsed[0].0;
    let mut ca_certs_below: u32 = u32::from(leaf.is_ca && !leaf.self_signed);
    for (i, (info, cert)) in parsed.iter().enumerate() {
        let anchor = reached && i + 1 == parsed.len();
        if i > 0 {
            if !info.is_ca {
                problems.push(format!("{} is not a CA certificate", info.subject));
            }
            if !info.key_usage.is_empty() && !info.key_usage.iter().any(|k| k == "Certificate Sign") {
                problems.push(format!("{} does not allow certificate signing", info.subject));
            }
            if info.not_before > now {
                problems.push(format!("{} is not valid yet", info.subject));
            }
            if info.not_after < now {
                problems.push(format!("{} has expired", info.subject));
            }
            if let Some(limit) = info.path_len
                && ca_certs_below > limit
            {
                problems.push(format!("{} path length of {limit} is exceeded", info.subject));
            }
            // Self-issued intermediates (a CA changing its own key) are exempt from the names.
            for (j, (_, below)) in parsed.iter().enumerate().take(i) {
                if j == 0 || below.subject().as_raw() != below.issuer().as_raw() {
                    check_name_constraints(cert, &info.subject, below, j == 0, problems);
                }
            }
            if !info.self_signed {
                ca_certs_below += 1;
            }
        }
        if anchor && cert.subject().as_raw() == cert.issuer().as_raw() && !info.self_signed {
            problems.push(format!("{} has an invalid self-signature", info.subject));
        }
        // A trust anchor is trusted as configured; its extensions and own signature are not
        // what the path rests on. A leaf that is itself the anchor is still checked.
        if i == 0 || !anchor {
            check_critical_extensions(cert, &info.subject, problems);
        }
        if !anchor
            && !info.self_signed
            && let Some(algorithm) = weak_signature(cert)
        {
            problems.push(format!("{} is signed with {algorithm}, which is no longer secure", info.subject));
        }
    }
}

/// The issuers of `leaf` found among `pool`, nearest first. Every step is verified by signature;
/// a path ending in a self-signed certificate is preferred over one that stops short.
pub fn issuer_path(leaf: &[u8], pool: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let roots: Vec<Vec<u8>> = pool.iter().filter(|c| c.as_slice() != leaf && parse_certificate(c).is_ok_and(|i| i.self_signed)).cloned().collect();
    if parse_certificate(leaf).is_ok_and(|i| i.self_signed) {
        return vec![];
    }
    validate_chain_path(leaf, pool, &roots, None).1.split_off(1)
}

/// [`validate_chain`], plus the path it built: the leaf first, then each issuer it found (ending
/// with the trust anchor when one was reached). Revocation checking walks this path.
pub fn validate_chain_path(leaf: &[u8], intermediates: &[Vec<u8>], anchors: &[Vec<u8>], hostname: Option<&str>) -> (Vec<String>, Vec<Vec<u8>>) {
    let Ok(leaf_info) = parse_certificate(leaf) else {
        return (vec!["the certificate could not be parsed".into()], vec![leaf.to_vec()]);
    };
    let mut problems = Vec::new();
    let now = now_ts();
    if leaf_info.not_before > now {
        problems.push(format!("{} is not valid yet", leaf_info.subject));
    }
    if leaf_info.not_after < now {
        problems.push(format!("{} has expired", leaf_info.subject));
    }
    if let Some(host) = hostname.map(str::trim).filter(|h| !h.is_empty()) {
        let named = leaf_info.sans.iter().any(|s| san_matches_host(s, host));
        if !named {
            problems.push(format!("the certificate is not valid for {host}"));
        }
        let server_ok = leaf_info.extended_key_usage.is_empty() || leaf_info.extended_key_usage.iter().any(|u| u.contains("Server") || u == "Any Extended Key Usage");
        if !server_ok {
            problems.push("the certificate is not valid for TLS server authentication".into());
        }
    }
    let mut pool: Vec<&[u8]> = Vec::new();
    for c in anchors.iter().chain(intermediates) {
        if !pool.contains(&c.as_slice()) {
            pool.push(c);
        }
    }
    let mut search = PathSearch { anchors, pool, leaf_problems: problems, steps: 0, best: None };
    search.walk(&mut vec![leaf]);
    let (_, mut problems, path) = search.best.expect("a walk always offers at least one path");
    let mut seen = std::collections::HashSet::new();
    problems.retain(|p| seen.insert(p.clone()));
    (problems, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dn_round_trip_with_escapes_and_multivalue() {
        let dn = parse_dn(r#"CN=Acme\, Inc.+UID=42, OU=Ops, OU=Edge, DC=example, DC=com, C=US"#).unwrap();
        assert_eq!(dn.len(), 6);
        assert_eq!(dn[0].len(), 2);
        assert_eq!(dn[0][0].1, "Acme, Inc.");
        let der = encode_dn(&dn);
        let rendered = name_der_to_string(&der);
        // DER sorts the attributes of a multi-valued RDN, so UID precedes CN.
        assert_eq!(rendered, r"UID=42+CN=Acme\, Inc., OU=Ops, OU=Edge, DC=example, DC=com, C=US");
        assert!(parse_dn("CN").is_err());
        assert!(parse_dn("C=USA").is_err());
        assert!(parse_dn("FOO=bar").is_err());
        assert_eq!(parse_dn(r#"CN="quoted, value""#).unwrap()[0][0].1, "quoted, value");
    }

    #[test]
    fn san_parsing() {
        assert!(matches!(parse_san("10.0.0.1").unwrap(), San::Ip(_)));
        assert!(matches!(parse_san("DNS:*.example.com").unwrap(), San::Dns(_)));
        assert!(matches!(parse_san("ops@example.com").unwrap(), San::Email(_)));
        assert!(matches!(parse_san("https://example.com/x").unwrap(), San::Uri(_)));
        assert!(parse_san("bad host!").is_err());
        assert!(parse_san("bücher.de").is_err());
    }

    #[test]
    fn ip_name_constraints_read_as_prefixes() {
        let show = |b: &[u8]| subtree_to_string(&GeneralName::IPAddress(b));
        assert_eq!(show(&[10, 0, 0, 0, 255, 0, 0, 0]), "IP:10.0.0.0/8");
        assert_eq!(show(&[192, 168, 4, 0, 255, 255, 252, 0]), "IP:192.168.4.0/22");
        assert_eq!(show(&[10, 0, 0, 0, 255, 0, 255, 0]), "IP:10.0.0.0/255.0.255.0");
        let mut v6 = [0u8; 32];
        v6[0] = 0xfd;
        v6[16..22].fill(0xff);
        assert_eq!(show(&v6), "IP:fd00::/48");
        assert_eq!(show(&[1, 2, 3]), "IP:010203");
    }

    #[test]
    fn self_signed_and_ca_issued_certificates_verify() {
        let ca_key = PrivateKey::generate("ECDSA", 0, Some("P-384")).unwrap();
        let ca_spki = ca_key.public_key_der().unwrap();
        let ca_dn = encode_dn(&parse_dn("CN=Test Root, OU=A, OU=B, O=Acme, C=US").unwrap());
        let now = now_ts();
        let ca_der = build_certificate(
            CertTemplate {
                serial: random_serial(),
                subject_der: ca_dn.clone(),
                not_before: now,
                not_after: now + 86_400 * 365,
                spki_der: ca_spki.clone(),
                extensions: vec![ext_basic_constraints(true, Some(1)), ext_key_usage(&["keyCertSign".into(), "cRLSign".into()]).unwrap().unwrap()],
            },
            &Signer { key: &ca_key, cert_der: None, sig_alg: ca_key.default_sig_alg(None).unwrap() },
        )
        .unwrap();
        let ca_info = parse_certificate(&ca_der).unwrap();
        assert!(ca_info.self_signed && ca_info.is_ca);
        assert_eq!(ca_info.path_len, Some(1));
        assert_eq!(ca_info.subject, "CN=Test Root, OU=A, OU=B, O=Acme, C=US");
        assert_eq!(ca_info.key_usage, vec!["Certificate Sign", "CRL Sign"]);

        let leaf_key = PrivateKey::generate("RSA", 2048, None).unwrap();
        let sans = vec![parse_san("example.com").unwrap(), parse_san("127.0.0.1").unwrap()];
        let leaf_der = build_certificate(
            CertTemplate {
                serial: random_serial(),
                subject_der: encode_dn(&parse_dn("CN=example.com").unwrap()),
                not_before: now,
                not_after: now + 86_400 * 30,
                spki_der: leaf_key.public_key_der().unwrap(),
                extensions: vec![ext_basic_constraints(false, None), ext_extended_key_usage(&["serverAuth".into()]).unwrap().unwrap(), ext_subject_alt_name(&sans).unwrap()],
            },
            &Signer { key: &ca_key, cert_der: Some(&ca_der), sig_alg: ca_key.default_sig_alg(None).unwrap() },
        )
        .unwrap();
        let leaf = parse_certificate(&leaf_der).unwrap();
        assert_eq!(leaf.issuer, ca_info.subject);
        assert_eq!(leaf.sans, vec!["DNS:example.com", "IP:127.0.0.1"]);
        assert_eq!(leaf.authority_key_id, ca_info.subject_key_id);
        assert!(!leaf.self_signed);
        assert!(verify_certificate_signature(&leaf_der, &ca_spki).unwrap());
        assert!(issued_by(&leaf_der, &ca_der));
        assert_eq!(build_chain(&leaf_der, std::slice::from_ref(&ca_der)).len(), 2);
        assert_eq!(order_bundle(&[ca_der.clone(), leaf_der.clone()])[0], leaf_der);

        // A second CA with the same subject must not be treated as the issuer.
        let other_key = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        let other_der = build_certificate(
            CertTemplate {
                serial: random_serial(),
                subject_der: ca_dn,
                not_before: now,
                not_after: now + 86_400 * 365,
                spki_der: other_key.public_key_der().unwrap(),
                extensions: vec![ext_basic_constraints(true, Some(0))],
            },
            &Signer { key: &other_key, cert_der: None, sig_alg: other_key.default_sig_alg(None).unwrap() },
        )
        .unwrap();
        assert!(!issued_by(&leaf_der, &other_der));
        let chained = build_chain(&leaf_der, &[other_der, ca_der.clone()]);
        assert_eq!(chained.len(), 2);
        assert_eq!(chained[1], ca_der);

        // A broken signature is not "issued by", including when the certificate no longer parses.
        let mut bad = leaf_der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(!issued_by(&bad, &ca_der));

        // CSR round trip
        let csr = build_csr(&encode_dn(&parse_dn("CN=req").unwrap()), &leaf_key, SigAlg::Rsa(crate::pbe::HashAlg::Sha256), &[ext_subject_alt_name(&sans).unwrap()]).unwrap();
        let csr_info = parse_csr(&csr).unwrap();
        assert!(csr_info.signature_valid);
        assert_eq!(csr_info.sans.len(), 2);

        // CRL round trip
        let crl = build_crl(
            &Signer { key: &ca_key, cert_der: Some(&ca_der), sig_alg: ca_key.default_sig_alg(None).unwrap() },
            now,
            now + 86_400,
            7,
            &[RevokedCertEntry { serial_number: "0A:0B".into(), revocation_date: "2026-01-02".into(), reason: "keyCompromise".into() }],
        )
        .unwrap();
        let crl_info = parse_crl(&crl, Some(&ca_spki)).unwrap();
        assert_eq!(crl_info.signature_valid, Some(true));
        assert_eq!(crl_info.crl_number.as_deref(), Some("7"));
        assert_eq!(crl_info.revoked_entries[0].serial_number, "0A0B");
        assert_eq!(crl_info.revoked_entries[0].reason, "keyCompromise");
    }

    #[test]
    fn issuers_are_matched_by_signature_not_name() {
        let now = now_ts();
        let make = |cn: &str, issuer: Option<(&PrivateKey, &[u8])>| {
            let key = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
            let signing = issuer.map(|i| i.0).unwrap_or(&key);
            let der = build_certificate(
                CertTemplate {
                    serial: random_serial(),
                    subject_der: encode_dn(&parse_dn(cn).unwrap()),
                    not_before: now - 60,
                    not_after: now + 86_400,
                    spki_der: key.public_key_der().unwrap(),
                    extensions: vec![ext_basic_constraints(true, None)],
                },
                &Signer { key: signing, cert_der: issuer.map(|i| i.1), sig_alg: signing.default_sig_alg(None).unwrap() },
            )
            .unwrap();
            (key, der)
        };
        let (root_key, root) = make("CN=Same Name", None);
        let (_, impostor) = make("CN=Same Name", None);
        let (_, leaf) = make("CN=leaf", Some((&root_key, &root)));
        assert!(issuer_path(&leaf, std::slice::from_ref(&impostor)).is_empty());
        assert_eq!(issuer_path(&leaf, &[impostor, root.clone()]), vec![root.clone()]);
        assert!(issuer_path(&root, std::slice::from_ref(&root)).is_empty());
    }
}
