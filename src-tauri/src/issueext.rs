//! The optional extensions a certificate can be issued with: name constraints, certificate
//! policies, the TLS feature (OCSP must-staple) and any extension given as an OID and DER value.

use crate::model::IssueExtensions;
use crate::oids::{self, oid};
use crate::util::Res;
use crate::x509::{self, Extension};
use yasna::{DERWriter, Tag};

/// id-qt-cps.
const QUALIFIER_CPS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 2, 1];
pub const EXT_TLS_FEATURE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 24];
/// TLS extension number of status_request, which "must-staple" asks for (RFC 7633).
const STATUS_REQUEST: u8 = 5;
const MAX_LIST: usize = 64;
const MAX_CUSTOM_BYTES: usize = 64 * 1024;

/// A dotted object identifier that can be encoded.
pub fn parse_oid(text: &str) -> Res<Vec<u64>> {
    let bad = || format!("'{}' is not an object identifier such as 1.3.6.1.4.1.99999.1", text.trim());
    if text.len() > 256 {
        return Err(bad());
    }
    let arcs = oids::parse_oid_str(text).ok_or_else(bad)?;
    // The first two arcs share one number in the encoding, which bounds them.
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) || arcs[1] > u64::from(u32::MAX) {
        return Err(bad());
    }
    Ok(arcs)
}

enum Subtree {
    Dns(String),
    Email(String),
    Uri(String),
    Ip(Vec<u8>),
    Directory(Vec<u8>),
}

/// `DNS:example.com`, `email:.example.com`, `URI:.example.com`, `IP:10.0.0.0/8` or
/// `dirName:O=Example, C=US`.
fn parse_subtree(text: &str) -> Res<Subtree> {
    let (kind, value) = text.trim().split_once(':').ok_or_else(|| format!("'{}' needs a type: DNS:, IP:, email:, URI: or dirName:", text.trim()))?;
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("the name constraint '{}' is empty", text.trim()));
    }
    let host = |v: &str| -> Res<String> {
        let ok = v.len() <= 253 && v.strip_prefix('.').unwrap_or(v).split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        if ok { Ok(v.to_ascii_lowercase()) } else { Err(format!("'{v}' is not a domain (wildcards are not used in name constraints)")) }
    };
    Ok(match kind.to_ascii_lowercase().as_str() {
        "dns" => Subtree::Dns(host(value)?),
        "email" => match value.rsplit_once('@') {
            Some((local, domain)) if !local.is_empty() && local.is_ascii() => Subtree::Email(format!("{local}@{}", host(domain)?)),
            Some(_) => return Err(format!("'{value}' is not a mailbox")),
            None => Subtree::Email(host(value)?),
        },
        "uri" => Subtree::Uri(host(value)?),
        "ip" => {
            let (address, prefix) = value.split_once('/').ok_or_else(|| format!("'{value}' needs a prefix length, such as 10.0.0.0/8"))?;
            let address: std::net::IpAddr = address.trim().parse().map_err(|_| format!("'{address}' is not an IP address"))?;
            let octets = match address {
                std::net::IpAddr::V4(a) => a.octets().to_vec(),
                std::net::IpAddr::V6(a) => a.octets().to_vec(),
            };
            let bits = octets.len() * 8;
            let prefix: usize = prefix.trim().parse().ok().filter(|p| *p <= bits).ok_or_else(|| format!("the prefix length of '{value}' must be 0 to {bits}"))?;
            let mask: Vec<u8> = (0..octets.len())
                .map(|i| {
                    if prefix >= (i + 1) * 8 {
                        0xFF
                    } else if prefix <= i * 8 {
                        0
                    } else {
                        0xFF << (8 - (prefix - i * 8))
                    }
                })
                .collect();
            if octets.iter().zip(&mask).any(|(a, m)| a & !m != 0) {
                return Err(format!("'{value}' has address bits outside its prefix"));
            }
            Subtree::Ip([octets, mask].concat())
        }
        "dirname" => Subtree::Directory(x509::encode_dn(&x509::parse_dn(value)?)),
        other => return Err(format!("name constraints of type '{other}' cannot be written (DNS, IP, email, URI and dirName can)")),
    })
}

fn write_subtree(w: DERWriter, subtree: &Subtree) {
    w.write_sequence(|w| {
        let w = w.next();
        match subtree {
            Subtree::Email(v) => w.write_tagged_implicit(Tag::context(1), |w| w.write_ia5_string(v)),
            Subtree::Dns(v) => w.write_tagged_implicit(Tag::context(2), |w| w.write_ia5_string(v)),
            // A Name is a CHOICE, so its tag is explicit.
            Subtree::Directory(der) => w.write_tagged(Tag::context(4), |w| w.write_der(der)),
            Subtree::Uri(v) => w.write_tagged_implicit(Tag::context(6), |w| w.write_ia5_string(v)),
            Subtree::Ip(bytes) => w.write_tagged_implicit(Tag::context(7), |w| w.write_bytes(bytes)),
        }
    });
}

fn name_constraints(permitted: &[String], excluded: &[String]) -> Res<Option<Extension>> {
    let parse = |list: &[String]| -> Res<Vec<Subtree>> {
        if list.len() > MAX_LIST {
            return Err(format!("at most {MAX_LIST} name constraints of each kind"));
        }
        list.iter().filter(|s| !s.trim().is_empty()).map(|s| parse_subtree(s)).collect()
    };
    let (permitted, excluded) = (parse(permitted)?, parse(excluded)?);
    if permitted.is_empty() && excluded.is_empty() {
        return Ok(None);
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            for (tag, list) in [(0, &permitted), (1, &excluded)] {
                if !list.is_empty() {
                    w.next().write_tagged_implicit(Tag::context(tag), |w| w.write_sequence_of(|w| list.iter().for_each(|s| write_subtree(w.next(), s))));
                }
            }
        })
    });
    // Critical, as RFC 5280 requires.
    Ok(Some(Extension { oid: oids::EXT_NAME_CONSTRAINTS.to_vec(), critical: true, value }))
}

/// Each entry is a policy OID (or `anyPolicy`), optionally followed by a CPS address.
fn certificate_policies(entries: &[String]) -> Res<Option<Extension>> {
    let mut policies: Vec<(Vec<u64>, Option<String>)> = Vec::new();
    for entry in entries.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let mut words = entry.split_whitespace();
        let id = words.next().unwrap_or_default();
        let id = if id.eq_ignore_ascii_case("anyPolicy") { vec![2, 5, 29, 32, 0] } else { parse_oid(id)? };
        let cps = words.next().map(String::from);
        if words.next().is_some() || cps.as_ref().is_some_and(|c| !c.is_ascii() || !c.contains("://") || c.len() > 2048) {
            return Err(format!("write a policy as an OID, optionally followed by one CPS URL: '{entry}'"));
        }
        if policies.iter().any(|p| p.0 == id) {
            return Err(format!("the policy {} is listed twice", oids::oid_str(&id)));
        }
        policies.push((id, cps));
    }
    if policies.len() > MAX_LIST {
        return Err(format!("at most {MAX_LIST} certificate policies"));
    }
    if policies.is_empty() {
        return Ok(None);
    }
    let value = yasna::construct_der(|w| {
        w.write_sequence_of(|w| {
            for (id, cps) in &policies {
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(id));
                    if let Some(cps) = cps {
                        w.next().write_sequence_of(|w| {
                            w.next().write_sequence(|w| {
                                w.next().write_oid(&oid(QUALIFIER_CPS));
                                w.next().write_ia5_string(cps);
                            })
                        });
                    }
                });
            }
        })
    });
    Ok(Some(Extension { oid: oids::EXT_CERTIFICATE_POLICIES.to_vec(), critical: false, value }))
}

/// The bytes of exactly one DER value, from hex with optional spaces or colons.
pub fn parse_der_hex(text: &str) -> Res<Vec<u8>> {
    if text.len() > MAX_CUSTOM_BYTES * 3 {
        return Err("the value is larger than 64 KB".into());
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let der = hex::decode(&compact).map_err(|_| "the value must be hexadecimal, two digits per byte".to_string())?;
    if der.is_empty() || der.len() > MAX_CUSTOM_BYTES {
        return Err("the value must be 1 byte to 64 KB of DER".into());
    }
    let tree = crate::asn1::parse(&hex::encode(&der).into_bytes(), 0, true).map_err(|err| format!("the value is not DER: {err}"))?;
    let one = tree.warnings.is_empty() && tree.nodes.iter().filter(|n| n.depth == 0).count() == 1 && tree.nodes.iter().all(|n| !n.indefinite);
    // DER writes a length in as few bytes as it fits in.
    let minimal = tree.nodes.first().is_some_and(|n| {
        let tag_bytes = if n.tag < 31 { 1 } else { 1 + (u64::BITS - n.tag.leading_zeros()).div_ceil(7) as usize };
        let length_bytes = if n.length < 128 { 1 } else { 1 + (usize::BITS - n.length.leading_zeros()).div_ceil(8) as usize };
        n.header_len == tag_bytes + length_bytes
    });
    if !one || !minimal || tree.total_bytes != der.len() {
        return Err("the value must be exactly one DER value, with definite lengths and nothing after it (check the length bytes)".into());
    }
    Ok(der)
}

/// Appends what `extra` asks for to a certificate's extensions. An OID already there is refused,
/// so a custom value cannot silently double or replace one set by its own field.
pub fn apply(extensions: &mut Vec<Extension>, extra: &IssueExtensions, is_ca: bool) -> Res<()> {
    if let Some(constraints) = name_constraints(&extra.permitted_names, &extra.excluded_names)? {
        if !is_ca {
            return Err("name constraints belong on a CA certificate only".into());
        }
        extensions.push(constraints);
    }
    extensions.extend(certificate_policies(&extra.policies)?);
    if extra.must_staple {
        let value = yasna::construct_der(|w| w.write_sequence(|w| w.next().write_u8(STATUS_REQUEST)));
        extensions.push(Extension { oid: EXT_TLS_FEATURE.to_vec(), critical: false, value });
    }
    if extra.custom.len() > MAX_LIST {
        return Err(format!("at most {MAX_LIST} custom extensions"));
    }
    for custom in &extra.custom {
        let id = parse_oid(&custom.oid)?;
        if id == oids::EXT_SUBJECT_KEY_ID || id == oids::EXT_AUTHORITY_KEY_ID {
            return Err("the key identifiers are written automatically".into());
        }
        // These are decided by the CA checks, not typed in as bytes.
        if id == oids::EXT_BASIC_CONSTRAINTS || id == oids::EXT_KEY_USAGE {
            return Err("basic constraints and key usage are set by their own fields".into());
        }
        if extensions.iter().any(|e| e.oid == id) {
            return Err(format!("the extension {} is already set; a certificate may carry it once", oids::oid_str(&id)));
        }
        extensions.push(Extension { oid: id, critical: custom.critical, value: parse_der_hex(&custom.der_hex)? });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CustomExtension;

    #[test]
    fn inputs_are_checked() {
        for bad in ["DNS:*.a.com", "IP:10.0.0.1/8", "IP:10.0.0.0", "IP:10.0.0.0/33", "a.com", "DNS:", "rid:1.2", "email:@a.com", "URI:http://a.com"] {
            assert!(parse_subtree(bad).is_err(), "{bad}");
        }
        for good in ["DNS:.a.com", "IP:0.0.0.0/0", "IP:2001:db8::/32", "email:a@b.com", "email:.b.com", "dirName:O=x, C=US"] {
            assert!(parse_subtree(good).is_ok(), "{good}");
        }
        for bad in ["", "1", "3.1", "1.40", "x.y"] {
            assert!(parse_oid(bad).is_err(), "{bad}");
        }
        assert!(parse_der_hex("05 00").is_ok() && parse_der_hex("0c:02:68:69").is_ok() && parse_der_hex("3003020101").is_ok());
        for bad in ["", "zz", "05", "0500ff", "05000500", "30800000", "0481026869", "300302"] {
            assert!(parse_der_hex(bad).is_err(), "{bad}");
        }
        let custom = |oid: &str| IssueExtensions { custom: vec![CustomExtension { oid: oid.into(), critical: false, der_hex: "0500".into() }], ..Default::default() };
        let mut out = Vec::new();
        assert!(apply(&mut out, &custom("2.5.29.19"), true).is_err());
        apply(&mut out, &custom("1.2.3.4"), false).unwrap();
        assert!(apply(&mut out, &custom("1.2.3.4"), false).is_err());
        assert!(apply(&mut out, &IssueExtensions { permitted_names: vec!["DNS:a.com".into()], ..Default::default() }, false).is_err());
        assert!(certificate_policies(&["1.2.3".into(), "1.2.3".into()]).is_err());
        assert!(certificate_policies(&["1.2.3 not-a-url".into()]).is_err());
    }
}
