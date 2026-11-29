//! DNS record text for certificates: TLSA (DANE, RFC 6698) from a certificate, and CAA
//! (RFC 8659) from the choices made. Generation only: nothing is looked up or published.

use crate::ct::check_domain;
use crate::util::*;
use crate::x509;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

const MAX_RECORDS: usize = 50;

#[derive(Debug, Clone, Serialize)]
pub struct DnsRecord {
    /// The zone file line.
    pub zone: String,
    /// The same record in the generic form (RFC 3597), for servers that do not know the type.
    pub generic: String,
    /// What the record was made from.
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsaInput {
    pub host: String,
    pub port: u16,
    /// "tcp", "udp" or "sctp".
    pub protocol: String,
    /// 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE.
    pub usage: u8,
    /// 0 whole certificate, 1 public key (SubjectPublicKeyInfo).
    pub selector: u8,
    /// 0 the bytes themselves, 1 SHA-256, 2 SHA-512.
    pub matching: u8,
}

fn generic(owner: &str, kind: u16, rdata: &[u8]) -> String {
    format!("{owner} IN TYPE{kind} \\# {} {}", rdata.len(), hex::encode(rdata))
}

/// One TLSA record for each certificate in `data`.
pub fn tlsa(data: &[u8], input: &TlsaInput) -> Res<Vec<DnsRecord>> {
    let host = check_domain(&input.host)?;
    if input.port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    if !["tcp", "udp", "sctp"].contains(&input.protocol.as_str()) {
        return Err("the protocol is tcp, udp or sctp".into());
    }
    if input.usage > 3 || input.selector > 1 || input.matching > 2 {
        return Err("usage is 0 to 3, selector 0 or 1, matching type 0 to 2".into());
    }
    let certs = x509::certificates_from_bytes(data)?;
    if certs.len() > MAX_RECORDS {
        return Err(format!("at most {MAX_RECORDS} certificates at once"));
    }
    let owner = format!("_{}._{}.{host}.", input.port, input.protocol);
    certs
        .iter()
        .map(|der| {
            let selected = if input.selector == 0 { der.clone() } else { x509::cert_summary(der)?.spki };
            let association = match input.matching {
                0 => selected,
                1 => sha256(&selected),
                _ => Sha512::digest(&selected).to_vec(),
            };
            let mut rdata = vec![input.usage, input.selector, input.matching];
            rdata.extend(&association);
            Ok(DnsRecord {
                zone: format!("{owner} IN TLSA {} {} {} {}", input.usage, input.selector, input.matching, hex::encode(&association)),
                generic: generic(&owner, 52, &rdata),
                note: x509::parse_certificate(der)?.subject,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaaEntry {
    #[serde(default)]
    pub critical: bool,
    /// "issue", "issuewild" or "iodef".
    pub tag: String,
    /// For issue and issuewild: the CA's domain, with optional parameters; empty forbids issuance.
    /// For iodef: a mailto:, http: or https: address.
    pub value: String,
}

fn caa_value(tag: &str, value: &str) -> Res<String> {
    let value = value.trim();
    if value.len() > 255 || !value.chars().all(|c| (' '..='~').contains(&c) && c != '"' && c != '\\') {
        return Err("a CAA value is at most 255 printable ASCII characters without quotes or backslashes".into());
    }
    match tag {
        "issue" | "issuewild" => {
            if value.is_empty() || value == ";" {
                return Ok(";".into());
            }
            let (issuer, parameters) = value.split_once(';').map(|(i, p)| (i.trim(), Some(p.trim()))).unwrap_or((value, None));
            if !issuer.is_empty() {
                check_domain(issuer).map_err(|_| format!("'{issuer}' is not a CA domain name such as ca.example.net"))?;
            }
            for p in parameters.unwrap_or("").split(';').map(str::trim).filter(|p| !p.is_empty()) {
                let ok = p.split_once('=').is_some_and(|(k, v)| !k.trim().is_empty() && k.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !v.trim().contains(' '));
                if !ok {
                    return Err(format!("'{p}' is not a name=value parameter"));
                }
            }
            Ok(value.to_string())
        }
        "iodef" => {
            let scheme_ok = ["mailto:", "https://", "http://"].iter().any(|s| value.strip_prefix(s).is_some_and(|rest| !rest.is_empty()));
            if !scheme_ok || value.contains(' ') {
                return Err("an iodef value is a mailto:, https:// or http:// address".into());
            }
            Ok(value.to_string())
        }
        other => Err(format!("unknown CAA tag '{other}': use issue, issuewild or iodef")),
    }
}

pub fn caa(domain: &str, entries: &[CaaEntry]) -> Res<Vec<DnsRecord>> {
    let owner = format!("{}.", check_domain(domain)?);
    if entries.is_empty() || entries.len() > MAX_RECORDS {
        return Err(format!("add between 1 and {MAX_RECORDS} records"));
    }
    entries
        .iter()
        .map(|entry| {
            let tag = entry.tag.as_str();
            let value = caa_value(tag, &entry.value)?;
            let flags = if entry.critical { 128u8 } else { 0 };
            let mut rdata = vec![flags, tag.len() as u8];
            rdata.extend(tag.as_bytes());
            rdata.extend(value.as_bytes());
            let note = match (tag, value.as_str()) {
                ("issue", ";") => "no CA may issue certificates".to_string(),
                ("issuewild", ";") => "no CA may issue wildcard certificates".to_string(),
                ("issue", v) => format!("{} may issue certificates", v.split(';').next().unwrap_or(v)),
                ("issuewild", v) => format!("{} may issue wildcard certificates", v.split(';').next().unwrap_or(v)),
                (_, v) => format!("report refused requests to {v}"),
            };
            Ok(DnsRecord { zone: format!("{owner} IN CAA {flags} {tag} \"{value}\""), generic: generic(&owner, 257, &rdata), note })
        })
        .collect()
}
