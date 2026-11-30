//! Issuance templates: the settings a certificate can be issued with, without its identity. This
//! module reads them off an existing certificate; the window stores and applies them.

use crate::issueext::EXT_TLS_FEATURE;
use crate::model::{CustomExtension, IssueExtensions};
use crate::oids;
use crate::util::Res;
use crate::x509;
use serde::Serialize;
use x509_parser::extensions::DistributionPointName;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize, Default)]
pub struct IssuanceTemplate {
    pub name: String,
    /// "RSA:2048", "ECDSA:P-256", "Ed25519:0", or empty when generation does not offer the key.
    pub key: String,
    pub validity_days: u32,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub organization: String,
    pub organizational_unit: String,
    pub locality: String,
    pub state: String,
    pub country: String,
    pub crl_distribution_points: Vec<String>,
    pub ocsp_urls: Vec<String>,
    pub ca_issuer_urls: Vec<String>,
    pub extra: IssueExtensions,
}

#[derive(Debug, Clone, Serialize)]
pub struct FromCertificate {
    pub template: IssuanceTemplate,
    /// What was carried as raw bytes or left out.
    pub notes: Vec<String>,
}

fn uri(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::URI(u) => Some((*u).to_string()),
        _ => None,
    }
}

/// A name constraint as the issuance form writes it, when it can be written that way.
fn subtree(name: &GeneralName) -> Option<String> {
    Some(match name {
        GeneralName::DNSName(v) => format!("DNS:{v}"),
        GeneralName::RFC822Name(v) => format!("email:{v}"),
        GeneralName::URI(v) => format!("URI:{v}"),
        GeneralName::DirectoryName(n) => format!("dirName:{}", x509::name_der_to_string(n.as_raw())),
        GeneralName::IPAddress(bytes) => {
            let (address, mask) = bytes.split_at(bytes.len() / 2);
            let prefix: u32 = mask.iter().map(|m| m.leading_ones()).sum();
            // The form writes contiguous masks over addresses with nothing outside them.
            let contiguous = mask.iter().enumerate().all(|(i, m)| {
                *m == if prefix as usize >= (i + 1) * 8 {
                    0xFF
                } else if prefix as usize <= i * 8 {
                    0
                } else {
                    0xFF << (8 - (prefix as usize - i * 8))
                }
            });
            if !contiguous || address.iter().zip(mask).any(|(a, m)| a & !m != 0) {
                return None;
            }
            let address = match address.len() {
                4 => std::net::IpAddr::from(<[u8; 4]>::try_from(address).ok()?),
                16 => std::net::IpAddr::from(<[u8; 16]>::try_from(address).ok()?),
                _ => return None,
            };
            format!("IP:{address}/{prefix}")
        }
        _ => return None,
    })
}

/// The template of the first certificate in `data` (PEM, DER or PKCS#7).
pub fn from_certificate(data: &[u8]) -> Res<FromCertificate> {
    let der = x509::certificates_from_bytes(data)?.into_iter().next().ok_or("no certificate found")?;
    let info = x509::parse_certificate(&der)?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    let mut t = IssuanceTemplate { name: x509::cn_of(&info.subject), ..Default::default() };
    let mut notes = Vec::new();
    t.key = match (info.public_key_algorithm.as_str(), info.curve.as_deref(), info.key_size) {
        ("RSA", _, size @ (2048 | 3072 | 4096)) => format!("RSA:{size}"),
        ("ECDSA", Some(curve @ ("P-256" | "P-384" | "P-521" | "secp256k1")), _) => format!("ECDSA:{curve}"),
        ("DSA", _, size @ (2048 | 3072)) => format!("DSA:{size}"),
        ("Ed25519", _, _) => "Ed25519:0".into(),
        _ => String::new(),
    };
    let seconds = (info.not_after - info.not_before).max(0);
    t.validity_days = u32::try_from((seconds + 86_399) / 86_400).unwrap_or(36_500).clamp(1, 36_500);
    let first = |mut attrs: Box<dyn Iterator<Item = &AttributeTypeAndValue> + '_>| attrs.next().and_then(|a| a.as_str().ok()).unwrap_or_default().to_string();
    t.organization = first(Box::new(cert.subject().iter_organization()));
    t.organizational_unit = first(Box::new(cert.subject().iter_organizational_unit()));
    t.locality = first(Box::new(cert.subject().iter_locality()));
    t.state = first(Box::new(cert.subject().iter_state_or_province()));
    t.country = first(Box::new(cert.subject().iter_country()));

    for ext in cert.extensions() {
        let id = ext.oid.to_id_string();
        let is = |arcs: &[u64]| oids::oid_str(arcs) == id;
        let name = info.extensions.iter().find(|x| x.oid == id).map(|x| x.name.clone()).unwrap_or_default();
        let mut raw = |t: &mut IssuanceTemplate| {
            t.extra.custom.push(CustomExtension { oid: id.clone(), critical: ext.critical, der_hex: hex::encode(ext.value) });
            notes.push(format!("{name} ({id}) is kept as its exact bytes under custom extensions."));
        };
        if is(oids::EXT_SUBJECT_KEY_ID) || is(oids::EXT_AUTHORITY_KEY_ID) {
            continue;
        }
        if is(oids::EXT_SUBJECT_ALT_NAME) || is(oids::EXT_SCT_LIST) || is(oids::EXT_CT_POISON) {
            notes.push(format!("{name} belongs to that one certificate and is not part of the template."));
            continue;
        }
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(b) => {
                t.is_ca = b.ca;
                t.path_len = b.path_len_constraint.filter(|_| b.ca);
            }
            // Read below from the parsed certificate, with the identifiers the form uses.
            ParsedExtension::KeyUsage(_) => t.key_usage = info.key_usage.iter().filter_map(|n| x509::key_usage_id(n).map(String::from)).collect(),
            ParsedExtension::ExtendedKeyUsage(_) => t.extended_key_usage = info.extended_key_usage.iter().filter_map(|n| x509::eku_id(n)).collect(),
            ParsedExtension::CRLDistributionPoints(points) => {
                let urls: Option<Vec<String>> = points
                    .points
                    .iter()
                    .map(|p| match (&p.distribution_point, &p.reasons, &p.crl_issuer) {
                        (Some(DistributionPointName::FullName(names)), None, None) if names.len() == 1 => uri(&names[0]),
                        _ => None,
                    })
                    .collect();
                match urls {
                    Some(urls) if !ext.critical => t.crl_distribution_points = urls,
                    _ => raw(&mut t),
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                let (ocsp, issuers) = (oids::oid_str(oids::AD_OCSP), oids::oid_str(oids::AD_CA_ISSUERS));
                if !ext.critical && aia.accessdescs.iter().all(|d| uri(&d.access_location).is_some() && [&ocsp, &issuers].contains(&&d.access_method.to_id_string())) {
                    for d in &aia.accessdescs {
                        let list = if d.access_method.to_id_string() == ocsp { &mut t.ocsp_urls } else { &mut t.ca_issuer_urls };
                        list.extend(uri(&d.access_location));
                    }
                } else {
                    raw(&mut t);
                }
            }
            ParsedExtension::NameConstraints(nc) => {
                let list = |s: &Option<Vec<GeneralSubtree>>| -> Option<Vec<String>> { s.iter().flatten().map(|t| subtree(&t.base)).collect() };
                match (list(&nc.permitted_subtrees), list(&nc.excluded_subtrees)) {
                    (Some(permitted), Some(excluded)) if ext.critical && t_is_ca(&cert) => {
                        t.extra.permitted_names = permitted;
                        t.extra.excluded_names = excluded;
                    }
                    _ => raw(&mut t),
                }
            }
            ParsedExtension::CertificatePolicies(policies) => {
                let entries: Option<Vec<String>> = policies
                    .iter()
                    .map(|p| {
                        let qualifiers: Vec<_> = p.policy_qualifiers.iter().flatten().collect();
                        let id = p.policy_id.to_id_string();
                        match qualifiers.as_slice() {
                            [] => Some(id),
                            [q] if q.policy_qualifier_id.to_id_string() == "1.3.6.1.5.5.7.2.1" => {
                                yasna::parse_der(q.qualifier, |r| r.read_ia5_string()).ok().filter(|c| c.contains("://") && !c.contains(char::is_whitespace)).map(|cps| format!("{id} {cps}"))
                            }
                            _ => None,
                        }
                    })
                    .collect();
                match entries {
                    Some(entries) if !ext.critical => t.extra.policies = entries,
                    _ => raw(&mut t),
                }
            }
            _ if is(EXT_TLS_FEATURE) && !ext.critical && ext.value == [0x30, 0x03, 0x02, 0x01, 0x05] => t.extra.must_staple = true,
            _ => raw(&mut t),
        }
    }
    Ok(FromCertificate { template: t, notes })
}

fn t_is_ca(cert: &X509Certificate) -> bool {
    matches!(cert.basic_constraints(), Ok(Some(b)) if b.value.ca)
}
