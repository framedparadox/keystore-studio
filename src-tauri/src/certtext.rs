//! A certificate written out as `openssl x509 -text -noout` writes it (OpenSSL 4 layout).
//!
//! The fields, the key, the signature and the common extensions match openssl line for line
//! (RSASSA-PSS parameters carry the same lines, indented consistently). Other
//! extensions are headed by their name or identifier and show this app's own decoding, which is
//! worded differently from openssl's.

use crate::keys;
use crate::oids;
use crate::util::{Civil, Res, trim_leading_zeros};
use crate::x509;
use rsa::traits::PublicKeyParts;
use std::fmt::Write;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::x509::X509Name;

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Lines of colon-separated hex, `per_line` bytes each. Every line but the last ends in a colon.
fn hex_block(out: &mut String, data: &[u8], indent: usize, per_line: usize) {
    let mut lines = data.chunks(per_line).peekable();
    while let Some(line) = lines.next() {
        let joined: Vec<String> = line.iter().map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(out, "{:indent$}{}{}", "", joined.join(":"), if lines.peek().is_some() { ":" } else { "" });
    }
}

fn upper_colons(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.15" => "businessCategory",
        "2.5.4.17" => "postalCode",
        "2.5.4.42" => "GN",
        "2.5.4.46" => "dnQualifier",
        "2.5.4.97" => "organizationIdentifier",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.3.6.1.4.1.311.60.2.1.1" => "jurisdictionL",
        "1.3.6.1.4.1.311.60.2.1.2" => "jurisdictionST",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionC",
        _ => return None,
    })
}

/// A string value for one line: UTF-8 as it is, control characters and bytes that are not UTF-8
/// as `\XX`, so that a name cannot forge further lines.
fn escaped(bytes: &[u8]) -> String {
    let mut out = String::new();
    let hex = |out: &mut String, data: &[u8]| {
        for b in data {
            let _ = write!(out, "\\{b:02X}");
        }
    };
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() {
                hex(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                out.push(c);
            }
        }
        hex(&mut out, chunk.invalid());
    }
    out
}

fn name(n: &X509Name) -> String {
    n.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|a| {
                    let oid = a.attr_type().to_id_string();
                    let key = short_name(&oid).map(String::from).unwrap_or(oid);
                    // BMPString holds two bytes a character; show it as UTF-8 would be shown.
                    let value = if a.attr_value().tag().0 == 30 {
                        let units: Vec<u16> = a.as_slice().as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
                        escaped(String::from_utf16_lossy(&units).as_bytes())
                    } else {
                        escaped(a.as_slice())
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn time(ts: i64) -> String {
    let c = Civil::from_ts(ts);
    format!("{} {:2} {:02}:{:02}:{:02} {} GMT", MONTHS[(c.month.clamp(1, 12) - 1) as usize], c.day, c.hour, c.minute, c.second, c.year)
}

fn algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.10045.2.1" => "id-ecPublicKey",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.1" => "dsaEncryption",
        "1.2.840.10040.4.3" => "dsaWithSHA1",
        "2.16.840.1.101.3.4.3.2" => "dsa_with_SHA256",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448",
        "1.3.101.112" => "ED25519",
        "1.3.101.113" => "ED448",
        other => return other.to_string(),
    }
    .to_string()
}

fn signature_algorithm(out: &mut String, oid: &str, params: Option<&[u8]>, indent: usize) {
    let _ = writeln!(out, "{:indent$}Signature Algorithm: {}", "", algorithm_name(oid));
    if oid == "1.2.840.113549.1.1.10"
        && let Some(keys::SigAlg::RsaPss { hash, salt_len }) = keys::SigAlg::from_algorithm(oids::RSASSA_PSS, params)
    {
        let hash = hash.name().to_ascii_lowercase().replace('-', "");
        let pad = indent + 4;
        let _ = writeln!(out, "{:pad$}Hash Algorithm: {hash}", "");
        let _ = writeln!(out, "{:pad$}Mask Algorithm: mgf1 with {hash}", "");
        let _ = writeln!(out, "{:pad$} Salt Length: 0x{salt_len:02X}", "");
        let _ = writeln!(out, "{:pad$}Trailer Field: 0x01 (default)", "");
    }
}

fn public_key(out: &mut String, spki: &[u8]) -> Res<()> {
    let (alg, params, bits) = keys::split_spki(spki)?;
    let oid = oids::oid_str(&alg);
    let _ = writeln!(out, "        Subject Public Key Info:\n            Public Key Algorithm: {}", algorithm_name(&oid));
    let info = keys::public_key_info(spki)?;
    if let Ok(rsa) = keys::rsa_public_from_spki(spki) {
        let _ = writeln!(out, "                Public-Key: ({} bit)\n                Modulus:", rsa.n().bits());
        hex_block(out, trim_leading_zeros(&rsa.n().to_bytes_be()), 20, 16);
        let e = rsa.e().to_bytes_be();
        let value = e.iter().fold(0u128, |a, b| (a << 8) | u128::from(*b));
        let _ = writeln!(out, "                Exponent: {value} (0x{value:x})");
    } else if alg == oids::EC_PUBLIC_KEY {
        let curve = params.as_deref().and_then(|p| yasna::parse_der(p, |r| r.read_oid()).ok()).map(|o| o.components().to_vec());
        let named = match curve.as_deref().and_then(keys::curve_name).as_deref() {
            Some("P-256") => Some(("prime256v1", Some("P-256"), 128)),
            Some("P-384") => Some(("secp384r1", Some("P-384"), 192)),
            Some("P-521") => Some(("secp521r1", Some("P-521"), 256)),
            Some("secp256k1") => Some(("secp256k1", None, 128)),
            _ => None,
        };
        match named {
            Some((_, _, security)) => {
                let _ = writeln!(out, "                Public-Key: ({} bit field, {security} bit security level)", info.key_size);
            }
            None => {
                let _ = writeln!(out, "                Public-Key: ({} bit)", info.key_size);
            }
        }
        let _ = writeln!(out, "                pub:");
        hex_block(out, &bits, 20, 16);
        match (named, curve) {
            (Some((openssl, nist, _)), _) => {
                let _ = writeln!(out, "                ASN1 OID: {openssl}");
                if let Some(nist) = nist {
                    let _ = writeln!(out, "                NIST CURVE: {nist}");
                }
            }
            (None, Some(arcs)) => {
                let _ = writeln!(out, "                ASN1 OID: {}", oids::oid_str(&arcs));
            }
            (None, None) => {}
        }
    } else if [oids::ED25519, oids::ED448, oids::X25519, oids::X448].contains(&alg.as_slice()) {
        let _ = writeln!(out, "                {} Public-Key:\n                pub:", algorithm_name(&oid));
        hex_block(out, &bits, 20, 16);
    } else {
        let _ = writeln!(out, "                {}-bit {} public key:\n                pub:", info.key_size, info.algorithm);
        hex_block(out, &bits, 20, 16);
    }
    Ok(())
}

fn general_name(gn: &GeneralName) -> String {
    match gn {
        GeneralName::DNSName(s) => format!("DNS:{}", escaped(s.as_bytes())),
        GeneralName::RFC822Name(s) => format!("email:{}", escaped(s.as_bytes())),
        GeneralName::URI(s) => format!("URI:{}", escaped(s.as_bytes())),
        GeneralName::IPAddress(b) if b.len() == 4 => format!("IP Address:{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
        GeneralName::IPAddress(b) if b.len() == 16 => format!("IP Address:{}", b.chunks(2).map(|c| format!("{:X}", u16::from_be_bytes([c[0], c[1]]))).collect::<Vec<_>>().join(":")),
        GeneralName::DirectoryName(n) => format!("DirName:{}", name(n)),
        GeneralName::RegisteredID(o) => format!("Registered ID:{o}"),
        other => escaped(format!("{other:?}").as_bytes()),
    }
}

fn eku_name(oid: &str) -> String {
    match oid {
        "2.5.29.37.0" => "Any Extended Key Usage",
        "1.3.6.1.5.5.7.3.1" => "TLS Web Server Authentication",
        "1.3.6.1.5.5.7.3.2" => "TLS Web Client Authentication",
        "1.3.6.1.5.5.7.3.3" => "Code Signing",
        "1.3.6.1.5.5.7.3.4" => "E-mail Protection",
        "1.3.6.1.5.5.7.3.8" => "Time Stamping",
        "1.3.6.1.5.5.7.3.9" => "OCSP Signing",
        other => return other.to_string(),
    }
    .to_string()
}

/// The lines of an extension this module writes as openssl does; None for the others.
fn common_extension(parsed: &ParsedExtension) -> Option<(&'static str, Vec<String>)> {
    Some(match parsed {
        ParsedExtension::BasicConstraints(bc) => {
            let path = bc.path_len_constraint.map(|n| format!(", pathlen:{n}")).unwrap_or_default();
            ("X509v3 Basic Constraints", vec![format!("CA:{}{path}", if bc.ca { "TRUE" } else { "FALSE" })])
        }
        ParsedExtension::KeyUsage(ku) => {
            let names = ["Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment", "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"];
            let set: Vec<&str> = names.iter().enumerate().filter(|(i, _)| ku.flags & (1 << i) != 0).map(|(_, n)| *n).collect();
            ("X509v3 Key Usage", vec![set.join(", ")])
        }
        ParsedExtension::SubjectKeyIdentifier(k) => ("X509v3 Subject Key Identifier", vec![upper_colons(k.0)]),
        // Only the usual key-identifier form; with issuer and serial openssl writes more lines.
        ParsedExtension::AuthorityKeyIdentifier(a) if a.authority_cert_issuer.is_none() && a.authority_cert_serial.is_none() => {
            ("X509v3 Authority Key Identifier", vec![upper_colons(a.key_identifier.as_ref()?.0)])
        }
        ParsedExtension::SubjectAlternativeName(san) => ("X509v3 Subject Alternative Name", vec![san.general_names.iter().map(general_name).collect::<Vec<_>>().join(", ")]),
        ParsedExtension::IssuerAlternativeName(ian) => ("X509v3 Issuer Alternative Name", vec![ian.general_names.iter().map(general_name).collect::<Vec<_>>().join(", ")]),
        ParsedExtension::CRLDistributionPoints(points) => {
            let mut lines = Vec::new();
            for p in &points.points {
                // Points with reasons or a separate CRL issuer have a longer form.
                let (Some(x509_parser::extensions::DistributionPointName::FullName(names)), None, None) = (&p.distribution_point, &p.reasons, &p.crl_issuer) else { return None };
                lines.push("Full Name:".to_string());
                lines.extend(names.iter().map(|n| format!("  {}", general_name(n))));
                lines.push(String::new());
            }
            ("X509v3 CRL Distribution Points", lines)
        }
        ParsedExtension::AuthorityInfoAccess(aia) => {
            let lines = aia
                .accessdescs
                .iter()
                .map(|d| {
                    let method = match d.access_method.to_id_string().as_str() {
                        "1.3.6.1.5.5.7.48.1" => "OCSP".to_string(),
                        "1.3.6.1.5.5.7.48.2" => "CA Issuers".to_string(),
                        other => other.to_string(),
                    };
                    format!("{method} - {}", general_name(&d.access_location))
                })
                .collect();
            ("Authority Information Access", lines)
        }
        _ => return None,
    })
}

/// One certificate.
pub fn render(der: &[u8]) -> Res<String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| format!("not a valid X.509 certificate: {err}"))?;
    let mut out = String::from("Certificate:\n    Data:\n");
    let version = cert.version().0;
    let _ = writeln!(out, "        Version: {} (0x{version:x})", version + 1);
    let serial = trim_leading_zeros(cert.raw_serial());
    // A negative serial (first byte with the high bit and no padding) is shown as openssl's bytes.
    let negative = cert.raw_serial().first().is_some_and(|b| b & 0x80 != 0);
    if serial.len() <= 8 && !negative && serial.first().is_none_or(|b| serial.len() < 8 || b & 0x80 == 0) {
        let value = serial.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        let _ = writeln!(out, "        Serial Number: {value} (0x{value:x})");
    } else {
        let _ = writeln!(out, "        Serial Number:{}\n            {}", if negative { " (Negative)" } else { "" }, serial.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"));
    }
    let inner = &cert.tbs_certificate.signature;
    // Only a SEQUENCE of parameters (RSASSA-PSS) is ever read.
    let params = |a: &x509_parser::x509::AlgorithmIdentifier| a.parameters.as_ref().filter(|p| p.header.tag().0 == 16).map(|p| x509::der_tlv(0x30, p.data));
    signature_algorithm(&mut out, &inner.algorithm.to_id_string(), params(inner).as_deref(), 8);
    let _ = writeln!(out, "        Issuer: {}", name(cert.issuer()));
    let _ = writeln!(out, "        Validity\n            Not Before: {}\n            Not After : {}", time(cert.validity().not_before.timestamp()), time(cert.validity().not_after.timestamp()));
    let _ = writeln!(out, "        Subject: {}", name(cert.subject()));
    public_key(&mut out, cert.public_key().raw)?;
    if !cert.extensions().is_empty() {
        let _ = writeln!(out, "        X509v3 extensions:");
        // The app's own wording for the extensions openssl words differently.
        let described = x509::parse_certificate(der)?.extensions;
        for (i, ext) in cert.extensions().iter().enumerate() {
            let oid = ext.oid.to_id_string();
            let usages = (oid == "2.5.29.37").then(|| yasna::parse_der(ext.value, |r| r.collect_sequence_of(|r| r.read_oid())).ok()).flatten();
            let (title, lines) = match common_extension(ext.parsed_extension()) {
                Some((title, lines)) => (title.to_string(), lines),
                // In the order the certificate lists them.
                None if usages.is_some() => {
                    let names: Vec<String> = usages.iter().flatten().map(|u| eku_name(&oids::oid_str(u.components()))).collect();
                    ("X509v3 Extended Key Usage".to_string(), vec![names.join(", ")])
                }
                // One neither openssl nor this app knows: its bytes, printable ones as they are.
                None if matches!(ext.parsed_extension(), ParsedExtension::UnsupportedExtension { .. })
                    && described.get(i).is_none_or(|d| d.name == oid || d.name.is_empty() || d.name == "Unknown extension") =>
                {
                    let text: String = ext.value.iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '.' }).collect();
                    (oid.clone(), vec![text])
                }
                None => {
                    let d = described.get(i);
                    let title = d.map(|d| d.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| oid.clone());
                    let value = d.map(|d| d.value.clone()).unwrap_or_default();
                    (title, value.lines().map(|l| escaped(l.as_bytes())).collect())
                }
            };
            let _ = writeln!(out, "            {title}: {}", if ext.critical { "critical" } else { "" });
            for line in lines {
                let _ = writeln!(out, "{}{line}", if line.is_empty() { "" } else { "                " });
            }
        }
    }
    let outer = &cert.signature_algorithm;
    signature_algorithm(&mut out, &outer.algorithm.to_id_string(), params(outer).as_deref(), 4);
    out.push_str("    Signature Value:\n");
    hex_block(&mut out, &cert.signature_value.data, 8, 24);
    Ok(out)
}

pub fn render_all(certificates: &[Vec<u8>]) -> Res<String> {
    certificates.iter().map(|c| render(c)).collect()
}
