//! Keystore entry operations: key/secret generation, CSRs, issuing certificates, CA replies,
//! importing keys and certificates, CRLs and key rotation.

use crate::entry;
use crate::issueext;
use crate::keys::{self, PrivateKey};
use crate::model::*;
use crate::oids;
use crate::pkcs12;
use crate::util::*;
use crate::x509::{self, CertTemplate, San, Signer};

const DAY: i64 = 86_400;

pub fn validate_alias(alias: &str) -> Res<String> {
    let a = alias.trim();
    if a.is_empty() {
        return Err("alias must not be empty".into());
    }
    if a.len() > 255 || a.chars().any(|c| c.is_control()) {
        return Err("alias must be at most 255 printable characters".into());
    }
    Ok(a.to_string())
}

fn parse_sans(list: &[String]) -> Res<Vec<San>> {
    let mut out: Vec<San> = Vec::new();
    for s in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let san = x509::parse_san(s)?;
        if !out.iter().any(|o| x509::san_to_string(o) == x509::san_to_string(&san)) {
            out.push(san);
        }
    }
    Ok(out)
}

fn default_key_usage(is_ca: bool, algorithm: &str) -> Vec<String> {
    if is_ca {
        vec!["digitalSignature".into(), "keyCertSign".into(), "cRLSign".into()]
    } else if algorithm == "X25519" {
        vec!["keyAgreement".into()]
    } else if algorithm == "RSA" {
        vec!["digitalSignature".into(), "keyEncipherment".into()]
    } else {
        vec!["digitalSignature".into()]
    }
}

/// End-entity default is TLS server authentication only. Client authentication is opt-in.
fn default_extended_key_usage(is_ca: bool) -> Vec<String> {
    if is_ca { vec![] } else { vec!["serverAuth".into()] }
}

struct Validity {
    not_before: i64,
    not_after: i64,
    /// Set when `not_after` was pulled back to the CA certificate's expiry.
    note: Option<String>,
}

/// The issuing CA: its private key plus certificate chain (leaf of the CA entry first).
struct Issuer {
    key: PrivateKey,
    chain: Vec<Vec<u8>>,
    not_after: i64,
}

fn issuer_from(ca: &KeystoreEntry) -> Res<Issuer> {
    if ca.entry_type != "KeyPair" {
        return Err(format!("'{}' has no private key and cannot sign", ca.alias));
    }
    let key = entry::private_key(ca)?;
    if !key.is_usable() {
        return Err(format!("'{}' uses {} which Keystore Studio cannot sign with", ca.alias, key.algorithm()));
    }
    let chain = entry::chain_der(ca)?;
    let leaf = ca.certificate_chain.first().ok_or_else(|| format!("'{}' has no certificate", ca.alias))?;
    if !leaf.is_ca {
        return Err(format!("'{}' is not a CA certificate (BasicConstraints CA:TRUE is required to issue certificates)", ca.alias));
    }
    if leaf.not_before > now_ts() {
        return Err(format!("the CA certificate '{}' is not valid yet (valid from {})", ca.alias, leaf.valid_from));
    }
    if leaf.not_after < now_ts() {
        return Err(format!("the CA certificate '{}' has expired", ca.alias));
    }
    if !leaf.key_usage.is_empty() && !leaf.key_usage.iter().any(|k| k == "Certificate Sign") {
        return Err(format!("'{}' does not allow certificate signing (keyCertSign key usage)", ca.alias));
    }
    Ok(Issuer { key, chain, not_after: leaf.not_after })
}

/// RFC 5280 pathLenConstraint: the number of non-self-issued CA certificates that may follow
/// this certificate. Issuing a CA counts as one. A subordinate CA under a constrained issuer
/// must itself set a strictly smaller path length, so it cannot outlive the parent's budget.
fn enforce_path_length(chain: &[Vec<u8>], new_is_ca: bool, new_path_len: Option<u32>) -> Res<()> {
    for (i, der) in chain.iter().enumerate() {
        let info = x509::parse_certificate(der)?;
        if let Some(limit) = info.path_len {
            let following = i as u32 + u32::from(new_is_ca);
            if following > limit {
                return Err(format!("issuing this certificate would exceed the path length constraint of {limit} on {}", info.subject));
            }
        }
    }
    if new_is_ca {
        let signer = x509::parse_certificate(&chain[0])?;
        if let Some(limit) = signer.path_len {
            match new_path_len {
                Some(n) if n < limit => {}
                Some(n) => {
                    return Err(format!("a subordinate CA under a path length of {limit} must set a path length below {limit} (got {n})"));
                }
                None => return Err(format!("a subordinate CA under a path length of {limit} must set a path length below {limit}")),
            }
        }
    }
    Ok(())
}

fn validity(days: u32, issuer: Option<&Issuer>) -> Res<Validity> {
    validity_span(days, "", "", issuer)
}

fn validity_span(days: u32, not_before_s: &str, not_after_s: &str, issuer: Option<&Issuer>) -> Res<Validity> {
    let now = now_ts() - 60; // tolerate small clock skew on the relying side
    let not_before = x509::parse_instant(not_before_s)?.unwrap_or(now);
    let explicit_end = x509::parse_instant(not_after_s)?;
    let requested = if let Some(end) = explicit_end {
        end
    } else {
        if days == 0 || days > 36_500 {
            return Err("validity must be between 1 and 36500 days".into());
        }
        not_before + days as i64 * DAY
    };
    let mut not_after = requested;
    let mut note = None;
    if let Some(i) = issuer
        && requested > i.not_after
    {
        not_after = i.not_after;
        note = Some(format!("Requested validity ran to {}, but the CA certificate expires sooner, so this certificate expires on {}.", fmt_date(requested), fmt_date(i.not_after)));
    }
    if not_after <= not_before {
        return Err("validity must be at least one day, and the CA certificate must still be valid".into());
    }
    Ok(Validity { not_before, not_after, note })
}

fn push_distribution(exts: &mut Vec<x509::Extension>, crl: &[String], ocsp: &[String], issuers: &[String]) {
    exts.extend(x509::ext_crl_distribution_points(crl));
    exts.extend(x509::ext_authority_info_access(ocsp, issuers));
}

fn subject_dn(input: &GenerateKeyPairInput) -> Res<Vec<u8>> {
    let dn = if input.subject_dn.trim().is_empty() {
        x509::dn_from_fields(&input.common_name, &input.organizational_unit, &input.organization, &input.locality, &input.state, &input.country, &input.email)?
    } else {
        x509::parse_dn(&input.subject_dn)?
    };
    Ok(x509::encode_dn(&dn))
}

/// Generates a key pair and its certificate: self-signed, or issued by `issuer` (a CA entry).
pub fn generate_key_pair(input: &GenerateKeyPairInput, issuer: Option<&KeystoreEntry>) -> Res<KeystoreEntry> {
    Ok(issue_key_pair(input, issuer)?.0)
}

/// Like [`generate_key_pair`], and reports when the requested lifetime was shortened to fit the CA.
pub fn issue_key_pair(input: &GenerateKeyPairInput, issuer: Option<&KeystoreEntry>) -> Res<(KeystoreEntry, Option<String>)> {
    let alias = validate_alias(&input.alias)?;
    let subject = subject_dn(input)?;
    let sans = parse_sans(&input.sans)?;
    let issuer = issuer.map(issuer_from).transpose()?;
    if let Some(i) = &issuer {
        enforce_path_length(&i.chain, input.is_ca, input.path_len)?;
    }
    let span = validity_span(input.validity_days, &input.not_before, &input.not_after, issuer.as_ref())?;
    let key = PrivateKey::generate(&input.algorithm, input.key_size, input.curve.as_deref())?;
    let spki = key.public_key_der()?;
    let ku = if input.key_usage.is_empty() { default_key_usage(input.is_ca, &key.algorithm()) } else { input.key_usage.clone() };
    if key.algorithm() == "X25519" && (input.is_ca || ku.iter().any(|u| u != "keyAgreement")) {
        return Err("an X25519 key can only agree keys: it cannot be a CA, and its only key usage is keyAgreement".into());
    }
    let eku = if input.extended_key_usage.is_empty() && key.algorithm() != "X25519" { default_extended_key_usage(input.is_ca) } else { input.extended_key_usage.clone() };
    let mut extensions = vec![x509::ext_basic_constraints(input.is_ca, input.path_len)];
    extensions.extend(x509::ext_key_usage(&ku)?);
    extensions.extend(x509::ext_extended_key_usage(&eku)?);
    extensions.extend(x509::ext_subject_alt_name(&sans));
    push_distribution(&mut extensions, &input.crl_distribution_points, &input.ocsp_urls, &input.ca_issuer_urls);
    issueext::apply(&mut extensions, &input.extra, input.is_ca)?;
    let template = CertTemplate { serial: random_serial(), subject_der: subject, not_before: span.not_before, not_after: span.not_after, spki_der: spki, extensions };
    let choice = input.signature_hash.as_deref();
    let (cert, mut chain) = match &issuer {
        Some(i) => {
            let sig_alg = i.key.sig_alg_for(choice)?;
            let cert = x509::build_certificate(template, &Signer { key: &i.key, cert_der: Some(&i.chain[0]), sig_alg })?;
            (cert, i.chain.clone())
        }
        None => {
            if !key.is_usable() {
                return Err(format!("{} keys cannot sign, so the certificate cannot be self-signed: choose a CA under Signed by", key.algorithm()));
            }
            let sig_alg = key.sig_alg_for(choice)?;
            (x509::build_certificate(template, &Signer { key: &key, cert_der: None, sig_alg })?, vec![])
        }
    };
    chain.insert(0, cert);
    let mut e = entry::key_pair_entry(&alias, &key.to_pkcs8_der()?, &chain, None)?;
    e.labels = input.labels.clone();
    Ok((e, span.note))
}

pub fn generate_secret_key(input: &GenerateSecretKeyInput) -> Res<KeystoreEntry> {
    let alias = validate_alias(&input.alias)?;
    let algorithm = entry::canonical_secret_algorithm(&input.algorithm);
    let key = match input.custom_hex.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => {
            let cleaned: String = h.chars().filter(|c| !matches!(c, ':' | ' ' | '\n' | '\r' | '\t')).collect();
            hex::decode(&cleaned).map_err(|_| "key material must be hexadecimal".to_string())?
        }
        None => {
            if input.key_size == 0 || !input.key_size.is_multiple_of(8) {
                return Err("key size must be a positive multiple of 8 bits".into());
            }
            random_bytes(input.key_size as usize / 8)
        }
    };
    let bits = key.len() * 8;
    match algorithm.as_str() {
        // Java builds its PBE key from printable ASCII and refuses anything else.
        crate::pkcs12::PASSWORD_ALGORITHM => {
            if input.custom_hex.as_deref().unwrap_or("").trim().is_empty() || !key.iter().all(|b| (0x20..0x7F).contains(b)) {
                return Err("a stored password is one or more printable ASCII characters, which is what keytool accepts".into());
            }
        }
        "AES" if ![128, 192, 256].contains(&bits) => return Err(format!("AES keys must be 128, 192 or 256 bits (got {bits})")),
        "DESede" if bits != 192 && bits != 128 => return Err(format!("DESede keys must be 128 or 192 bits (got {bits})")),
        a if a.starts_with("Hmac") && bits < 128 => return Err("HMAC keys should be at least 128 bits".into()),
        _ if bits == 0 => return Err("key material is empty".into()),
        _ => {}
    }
    let mut e = entry::secret_key_entry(&alias, &algorithm, &key, None);
    e.labels = input.labels.clone();
    Ok(e)
}

pub fn generate_csr(e: &KeystoreEntry, options: &CsrOptions) -> Res<CsrResult> {
    if e.entry_type != "KeyPair" {
        return Err("only key pair entries can create a CSR".into());
    }
    let key = entry::private_key(e)?;
    if !key.is_usable() {
        return Err(format!("{} keys cannot sign a CSR in Keystore Studio", key.algorithm()));
    }
    let chain = entry::chain_der(e)?;
    let subject = match options.subject_dn.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(dn) => x509::encode_dn(&x509::parse_dn(dn)?),
        None => x509::cert_summary(chain.first().ok_or("entry has no certificate")?)?.subject_raw,
    };
    let leaf = e.certificate_chain.first();
    let ku: Vec<String> = leaf.iter().flat_map(|c| c.key_usage.iter().filter_map(|n| x509::key_usage_id(n).map(str::to_string))).collect();
    let eku: Vec<String> = leaf.iter().flat_map(|c| c.extended_key_usage.iter().filter_map(|n| x509::eku_id(n))).collect();
    let mut exts = Vec::new();
    exts.extend(x509::ext_key_usage(&ku)?);
    exts.extend(x509::ext_extended_key_usage(&eku)?);
    match &options.sans {
        Some(list) => exts.extend(x509::ext_subject_alt_name(&parse_sans(list)?)),
        // The certificate's own names, byte for byte, so otherName and directory names survive.
        None => exts.extend(x509::copyable_extensions(&chain[0])?.into_iter().filter(|x| x.oid == oids::EXT_SUBJECT_ALT_NAME)),
    }
    let sig_alg = key.sig_alg_for(options.signature_hash.as_deref())?;
    let der = x509::build_csr_with_challenge(&subject, &key, sig_alg, &exts, options.challenge_password.as_deref())?;
    Ok(CsrResult {
        alias: e.alias.clone(),
        subject: x509::name_der_to_string(&subject),
        algorithm: sig_alg.name(),
        csr_pem: to_pem("CERTIFICATE REQUEST", &der),
        sha256_digest: colon_hex(&sha256(&der)),
    })
}

pub fn sign_csr(input: &SignCsrInput, ca: &KeystoreEntry) -> Res<SignedCertificateResult> {
    let der = x509::csr_der_from_bytes(input.csr_pem.as_bytes())?;
    let parts = x509::csr_parts(&der)?;
    let issuer = issuer_from(ca)?;
    if let Some(old) = input.renew_from_pem.as_deref().filter(|p| !p.trim().is_empty()) {
        return renew(input, &parts, &issuer, old);
    }
    enforce_path_length(&issuer.chain, input.is_ca, input.path_len)?;
    let subject = match input.subject_override.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(dn) => x509::encode_dn(&x509::parse_dn(dn)?),
        None => parts.subject_der.clone(),
    };
    let mut san_list: Vec<String> = if input.copy_requested_sans.unwrap_or(true) { parts.sans.clone() } else { vec![] };
    // A name that cannot be written is refused rather than left out without a word. otherName
    // values such as a Windows logon name also grant more than a CA can see from this request.
    let unsupported: Vec<&str> = san_list.iter().map(String::as_str).filter(|s| !["DNS:", "email:", "URI:", "IP:"].iter().any(|p| s.starts_with(p))).collect();
    if !unsupported.is_empty() {
        return Err(format!(
            "the request asks for names Keystore Studio does not copy ({}). Turn off copying the requested names and list the DNS, IP, email or URI names to issue.",
            unsupported.join(", ")
        ));
    }
    san_list.extend(input.sans.iter().cloned());
    let sans = parse_sans(&san_list)?;
    let span = validity_span(input.validity_days, &input.not_before, &input.not_after, Some(&issuer))?;
    let algorithm = keys::public_key_info(&parts.spki)?.algorithm;
    let (ku, eku) = resolve_usages(input, &parts, &algorithm);
    let mut extensions = vec![x509::ext_basic_constraints(input.is_ca, input.path_len)];
    extensions.extend(x509::ext_key_usage(&ku)?);
    extensions.extend(x509::ext_extended_key_usage(&eku)?);
    extensions.extend(x509::ext_subject_alt_name(&sans));
    push_distribution(&mut extensions, &input.crl_distribution_points, &input.ocsp_urls, &input.ca_issuer_urls);
    issueext::apply(&mut extensions, &input.extra, input.is_ca)?;
    let not_copied = parts
        .other_extensions
        .iter()
        // A request for the basic constraints being issued is satisfied.
        .filter(|x| !(x.name == "Basic Constraints" && x.value.starts_with("CA:TRUE") == input.is_ca))
        // Nor is one this issuance sets from its own inputs left out.
        .filter(|x| !extensions.iter().any(|e| oids::oid_str(&e.oid) == x.oid))
        .map(|x| format!("{} ({}{}): {}", x.name, x.oid, if x.critical { ", critical" } else { "" }, x.value))
        .collect();
    let template = CertTemplate { serial: random_serial(), subject_der: subject, not_before: span.not_before, not_after: span.not_after, spki_der: parts.spki, extensions };
    signed_result(template, &issuer, input.signature_hash.as_deref(), span.note, not_copied)
}

/// Signs an existing certificate's subject and key with `ca`: a cross certificate for a CA, or a
/// re-issue of any certificate under another issuer. No proof of possession is involved, because
/// the certificate being replaced is the evidence that the key and name belong together.
pub fn cross_sign(input: &CrossSignInput, ca: &KeystoreEntry) -> Res<SignedCertificateResult> {
    let old = x509::certificates_from_bytes(input.certificate_pem.as_bytes())?.into_iter().next().ok_or("no certificate found")?;
    let issuer = issuer_from(ca)?;
    let info = x509::parse_certificate(&old)?;
    let summary = x509::cert_summary(&old)?;
    let path_len = if info.is_ca { input.path_len.or(info.path_len) } else { None };
    enforce_path_length(&issuer.chain, info.is_ca, path_len)?;
    let span = match input.validity_days {
        Some(days) => validity(days, Some(&issuer))?,
        // The old dates, ending no later than the new CA does.
        None => {
            let not_after = info.not_after.min(issuer.not_after);
            let note = (not_after < info.not_after).then(|| format!("The CA certificate expires before the old certificate did, so this certificate expires on {}.", fmt_date(not_after)));
            Validity { not_before: info.not_before, not_after, note }
        }
    };
    if span.not_after <= now_ts() {
        return Err("the certificate has expired: give it a new validity period".into());
    }
    let mut extensions = x509::copyable_extensions(&old)?;
    // These point at the old issuer.
    extensions.retain(|x| x.oid != oids::EXT_CRL_DISTRIBUTION_POINTS && x.oid != oids::EXT_AUTHORITY_INFO_ACCESS);
    if info.is_ca && input.path_len.is_some() {
        extensions.retain(|x| x.oid != oids::EXT_BASIC_CONSTRAINTS);
        extensions.insert(0, x509::ext_basic_constraints(true, path_len));
    }
    push_distribution(&mut extensions, &input.crl_distribution_points, &input.ocsp_urls, &input.ca_issuer_urls);
    let sig_alg = issuer.key.sig_alg_for(input.signature_hash.as_deref())?;
    let template = CertTemplate { serial: random_serial(), subject_der: summary.subject_raw, not_before: span.not_before, not_after: span.not_after, spki_der: summary.spki, extensions };
    let cert = x509::build_certificate_keeping_ski(template, &Signer { key: &issuer.key, cert_der: Some(&issuer.chain[0]), sig_alg }, x509::subject_key_id_of(&old))?;
    let mut chain_pem = to_pem("CERTIFICATE", &cert);
    for c in &issuer.chain {
        chain_pem.push_str(&to_pem("CERTIFICATE", c));
    }
    Ok(SignedCertificateResult { certificate: x509::parse_certificate(&cert)?, chain_pem, validity_note: span.note, not_copied: vec![] })
}

/// A new certificate for the same key and subject as `old_pem`, with the old extensions.
fn renew(input: &SignCsrInput, parts: &x509::CsrParts, issuer: &Issuer, old_pem: &str) -> Res<SignedCertificateResult> {
    let old = x509::certificates_from_bytes(old_pem.as_bytes())?.remove(0);
    if x509::cert_summary(&old)?.spki != parts.spki {
        return Err("the certificate being renewed is for a different key than the request".into());
    }
    let info = x509::parse_certificate(&old)?;
    enforce_path_length(&issuer.chain, info.is_ca, info.path_len)?;
    let span = validity_span(input.validity_days, &input.not_before, &input.not_after, Some(issuer))?;
    let mut extensions = x509::copyable_extensions(&old)?;
    if !extensions.iter().any(|x| x.oid == oids::EXT_BASIC_CONSTRAINTS) {
        extensions.insert(0, x509::ext_basic_constraints(info.is_ca, info.path_len));
    }
    let choice = input.signature_hash.as_deref().filter(|c| !c.trim().is_empty()).or_else(|| strong_rsa_choice(&info.signature_algorithm));
    let template = CertTemplate { serial: random_serial(), subject_der: parts.subject_der.clone(), not_before: span.not_before, not_after: span.not_after, spki_der: parts.spki.clone(), extensions };
    signed_result(template, issuer, choice, span.note, vec![])
}

/// The form choice matching an existing RSA signature, to sign its replacement the same way. SHA-1 and MD5
/// are not carried forward.
fn strong_rsa_choice(signature_algorithm: &str) -> Option<&'static str> {
    match signature_algorithm {
        "SHA256withRSA" => Some("SHA256"),
        "SHA384withRSA" => Some("SHA384"),
        "SHA512withRSA" => Some("SHA512"),
        "SHA256withRSA/PSS" => Some("SHA256-PSS"),
        "SHA384withRSA/PSS" => Some("SHA384-PSS"),
        "SHA512withRSA/PSS" => Some("SHA512-PSS"),
        _ => None,
    }
}

fn signed_result(template: CertTemplate, issuer: &Issuer, choice: Option<&str>, validity_note: Option<String>, not_copied: Vec<String>) -> Res<SignedCertificateResult> {
    let sig_alg = issuer.key.sig_alg_for(choice)?;
    let cert = x509::build_certificate(template, &Signer { key: &issuer.key, cert_der: Some(&issuer.chain[0]), sig_alg })?;
    let mut chain_pem = to_pem("CERTIFICATE", &cert);
    for c in &issuer.chain {
        chain_pem.push_str(&to_pem("CERTIFICATE", c));
    }
    Ok(SignedCertificateResult { certificate: x509::parse_certificate(&cert)?, chain_pem, validity_note, not_copied })
}

/// Key usage for a certificate issued from a CSR.
///
/// Copying (the default) takes the CSR's request when it has one. Issuing a CA does not copy a
/// server or client request; it uses the CA defaults unless the caller turned copying off and
/// supplied the bits explicitly.
fn resolve_usages(input: &SignCsrInput, parts: &x509::CsrParts, algorithm: &str) -> (Vec<String>, Vec<String>) {
    let copy = input.copy_requested_usages.unwrap_or(true);
    if input.is_ca && copy {
        let ku = if !input.key_usage.is_empty() { input.key_usage.clone() } else { default_key_usage(true, algorithm) };
        return (ku, input.extended_key_usage.clone());
    }
    if !copy {
        let ku = if input.key_usage.is_empty() { default_key_usage(input.is_ca, algorithm) } else { input.key_usage.clone() };
        return (ku, input.extended_key_usage.clone());
    }
    let ku = if !parts.key_usage.is_empty() {
        parts.key_usage.clone()
    } else if !input.key_usage.is_empty() {
        input.key_usage.clone()
    } else {
        default_key_usage(false, algorithm)
    };
    let eku = if !parts.extended_key_usage.is_empty() {
        parts.extended_key_usage.clone()
    } else if !input.extended_key_usage.is_empty() {
        input.extended_key_usage.clone()
    } else {
        default_extended_key_usage(false)
    };
    (ku, eku)
}

/// Installs a CA reply (the signed certificate, optionally with its chain) into a key pair.
pub fn import_ca_reply(e: &KeystoreEntry, reply: &[u8]) -> Res<KeystoreEntry> {
    if e.entry_type != "KeyPair" {
        return Err("a CA reply can only be imported into a key pair entry".into());
    }
    let key = entry::private_key(e)?;
    let mut pool = x509::certificates_from_bytes(reply)?;
    let leaf = pool
        .iter()
        .position(|c| x509::cert_summary(c).map(|s| keys::key_matches_spki(&key, &s.spki)).unwrap_or(false))
        .map(|i| pool.remove(i))
        .ok_or("the CA reply does not contain a certificate for this entry's public key")?;
    pool.extend(entry::chain_der(e)?.into_iter().skip(1));
    let chain = x509::build_chain(&leaf, &pool);
    let mut updated = entry::key_pair_entry(&e.alias, &key.to_pkcs8_der()?, &chain, None)?;
    updated.id = e.id.clone();
    updated.labels = e.labels.clone();
    updated.key_password = e.key_password.clone();
    Ok(updated)
}

/// Imports a private key (PEM/DER, optionally encrypted) with its certificate chain. The key and
/// certificates may come from the same PEM file.
pub fn import_key_pair(alias: &str, key_data: &[u8], key_password: Option<&str>, cert_data: Option<&[u8]>) -> Res<KeystoreEntry> {
    let alias = validate_alias(alias)?;
    let key = PrivateKey::from_bytes(key_data, key_password)?;
    let mut certs = match cert_data {
        Some(d) if !d.is_empty() => x509::certificates_from_bytes(d)?,
        _ => x509::certificates_from_bytes(key_data).unwrap_or_default(),
    };
    if certs.is_empty() {
        return Err("a certificate is required for a key pair entry; select the certificate (or chain) file".into());
    }
    let leaf = certs
        .iter()
        .position(|c| x509::cert_summary(c).map(|s| keys::key_matches_spki(&key, &s.spki)).unwrap_or(false))
        .map(|i| certs.remove(i))
        .ok_or("none of the certificates matches the private key")?;
    let chain = x509::build_chain(&leaf, &certs);
    entry::key_pair_entry(&alias, &key.to_pkcs8_der()?, &chain, None)
}

/// Builds a PKCS#12 (.p12/.pfx) from a certificate, its private key and a passphrase.
///
/// This is the one-shot form of "import the key pair, then export it as PKCS#12": the key and
/// certificate are parsed and matched exactly as [`import_key_pair`] does, so an unmatched pair or
/// a wrong `key_password` is rejected here rather than producing an unusable file. `key_password`
/// decrypts the *input* key when it arrives encrypted; `passphrase` protects the *output* file and
/// is required, since a PKCS#12 holding a private key with no password is not useful.
///
/// Any extra certificates in `key_data`/`cert_data` are ordered into the chain above the leaf.
pub fn build_pkcs12(input: &BuildPkcs12Input) -> Res<Vec<u8>> {
    if input.passphrase.is_empty() {
        return Err("a passphrase is required to protect the PKCS#12 file".into());
    }
    let alias = if input.alias.trim().is_empty() { "1".to_string() } else { validate_alias(&input.alias)? };
    let mut entry = import_key_pair(&alias, &input.key, input.key_password.as_deref(), input.certificate.as_deref())?;
    // The output password protects the key bag; clear any per-entry password carried by the import.
    entry.key_password = None;
    let mac = pkcs12::MacKind::parse(input.mac.as_deref());
    pkcs12::encode_with_mac(std::slice::from_ref(&entry), &input.passphrase, mac)
}

/// Imports trusted certificates. A bundle yields one entry per certificate; aliases are made unique.
pub fn import_trusted_certificates(alias: &str, data: &[u8], existing: &[String]) -> Res<Vec<KeystoreEntry>> {
    let base = validate_alias(alias)?;
    let certs = x509::order_bundle(&x509::certificates_from_bytes(data)?);
    let mut used: std::collections::HashSet<String> = existing.iter().map(|a| a.to_lowercase()).collect();
    let mut out = Vec::new();
    for (i, der) in certs.iter().enumerate() {
        let mut candidate = if i == 0 { base.clone() } else { format!("{base}-{}", i + 1) };
        let mut n = 2;
        while used.contains(&candidate.to_lowercase()) {
            candidate = format!("{base}-{n}");
            n += 1;
        }
        used.insert(candidate.to_lowercase());
        out.push(entry::trusted_cert_entry(&candidate, der, None)?);
    }
    Ok(out)
}

pub fn generate_crl(ca: &KeystoreEntry, next_update_days: u32, crl_number: u64, revoked: &[RevokedCertEntry], signature_hash: Option<&str>) -> Res<CrlInfo> {
    if next_update_days == 0 || next_update_days > 3650 {
        return Err("next update must be between 1 and 3650 days".into());
    }
    let issuer = issuer_from(ca)?;
    let leaf = ca.certificate_chain.first().unwrap();
    if !leaf.key_usage.is_empty() && !leaf.key_usage.iter().any(|k| k == "CRL Sign") {
        return Err(format!("'{}' does not allow CRL signing (cRLSign key usage)", ca.alias));
    }
    let now = now_ts();
    let sig_alg = issuer.key.sig_alg_for(signature_hash)?;
    let der = x509::build_crl(&Signer { key: &issuer.key, cert_der: Some(&issuer.chain[0]), sig_alg }, now, now + next_update_days as i64 * DAY, crl_number, revoked)?;
    let spki = x509::cert_summary(&issuer.chain[0])?.spki;
    x509::parse_crl(&der, Some(&spki))
}

/// Re-keys an entry: new key of the requested type, same subject, lifetime and extensions (name
/// constraints, policies and unknown ones included). Only the key usage bits an RSA key alone can
/// have are dropped for other key types. The certificate is re-issued by `issuer` when given,
/// otherwise self-signed.
pub fn rotate_key(e: &KeystoreEntry, algorithm: &str, key_size: u32, curve: Option<&str>, issuer: Option<&KeystoreEntry>) -> Res<KeystoreEntry> {
    if e.entry_type != "KeyPair" {
        return Err("only key pairs can be rotated".into());
    }
    let chain = entry::chain_der(e)?;
    let leaf_der = chain.first().ok_or("entry has no certificate")?;
    let leaf = x509::parse_certificate(leaf_der)?;
    let summary = x509::cert_summary(leaf_der)?;
    let issuer = issuer.map(issuer_from).transpose()?;
    if let Some(i) = &issuer {
        enforce_path_length(&i.chain, leaf.is_ca, leaf.path_len)?;
    }
    let lifetime_days = ((leaf.not_after - leaf.not_before) / DAY).clamp(1, 36_500) as u32;
    let span = validity(lifetime_days, issuer.as_ref())?;
    let key = PrivateKey::generate(algorithm, key_size, curve)?;
    let mut ku: Vec<String> = leaf.key_usage.iter().filter_map(|l| x509::key_usage_id(l).map(str::to_string)).collect();
    if key.algorithm() != "RSA" {
        ku.retain(|k| k != "keyEncipherment" && k != "dataEncipherment");
    }
    if ku.is_empty() {
        ku = default_key_usage(leaf.is_ca, &key.algorithm());
    }
    let mut extensions = x509::copyable_extensions(leaf_der)?;
    extensions.retain(|x| x.oid != oids::EXT_KEY_USAGE);
    extensions.extend(x509::ext_key_usage(&ku)?);
    if !extensions.iter().any(|x| x.oid == oids::EXT_BASIC_CONSTRAINTS) {
        extensions.insert(0, x509::ext_basic_constraints(leaf.is_ca, leaf.path_len));
    }
    let choice = strong_rsa_choice(&leaf.signature_algorithm);
    let template = CertTemplate { serial: random_serial(), subject_der: summary.subject_raw, not_before: span.not_before, not_after: span.not_after, spki_der: key.public_key_der()?, extensions };
    let (cert, mut new_chain) = match &issuer {
        Some(i) => {
            let sig_alg = i.key.default_sig_alg(None)?;
            (x509::build_certificate(template, &Signer { key: &i.key, cert_der: Some(&i.chain[0]), sig_alg })?, i.chain.clone())
        }
        None => {
            let sig_alg = key.sig_alg_for(choice)?;
            (x509::build_certificate(template, &Signer { key: &key, cert_der: None, sig_alg })?, vec![])
        }
    };
    new_chain.insert(0, cert);
    let mut rotated = entry::key_pair_entry(&e.alias, &key.to_pkcs8_der()?, &new_chain, None)?;
    rotated.id = e.id.clone();
    rotated.labels = e.labels.clone();
    rotated.key_password = e.key_password.clone();
    Ok(rotated)
}

/// Shared fixtures for unit tests in other modules.
#[cfg(test)]
pub mod tests_support {
    pub use super::tests::input;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pbe;

    pub fn input(alias: &str, alg: &str, is_ca: bool) -> GenerateKeyPairInput {
        GenerateKeyPairInput {
            alias: alias.into(),
            algorithm: alg.into(),
            key_size: 2048,
            curve: Some("P-256".into()),
            signature_hash: None,
            subject_dn: String::new(),
            common_name: format!("{alias}.example.com"),
            organization: "Example Org".into(),
            organizational_unit: String::new(),
            locality: String::new(),
            state: String::new(),
            country: "US".into(),
            email: String::new(),
            validity_days: 365,
            is_ca,
            path_len: None,
            sans: vec![format!("{alias}.example.com")],
            key_usage: vec![],
            extended_key_usage: vec![],
            labels: vec![],
            not_before: String::new(),
            not_after: String::new(),
            crl_distribution_points: vec![],
            ocsp_urls: vec![],
            ca_issuer_urls: vec![],
            extra: Default::default(),
        }
    }

    #[test]
    fn full_pki_workflow() {
        let ca = generate_key_pair(&input("root-ca", "ECDSA", true), None).unwrap();
        assert!(ca.certificate_chain[0].is_ca);
        let leaf = generate_key_pair(&input("web", "RSA", false), Some(&ca)).unwrap();
        assert_eq!(leaf.chain_length, 2);
        assert_eq!(leaf.issuer, ca.subject);
        // A non-CA cannot issue.
        assert!(generate_key_pair(&input("x", "Ed25519", false), Some(&leaf)).is_err());

        // CSR -> sign -> import reply
        let requester = generate_key_pair(&input("api", "Ed25519", false), None).unwrap();
        let csr = generate_csr(&requester, &CsrOptions { subject_dn: None, sans: None, signature_hash: None, challenge_password: None }).unwrap();
        let signed = sign_csr(
            &SignCsrInput {
                csr_pem: csr.csr_pem.clone(),
                subject_override: None,
                validity_days: 90,
                is_ca: false,
                path_len: None,
                sans: vec!["10.1.2.3".into()],
                key_usage: vec![],
                extended_key_usage: vec![],
                copy_requested_sans: Some(true),
                copy_requested_usages: None,
                not_before: String::new(),
                not_after: String::new(),
                crl_distribution_points: vec![],
                ocsp_urls: vec![],
                ca_issuer_urls: vec![],
                signature_hash: None,
                renew_from_pem: None,
                extra: Default::default(),
            },
            &ca,
        )
        .unwrap();
        assert_eq!(signed.certificate.sans, vec!["DNS:api.example.com", "IP:10.1.2.3"]);
        let updated = import_ca_reply(&requester, signed.chain_pem.as_bytes()).unwrap();
        assert_eq!(updated.chain_length, 2);
        assert_eq!(updated.issuer, ca.subject);
        // A reply for another key is rejected.
        assert!(import_ca_reply(&leaf, signed.chain_pem.as_bytes()).is_err());

        // CRL
        let crl = generate_crl(&ca, 7, 1, &[RevokedCertEntry { serial_number: leaf.serial_number.clone(), revocation_date: "2026-01-01".into(), reason: "superseded".into() }], None).unwrap();
        assert_eq!(crl.signature_valid, Some(true));

        // Rotation keeps subject and issuer
        let rotated = rotate_key(&leaf, "ECDSA", 0, Some("P-384"), Some(&ca)).unwrap();
        assert_eq!(rotated.subject, leaf.subject);
        assert_eq!(rotated.issuer, ca.subject);
        assert_eq!(rotated.curve.as_deref(), Some("P-384"));
        assert_ne!(rotated.private_key_pem, leaf.private_key_pem);
    }

    #[test]
    fn import_pem_key_and_bundle() {
        let ca = generate_key_pair(&input("ca", "RSA", true), None).unwrap();
        let leaf = generate_key_pair(&input("svc", "ECDSA", false), Some(&ca)).unwrap();
        let pem_bundle = format!("{}{}{}", leaf.private_key_pem.clone().unwrap(), leaf.certificate_chain[1].pem, leaf.certificate_chain[0].pem);
        let imported = import_key_pair("svc", pem_bundle.as_bytes(), None, None).unwrap();
        assert_eq!(imported.chain_length, 2);
        assert_eq!(imported.sha256_fingerprint, leaf.sha256_fingerprint);
        let certs = import_trusted_certificates("chain", pem_bundle.as_bytes(), &["chain".into()]).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].alias, "chain-2");
    }

    #[test]
    fn build_pkcs12_from_cert_key_and_passphrase() {
        // Produce a key pair, then feed its certificate + private key back in as separate PEM
        // files, which is exactly what a user has on disk.
        let src = generate_key_pair(&input("svc", "RSA", false), None).unwrap();
        let key_pem = src.private_key_pem.clone().unwrap();
        let cert_pem = to_pem("CERTIFICATE", &entry::chain_der(&src).unwrap()[0]);

        let mk = |passphrase: &str, key: &str, cert: Option<&str>, key_pw: Option<&str>| BuildPkcs12Input {
            alias: "svc".into(),
            key: key.as_bytes().to_vec(),
            certificate: cert.map(|c| c.as_bytes().to_vec()),
            key_password: key_pw.map(String::from),
            passphrase: passphrase.into(),
            mac: None,
        };

        let der = build_pkcs12(&mk("secret-pw", &key_pem, Some(&cert_pem), None)).unwrap();

        // It must be a real PKCS#12 readable under the passphrase, carrying the key and the cert.
        let back = pkcs12::decode(&der, "secret-pw").unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].alias, "svc");
        assert_eq!(back[0].entry_type, "KeyPair");
        assert_eq!(back[0].sha256_fingerprint, src.sha256_fingerprint);
        assert!(back[0].private_key_pem.is_some(), "the private key must be present");

        // The wrong passphrase must not open it.
        assert!(pkcs12::decode(&der, "wrong-pw").is_err());

        // A passphrase is required.
        assert!(build_pkcs12(&mk("", &key_pem, Some(&cert_pem), None)).is_err());

        // A certificate is required: a key on its own is not a key pair.
        assert!(build_pkcs12(&mk("pw", &key_pem, None, None)).is_err());

        // A certificate that does not match the key is rejected rather than silently written.
        let other = generate_key_pair(&input("other", "RSA", false), None).unwrap();
        let other_cert = to_pem("CERTIFICATE", &entry::chain_der(&other).unwrap()[0]);
        assert!(build_pkcs12(&mk("pw", &key_pem, Some(&other_cert), None)).is_err());

        // An encrypted input key works when its own password is supplied, and fails without it.
        let enc = to_pem("ENCRYPTED PRIVATE KEY", &pbe::encrypt_pkcs8("key-pw", &entry::private_key_der(&src).unwrap(), pbe::DEFAULT_ITERATIONS).unwrap());
        let from_enc = build_pkcs12(&mk("out-pw", &enc, Some(&cert_pem), Some("key-pw"))).unwrap();
        assert_eq!(pkcs12::decode(&from_enc, "out-pw").unwrap()[0].sha256_fingerprint, src.sha256_fingerprint);
        assert!(build_pkcs12(&mk("out-pw", &enc, Some(&cert_pem), Some("nope"))).is_err());

        // A blank alias is allowed and defaults; a chain above the leaf is preserved.
        let blank = BuildPkcs12Input { alias: "  ".into(), ..mk("pw", &key_pem, Some(&cert_pem), None) };
        assert_eq!(pkcs12::decode(&build_pkcs12(&blank).unwrap(), "pw").unwrap()[0].alias, "1");

        // PBMAC1 is selectable and still round-trips.
        let pb = BuildPkcs12Input { mac: Some("pbmac1".into()), ..mk("pw", &key_pem, Some(&cert_pem), None) };
        assert_eq!(pkcs12::decode(&build_pkcs12(&pb).unwrap(), "pw").unwrap().len(), 1);
    }

    #[test]
    fn build_pkcs12_keeps_the_issuer_chain() {
        // A leaf signed by a CA, handed in as a two-certificate PEM bundle.
        let ca = generate_key_pair(&input("ca", "RSA", true), None).unwrap();
        let leaf = generate_key_pair(&input("leaf", "RSA", false), Some(&ca)).unwrap();
        let bundle: String = entry::chain_der(&leaf).unwrap().iter().map(|c| to_pem("CERTIFICATE", c)).collect();
        assert!(leaf.chain_length >= 2, "the generated leaf should already carry its issuer");

        let der = build_pkcs12(&BuildPkcs12Input {
            alias: "leaf".into(),
            key: leaf.private_key_pem.clone().unwrap().into_bytes(),
            certificate: Some(bundle.into_bytes()),
            key_password: None,
            passphrase: "pw".into(),
            mac: None,
        })
        .unwrap();

        let back = pkcs12::decode(&der, "pw").unwrap();
        let kp = back.iter().find(|e| e.entry_type == "KeyPair").unwrap();
        assert_eq!(kp.chain_length, leaf.chain_length, "the full chain must survive the round trip");
    }

    #[test]
    fn secret_key_validation() {
        let ok = generate_secret_key(&GenerateSecretKeyInput { alias: "k".into(), algorithm: "AES".into(), key_size: 256, custom_hex: None, labels: vec![] }).unwrap();
        assert_eq!(ok.key_size, 256);
        assert!(generate_secret_key(&GenerateSecretKeyInput { alias: "k".into(), algorithm: "AES".into(), key_size: 100, custom_hex: None, labels: vec![] }).is_err());
        let custom = generate_secret_key(&GenerateSecretKeyInput {
            alias: "k".into(),
            algorithm: "HmacSHA256".into(),
            key_size: 0,
            custom_hex: Some("00112233445566778899aabbccddeeff".into()),
            labels: vec![],
        })
        .unwrap();
        assert_eq!(custom.key_size, 128);
        assert!(generate_secret_key(&GenerateSecretKeyInput { alias: "".into(), algorithm: "AES".into(), key_size: 128, custom_hex: None, labels: vec![] }).is_err());
        assert!(!ok.is_post_quantum && !ok.is_weak);
        let blowfish =
            generate_secret_key(&GenerateSecretKeyInput { alias: "bf".into(), algorithm: "Blowfish".into(), key_size: 0, custom_hex: Some("00112233445566778899aabbccddeeff".into()), labels: vec![] })
                .unwrap();
        assert!(blowfish.is_weak && blowfish.weak_reasons.iter().any(|r| r.contains("deprecated")));
        assert!(!blowfish.is_post_quantum);
        let hmac = crate::entry::secret_key_entry("mac", "HmacSHA1", &[1u8; 20], None);
        assert!(hmac.is_weak && hmac.weak_reasons.iter().any(|r| r.contains("deprecated MAC")));
        let password = crate::entry::secret_key_entry("db", crate::pkcs12::PASSWORD_ALGORITHM, b"s3cret", None);
        assert!(!password.is_weak && password.subject == "Stored password");
    }

    #[test]
    fn ec_server_certificate_omits_key_encipherment_and_client_auth() {
        let mut input = input("web", "ECDSA", false);
        input.key_usage = vec!["digitalSignature".into()];
        input.extended_key_usage = vec!["serverAuth".into()];
        let entry = generate_key_pair(&input, None).unwrap();
        let leaf = &entry.certificate_chain[0];
        assert_eq!(leaf.key_usage, vec!["Digital Signature"]);
        assert_eq!(leaf.extended_key_usage, vec!["TLS Web Server Authentication"]);
    }

    #[test]
    fn code_signing_csr_is_issued_as_code_signing() {
        let mut request = input("signer", "ECDSA", false);
        request.key_usage = vec!["digitalSignature".into()];
        request.extended_key_usage = vec!["codeSigning".into()];
        request.sans.clear();
        let requester = generate_key_pair(&request, None).unwrap();
        let ca = generate_key_pair(&input("ca", "ECDSA", true), None).unwrap();
        let csr = generate_csr(&requester, &CsrOptions { subject_dn: None, sans: None, signature_hash: None, challenge_password: None }).unwrap();
        let parsed = crate::x509::parse_csr(crate::x509::csr_der_from_bytes(csr.csr_pem.as_bytes()).unwrap().as_slice()).unwrap();
        assert_eq!(parsed.key_usage, vec!["digitalSignature"]);
        assert_eq!(parsed.extended_key_usage, vec!["codeSigning"]);
        let signed = sign_csr(
            &SignCsrInput {
                csr_pem: csr.csr_pem,
                subject_override: None,
                validity_days: 30,
                is_ca: false,
                path_len: None,
                sans: vec![],
                key_usage: vec![],
                extended_key_usage: vec![],
                copy_requested_sans: Some(true),
                copy_requested_usages: None,
                not_before: String::new(),
                not_after: String::new(),
                crl_distribution_points: vec![],
                ocsp_urls: vec![],
                ca_issuer_urls: vec![],
                signature_hash: None,
                renew_from_pem: None,
                extra: Default::default(),
            },
            &ca,
        )
        .unwrap();
        assert_eq!(signed.certificate.key_usage, vec!["Digital Signature"]);
        assert_eq!(signed.certificate.extended_key_usage, vec!["Code Signing"]);
        assert!(signed.validity_note.is_none());
    }

    #[test]
    fn ca_constraints_and_clamped_validity() {
        let mut root = input("root", "ECDSA", true);
        root.path_len = Some(0);
        root.validity_days = 30;
        let ca = generate_key_pair(&root, None).unwrap();

        let mut sub = input("sub", "ECDSA", true);
        sub.path_len = Some(0);
        let err = generate_key_pair(&sub, Some(&ca)).unwrap_err();
        assert!(err.contains("path length"), "{err}");

        let leaf = generate_key_pair(&input("web", "ECDSA", false), Some(&ca)).unwrap();
        assert!(!leaf.certificate_chain[0].is_ca);
        assert!(leaf.certificate_chain[0].not_after <= ca.certificate_chain[0].not_after);

        let (issued, note) = issue_key_pair(&input("wide", "ECDSA", false), Some(&ca)).unwrap();
        let note = note.expect("lifetime should be clamped to the CA");
        assert!(note.contains("expires sooner"), "{note}");
        assert_eq!(crate::util::fmt_date(issued.certificate_chain[0].not_after), crate::util::fmt_date(ca.certificate_chain[0].not_after));

        let mut future = ca.clone();
        future.certificate_chain[0].not_before = crate::util::now_ts() + 86_400;
        future.certificate_chain[0].valid_from = "2099-01-01 00:00".into();
        let err = generate_key_pair(&input("early", "ECDSA", false), Some(&future)).unwrap_err();
        assert!(err.contains("not valid yet"), "{err}");

        let mut room = input("room", "ECDSA", true);
        room.path_len = Some(1);
        room.validity_days = 365;
        let parent = generate_key_pair(&room, None).unwrap();
        let mut child = input("child", "ECDSA", true);
        child.path_len = Some(0);
        assert!(generate_key_pair(&child, Some(&parent)).is_ok());
        child.path_len = Some(1);
        assert!(generate_key_pair(&child, Some(&parent)).unwrap_err().contains("below 1"));
    }
}
