//! Authenticode signature inspection for Windows PE files (.exe, .dll, .sys, .efi): the digest of
//! the file as signed, the PKCS#7 signature over it, the signer's certificates, timestamps and
//! nested signatures. Nothing is signed, and no trust or revocation decision is made: "verified"
//! means the file is what the named certificate signed.
//!
//! Catalogue signatures (`.cat`), MSI, CAB and script signatures are not handled.

use crate::cms;
use crate::model::{CertificateInfo, TimestampInfo};
use crate::pbe::{self, HashAlg};
use crate::tsa;
use crate::util::{Res, check_der_lengths, upper_hex};
use serde::Serialize;
use sha2::Digest;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const SPC_INDIRECT_DATA: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 2, 1, 4];
const NESTED_SIGNATURE: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 2, 4, 1];
/// An RFC 3161 token as Microsoft's tools attach it.
const MS_TIMESTAMP: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 3, 3, 1];
/// The older countersignature timestamp.
const COUNTER_SIGNATURE: &[u64] = &[1, 2, 840, 113549, 1, 9, 6];

const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_CERT_TABLE: u64 = 16 * 1024 * 1024;
const MAX_SIGNATURES: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub struct Signature {
    /// The file digest matches the signed one, and the signature over it verifies.
    pub verified: bool,
    /// Verified, but the signer's certificate has expired with no timestamp to cover it.
    pub expired: bool,
    pub problems: Vec<String>,
    pub digest_algorithm: String,
    /// The digest the signature vouches for, and the file's.
    pub signed_digest: String,
    pub file_digest: String,
    pub signer_subject: String,
    pub signature_algorithm: String,
    /// The signer's certificate first, then the others the signature carries.
    pub certificates: Vec<CertificateInfo>,
    pub timestamp: Option<TimestampInfo>,
    pub notes: Vec<String>,
    /// Carried inside another signature (a second digest algorithm, usually).
    pub nested: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// "PE32" or "PE32+".
    pub kind: String,
    /// `verified`, `expired` (intact, but see the signature), `failed` or `unsigned`.
    pub status: &'static str,
    pub message: String,
    pub signatures: Vec<Signature>,
}

struct Pe {
    plus: bool,
    checksum_at: u64,
    /// The data directory entry that locates the certificate table.
    directory_at: u64,
    header_size: u64,
    /// (offset, length) of each section's raw data, in file order.
    sections: Vec<(u64, u64)>,
    /// (offset, length) of the certificate table.
    certificates: Option<(u64, u64)>,
    size: u64,
}

fn invalid(what: impl std::fmt::Display) -> String {
    format!("not a readable PE file: {what}")
}

fn read_at(file: &mut File, offset: u64, len: usize) -> Res<Vec<u8>> {
    let mut out = vec![0u8; len];
    file.seek(SeekFrom::Start(offset)).map_err(invalid)?;
    file.read_exact(&mut out).map_err(|_| invalid("it is truncated"))?;
    Ok(out)
}

fn le16(data: &[u8], at: usize) -> u64 {
    data.get(at..at + 2).map(|b| u64::from(u16::from_le_bytes([b[0], b[1]]))).unwrap_or(0)
}

fn le32(data: &[u8], at: usize) -> u64 {
    data.get(at..at + 4).map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))).unwrap_or(0)
}

fn parse_pe(file: &mut File) -> Res<Pe> {
    let size = file.metadata().map_err(invalid)?.len();
    if size > MAX_FILE {
        return Err(invalid("it is larger than 2 GB"));
    }
    let dos = read_at(file, 0, 64.min(size as usize))?;
    if !dos.starts_with(b"MZ") || dos.len() < 64 {
        return Err(invalid("it does not start with MZ"));
    }
    let pe_at = le32(&dos, 60);
    let coff = read_at(file, pe_at, 24)?;
    if &coff[..4] != b"PE\0\0" {
        return Err(invalid("there is no PE header"));
    }
    let section_count = le16(&coff, 6) as usize;
    let optional_len = le16(&coff, 20) as usize;
    let optional_at = pe_at + 24;
    let optional = read_at(file, optional_at, optional_len)?;
    let plus = match le16(&optional, 0) {
        0x10b => false,
        0x20b => true,
        _ => return Err(invalid("the optional header is of an unknown kind")),
    };
    let directories = if plus { 112 } else { 96 };
    // The certificate table is the fifth data directory.
    if optional_len < directories + 5 * 8 || le32(&optional, directories - 4) < 5 {
        return Err(invalid("the header has no certificate table entry"));
    }
    let directory = directories + 4 * 8;
    let (table_at, table_len) = (le32(&optional, directory), le32(&optional, directory + 4));
    let header_size = le32(&optional, 60);
    if header_size > size || header_size < optional_at + directory as u64 + 8 {
        return Err(invalid("the stated header size is impossible"));
    }
    if section_count > 1000 {
        return Err(invalid("it has too many sections"));
    }
    let table = read_at(file, optional_at + optional_len as u64, section_count * 40)?;
    let mut sections: Vec<(u64, u64)> = table.chunks(40).map(|s| (le32(s, 20), le32(s, 16))).filter(|(_, len)| *len > 0).collect();
    sections.sort_unstable();
    if sections.iter().any(|(at, len)| at + len > size) {
        return Err(invalid("a section runs past the end of the file"));
    }
    // Sections may not overlap one another or the headers: bytes would be counted twice and others
    // left out.
    let mut end = header_size;
    for (at, len) in &sections {
        if *at < end {
            return Err(invalid("sections overlap"));
        }
        end = at + len;
    }
    let certificates = if table_at == 0 || table_len == 0 {
        None
    } else {
        // It has to be the last thing in the file, or whatever follows it would go unsigned.
        if table_at < end || table_len > MAX_CERT_TABLE || table_at + table_len != size {
            return Err(invalid("the certificate table is not at the end of the file, so part of the file would be unsigned"));
        }
        Some((table_at, table_len))
    };
    Ok(Pe { plus, checksum_at: optional_at + 64, directory_at: optional_at + directory as u64, header_size, sections, certificates, size })
}

/// The Authenticode digest: the file without its checksum, certificate table entry and
/// certificate table.
fn digest<D: Digest>(file: &mut File, pe: &Pe) -> Res<Vec<u8>> {
    let mut h = D::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut feed = |file: &mut File, from: u64, to: u64, h: &mut D| -> Res<()> {
        file.seek(SeekFrom::Start(from)).map_err(invalid)?;
        let mut left = to.saturating_sub(from);
        while left > 0 {
            let take = left.min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..take]).map_err(|_| invalid("it is truncated"))?;
            h.update(&buffer[..take]);
            left -= take as u64;
        }
        Ok(())
    };
    feed(file, 0, pe.checksum_at, &mut h)?;
    feed(file, pe.checksum_at + 4, pe.directory_at, &mut h)?;
    feed(file, pe.directory_at + 8, pe.header_size, &mut h)?;
    let mut hashed = pe.header_size;
    for (at, len) in &pe.sections {
        feed(file, *at, at + len, &mut h)?;
        hashed += len;
    }
    // Data after the last section, up to the certificate table.
    let end = pe.certificates.map_or(pe.size, |(at, _)| at);
    feed(file, hashed.min(end), end, &mut h)?;
    Ok(h.finalize().to_vec())
}

fn file_digest(file: &mut File, pe: &Pe, hash: HashAlg) -> Res<Vec<u8>> {
    match hash {
        HashAlg::Sha1 => digest::<sha1::Sha1>(file, pe),
        HashAlg::Sha224 => digest::<sha2::Sha224>(file, pe),
        HashAlg::Sha256 => digest::<sha2::Sha256>(file, pe),
        HashAlg::Sha384 => digest::<sha2::Sha384>(file, pe),
        HashAlg::Sha512 => digest::<sha2::Sha512>(file, pe),
    }
}

/// `SpcIndirectDataContent`'s `messageDigest`, from the content octets of the structure.
fn indirect_digest(content: &[u8]) -> Res<(Vec<u64>, Vec<u8>)> {
    yasna::parse_ber(&cms::sequence_of(content), |r| {
        r.read_sequence(|r| {
            r.next().read_der()?;
            r.next().read_sequence(|r| {
                let alg = pbe::read_algorithm_id(r.next())?;
                let value = r.next().read_bytes()?;
                Ok((alg.oid, value))
            })
        })
    })
    .map_err(|_| "the signed statement is not an Authenticode digest".to_string())
}

/// One PKCS#7 signature, and the signatures nested in it.
fn signature(file: &mut File, pe: &Pe, der: &[u8], nested: bool, out: &mut Vec<Signature>) -> Res<()> {
    check_der_lengths(der)?;
    let signed = cms::signed_content(der)?;
    if signed.content_type != SPC_INDIRECT_DATA {
        return Err("the PKCS#7 structure signs something other than a file digest".into());
    }
    let content = signed.content.clone().ok_or("the signature carries no digest")?;
    let (oid, expected) = indirect_digest(&content)?;
    let hash = HashAlg::from_digest_oid(&oid).ok_or("the file digest algorithm is not supported (MD5 signatures are not accepted)")?;
    let actual = file_digest(file, pe, hash)?;
    let verification = cms::verify(der, None, &[])?;
    let mut problems = Vec::new();
    if actual != expected {
        problems.push("the file was changed after signing: its digest differs from the signed one".to_string());
    }
    let signer = verification.signers.first().ok_or("the structure holds no signature")?;
    if verification.signers.len() != 1 {
        problems.push("an Authenticode signature has exactly one signer".into());
    }
    let mut notes = Vec::new();
    let timestamp = signed.unsigned_attribute(MS_TIMESTAMP).map(|token| match tsa::verify_token(&token, &signed.signature) {
        Ok(t) => t.info(true, None),
        Err(err) => match tsa::describe_any_token(&token) {
            Ok(t) => t.info(false, Some(err)),
            Err(_) => TimestampInfo {
                time: String::new(),
                authority: String::new(),
                serial_number: String::new(),
                hash_algorithm: String::new(),
                policy: None,
                valid: false,
                error: Some(err),
                chain_trusted: None,
            },
        },
    });
    if timestamp.is_none() && signed.unsigned_attribute(COUNTER_SIGNATURE).is_some() {
        notes.push("there is an older-style countersignature timestamp, which is not checked here".to_string());
    }
    // The subject of the signer, found among the certificates by the name the signature gives.
    let mut certificates = verification.certificates.clone();
    if let Some(i) = certificates.iter().position(|c| c.subject == signer.subject) {
        let leaf = certificates.remove(i);
        certificates.insert(0, leaf);
    }
    // The CMS check refuses an expired signer only after the signature itself has verified.
    let mut expired = false;
    if !signer.signature_valid {
        let error = signer.error.clone().unwrap_or_else(|| "the signature does not verify".into());
        if error.starts_with("signer certificate") && error.contains("expired") {
            let covered = certificates
                .first()
                .zip(timestamp.as_ref())
                .is_some_and(|(c, t)| t.valid && crate::util::parse_naive_datetime(t.time.trim_end_matches(" UTC")).is_some_and(|at| at.ts() >= c.not_before && at.ts() <= c.not_after));
            if !covered {
                expired = true;
                notes.push(format!("{error}, and no verified timestamp shows the file was signed before that"));
            }
        } else {
            problems.push(error);
        }
    }
    if signer.content_digest_valid != Some(true) {
        problems.push("the signed statement was changed after signing".into());
    }
    if hash == HashAlg::Sha1 {
        notes.push("the file digest is SHA-1, which Windows no longer accepts for new signatures".into());
    }
    out.push(Signature {
        verified: problems.is_empty(),
        expired,
        problems,
        digest_algorithm: hash.name().into(),
        signed_digest: upper_hex(&expected),
        file_digest: upper_hex(&actual),
        signer_subject: signer.subject.clone(),
        signature_algorithm: signer.signature_algorithm.clone(),
        certificates,
        timestamp,
        notes,
        nested,
    });
    if !nested {
        for inner in signed.unsigned_attribute_values(NESTED_SIGNATURE).into_iter().take(MAX_SIGNATURES) {
            if out.len() >= MAX_SIGNATURES {
                break;
            }
            signature(file, pe, &inner, true, out)?;
        }
    }
    Ok(())
}

/// The PKCS#7 blobs of the certificate table.
fn table_entries(table: &[u8]) -> Res<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= table.len() {
        let len = le32(table, at) as usize;
        if len < 8 || len > table.len() - at {
            return Err(invalid("a certificate table entry has an impossible length"));
        }
        // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        if le16(table, at + 6) == 2 {
            out.push(&table[at + 8..at + len]);
        }
        at += len.next_multiple_of(8);
        if out.len() > MAX_SIGNATURES {
            return Err(invalid("too many signatures"));
        }
    }
    Ok(out)
}

pub fn verify(path: &str) -> Res<Report> {
    let mut file = File::open(path).map_err(|err| format!("cannot open {path}: {err}"))?;
    let pe = parse_pe(&mut file)?;
    let kind = if pe.plus { "PE32+" } else { "PE32" }.to_string();
    let unsigned = |kind: String| Report {
        kind,
        status: "unsigned",
        message: "This file carries no embedded signature. Windows files can also be signed through a separate catalogue, which is not checked here.".into(),
        signatures: vec![],
    };
    let Some((at, len)) = pe.certificates else { return Ok(unsigned(kind)) };
    let table = read_at(&mut file, at, len as usize)?;
    let entries = table_entries(&table)?;
    if entries.is_empty() {
        return Ok(unsigned(kind));
    }
    let mut signatures = Vec::new();
    for entry in entries {
        // The entry is padded after the DER structure.
        let der = cms::first_element(entry).ok_or_else(|| invalid("the signature is not DER"))?;
        signature(&mut file, &pe, der, false, &mut signatures)?;
    }
    let verified = signatures.iter().all(|s| s.verified);
    let who = signatures.first().map(|s| crate::x509::cn_of(&s.signer_subject)).unwrap_or_default();
    let (status, message) = if !verified {
        ("failed", signatures.iter().flat_map(|s| s.problems.first()).next().cloned().unwrap_or_else(|| "Verification failed.".into()))
    } else if signatures.iter().all(|s| s.expired) {
        ("expired", format!("The file is as signed by '{who}', but that certificate has expired and no timestamp covers the signature."))
    } else {
        ("verified", format!("Verified: the file is as signed by '{who}'. Whether Windows trusts that certificate is not decided here."))
    };
    Ok(Report { kind, status, message, signatures })
}
