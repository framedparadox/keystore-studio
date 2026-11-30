//! Android APK signature verification: the JAR signature (scheme v1, see [`crate::jarverify`]) and
//! the APK Signing Block's schemes v2, v3 and v3.1, as `apksigner verify` checks them. Scheme v4
//! (the separate `.idsig` file) and source stamps are not checked. Nothing is signed here.
//!
//! The verdict is strict: every scheme the file carries must verify, and a scheme that another one
//! announces must be there. Android itself looks only at the newest scheme a release knows, so a
//! file refused here may still install on some versions. Whether a signer should be trusted is not
//! decided: Android trusts whoever signed the first version it installed.

use crate::jarverify;
use crate::keys::{self, SigAlg};
use crate::model::CertificateInfo;
use crate::pbe::HashAlg;
use crate::util::{Res, upper_hex};
use crate::x509;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const EOCD: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;
const V31_ID: u32 = 0x1b93_ad61;
/// v2 attribute: a newer scheme signed this file too, so it must still be there.
const ATTR_STRIPPING_PROTECTION: u32 = 0xbeef_f00d;
/// v3 attributes: the signer's history of keys, and the first release that reads the v3.1 block.
const ATTR_LINEAGE: u32 = 0x3ba0_6f8c;
const ATTR_ROTATION_MIN_SDK: u32 = 0x559f_8b02;

const MAX_APK: u64 = 4 * 1024 * 1024 * 1024;
const MAX_BLOCK: u64 = 32 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY: u64 = 128 * 1024 * 1024;
const MAX_SIGNERS: usize = 10;
const CHUNK: usize = 1024 * 1024;
const PAGE: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct Signer {
    /// The signer's certificate first.
    pub certificates: Vec<CertificateInfo>,
    pub algorithms: Vec<String>,
    /// Android releases this signer covers (v3).
    pub min_sdk: Option<u32>,
    pub max_sdk: Option<u32>,
    /// Subjects of the earlier signing certificates, oldest first, ending with this signer (v3).
    pub lineage: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scheme {
    /// "v1", "v2", "v3" or "v3.1".
    pub scheme: &'static str,
    /// `verified`, `failed` or `absent`.
    pub status: &'static str,
    pub problems: Vec<String>,
    pub signers: Vec<Signer>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub verified: bool,
    pub message: String,
    pub schemes: Vec<Scheme>,
    pub warnings: Vec<String>,
}

/// Where the parts of the file are.
struct Layout {
    /// Start of the APK Signing Block, when there is one.
    block_start: Option<u64>,
    pairs: Vec<(u32, Vec<u8>)>,
    cd_offset: u64,
    cd_len: u64,
    eocd: Vec<u8>,
}

fn invalid(what: impl std::fmt::Display) -> String {
    format!("not a readable APK: {what}")
}

fn read_at(file: &mut File, offset: u64, len: usize) -> Res<Vec<u8>> {
    let mut out = vec![0u8; len];
    file.seek(SeekFrom::Start(offset)).map_err(invalid)?;
    file.read_exact(&mut out).map_err(|_| invalid("it is truncated"))?;
    Ok(out)
}

fn le32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn le64(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

fn layout(file: &mut File) -> Res<Layout> {
    let size = file.metadata().map_err(invalid)?.len();
    if size > MAX_APK {
        return Err(invalid("it is larger than 4 GB"));
    }
    // The end of central directory record: 22 bytes plus a comment of at most 65535, ending the
    // file exactly.
    let tail_len = size.min(22 + 65535);
    let tail = read_at(file, size - tail_len, tail_len as usize)?;
    let at = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&i| tail[i..].starts_with(&EOCD) && u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize == tail.len() - i - 22)
        .ok_or_else(|| invalid("no ZIP end record"))?;
    let eocd = tail[at..].to_vec();
    let eocd_offset = size - tail_len + at as u64;
    let (cd_len, cd_offset) = (u64::from(le32(&eocd, 12).unwrap_or(0)), u64::from(le32(&eocd, 16).unwrap_or(0)));
    if cd_offset == u64::from(u32::MAX) {
        return Err(invalid("ZIP64 archives are not supported"));
    }
    if cd_offset.checked_add(cd_len) != Some(eocd_offset) {
        return Err(invalid("the central directory does not end where the end record starts"));
    }
    if cd_len == 0 {
        return Err(invalid("the archive holds no files"));
    }
    if cd_len > MAX_CENTRAL_DIRECTORY {
        return Err(invalid("the central directory is too large"));
    }
    let mut found = Layout { block_start: None, pairs: Vec::new(), cd_offset, cd_len, eocd };
    if cd_offset < 32 {
        return Ok(found);
    }
    let footer = read_at(file, cd_offset - 24, 24)?;
    if &footer[8..] != MAGIC {
        return Ok(found);
    }
    let block_size = le64(&footer, 0).unwrap_or(0);
    if !(24..=MAX_BLOCK).contains(&block_size) || block_size + 8 > cd_offset {
        return Err(invalid("the APK Signing Block has an impossible size"));
    }
    let start = cd_offset - block_size - 8;
    let block = read_at(file, start, (block_size + 8) as usize)?;
    if le64(&block, 0) != Some(block_size) {
        return Err(invalid("the two sizes of the APK Signing Block differ"));
    }
    let mut pairs = &block[8..block.len() - 24];
    while !pairs.is_empty() {
        let len = le64(pairs, 0).filter(|l| *l >= 4 && *l <= (pairs.len() - 8) as u64).ok_or_else(|| invalid("a damaged entry in the APK Signing Block"))? as usize;
        let id = le32(pairs, 8).ok_or_else(|| invalid("a damaged entry in the APK Signing Block"))?;
        found.pairs.push((id, pairs[12..8 + len].to_vec()));
        pairs = &pairs[8 + len..];
    }
    found.block_start = Some(start);
    Ok(found)
}

// ------------------------------------------------------------------------------------------------
// Length-prefixed structures
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Slice<'a>(&'a [u8]);

impl<'a> Slice<'a> {
    fn u32(&mut self) -> Res<u32> {
        let v = le32(self.0, 0).ok_or("a structure in the signing block is cut short")?;
        self.0 = &self.0[4..];
        Ok(v)
    }

    /// A value prefixed by its length.
    fn lp(&mut self) -> Res<Slice<'a>> {
        let len = self.u32()? as usize;
        if len > self.0.len() {
            return Err("a length in the signing block runs past its structure".into());
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(Slice(head))
    }

    /// Every length-prefixed element of this sequence.
    fn items(mut self) -> Res<Vec<Slice<'a>>> {
        let mut out = Vec::new();
        while !self.0.is_empty() {
            out.push(self.lp()?);
            if out.len() > 100 {
                return Err("a list in the signing block is implausibly long".into());
            }
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------------------
// Algorithms and content digests
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContentDigest {
    Sha256,
    Sha512,
    VeritySha256,
}

/// (signature algorithm, content digest, name) for an APK signature algorithm identifier.
fn algorithm(id: u32) -> Option<(SigAlg, ContentDigest, &'static str)> {
    use ContentDigest::{Sha256 as C256, Sha512 as C512, VeritySha256 as Verity};
    let pss = |hash: HashAlg| SigAlg::RsaPss { hash, salt_len: hash.output_len() };
    Some(match id {
        0x0101 => (pss(HashAlg::Sha256), C256, "RSA-PSS with SHA-256"),
        0x0102 => (pss(HashAlg::Sha512), C512, "RSA-PSS with SHA-512"),
        0x0103 => (SigAlg::Rsa(HashAlg::Sha256), C256, "RSA PKCS#1 v1.5 with SHA-256"),
        0x0104 => (SigAlg::Rsa(HashAlg::Sha512), C512, "RSA PKCS#1 v1.5 with SHA-512"),
        0x0201 => (SigAlg::Ecdsa(HashAlg::Sha256), C256, "ECDSA with SHA-256"),
        0x0202 => (SigAlg::Ecdsa(HashAlg::Sha512), C512, "ECDSA with SHA-512"),
        0x0301 => (SigAlg::Dsa(HashAlg::Sha256), C256, "DSA with SHA-256"),
        0x0421 => (SigAlg::Rsa(HashAlg::Sha256), Verity, "RSA PKCS#1 v1.5 with SHA-256 (verity)"),
        0x0423 => (SigAlg::Ecdsa(HashAlg::Sha256), Verity, "ECDSA with SHA-256 (verity)"),
        0x0425 => (SigAlg::Dsa(HashAlg::Sha256), Verity, "DSA with SHA-256 (verity)"),
        _ => return None,
    })
}

/// The content digests, computed once however many signers ask.
struct Content<'a> {
    file: &'a mut File,
    layout: &'a Layout,
    cache: Vec<(ContentDigest, Vec<u8>)>,
}

impl Content<'_> {
    /// The end record as it was signed: pointing at the signing block, where the central directory
    /// was before the block was inserted.
    fn eocd(&self) -> Vec<u8> {
        let mut eocd = self.layout.eocd.clone();
        eocd[16..20].copy_from_slice(&(self.layout.block_start.unwrap_or(0) as u32).to_le_bytes());
        eocd
    }

    fn digest(&mut self, kind: ContentDigest) -> Res<Vec<u8>> {
        if let Some((_, d)) = self.cache.iter().find(|(k, _)| *k == kind) {
            return Ok(d.clone());
        }
        let d = match kind {
            ContentDigest::Sha256 => self.chunked::<Sha256>()?,
            ContentDigest::Sha512 => self.chunked::<Sha512>()?,
            ContentDigest::VeritySha256 => self.verity()?,
        };
        self.cache.push((kind, d.clone()));
        Ok(d)
    }

    /// The signed sections in order: the entries, the central directory and the end record, each
    /// handed over in pieces of at most `piece` bytes that do not cross a section boundary.
    fn sections(&mut self, piece: usize, mut each: impl FnMut(&[u8])) -> Res<()> {
        let start = self.layout.block_start.ok_or("there is no signing block")?;
        for (offset, len) in [(0, start), (self.layout.cd_offset, self.layout.cd_len)] {
            self.file.seek(SeekFrom::Start(offset)).map_err(invalid)?;
            let mut left = len;
            let mut buffer = vec![0u8; piece];
            while left > 0 {
                let take = left.min(piece as u64) as usize;
                self.file.read_exact(&mut buffer[..take]).map_err(|_| invalid("it is truncated"))?;
                each(&buffer[..take]);
                left -= take as u64;
            }
        }
        let eocd = self.eocd();
        eocd.chunks(piece).for_each(each);
        Ok(())
    }

    fn chunked<D: Digest>(&mut self) -> Res<Vec<u8>> {
        let mut digests = Vec::new();
        let mut count = 0u32;
        self.sections(CHUNK, |chunk| {
            let mut h = D::new();
            h.update([0xa5]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            digests.extend_from_slice(&h.finalize());
            count += 1;
        })?;
        let mut top = D::new();
        top.update([0x5a]);
        top.update(count.to_le_bytes());
        top.update(&digests);
        Ok(top.finalize().to_vec())
    }

    /// The root of the fs-verity style Merkle tree over the same sections taken as one stream, with
    /// an all-zero 8-byte salt, followed by the length of that stream.
    fn verity(&mut self) -> Res<Vec<u8>> {
        let start = self.layout.block_start.ok_or("there is no signing block")?;
        if !start.is_multiple_of(PAGE as u64) {
            return Err("a verity signature needs the signing block to start on a 4096-byte boundary".into());
        }
        let hash = |block: &[u8]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([0u8; 8]);
            h.update(block);
            h.update(&[0u8; PAGE][block.len()..]);
            h.finalize().into()
        };
        let mut level: Vec<u8> = Vec::new();
        let mut pending: Vec<u8> = Vec::with_capacity(PAGE);
        let mut total = 0u64;
        self.sections(PAGE, |mut data| {
            total += data.len() as u64;
            while !data.is_empty() {
                let take = (PAGE - pending.len()).min(data.len());
                pending.extend_from_slice(&data[..take]);
                data = &data[take..];
                if pending.len() == PAGE {
                    level.extend_from_slice(&hash(&pending));
                    pending.clear();
                }
            }
        })?;
        if !pending.is_empty() {
            level.extend_from_slice(&hash(&pending));
        }
        while level.len() > PAGE {
            level = level.chunks(PAGE).flat_map(hash).collect();
        }
        let mut out = hash(&level).to_vec();
        out.extend(total.to_le_bytes());
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------------------
// Signers
// ------------------------------------------------------------------------------------------------

struct Verified {
    signer: Signer,
    leaf: Vec<u8>,
    attributes: Attributes,
}

/// Checks each link of a proof-of-rotation lineage and returns the certificates, oldest first.
fn lineage(attribute: &[u8]) -> Res<Vec<Vec<u8>>> {
    let mut data = Slice(attribute);
    if data.u32()? != 1 {
        return Err("the signing key history has an unknown version".into());
    }
    let mut chain: Vec<Vec<u8>> = Vec::new();
    let mut parent_algorithm = 0u32;
    for mut node in data.items()? {
        let signed = node.lp()?;
        let _flags = node.u32()?;
        let next_algorithm = node.u32()?;
        let signature = node.lp()?;
        let mut body = signed;
        let certificate = body.lp()?.0.to_vec();
        let stated_algorithm = body.u32()?;
        if let Some(parent) = chain.last() {
            let (alg, ..) = algorithm(parent_algorithm).ok_or("the signing key history uses an unsupported algorithm")?;
            let spki = x509::cert_summary(parent)?.spki;
            if stated_algorithm != parent_algorithm || !keys::verify(&spki, alg, signed.0, signature.0).unwrap_or(false) {
                return Err("a link of the signing key history is not signed by the certificate before it".into());
            }
        }
        if chain.contains(&certificate) {
            return Err("the signing key history names a certificate twice".into());
        }
        x509::cert_summary(&certificate)?;
        chain.push(certificate);
        parent_algorithm = next_algorithm;
    }
    if chain.is_empty() {
        return Err("the signing key history is empty".into());
    }
    Ok(chain)
}

fn verify_signer(mut signer: Slice, v3: bool, content: &mut Content) -> Res<Verified> {
    let signed_data = signer.lp()?;
    let sdk = if v3 { Some((signer.u32()?, signer.u32()?)) } else { None };
    let signatures = signer.lp()?.items()?;
    let public_key = signer.lp()?;

    // Every signature this app can check must verify over the signed data.
    let mut listed = Vec::new();
    let mut checked = Vec::new();
    for mut s in signatures {
        let id = s.u32()?;
        listed.push(id);
        let value = s.lp()?;
        let Some((alg, digest, name)) = algorithm(id) else { continue };
        match keys::verify(public_key.0, alg, signed_data.0, value.0) {
            Ok(true) => checked.push((id, digest, name)),
            Ok(false) => return Err(format!("the {name} signature does not verify")),
            Err(err) => return Err(format!("the {name} signature cannot be checked: {err}")),
        }
    }
    if listed.is_empty() {
        return Err("the signer has no signatures".into());
    }
    if checked.is_empty() {
        return Err("the signer has no signature with a supported algorithm".into());
    }

    let mut data = signed_data;
    let digests = data.lp()?.items()?;
    let certificates: Vec<Vec<u8>> = data.lp()?.items()?.into_iter().map(|c| c.0.to_vec()).collect();
    if let Some((min, max)) = sdk
        && (data.u32()?, data.u32()?) != (min, max)
    {
        return Err("the signed and unsigned Android version ranges differ".into());
    }
    let attributes = data.lp()?.items()?.into_iter().map(|mut a| Ok((a.u32()?, a.0.to_vec()))).collect::<Res<Vec<_>>>()?;

    let mut stated = Vec::new();
    for mut d in digests {
        stated.push((d.u32()?, d.lp()?.0));
    }
    if stated.iter().map(|(id, _)| *id).ne(listed.iter().copied()) {
        return Err("the list of digests and the list of signatures do not match".into());
    }
    let leaf = certificates.first().ok_or("the signer has no certificate")?.clone();
    let parsed = certificates.iter().map(|c| x509::parse_certificate(c)).collect::<Res<Vec<_>>>().map_err(|err| format!("a signer certificate cannot be read: {err}"))?;
    if x509::cert_summary(&leaf)?.spki != public_key.0 {
        return Err("the public key does not match the signer's certificate".into());
    }
    for (id, kind, name) in &checked {
        let expected = stated.iter().find(|(i, _)| i == id).map(|(_, d)| *d).ok_or("a digest is missing")?;
        if content.digest(*kind)? != expected {
            return Err(format!("the file was changed after signing: the {name} content digest does not match"));
        }
    }
    let history = match attributes.iter().find(|(id, _)| *id == ATTR_LINEAGE).filter(|_| v3) {
        Some((_, value)) => {
            let chain = lineage(value)?;
            if chain.last() != Some(&leaf) {
                return Err("the signing key history does not end with the signer's certificate".into());
            }
            chain.iter().map(|c| x509::parse_certificate(c).map(|i| i.subject)).collect::<Res<Vec<_>>>()?
        }
        None => Vec::new(),
    };
    let signer = Signer { certificates: parsed, algorithms: checked.iter().map(|(.., name)| name.to_string()).collect(), min_sdk: sdk.map(|s| s.0), max_sdk: sdk.map(|s| s.1), lineage: history };
    Ok(Verified { signer, leaf, attributes })
}

/// One signature scheme block: its result, each signer's leaf and attributes.
type Block = (Scheme, Vec<Vec<u8>>, Attributes);
type Attributes = Vec<(u32, Vec<u8>)>;

fn verify_block(name: &'static str, value: &[u8], v3: bool, content: &mut Content) -> Block {
    let mut scheme = Scheme { scheme: name, status: "failed", problems: Vec::new(), signers: Vec::new() };
    let (mut leaves, mut attributes) = (Vec::new(), Vec::new());
    let signers = Slice(value).lp().and_then(Slice::items);
    match signers {
        Err(err) => scheme.problems.push(err),
        Ok(signers) if signers.is_empty() => scheme.problems.push("the block holds no signer".into()),
        Ok(signers) if signers.len() > MAX_SIGNERS => scheme.problems.push(format!("more than {MAX_SIGNERS} signers")),
        Ok(signers) => {
            for (i, signer) in signers.into_iter().enumerate() {
                match verify_signer(signer, v3, content) {
                    Ok(v) => {
                        leaves.push(v.leaf);
                        attributes.extend(v.attributes);
                        scheme.signers.push(v.signer);
                    }
                    Err(err) => scheme.problems.push(format!("signer {}: {err}", i + 1)),
                }
            }
        }
    }
    if scheme.problems.is_empty() {
        scheme.status = "verified";
    }
    (scheme, leaves, attributes)
}

/// The scheme numbers a JAR signature file says the APK was also signed with.
fn announced_by_v1(path: &str) -> Vec<u32> {
    let Ok(file) = File::open(path) else { return Vec::new() };
    let Ok(mut archive) = zip::ZipArchive::new(std::io::BufReader::new(file)) else { return Vec::new() };
    let names: Vec<String> = archive.file_names().filter_map(Result::ok).filter(|n| n.starts_with("META-INF/") && n.to_ascii_uppercase().ends_with(".SF")).map(|n| n.into_owned()).collect();
    let mut out = Vec::new();
    for name in names.iter().take(32) {
        let Ok(entry) = archive.by_name(name) else { continue };
        let mut text = String::new();
        // The header is in the main section at the top.
        if entry.take(64 * 1024).read_to_string(&mut text).is_err() {
            continue;
        }
        for line in text.lines().take_while(|l| !l.trim().is_empty()) {
            if let Some(value) = line.strip_prefix("X-Android-APK-Signed:") {
                out.extend(value.split(',').filter_map(|v| v.trim().parse::<u32>().ok()));
            }
        }
    }
    out
}

/// The report on an app package or a Windows program, told apart by the file's first bytes.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "format", rename_all = "lowercase")]
pub enum AppReport {
    Apk(Report),
    Pe(crate::authenticode::Report),
}

pub fn verify_app(path: &str) -> Res<AppReport> {
    let mut start = [0u8; 2];
    File::open(path).and_then(|mut f| f.read_exact(&mut start)).map_err(|err| format!("cannot read {path}: {err}"))?;
    match &start {
        b"MZ" => crate::authenticode::verify(path).map(AppReport::Pe),
        b"PK" => verify(path).map(AppReport::Apk),
        _ => Err("this is neither an APK (ZIP) nor a Windows program (PE)".into()),
    }
}

pub fn verify(path: &str) -> Res<Report> {
    let mut file = File::open(path).map_err(|err| format!("cannot open {path}: {err}"))?;
    let layout = layout(&mut file)?;
    let mut warnings = Vec::new();
    let mut problems = Vec::new();
    let find = |id: u32| layout.pairs.iter().filter(|(i, _)| *i == id).collect::<Vec<_>>();
    for (id, name) in [(V2_ID, "v2"), (V3_ID, "v3"), (V31_ID, "v3.1")] {
        if find(id).len() > 1 {
            problems.push(format!("the signing block holds two {name} signatures"));
        }
    }

    // ---- v1 -----------------------------------------------------------------------------------
    let mut v1 = Scheme { scheme: "v1", status: "absent", problems: Vec::new(), signers: Vec::new() };
    let mut v1_leaves: Vec<String> = Vec::new();
    match jarverify::verify(path, None) {
        Ok(jar) if jar.status == "unsigned" && jar.signers.is_empty() => {}
        Ok(jar) => {
            v1.status = if jar.status == "verified" { "verified" } else { "failed" };
            if jar.status != "verified" {
                v1.problems.push(jar.message.clone());
                v1.problems.extend(jar.signers.iter().filter(|s| !s.valid).map(|s| format!("{}: {}", s.signature_file, s.message)));
            }
            warnings.extend(jar.signers.iter().flat_map(|s| s.warnings.clone()));
            v1_leaves = jar.signers.iter().filter_map(|s| s.certificates.first().map(|c| c.sha256_fingerprint.clone())).collect();
            v1.signers = jar.signers.into_iter().map(|s| Signer { certificates: s.certificates, algorithms: vec![s.signature_algorithm], min_sdk: None, max_sdk: None, lineage: Vec::new() }).collect();
        }
        Err(err) => {
            v1.status = "failed";
            v1.problems.push(err);
        }
    }
    if v1.status != "absent" {
        for announced in announced_by_v1(path) {
            let present = match announced {
                2 => !find(V2_ID).is_empty(),
                3 => !find(V3_ID).is_empty(),
                _ => true,
            };
            if !present {
                v1.status = "failed";
                v1.problems.push(format!("the JAR signature says the APK is also signed with scheme v{announced}, which is missing: it was removed"));
            }
        }
    }

    // ---- the signing block --------------------------------------------------------------------
    let mut schemes = vec![v1];
    let mut content = Content { file: &mut file, layout: &layout, cache: Vec::new() };
    let mut leaves: Vec<(&str, Vec<Vec<u8>>)> = Vec::new();
    let (mut v2_attributes, mut v3_attributes) = (Vec::new(), Vec::new());
    for (id, name, v3) in [(V2_ID, "v2", false), (V3_ID, "v3", true), (V31_ID, "v3.1", true)] {
        match find(id).first() {
            Some((_, value)) => {
                let (scheme, signer_leaves, attributes) = verify_block(name, value, v3, &mut content);
                match id {
                    V2_ID => v2_attributes = attributes,
                    V3_ID => v3_attributes = attributes,
                    _ => {}
                }
                leaves.push((name, signer_leaves));
                schemes.push(scheme);
            }
            None => schemes.push(Scheme { scheme: name, status: "absent", problems: Vec::new(), signers: Vec::new() }),
        }
    }

    // ---- what the schemes say about each other -------------------------------------------------
    let value_u32 = |attributes: &[(u32, Vec<u8>)], id: u32| attributes.iter().find(|(i, _)| *i == id).and_then(|(_, v)| le32(v, 0));
    if value_u32(&v2_attributes, ATTR_STRIPPING_PROTECTION) == Some(3) && find(V3_ID).is_empty() {
        problems.push("the v2 signature says the APK is also signed with scheme v3, which is missing: it was removed".into());
    }
    let announced_sdk = value_u32(&v3_attributes, ATTR_ROTATION_MIN_SDK);
    let v31_sdk = schemes[3].signers.iter().filter_map(|s| s.min_sdk).min();
    let mut notes = Vec::new();
    if announced_sdk.is_some() && find(V31_ID).is_empty() {
        problems.push("the v3 signature says there is a v3.1 signature, which is missing: it was removed".into());
    }
    if !find(V31_ID).is_empty() {
        if find(V3_ID).is_empty() {
            problems.push("a v3.1 signature without a v3 signature is not accepted".into());
        } else {
            match announced_sdk {
                None => notes.push("the v3 signature does not mention the v3.1 signature beside it, so removing that one would go unnoticed".to_string()),
                Some(announced) if v31_sdk.is_some_and(|sdk| sdk != announced) => {
                    problems.push(format!("the v3 signature says the v3.1 signature starts at Android API {announced}, but it starts at {}", v31_sdk.unwrap_or_default()));
                }
                Some(_) => {}
            }
        }
    }
    // v1 and v2 sign for the same Android releases, so they name the same signers.
    if let Some((_, v2_leaves)) = leaves.iter().find(|(n, _)| *n == "v2")
        && schemes[0].status == "verified"
        && schemes[1].status == "verified"
    {
        let mut a: Vec<String> = v2_leaves.iter().map(|c| upper_hex(&crate::util::sha256(c))).collect();
        let mut b: Vec<String> = v1_leaves.iter().map(|f| f.replace(':', "")).collect();
        a.sort();
        b.sort();
        if a != b {
            problems.push("the JAR signature (v1) and the v2 signature were made by different certificates".into());
        }
    }

    let present: Vec<&Scheme> = schemes.iter().filter(|s| s.status != "absent").collect();
    let failed: Vec<&str> = present.iter().filter(|s| s.status == "failed").map(|s| s.scheme).collect();
    let verified = !present.is_empty() && failed.is_empty() && problems.is_empty();
    let message = if present.is_empty() {
        problems.first().cloned().unwrap_or_else(|| "This file is not signed.".into())
    } else if verified {
        format!("Verified: {}. Whether to trust the signer is not decided here.", present.iter().map(|s| s.scheme).collect::<Vec<_>>().join(", "))
    } else if let Some(problem) = problems.first() {
        problem.clone()
    } else {
        let detail = present.iter().find_map(|s| s.problems.first()).cloned().unwrap_or_default();
        format!("Verification failed ({}): {detail}", failed.join(", "))
    };
    if schemes[0].status == "verified" && schemes.iter().skip(1).all(|s| s.status == "absent") {
        warnings.push("signed with the JAR scheme only: Android 11 and later refuse such apps when they target API 30 or higher, and the scheme does not protect the whole file".into());
    }
    warnings.extend(problems.into_iter().skip(1));
    warnings.extend(notes);
    Ok(Report { verified, message, schemes, warnings })
}
