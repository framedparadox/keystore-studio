//! JAR signature verification, the question `jarsigner -verify` answers: is every file in the
//! archive covered by an intact signature, and who made it.
//!
//! The chain of digests is checked in full: the signature block signs the signature file (.SF),
//! the .SF holds digests of the manifest or of its sections, and the manifest holds a digest of
//! every file. Whether the signer's certificate should be trusted is a separate question and is
//! not decided here.

use crate::cms;
use crate::model::{CertificateInfo, TimestampInfo};
use crate::util::{Res, e, sha256, upper_hex};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use md5::Md5;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

/// Limits against archives built to exhaust memory or time.
const MAX_ENTRIES: usize = 100_000;
const MAX_METADATA_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SIGNERS: usize = 32;
/// Most names one list in the result holds; the counts stay exact.
const MAX_NAMES: usize = 200;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Signer {
    pub signature_file: String,
    pub block_file: Option<String>,
    /// The signature over the .SF verifies and the .SF agrees with the manifest.
    pub valid: bool,
    pub message: String,
    pub signature_algorithm: String,
    pub digest_algorithm: String,
    pub signing_time: Option<String>,
    pub timestamp: Option<TimestampInfo>,
    /// The signer's certificate first, then the others the signature block carries.
    pub certificates: Vec<CertificateInfo>,
    pub warnings: Vec<String>,
    /// Files this signer covers.
    pub entries_covered: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NameList {
    pub count: usize,
    pub names: Vec<String>,
}

impl NameList {
    fn push(&mut self, name: &str) {
        self.count += 1;
        if self.names.len() < MAX_NAMES {
            self.names.push(name.to_string());
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    /// `verified`, `incomplete` (a valid signature, but not over every file), `unsigned` or
    /// `failed`.
    pub status: &'static str,
    pub message: String,
    pub signers: Vec<Signer>,
    /// Files that need a signature (directories and signature files do not).
    pub total_files: usize,
    pub signed: usize,
    pub unsigned: NameList,
    /// Files whose content or manifest section no longer matches its digest.
    pub modified: NameList,
    /// Names the manifest lists that are not in the archive.
    pub missing: NameList,
    /// Names that occur more than once, or whose local and central headers disagree: different
    /// tools may then read different files.
    pub ambiguous: NameList,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Alg {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

const ALGORITHMS: [(Alg, &[&str]); 6] =
    [(Alg::Sha512, &["SHA-512"]), (Alg::Sha384, &["SHA-384"]), (Alg::Sha256, &["SHA-256"]), (Alg::Sha224, &["SHA-224"]), (Alg::Sha1, &["SHA1", "SHA-1"]), (Alg::Md5, &["MD5"])];

enum Hasher {
    Md5(Md5),
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn new(alg: Alg) -> Self {
        match alg {
            Alg::Md5 => Hasher::Md5(Md5::new()),
            Alg::Sha1 => Hasher::Sha1(Sha1::new()),
            Alg::Sha224 => Hasher::Sha224(Sha224::new()),
            Alg::Sha256 => Hasher::Sha256(Sha256::new()),
            Alg::Sha384 => Hasher::Sha384(Sha384::new()),
            Alg::Sha512 => Hasher::Sha512(Sha512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Md5(h) => h.update(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha224(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Hasher::Md5(h) => h.finalize().to_vec(),
            Hasher::Sha1(h) => h.finalize().to_vec(),
            Hasher::Sha224(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha384(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// One manifest or .SF section: its attributes and the exact bytes they were read from,
/// including the blank line that ends it, which is what a section digest covers.
struct Section<'a> {
    attributes: Vec<(String, String)>,
    raw: &'a [u8],
}

impl Section<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.attributes.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }

    /// The digests named `<algorithm><suffix>`, strongest first. MD5 is left out: it proves
    /// nothing, and current Java treats it as no signature at all.
    fn digests(&self, suffix: &str) -> Vec<(Alg, Vec<u8>)> {
        let mut out = Vec::new();
        for (alg, names) in ALGORITHMS {
            if alg == Alg::Md5 {
                continue;
            }
            if let Some(value) = names.iter().find_map(|n| self.get(&format!("{n}{suffix}"))) {
                // An unreadable value is kept as an empty digest, which matches nothing.
                out.push((alg, B64.decode(value.trim()).unwrap_or_default()));
            }
        }
        out
    }
}

fn matches(data: &[u8], digests: &[(Alg, Vec<u8>)]) -> bool {
    !digests.is_empty()
        && digests.iter().all(|(alg, expected)| {
            let mut h = Hasher::new(*alg);
            h.update(data);
            h.finish() == *expected
        })
}

/// A section's attributes and the byte range it was read from.
type Part = (Vec<(String, String)>, (usize, usize));

/// Splits a manifest into sections. The first is the main section, even when empty.
fn sections(data: &[u8]) -> Vec<Section<'_>> {
    let mut logical: Vec<Vec<u8>> = Vec::new();
    let mut start = 0;
    let mut at = 0;
    let mut parts: Vec<Part> = Vec::new();
    while at < data.len() {
        let end = data[at..].iter().position(|b| *b == b'\n' || *b == b'\r').map_or(data.len(), |p| at + p);
        let line = &data[at..end];
        let mut next = end;
        if next < data.len() {
            next += if data[next] == b'\r' && data.get(next + 1) == Some(&b'\n') { 2 } else { 1 };
        }
        if line.is_empty() {
            close(&mut logical, (start, next), &mut parts);
            start = next;
        } else if let Some(continued) = line.strip_prefix(b" ") {
            // Joined as bytes: a continuation may split a multi-byte character.
            if let Some(last) = logical.last_mut() {
                last.extend_from_slice(continued);
            }
        } else {
            logical.push(line.to_vec());
        }
        at = next;
    }
    if !logical.is_empty() {
        close(&mut logical, (start, data.len()), &mut parts);
    }
    parts.into_iter().map(|(attributes, (from, to))| Section { attributes, raw: &data[from..to] }).collect()
}

fn close(logical: &mut Vec<Vec<u8>>, range: (usize, usize), parts: &mut Vec<Part>) {
    let attributes: Vec<(String, String)> = logical.drain(..).filter_map(|l| String::from_utf8_lossy(&l).split_once(": ").map(|(k, v)| (k.to_string(), v.to_string()))).collect();
    if parts.is_empty() || !attributes.is_empty() {
        parts.push((attributes, range));
    }
}

/// `META-INF/X.SF` and friends, which a signature does not cover.
fn signature_part(upper: &str) -> bool {
    let Some(rest) = upper.strip_prefix("META-INF/") else { return false };
    !rest.contains('/') && (rest == "MANIFEST.MF" || [".SF", ".RSA", ".DSA", ".EC"].iter().any(|s| rest.ends_with(s)) || rest.starts_with("SIG-"))
}

/// Names that occur twice in the central directory, or differ from the name in the entry's own
/// header. The zip reader keeps one entry per name, so this walks the directory itself.
fn ambiguous_names<R: Read + Seek>(reader: &mut R, directory: u64, prefix: u64) -> Res<NameList> {
    let mut out = NameList::default();
    let mut seen = HashSet::new();
    let mut at = directory;
    let mut entries = Vec::new();
    let le16 = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]) as u64;
    let le32 = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    loop {
        reader.seek(SeekFrom::Start(at)).map_err(e)?;
        let mut head = [0u8; 46];
        if reader.read_exact(&mut head).is_err() || le32(&head[..4]) != 0x0201_4B50 {
            break;
        }
        let (name_len, extra_len, comment_len) = (le16(&head[28..]), le16(&head[30..]), le16(&head[32..]));
        let mut name = vec![0u8; name_len as usize];
        reader.read_exact(&mut name).map_err(e)?;
        entries.push((name, le32(&head[42..])));
        if entries.len() > MAX_ENTRIES {
            return Err(format!("the archive has more than {MAX_ENTRIES} entries"));
        }
        at += 46 + name_len + extra_len + comment_len;
    }
    for (name, offset) in entries {
        let shown = String::from_utf8_lossy(&name).to_string();
        if !seen.insert(name.clone()) {
            out.push(&shown);
            continue;
        }
        // A ZIP64 offset lives in the extra field; those entries are not cross-checked.
        if offset == 0xFFFF_FFFF {
            continue;
        }
        let mut head = [0u8; 30];
        let local = (|| -> std::io::Result<Vec<u8>> {
            reader.seek(SeekFrom::Start(prefix + offset))?;
            reader.read_exact(&mut head)?;
            let mut local = vec![0u8; le16(&head[26..]) as usize];
            reader.read_exact(&mut local)?;
            Ok(local)
        })();
        if !local.is_ok_and(|l| le32(&head[..4]) == 0x0403_4B50 && l == name) {
            out.push(&shown);
        }
    }
    Ok(out)
}

fn read_limited(reader: &mut impl Read, what: &str) -> Res<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(MAX_METADATA_BYTES + 1).read_to_end(&mut data).map_err(|err| format!("cannot read {what}: {err}"))?;
    if data.len() as u64 > MAX_METADATA_BYTES {
        return Err(format!("{what} is larger than 32 MB"));
    }
    Ok(data)
}

/// Checks the signature block against the .SF bytes. Fills in who signed.
fn check_block(signer: &mut Signer, block: &[u8], sf: &[u8], tsa_trust_pem: Option<&str>) -> bool {
    let result = match cms::verify_with_trust(block, Some(sf), &[], tsa_trust_pem) {
        Ok(result) => result,
        Err(err) => {
            signer.message = format!("the signature block cannot be read: {err}");
            return false;
        }
    };
    let Some(first) = result.signers.first() else {
        signer.message = "the signature block holds no signature".into();
        return false;
    };
    // A block that carries content of its own would be verified against that instead of the .SF.
    if result.content_sha256.as_deref() != Some(upper_hex(&sha256(sf)).as_str()) {
        signer.message = "the signature block signs something other than the signature file".into();
        return false;
    }
    signer.signature_algorithm = first.signature_algorithm.clone();
    signer.digest_algorithm = first.digest_algorithm.clone();
    signer.signing_time = first.signing_time.clone();
    signer.timestamp = first.timestamp.clone();
    let mut certificates = result.certificates.clone();
    certificates.sort_by_key(|c| !(c.subject == first.subject && c.serial_number.trim_start_matches('0').eq_ignore_ascii_case(first.serial_number.trim_start_matches('0'))));
    signer.certificates = certificates;
    for digest in [&first.digest_algorithm, &first.signature_algorithm] {
        if digest.starts_with("MD") {
            signer.message = "the signature rests on MD2 or MD5, which prove nothing".into();
            return false;
        }
        if digest.starts_with("SHA-1") || digest.starts_with("SHA1") {
            signer.warnings.push("The signature uses SHA-1, which current Java versions restrict.".into());
        }
    }
    signer.warnings.dedup();
    if result.valid {
        return true;
    }
    let error = first.error.clone().unwrap_or_else(|| result.message.clone());
    // The signature itself verified and only the certificate's dates are wrong: jarsigner calls
    // that verified, with a warning.
    if first.content_digest_valid == Some(true) && error.starts_with("signer certificate '") {
        signer.warnings.push(format!("The {error}, and no valid timestamp shows the signature was made while it was valid."));
        return true;
    }
    signer.message = error;
    false
}

pub fn verify(path: &str, tsa_trust_pem: Option<&str>) -> Res<Verification> {
    let file = std::fs::File::open(path).map_err(|err| format!("cannot open {path}: {err}"))?;
    verify_reader(std::io::BufReader::new(file), tsa_trust_pem)
}

pub fn verify_reader<R: Read + Seek>(reader: R, tsa_trust_pem: Option<&str>) -> Res<Verification> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|err| format!("not a valid JAR/ZIP file: {err}"))?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("the archive has more than {MAX_ENTRIES} entries"));
    }
    let (directory, prefix) = (archive.central_directory_start(), archive.offset());

    // The signing metadata first: manifest, .SF files and signature blocks.
    let mut manifest = None;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut metadata_bytes = 0u64;
    for i in 0..archive.len() {
        let name = String::from_utf8_lossy(archive.by_index_raw(i).map_err(e)?.name_raw()).to_string();
        let upper = name.to_ascii_uppercase();
        if !signature_part(&upper) {
            continue;
        }
        let mut f = archive.by_index(i).map_err(|err| format!("cannot read {name}: {err}"))?;
        let data = read_limited(&mut f, &name)?;
        drop(f);
        metadata_bytes += data.len() as u64;
        if metadata_bytes > 4 * MAX_METADATA_BYTES {
            return Err("the archive's signature files are too large".into());
        }
        if upper == "META-INF/MANIFEST.MF" {
            manifest = Some(data);
        } else {
            files.insert(upper, data);
        }
    }
    let manifest = manifest.unwrap_or_default();
    let parsed = sections(&manifest);
    let mut warnings = Vec::new();
    let mut by_name: HashMap<&str, Vec<&Section>> = HashMap::new();
    for section in parsed.iter().skip(1) {
        if let Some(name) = section.get("Name") {
            by_name.entry(name).or_default().push(section);
        }
    }
    if by_name.values().any(|s| s.len() > 1) {
        warnings.push("The manifest names some files more than once.".to_string());
    }

    // Signers: every .SF, with the block of the same base name.
    let mut signers = Vec::new();
    // For each valid signer, the manifest names its .SF vouches for.
    let mut coverage: Vec<HashSet<String>> = Vec::new();
    let mut altered_sections: HashSet<String> = HashSet::new();
    for (sf_name, sf) in files.iter().filter(|(n, _)| n.ends_with(".SF")) {
        if signers.len() >= MAX_SIGNERS {
            return Err(format!("the archive has more than {MAX_SIGNERS} signatures"));
        }
        let mut signer = Signer { signature_file: sf_name.clone(), ..Default::default() };
        let base = sf_name.trim_end_matches(".SF");
        let block = ["RSA", "DSA", "EC"].iter().find_map(|ext| files.get_key_value(&format!("{base}.{ext}")));
        let mut covered = HashSet::new();
        match block {
            None => signer.message = "there is no signature block for this signature file".into(),
            Some((block_name, block)) => {
                signer.block_file = Some(block_name.clone());
                if check_block(&mut signer, block, sf, tsa_trust_pem) {
                    let sf_sections = sections(sf);
                    let main = sf_sections.first();
                    let whole = main.is_some_and(|m| matches(&manifest, &m.digests("-Digest-Manifest")));
                    let main_digests = main.map(|m| m.digests("-Digest-Manifest-Main-Attributes")).unwrap_or_default();
                    if !whole && !main_digests.is_empty() && !parsed.first().is_some_and(|m| matches(m.raw, &main_digests)) {
                        signer.message = "the manifest's main attributes were changed after signing".into();
                    } else {
                        for section in sf_sections.iter().skip(1) {
                            let Some(name) = section.get("Name") else { continue };
                            let digests = section.digests("-Digest");
                            if digests.iter().all(|(a, _)| *a == Alg::Sha1) && !digests.is_empty() && signer.warnings.iter().all(|w| !w.contains("digests")) {
                                signer.warnings.push("The signature file uses SHA-1 digests, which current Java versions restrict.".into());
                            }
                            // The whole-manifest digest vouches for every section at once;
                            // without it each section has to match on its own.
                            if whole || by_name.get(name).is_some_and(|m| m.len() == 1 && matches(m[0].raw, &digests)) {
                                covered.insert(name.to_string());
                            } else if by_name.contains_key(name) && !digests.is_empty() {
                                altered_sections.insert(name.to_string());
                            }
                        }
                        signer.valid = true;
                        signer.message = "Signature verified.".into();
                    }
                }
            }
        }
        signers.push(signer);
        coverage.push(covered);
    }
    for block in files.keys().filter(|n| [".RSA", ".DSA", ".EC"].iter().any(|x| n.ends_with(x))) {
        let base = &block[..block.rfind('.').unwrap_or(block.len())];
        if !files.contains_key(&format!("{base}.SF")) {
            warnings.push(format!("{block} has no matching signature file and is ignored."));
        }
    }

    // Every other file against its manifest digest.
    let (mut total_files, mut signed, mut total_bytes) = (0, 0, 0u64);
    let (mut unsigned, mut modified, mut missing) = (NameList::default(), NameList::default(), NameList::default());
    let mut present = HashSet::new();
    let mut sha1_only = false;
    let mut buffer = vec![0u8; 64 * 1024];
    for i in 0..archive.len() {
        let (name, is_dir) = {
            let f = archive.by_index_raw(i).map_err(e)?;
            (String::from_utf8_lossy(f.name_raw()).to_string(), f.is_dir())
        };
        present.insert(name.clone());
        if is_dir || signature_part(&name.to_ascii_uppercase()) {
            continue;
        }
        total_files += 1;
        let digests: Vec<(Alg, Vec<u8>)> = by_name.get(name.as_str()).map(|s| s.iter().flat_map(|s| s.digests("-Digest")).collect()).unwrap_or_default();
        if digests.is_empty() {
            unsigned.push(&name);
            continue;
        }
        let mut hashers: Vec<Hasher> = digests.iter().map(|(a, _)| Hasher::new(*a)).collect();
        let read = (|| -> Res<()> {
            let mut f = archive.by_index(i).map_err(e)?;
            loop {
                let n = f.read(&mut buffer).map_err(e)?;
                if n == 0 {
                    return Ok(());
                }
                total_bytes += n as u64;
                if total_bytes > MAX_TOTAL_BYTES {
                    return Err("the archive unpacks to more than 4 GB".into());
                }
                hashers.iter_mut().for_each(|h| h.update(&buffer[..n]));
            }
        })();
        if let Err(err) = read {
            if total_bytes > MAX_TOTAL_BYTES {
                return Err(err);
            }
            warnings.push(format!("{name} cannot be read: {err}"));
            modified.push(&name);
            continue;
        }
        if !hashers.into_iter().zip(&digests).all(|(h, (_, expected))| h.finish() == *expected) || altered_sections.contains(&name) {
            modified.push(&name);
            continue;
        }
        let mut by_any = false;
        for (signer, covered) in signers.iter_mut().zip(&coverage) {
            if signer.valid && covered.contains(&name) {
                signer.entries_covered += 1;
                by_any = true;
            }
        }
        if by_any {
            signed += 1;
            sha1_only |= digests.iter().all(|(a, _)| *a == Alg::Sha1);
        } else {
            unsigned.push(&name);
        }
    }
    for (name, sections) in &by_name {
        if !present.contains(*name) && sections.iter().any(|s| !s.digests("-Digest").is_empty()) {
            missing.push(name);
        }
    }
    missing.names.sort();
    if sha1_only {
        warnings.push("Some files are protected by SHA-1 digests only, which current Java versions restrict.".into());
    }
    let ambiguous = ambiguous_names(&mut archive.into_inner(), directory, prefix)?;

    let valid_signers = signers.iter().filter(|s| s.valid).count();
    let (status, message) = if ambiguous.count > 0 {
        ("failed", "The archive is ambiguous: tools may read different files from it. Do not trust it.".to_string())
    } else if signers.is_empty() {
        ("unsigned", "This archive is not signed.".to_string())
    } else if modified.count > 0 {
        ("failed", format!("Verification failed: {} file(s) were changed after signing.", modified.count))
    } else if valid_signers < signers.len() {
        ("failed", signers.iter().find(|s| !s.valid).map(|s| format!("Verification failed: {}.", s.message.trim_end_matches('.'))).unwrap_or_default())
    } else if signed == 0 {
        ("failed", "No file in the archive is covered by the signature.".to_string())
    } else if unsigned.count > 0 {
        ("incomplete", format!("The signature is valid, but {} file(s) are not signed.", unsigned.count))
    } else {
        ("verified", format!("Every file is signed and unchanged ({signed} in all)."))
    };
    Ok(Verification { status, message, signers, total_files, signed, unsigned, modified, missing, ambiguous, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_keep_the_bytes_their_digests_cover() {
        let data = b"Manifest-Version: 1.0\r\n\r\nName: a/very/long/na\r\n me\r\nSHA-256-Digest: x\r\n\r\nName: b\n\n";
        let s = sections(data);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].raw, b"Manifest-Version: 1.0\r\n\r\n");
        assert_eq!(s[1].get("name"), Some("a/very/long/name"));
        assert_eq!(s[1].raw, b"Name: a/very/long/na\r\n me\r\nSHA-256-Digest: x\r\n\r\n");
        assert_eq!(s[2].raw, b"Name: b\n\n");
        assert!(sections(b"").is_empty());
    }

    #[test]
    fn signature_parts() {
        assert!(signature_part("META-INF/MANIFEST.MF") && signature_part("META-INF/A.SF") && signature_part("META-INF/SIG-X"));
        assert!(!signature_part("META-INF/SERVICES/A.SF") && !signature_part("A.SF") && !signature_part("META-INF/INDEX.LIST"));
    }

    #[test]
    fn junk_is_an_error() {
        assert!(verify_reader(std::io::Cursor::new(b"not a zip"), None).is_err());
    }
}
