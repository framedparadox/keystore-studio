//! A read-only ASN.1 (BER/DER) viewer: every tag with its offset, header and content length, the
//! values of the common universal types, and the structures nested inside OCTET STRING and
//! BIT STRING values. Offsets and lengths are the ones `openssl asn1parse -i` prints.
//!
//! The reader is its own, not the codecs' one: a viewer is for the file that something else
//! rejects, so it shows as much as it can and says where it had to stop.

use crate::keys::PrivateKey;
use crate::oids;
use crate::util::{Res, looks_textual, pem_blocks, unb64};
use serde::Serialize;

/// Largest input shown. The whole encoding goes to the window as hex for copying.
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_NODES: usize = 20_000;
const MAX_DEPTH: usize = 64;
/// How many bytes of a long value are shown in its row.
const PREVIEW_BYTES: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    /// Offset of the tag octet from the start of the decoded data.
    pub offset: usize,
    pub depth: usize,
    pub header_len: usize,
    /// Length of the content; for an indefinite length, what precedes the end-of-contents octets.
    pub length: usize,
    pub constructed: bool,
    pub indefinite: bool,
    /// `universal`, `application`, `context` or `private`.
    pub class: &'static str,
    pub tag: u64,
    pub name: String,
    pub value: Option<String>,
    /// Name of an OBJECT IDENTIFIER, when known.
    pub note: Option<String>,
    /// The children of this primitive value were decoded from its content.
    pub encapsulates: bool,
    /// The value is part of a private key and has been withheld.
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub total_bytes: usize,
    /// How the input was read: "DER (binary)", "PEM (CERTIFICATE)", "hex", "base64".
    pub format: String,
    /// Labels of the PEM blocks in the input; `block` selects one.
    pub blocks: Vec<String>,
    pub block: usize,
    /// Lower-case hex of the decoded bytes, for copying. Empty while private values are hidden.
    pub hex: String,
    /// The data holds an unencrypted private key.
    pub contains_private_key: bool,
    pub warnings: Vec<String>,
}

fn universal_name(tag: u64) -> &'static str {
    match tag {
        0 => "EOC",
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT",
        7 => "OBJECT DESCRIPTOR",
        8 => "EXTERNAL",
        9 => "REAL",
        10 => "ENUMERATED",
        12 => "UTF8STRING",
        13 => "RELATIVE OID",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NUMERICSTRING",
        19 => "PRINTABLESTRING",
        20 => "T61STRING",
        21 => "VIDEOTEXSTRING",
        22 => "IA5STRING",
        23 => "UTCTIME",
        24 => "GENERALIZEDTIME",
        25 => "GRAPHICSTRING",
        26 => "VISIBLESTRING",
        27 => "GENERALSTRING",
        28 => "UNIVERSALSTRING",
        30 => "BMPSTRING",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone, Copy)]
struct Header {
    class: u8,
    constructed: bool,
    tag: u64,
    header_len: usize,
    /// None for an indefinite length.
    length: Option<usize>,
}

/// The tag and length at the start of `data`, whose content must fit in it.
fn header(data: &[u8]) -> Res<Header> {
    let first = *data.first().ok_or("no data")?;
    let mut i = 1;
    let mut tag = (first & 0x1F) as u64;
    if tag == 0x1F {
        tag = 0;
        loop {
            let b = *data.get(i).ok_or("the data ends inside a tag")?;
            i += 1;
            tag = tag.checked_mul(128).and_then(|t| t.checked_add((b & 0x7F) as u64)).ok_or("the tag number is too large")?;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let l = *data.get(i).ok_or("the data ends inside a header")?;
    i += 1;
    let constructed = first & 0x20 != 0;
    let length = if l < 0x80 {
        Some(l as usize)
    } else if l == 0x80 {
        if !constructed {
            return Err("an indefinite length on a primitive value".into());
        }
        None
    } else {
        let count = (l & 0x7F) as usize;
        let bytes = data.get(i..i + count).ok_or("the data ends inside a length")?;
        i += count;
        let mut n = 0usize;
        for b in bytes {
            n = n.checked_mul(256).and_then(|n| n.checked_add(*b as usize)).ok_or("the declared length is too large")?;
        }
        Some(n)
    };
    if let Some(n) = length
        && n > data.len() - i
    {
        return Err(format!("the declared length {n} exceeds the {} bytes left", data.len() - i));
    }
    Ok(Header { class: first >> 6, constructed, tag, header_len: i, length })
}

struct Walker<'a> {
    data: &'a [u8],
    nodes: Vec<Node>,
}

impl Walker<'_> {
    /// Reads the values between `start` and `end`. With `until_eoc`, stops after the
    /// end-of-contents octets and returns the offset of those octets.
    fn walk(&mut self, start: usize, end: usize, depth: usize, until_eoc: bool) -> Res<usize> {
        if depth > MAX_DEPTH {
            return Err(format!("nested more than {MAX_DEPTH} levels deep"));
        }
        let mut at = start;
        while at < end {
            let h = header(&self.data[at..end]).map_err(|e| format!("offset {at}: {e}"))?;
            if until_eoc && h.class == 0 && h.tag == 0 && !h.constructed && h.length == Some(0) {
                self.push(at, depth, h, 0)?;
                return Ok(at);
            }
            let content = at + h.header_len;
            match h.length {
                Some(length) => {
                    let index = self.push(at, depth, h, length)?;
                    if h.constructed {
                        self.walk(content, content + length, depth + 1, false)?;
                    } else {
                        self.primitive(index, h, content, length, depth);
                    }
                    at = content + length;
                }
                None => {
                    let index = self.push(at, depth, h, 0)?;
                    let eoc = self.walk(content, end, depth + 1, true)?;
                    self.nodes[index].length = eoc - content;
                    at = eoc + 2;
                }
            }
        }
        if until_eoc {
            return Err(format!("offset {start}: the indefinite length is never ended"));
        }
        Ok(end)
    }

    fn push(&mut self, offset: usize, depth: usize, h: Header, length: usize) -> Res<usize> {
        if self.nodes.len() >= MAX_NODES {
            return Err(format!("more than {MAX_NODES} values; the rest is not shown"));
        }
        let class = ["universal", "application", "context", "private"][h.class as usize];
        let name = match h.class {
            0 => universal_name(h.tag).to_string(),
            1 => format!("[APPLICATION {}]", h.tag),
            2 => format!("[{}]", h.tag),
            _ => format!("[PRIVATE {}]", h.tag),
        };
        self.nodes.push(Node {
            offset,
            depth,
            header_len: h.header_len,
            length,
            constructed: h.constructed,
            indefinite: h.length.is_none(),
            class,
            tag: h.tag,
            name,
            value: None,
            note: None,
            encapsulates: false,
            hidden: false,
        });
        Ok(self.nodes.len() - 1)
    }

    fn primitive(&mut self, index: usize, h: Header, start: usize, length: usize, depth: usize) {
        let content = &self.data[start..start + length];
        let (mut value, mut note) = (None, None);
        if h.class == 0 {
            match h.tag {
                1 => value = Some(if content.iter().any(|b| *b != 0) { "TRUE".into() } else { "FALSE".into() }),
                2 | 10 => value = Some(integer(content)),
                5 => {}
                6 => match oid_arcs(content) {
                    Some(arcs) => {
                        note = oid_description(&arcs);
                        value = Some(oids::oid_str(&arcs));
                    }
                    None => value = Some(format!("invalid: {}", preview(content))),
                },
                3 => {
                    value = Some(match content.split_first() {
                        Some((unused, bits)) => format!("{unused} unused bits: {}", preview(bits)),
                        None => "empty (invalid)".into(),
                    })
                }
                12 | 18 | 19 | 20 | 22 | 23 | 24 | 25 | 26 | 27 => value = Some(text(&String::from_utf8_lossy(content))),
                30 => value = Some(text(&String::from_utf16_lossy(&content.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect::<Vec<_>>()))),
                28 => value = Some(text(&content.as_chunks::<4>().0.iter().filter_map(|c| char::from_u32(u32::from_be_bytes(*c))).collect::<String>())),
                _ => value = Some(preview(content)),
            }
        } else if !content.is_empty() {
            // An implicitly tagged value: its type is only known from the schema.
            value = Some(if content.iter().all(|b| (0x20..0x7F).contains(b)) { text(&String::from_utf8_lossy(content)) } else { preview(content) });
        }
        self.nodes[index].value = value;
        self.nodes[index].note = note;
        // DER carried inside an OCTET STRING (extension values, key data) or a BIT STRING
        // (public keys, signatures).
        let skip = match (h.class, h.tag) {
            (0, 4) => Some(0),
            (0, 3) if content.first() == Some(&0) => Some(1),
            _ => None,
        };
        if let Some(skip) = skip {
            let (inner, end) = (start + skip, start + length);
            if encapsulated(&self.data[inner..end], depth + 1) {
                let mark = self.nodes.len();
                match self.walk(inner, end, depth + 1, false) {
                    Ok(_) => {
                        self.nodes[index].encapsulates = true;
                        self.nodes[index].value = None;
                    }
                    Err(_) => self.nodes.truncate(mark),
                }
            }
        }
    }
}

/// True when `data` is exactly one constructed SEQUENCE or SET, an INTEGER, OCTET STRING, BIT
/// STRING or OBJECT filling it, and everything inside parses. Random bytes rarely pass.
fn encapsulated(data: &[u8], depth: usize) -> bool {
    if data.len() < 2 || depth > MAX_DEPTH {
        return false;
    }
    let Ok(h) = header(data) else { return false };
    let Some(length) = h.length else { return false };
    if h.class != 0 || h.header_len + length != data.len() {
        return false;
    }
    match (h.tag, h.constructed) {
        (16 | 17, true) => well_formed(&data[h.header_len..], depth + 1),
        (2 | 3 | 4 | 6, false) => length > 0,
        _ => false,
    }
}

fn well_formed(mut data: &[u8], depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    while !data.is_empty() {
        let Ok(h) = header(data) else { return false };
        let Some(length) = h.length else { return false };
        // Universal tag 0 and constructed strings are what arbitrary bytes tend to look like.
        if h.class == 0 && (h.tag == 0 || h.tag > 30 || (h.constructed != matches!(h.tag, 8 | 11 | 16 | 17))) {
            return false;
        }
        if h.constructed && !well_formed(&data[h.header_len..h.header_len + length], depth + 1) {
            return false;
        }
        data = &data[h.header_len + length..];
    }
    true
}

fn preview(bytes: &[u8]) -> String {
    let shown = hex::encode_upper(&bytes[..bytes.len().min(PREVIEW_BYTES)]);
    if bytes.len() > PREVIEW_BYTES { format!("{shown}… ({} bytes)", bytes.len()) } else { shown }
}

fn text(s: &str) -> String {
    let clean: String = s.chars().take(256).map(|c| if c.is_control() { '.' } else { c }).collect();
    if s.chars().count() > 256 { format!("{clean}…") } else { clean }
}

/// Small integers in decimal, larger ones (serials, moduli) in hex, as the two's complement bytes.
fn integer(content: &[u8]) -> String {
    if content.is_empty() {
        return "empty (invalid)".into();
    }
    if content.len() <= 8 {
        let fill = if content[0] & 0x80 != 0 { 0xFF } else { 0 };
        let mut bytes = [fill; 8];
        bytes[8 - content.len()..].copy_from_slice(content);
        return i64::from_be_bytes(bytes).to_string();
    }
    format!("0x{}", preview(content))
}

fn oid_arcs(content: &[u8]) -> Option<Vec<u64>> {
    if content.last().is_none_or(|b| b & 0x80 != 0) || content.len() > 128 {
        return None;
    }
    let mut arcs = Vec::new();
    let mut value = 0u64;
    for b in content {
        value = value.checked_mul(128)?.checked_add((b & 0x7F) as u64)?;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    Some(arcs)
}

/// A name for an object identifier, from the tables the rest of the app uses.
pub fn oid_description(arcs: &[u64]) -> Option<String> {
    let fixed = match arcs {
        a if a == oids::RSA_ENCRYPTION => "rsaEncryption",
        a if a == oids::EC_PUBLIC_KEY => "id-ecPublicKey",
        a if a == oids::X25519 => "X25519",
        a if a == oids::X448 => "X448",
        a if a == oids::DSA => "dsaEncryption",
        a if a == oids::SECP256R1 => "prime256v1 (P-256)",
        a if a == oids::SECP384R1 => "secp384r1 (P-384)",
        a if a == oids::SECP521R1 => "secp521r1 (P-521)",
        a if a == oids::SECP256K1 => "secp256k1",
        a if a == oids::MGF1 => "mgf1",
        a if a == oids::SHA1 => "sha1",
        a if a == oids::SHA224 => "sha224",
        a if a == oids::SHA256 => "sha256",
        a if a == oids::SHA384 => "sha384",
        a if a == oids::SHA512 => "sha512",
        a if a == oids::MD5 => "md5",
        a if a == oids::HMAC_SHA1 => "hmacWithSHA1",
        a if a == oids::HMAC_SHA256 => "hmacWithSHA256",
        a if a == oids::HMAC_SHA384 => "hmacWithSHA384",
        a if a == oids::HMAC_SHA512 => "hmacWithSHA512",
        a if a == oids::AES128_CBC => "aes-128-cbc",
        a if a == oids::AES192_CBC => "aes-192-cbc",
        a if a == oids::AES256_CBC => "aes-256-cbc",
        a if a == oids::AES128_GCM => "aes-128-gcm",
        a if a == oids::AES256_GCM => "aes-256-gcm",
        a if a == oids::AES256_CCM => "aes-256-ccm",
        a if a == oids::DES_EDE3_CBC => "des-ede3-cbc",
        a if a == oids::DES_CBC => "des-cbc",
        a if a == oids::RC2_CBC => "rc2-cbc",
        a if a == oids::PBES2 => "PBES2",
        a if a == oids::PBKDF2 => "PBKDF2",
        a if a == oids::SCRYPT => "scrypt",
        a if a == oids::PBMAC1 => "PBMAC1",
        a if a == oids::PBE_SHA1_3DES => "pbeWithSHA1And3-KeyTripleDES-CBC",
        a if a == oids::PBE_SHA1_2DES => "pbeWithSHA1And2-KeyTripleDES-CBC",
        a if a == oids::PBE_SHA1_RC2_40 => "pbeWithSHA1And40BitRC2-CBC",
        a if a == oids::PBE_SHA1_RC2_128 => "pbeWithSHA1And128BitRC2-CBC",
        a if a == oids::PBE_SHA1_RC4_128 => "pbeWithSHA1And128BitRC4",
        a if a == oids::PBE_SHA1_RC4_40 => "pbeWithSHA1And40BitRC4",
        a if a == oids::PKCS7_DATA => "pkcs7-data",
        a if a == oids::PKCS7_SIGNED_DATA => "pkcs7-signedData",
        a if a == oids::PKCS7_ENVELOPED_DATA => "pkcs7-envelopedData",
        a if a == oids::PKCS7_ENCRYPTED_DATA => "pkcs7-encryptedData",
        a if a == oids::ATTR_CONTENT_TYPE => "contentType",
        a if a == oids::ATTR_MESSAGE_DIGEST => "messageDigest",
        a if a == oids::ATTR_SIGNING_TIME => "signingTime",
        a if a == oids::ATTR_TIMESTAMP_TOKEN => "timeStampToken",
        a if a == oids::TST_INFO => "id-ct-TSTInfo",
        a if a == oids::EXTENSION_REQUEST => "extensionRequest",
        a if a == oids::CHALLENGE_PASSWORD => "challengePassword",
        a if a == oids::FRIENDLY_NAME => "friendlyName",
        a if a == oids::LOCAL_KEY_ID => "localKeyID",
        a if a == oids::X509_CERT_TYPE => "x509Certificate",
        a if a == oids::KEY_BAG => "keyBag",
        a if a == oids::SHROUDED_KEY_BAG => "pkcs8ShroudedKeyBag",
        a if a == oids::CERT_BAG => "certBag",
        a if a == oids::CRL_BAG => "crlBag",
        a if a == oids::SECRET_BAG => "secretBag",
        a if a == oids::SAFE_CONTENTS_BAG => "safeContentsBag",
        a if a == oids::ORACLE_TRUSTED_KEY_USAGE => "Oracle trustedKeyUsage",
        a if a == oids::AD_OCSP => "OCSP",
        a if a == oids::AD_CA_ISSUERS => "caIssuers",
        a if a == oids::PKIX_OCSP_BASIC => "id-pkix-ocsp-basic",
        a if a == oids::OCSP_NONCE => "id-pkix-ocsp-nonce",
        [2, 23, 140, 1, 1] => "CA/B Forum extended validation",
        [2, 23, 140, 1, 2, 1] => "CA/B Forum domain validated",
        [2, 23, 140, 1, 2, 2] => "CA/B Forum organization validated",
        [2, 23, 140, 1, 2, 3] => "CA/B Forum individual validated",
        [2, 5, 29, 32, 0] => "anyPolicy",
        [1, 3, 6, 1, 5, 5, 7, 2, 1] => "id-qt-cps",
        [1, 3, 6, 1, 5, 5, 7, 2, 2] => "id-qt-unotice",
        [1, 3, 6, 1, 4, 1, 311, 20, 2, 3] => "Microsoft user principal name (UPN)",
        _ => "",
    };
    if !fixed.is_empty() {
        return Some(fixed.into());
    }
    if let Some((name, _)) = oids::DN_ATTRIBUTES.iter().find(|(_, a)| *a == arcs) {
        return Some((*name).into());
    }
    let extension = oids::extension_name(arcs);
    if extension != "Unknown extension" {
        return Some(extension.into());
    }
    let dotted = oids::oid_str(arcs);
    [oids::eku_name(arcs), oids::signature_algorithm_name(arcs)].into_iter().find(|n| *n != dotted)
}

/// Does this SEQUENCE look like an unencrypted private key (PKCS#8, PKCS#1, SEC1 or DSA)?
fn looks_private(data: &[u8]) -> bool {
    if data.first() != Some(&0x30) || crate::util::check_der_lengths(data).is_err() {
        return false;
    }
    let Ok(h) = header(data) else { return false };
    // Every one of those begins with a one-byte version.
    if !matches!(data.get(h.header_len..h.header_len + 3), Some([0x02, 0x01, 0x00 | 0x01])) {
        return false;
    }
    PrivateKey::from_pkcs8_der(data).is_ok() || PrivateKey::from_bytes(data, None).is_ok()
}

/// The bytes to show, how they were read, and the PEM labels.
fn decode_input(input: &[u8], block: usize) -> Res<(Vec<u8>, String, Vec<String>, bool)> {
    if !looks_textual(input) {
        return Ok((input.to_vec(), "DER (binary)".into(), vec![], false));
    }
    let text = String::from_utf8_lossy(input);
    let trimmed = text.trim();
    if trimmed.contains("-----BEGIN") {
        let mut blocks = pem_blocks(trimmed);
        if blocks.is_empty() {
            return Err("no readable PEM block (check the BEGIN and END lines and the base64)".into());
        }
        let labels: Vec<String> = blocks.iter().map(|b| b.tag.clone()).collect();
        if block >= blocks.len() {
            return Err("there is no such PEM block".into());
        }
        let chosen = blocks.remove(block);
        // An OpenSSH key is not ASN.1, and a traditionally encrypted one is ciphertext.
        if chosen.tag == "OPENSSH PRIVATE KEY" {
            return Err("an OpenSSH private key is not ASN.1".into());
        }
        if chosen.legacy_encryption().is_some() {
            return Err("this PEM block is encrypted, so there is no ASN.1 to show".into());
        }
        let private = chosen.tag.contains("PRIVATE KEY") && !chosen.tag.contains("ENCRYPTED");
        return Ok((chosen.der, format!("PEM ({})", chosen.tag), labels, private));
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if compact.len() >= 4
        && compact.len().is_multiple_of(2)
        && let Ok(bytes) = hex::decode(&compact)
    {
        return Ok((bytes, "hex".into(), vec![], false));
    }
    match unb64(trimmed) {
        Ok(bytes) if !bytes.is_empty() => Ok((bytes, "base64".into(), vec![], false)),
        _ => Err("expected DER, PEM, base64 or hex".into()),
    }
}

/// Parses `input` into a tree. `block` picks a PEM block; private key values are withheld unless
/// `reveal` is set.
pub fn parse(input: &[u8], block: usize, reveal: bool) -> Res<Tree> {
    // Text encodings are at most three times the size of what they encode.
    if input.len() > MAX_BYTES * 3 {
        return Err("the input is too large to show (over 2 MB of ASN.1)".into());
    }
    let (data, format, blocks, labelled_private) = decode_input(input, block)?;
    if data.is_empty() {
        return Err("nothing to show".into());
    }
    if data.len() > MAX_BYTES {
        return Err("the input is too large to show (over 2 MB of ASN.1)".into());
    }
    let mut walker = Walker { data: &data, nodes: Vec::new() };
    let mut warnings = Vec::new();
    if let Err(err) = walker.walk(0, data.len(), 0, false) {
        if walker.nodes.is_empty() {
            return Err(format!("not ASN.1: {err}"));
        }
        warnings.push(format!("Stopped at {err}"));
    }
    let mut nodes = walker.nodes;
    // Private key subtrees: the whole input when the PEM label says so, otherwise any structure
    // that reads as a key (a PKCS#12 key bag without encryption, a key in an unusual wrapper).
    let mut contains_private_key = false;
    let mut private_below: Option<usize> = None;
    for node in nodes.iter_mut() {
        if private_below.is_some_and(|d| node.depth <= d) {
            private_below = None;
        }
        if private_below.is_none() {
            let end = node.offset + node.header_len + node.length;
            if (labelled_private && node.depth == 0) || (node.constructed && !node.indefinite && node.class == "universal" && node.tag == 16 && looks_private(&data[node.offset..end])) {
                contains_private_key = true;
                private_below = Some(node.depth);
            }
        } else if !reveal && (node.value.is_some()) && !(node.class == "universal" && node.tag == 6) {
            node.value = None;
            node.hidden = true;
        }
    }
    contains_private_key |= labelled_private;
    let hex = if contains_private_key && !reveal { String::new() } else { hex::encode(&data) };
    Ok(Tree { nodes, total_bytes: data.len(), format, blocks, block, hex, contains_private_key, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_values_and_encapsulated_structures() {
        // SEQUENCE { OID basicConstraints, BOOLEAN true, OCTET STRING { SEQUENCE { BOOLEAN true } } }
        let der = [0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF];
        let t = parse(&der, 0, false).unwrap();
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);
        let rows: Vec<_> = t.nodes.iter().map(|n| (n.offset, n.depth, n.header_len, n.length, n.name.as_str())).collect();
        assert_eq!(rows, [(0, 0, 2, 15, "SEQUENCE"), (2, 1, 2, 3, "OBJECT"), (7, 1, 2, 1, "BOOLEAN"), (10, 1, 2, 5, "OCTET STRING"), (12, 2, 2, 3, "SEQUENCE"), (14, 3, 2, 1, "BOOLEAN")]);
        assert_eq!(t.nodes[1].value.as_deref(), Some("2.5.29.19"));
        assert_eq!(t.nodes[1].note.as_deref(), Some("Basic Constraints"));
        assert!(t.nodes[3].encapsulates);
        assert_eq!(parse(b"30 03 02 01 ff", 0, false).unwrap().nodes[1].value.as_deref(), Some("-1"));
    }

    #[test]
    fn indefinite_lengths_and_truncation() {
        let ber = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        let t = parse(&ber, 0, false).unwrap();
        assert!(t.nodes[0].indefinite);
        assert_eq!(t.nodes[0].length, 3);
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);
        // A second value that claims more than is there: the first is still shown.
        let t = parse(&[0x02, 0x01, 0x05, 0x04, 0x09, 0x00], 0, false).unwrap();
        assert_eq!(t.nodes.len(), 1);
        assert!(t.warnings[0].contains("offset 3"), "{:?}", t.warnings);
        assert!(parse(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], 0, false).is_err());
        assert!(parse(&[0x30, 0x80].repeat(500), 0, false).map(|t| !t.warnings.is_empty()).unwrap_or(true));
    }

    #[test]
    fn private_key_values_are_withheld() {
        let key = crate::keys::PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        for input in [key.to_pkcs8_pem().unwrap().into_bytes(), key.to_pkcs8_der().unwrap().to_vec()] {
            let hidden = parse(&input, 0, false).unwrap();
            assert!(hidden.contains_private_key && hidden.hex.is_empty());
            assert!(hidden.nodes.iter().any(|n| n.hidden));
            assert!(hidden.nodes.iter().all(|n| n.value.is_none() || n.name == "OBJECT"), "{:?}", hidden.nodes);
            let shown = parse(&input, 0, true).unwrap();
            assert!(!shown.hex.is_empty() && shown.nodes.iter().all(|n| !n.hidden));
        }
        let public = crate::util::to_pem("PUBLIC KEY", &key.public_key_der().unwrap());
        assert!(!parse(public.as_bytes(), 0, false).unwrap().contains_private_key);
    }
}
