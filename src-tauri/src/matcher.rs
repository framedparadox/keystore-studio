//! Do these files belong together? Compares the public key of any mix of private keys, public
//! keys, certificates and certificate requests, the question usually answered by hashing the output
//! of `openssl pkey -pubout`, `openssl x509 -pubkey` and `openssl req -pubkey` and comparing.

use crate::keys;
use crate::util::{Res, colon_hex, pem_blocks, sha256};
use crate::{convert, x509};
use serde::Serialize;

/// Most files a single comparison takes. Three is the usual case (key, certificate, request).
pub const MAX_ITEMS: usize = 16;

pub struct MatchSource {
    pub name: String,
    pub data: Vec<u8>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct MatchItem {
    pub name: String,
    /// What the public key was taken from, e.g. "the certificate". Absent when the file could not
    /// be read.
    pub source: Option<String>,
    /// Subject of a certificate or request.
    pub subject: Option<String>,
    pub algorithm: Option<String>,
    pub key_size: u32,
    pub curve: Option<String>,
    /// SHA-256 of the DER `SubjectPublicKeyInfo`.
    pub spki_sha256: Option<String>,
    /// Which group of identical public keys this file is in, counting from 1.
    pub group: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchPair {
    pub a: usize,
    pub b: usize,
    pub matches: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchResult {
    pub items: Vec<MatchItem>,
    pub pairs: Vec<MatchPair>,
    /// True only when every file was read and all of them hold the same public key.
    pub all_match: bool,
    pub message: String,
}

/// Algorithm, curve and key.
type Identity = (Vec<u64>, String, Vec<u8>);

/// What makes two public keys the same key: the algorithm, the curve and the key itself. An EC
/// point is compared uncompressed, so a compressed point in one file does not read as another key.
fn identity(spki: &[u8]) -> Res<Identity> {
    let (alg, _, bits) = keys::split_spki(spki)?;
    let curve = keys::public_key_info(spki)?.curve.unwrap_or_default();
    macro_rules! uncompressed {
        ($m:ident) => {{
            use $m::elliptic_curve::sec1::ToEncodedPoint;
            $m::PublicKey::from_sec1_bytes(&bits).map(|k| k.to_encoded_point(false).as_bytes().to_vec()).unwrap_or_else(|_| bits.clone())
        }};
    }
    let key = match curve.as_str() {
        "P-256" => uncompressed!(p256),
        "P-384" => uncompressed!(p384),
        "P-521" => uncompressed!(p521),
        _ => bits.clone(),
    };
    Ok((alg, curve, key))
}

fn subject_of(data: &[u8], source: &str) -> Option<String> {
    let der = match std::str::from_utf8(data) {
        Ok(text) if text.contains("-----BEGIN") => pem_blocks(text).into_iter().find(|b| b.tag.contains("CERTIFICATE"))?.der,
        _ => data.to_vec(),
    };
    if source.contains("request") {
        x509::parse_csr(&der).ok().map(|c| c.subject)
    } else if source.contains("certificate") {
        x509::certificates_from_bytes(data).ok()?.first().and_then(|c| x509::parse_certificate(c).ok()).map(|c| c.subject)
    } else {
        None
    }
}

fn read_item(source: &MatchSource) -> (MatchItem, Option<Identity>) {
    let mut item = MatchItem { name: source.name.clone(), ..Default::default() };
    let read = (|| -> Res<_> {
        if crate::keystore::detect(&source.data).is_some() {
            return Err("this is a keystore; open it and export the certificate or key to compare".into());
        }
        let (spki, from) = convert::spki_from_any(&source.data, source.password.as_deref().filter(|p| !p.is_empty()))?;
        let info = keys::public_key_info(&spki)?;
        let id = identity(&spki)?;
        Ok((spki, from, info, id))
    })();
    match read {
        Ok((spki, from, info, id)) => {
            item.subject = subject_of(&source.data, from);
            item.source = Some(from.to_string());
            item.algorithm = Some(info.algorithm);
            item.key_size = info.key_size;
            item.curve = info.curve;
            item.spki_sha256 = Some(colon_hex(&sha256(&spki)));
            (item, Some(id))
        }
        Err(err) => {
            item.error = Some(err);
            (item, None)
        }
    }
}

pub fn compare(sources: &[MatchSource]) -> Res<MatchResult> {
    if sources.len() < 2 {
        return Err("choose at least two files to compare".into());
    }
    if sources.len() > MAX_ITEMS {
        return Err(format!("compare at most {MAX_ITEMS} files at a time"));
    }
    let read: Vec<_> = sources.iter().map(read_item).collect();
    let mut groups: Vec<Identity> = Vec::new();
    let mut items = Vec::with_capacity(read.len());
    for (mut item, id) in read {
        if let Some(id) = id {
            let index = groups.iter().position(|g| *g == id).unwrap_or_else(|| {
                groups.push(id);
                groups.len() - 1
            });
            item.group = Some(index as u32 + 1);
        }
        items.push(item);
    }
    let mut pairs = Vec::new();
    for a in 0..items.len() {
        for b in a + 1..items.len() {
            if let (Some(x), Some(y)) = (items[a].group, items[b].group) {
                pairs.push(MatchPair { a, b, matches: x == y });
            }
        }
    }
    let unread = items.iter().filter(|i| i.group.is_none()).count();
    let all_match = unread == 0 && groups.len() == 1;
    let message = if all_match {
        "All files hold the same public key.".to_string()
    } else if pairs.is_empty() {
        "Nothing to compare: fewer than two files hold a public key that could be read.".to_string()
    } else if groups.len() == 1 {
        format!("The files that could be read match; {unread} could not be read.")
    } else if pairs.iter().any(|p| p.matches) {
        "Not all files match: see which share a key below.".to_string()
    } else {
        "No match: every file holds a different public key.".to_string()
    };
    Ok(MatchResult { items, pairs, all_match, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;

    fn source(name: &str, data: &[u8]) -> MatchSource {
        MatchSource { name: name.into(), data: data.to_vec(), password: None }
    }

    #[test]
    fn matches_by_public_key_whatever_the_container() {
        let a = PrivateKey::generate("ECDSA", 0, Some("P-256")).unwrap();
        let b = PrivateKey::generate("Ed25519", 0, None).unwrap();
        let public = crate::util::to_pem("PUBLIC KEY", &a.public_key_der().unwrap());
        let r =
            compare(&[source("k", a.to_pkcs8_pem().unwrap().as_bytes()), source("p", public.as_bytes()), source("other", b.to_pkcs8_pem().unwrap().as_bytes()), source("junk", b"not a key")]).unwrap();
        assert!(!r.all_match);
        assert_eq!(r.items.iter().map(|i| i.group).collect::<Vec<_>>(), [Some(1), Some(1), Some(2), None]);
        assert_eq!(r.pairs.len(), 3);
        assert!(r.pairs[0].matches && !r.pairs[1].matches && !r.pairs[2].matches);
        assert!(r.items[3].error.is_some());
        assert!(compare(&[source("only", public.as_bytes())]).is_err());
    }

    #[test]
    fn a_compressed_point_is_the_same_key() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let compressed = crate::keys::ec_spki("P-256", secret.public_key().to_encoded_point(true).as_bytes()).unwrap();
        let full = crate::keys::ec_spki("P-256", secret.public_key().to_encoded_point(false).as_bytes()).unwrap();
        let r = compare(&[source("c", crate::util::to_pem("PUBLIC KEY", &compressed).as_bytes()), source("u", crate::util::to_pem("PUBLIC KEY", &full).as_bytes())]).unwrap();
        assert!(r.all_match, "{}", r.message);
    }
}
