//! Netscape's `SignedPublicKeyAndChallenge` (SPKAC), what the old HTML `<keygen>` element sent to
//! a CA and `openssl spkac` writes: a public key, a challenge string and the key's signature over
//! both. Read and checked only.

use crate::keys::{self, SigAlg};
use crate::oids;
use crate::pbe;
use crate::util::{Res, check_der_lengths, unb64};
use md5::{Digest, Md5};
use rsa::Pkcs1v15Sign;

const MD5_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 4];

pub struct Spkac {
    pub spki: Vec<u8>,
    pub challenge: String,
    pub signature_algorithm: String,
    /// None when the algorithm is one this app cannot check.
    pub signature_valid: Option<bool>,
}

/// The base64 of an `SPKAC=` line, with its continuation lines.
pub fn base64_of(text: &str) -> Option<String> {
    let mut lines = text.lines().map(str::trim);
    let first = lines.by_ref().find_map(|l| l.strip_prefix("SPKAC="))?;
    let mut out = first.to_string();
    for line in lines {
        if line.is_empty() || !line.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=\\".contains(&b)) {
            break;
        }
        out.push_str(line);
    }
    Some(out.replace('\\', ""))
}

pub fn parse_text(text: &str) -> Res<Spkac> {
    let b64 = base64_of(text).ok_or("no SPKAC= line found")?;
    parse(&unb64(&b64).map_err(|_| "the SPKAC value is not base64".to_string())?)
}

pub fn parse(der: &[u8]) -> Res<Spkac> {
    check_der_lengths(der)?;
    let bad = |_| "not a Netscape SPKAC structure".to_string();
    let (signed, alg, signature) = yasna::parse_der(der, |r| {
        r.read_sequence(|r| {
            let signed = r.next().read_der()?;
            let alg = pbe::read_algorithm_id(r.next())?;
            let (signature, _) = r.next().read_bitvec_bytes()?;
            Ok((signed, alg, signature))
        })
    })
    .map_err(bad)?;
    let (spki, challenge) = yasna::parse_der(&signed, |r| {
        r.read_sequence(|r| {
            let spki = r.next().read_der()?;
            let challenge = r.next().read_ia5_string()?;
            Ok((spki, challenge))
        })
    })
    .map_err(bad)?;
    keys::public_key_info(&spki)?;
    // MD5 was the format's usual signature; it is checked so the file can be described, and named
    // as weak by whoever shows it.
    let (signature_algorithm, signature_valid) = if alg.oid == MD5_WITH_RSA {
        let digest_info: Vec<u8> = [&[0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00, 0x04, 0x10][..], Md5::digest(&signed).as_slice()].concat();
        let valid = keys::rsa_public_from_spki(&spki).ok().map(|k| k.verify(Pkcs1v15Sign::new_unprefixed(), &digest_info, &signature).is_ok());
        ("MD5withRSA".to_string(), valid)
    } else {
        match SigAlg::from_algorithm(&alg.oid, alg.params.as_deref()) {
            Some(known) => (known.name(), keys::verify(&spki, known, &signed, &signature).ok()),
            None => (oids::signature_algorithm_name(&alg.oid), None),
        }
    };
    Ok(Spkac { spki, challenge, signature_algorithm, signature_valid })
}
