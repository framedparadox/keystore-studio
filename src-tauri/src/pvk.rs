//! Microsoft's PVK private key file (what `makecert` and old code-signing tools use), RSA only:
//! a small header around a CryptoAPI `PRIVATEKEYBLOB`, optionally encrypted with RC4 under
//! `SHA1(salt || password)`. The encryption is weak by today's standards, whatever the password.

use crate::keys::PrivateKey;
use crate::modes;
use crate::util::{Res, random_bytes};
use num_bigint_dig::ModInverse;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

const MAGIC: [u8; 4] = 0xB0B5_F11Eu32.to_le_bytes();
/// "RSA2": a private key blob.
const RSA2: &[u8] = b"RSA2";
const MAX_BITS: u32 = 16384;

pub fn looks_like_pvk(data: &[u8]) -> bool {
    data.starts_with(&MAGIC)
}

fn invalid(what: &str) -> String {
    format!("invalid: this PVK file {what}")
}

fn word(data: &[u8], at: usize) -> Res<u32> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().expect("four bytes"))).ok_or_else(|| invalid("is truncated"))
}

pub fn is_encrypted(data: &[u8]) -> bool {
    word(data, 12).is_ok_and(|e| e != 0)
}

fn rc4_key(salt: &[u8], password: &str, weak: bool) -> Zeroizing<Vec<u8>> {
    let hash = Sha1::new().chain_update(salt).chain_update(password).finalize();
    let mut key = Zeroizing::new(hash[..16].to_vec());
    if weak {
        // The export-grade form keeps 40 bits.
        key[5..].fill(0);
    }
    key
}

pub fn decode(data: &[u8], password: Option<&str>) -> Res<PrivateKey> {
    if !looks_like_pvk(data) {
        return Err(invalid("does not start with the PVK magic number"));
    }
    let encrypted = word(data, 12)? != 0;
    let salt_len = word(data, 16)? as usize;
    let key_len = word(data, 20)? as usize;
    if salt_len > 1024 || !(20..=64 * 1024).contains(&key_len) {
        return Err(invalid("gives impossible lengths"));
    }
    let salt = data.get(24..24 + salt_len).ok_or_else(|| invalid("is truncated"))?;
    let blob = data.get(24 + salt_len..24 + salt_len + key_len).ok_or_else(|| invalid("is truncated"))?;
    // PRIVATEKEYBLOB header: type 7, version 2.
    if blob[0] != 0x07 {
        return Err("unsupported: this PVK file does not hold a private key blob".into());
    }
    if !encrypted {
        return parse_blob(&blob[8..]);
    }
    let password = password.filter(|p| !p.is_empty()).ok_or("this private key is encrypted; enter its password")?;
    for weak in [false, true] {
        let mut body = Zeroizing::new(blob[8..].to_vec());
        modes::rc4(&rc4_key(salt, password, weak), &mut body);
        if body.starts_with(RSA2) || body.starts_with(b"DSS2") {
            return parse_blob(&body);
        }
    }
    Err("incorrect private key password".into())
}

/// The blob after its 8-byte header: magic, bit length, exponent and the little-endian numbers.
fn parse_blob(body: &[u8]) -> Res<PrivateKey> {
    if !body.starts_with(RSA2) {
        return Err("unsupported: only RSA keys are read from PVK files".into());
    }
    let bits = word(body, 4)?;
    if !(512..=MAX_BITS).contains(&bits) || !bits.is_multiple_of(16) {
        return Err(invalid("gives an unusable key size"));
    }
    let e = BigUint::from(word(body, 8)?);
    let (full, half) = (bits as usize / 8, bits as usize / 16);
    let mut at = 12;
    let mut number = |len: usize| -> Res<BigUint> {
        let bytes = body.get(at..at + len).ok_or_else(|| invalid("is truncated"))?;
        at += len;
        Ok(BigUint::from_bytes_le(bytes))
    };
    let n = number(full)?;
    let (p, q) = (number(half)?, number(half)?);
    let (_dp, _dq, _qinv) = (number(half)?, number(half)?, number(half)?);
    let d = number(full)?;
    let key = RsaPrivateKey::from_components(n, e, d, vec![p, q]).map_err(|err| invalid(&format!("holds an invalid RSA key ({err})")))?;
    key.validate().map_err(|err| invalid(&format!("holds an invalid RSA key ({err})")))?;
    Ok(PrivateKey::Rsa(Box::new(key)))
}

/// Writes an RSA key as PVK, encrypted with 128-bit RC4 when a password is given.
pub fn encode(key: &PrivateKey, password: Option<&str>) -> Res<Vec<u8>> {
    encode_with(key, password, &random_bytes(16))
}

/// [`encode`] with the salt given, so the output can be compared byte for byte with openssl's.
pub fn encode_with(key: &PrivateKey, password: Option<&str>, salt: &[u8]) -> Res<Vec<u8>> {
    let PrivateKey::Rsa(k) = key else { return Err(format!("PVK holds RSA keys only here, not {}", key.algorithm())) };
    let [p, q] = k.primes() else { return Err("multi-prime RSA keys cannot be written as PVK".into()) };
    let bits = (k.size() * 8) as u32;
    let (full, half) = (bits as usize / 8, bits as usize / 16);
    let e = k.e().to_bytes_le();
    if e.len() > 4 {
        return Err("the PVK format holds a public exponent of at most 32 bits".into());
    }
    let one = BigUint::from(1u8);
    let (dp, dq) = (k.d() % (p - &one), k.d() % (q - &one));
    let qinv = q.clone().mod_inverse(p).and_then(|v| v.to_biguint()).ok_or("invalid RSA key")?;
    let mut body = Zeroizing::new(RSA2.to_vec());
    body.extend(bits.to_le_bytes());
    let mut exponent = [0u8; 4];
    exponent[..e.len()].copy_from_slice(&e);
    body.extend(exponent);
    for (value, len) in [(k.n(), full), (p, half), (q, half), (&dp, half), (&dq, half), (&qinv, half), (k.d(), full)] {
        let bytes = Zeroizing::new(value.to_bytes_le());
        if bytes.len() > len {
            return Err("this key's primes are of unequal size, which PVK cannot hold".into());
        }
        body.extend_from_slice(&bytes);
        let padded = body.len() + len - bytes.len();
        body.resize(padded, 0);
    }
    let password = password.filter(|p| !p.is_empty());
    let salt: &[u8] = if password.is_some() { salt } else { &[] };
    if let Some(pw) = password {
        modes::rc4(&rc4_key(salt, pw, false), &mut body);
    }
    // BLOBHEADER: PRIVATEKEYBLOB, version 2, reserved, CALG_RSA_KEYX.
    let header = [0x07, 0x02, 0x00, 0x00, 0x00, 0xA4, 0x00, 0x00];
    let mut out = MAGIC.to_vec();
    for word in [0, 1, u32::from(password.is_some()), salt.len() as u32, (header.len() + body.len()) as u32] {
        out.extend(word.to_le_bytes());
    }
    out.extend_from_slice(salt);
    out.extend(header);
    out.extend_from_slice(&body);
    Ok(out)
}
