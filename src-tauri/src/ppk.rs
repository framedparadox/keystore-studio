//! PuTTY's private key file (`.ppk`), versions 2 and 3, as described in the "PPK file format"
//! appendix of the PuTTY manual and in `sshpubk.c`.
//!
//! RSA, DSA, ECDSA (nistp256/384/521) and Ed25519 keys are read and written. Version 2 derives its
//! key with SHA-1 and authenticates with HMAC-SHA-1; version 3 uses Argon2 and HMAC-SHA-256.
//! Version 1 and Ed448 keys are refused.

use crate::keys::{self, PrivateKey, ssh_mpint, ssh_string};
use crate::openssh;
use crate::util::{Res, b64, random_bytes, trim_leading_zeros, unb64};
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroizing;

const HEADER: &str = "PuTTY-User-Key-File-";
const WRONG_PASSWORD: &str = "incorrect private key password";
const NEEDS_PASSWORD: &str = "this private key is encrypted; enter its password";
/// A key file is a few kilobytes; a 16384-bit RSA key is under 20.
const MAX_FILE: usize = 256 * 1024;
/// Argon2 costs a file may ask for. PuTTY writes 8 MiB and a few dozen passes; these bounds keep a
/// hostile file from exhausting memory or hanging the app.
const MAX_MEMORY_KIB: u32 = 512 * 1024;
const MAX_PASSES: u32 = 4096;
const MAX_PARALLELISM: u32 = 16;
/// Memory (KiB) times passes: about ten seconds of work at the upper end.
const MAX_WORK: u64 = 8 * 1024 * 1024;

/// The Argon2 settings of a version 3 file.
#[derive(Clone, Debug)]
pub struct Argon2Settings {
    /// "Argon2id", "Argon2i" or "Argon2d".
    pub flavour: String,
    pub memory_kib: u32,
    pub passes: u32,
    pub parallelism: u32,
    pub salt: Vec<u8>,
}

impl Argon2Settings {
    /// What this app writes: Argon2id over 32 MiB.
    pub fn fresh() -> Argon2Settings {
        Argon2Settings { flavour: "Argon2id".into(), memory_kib: 32 * 1024, passes: 8, parallelism: 1, salt: random_bytes(16) }
    }
}

/// A parsed file whose private part may still be encrypted.
pub struct Envelope {
    pub version: u8,
    pub algorithm: String,
    pub encrypted: bool,
    pub comment: String,
    pub kdf: Option<Argon2Settings>,
    /// The public key in SSH wire format, stored in the clear.
    pub public_blob: Vec<u8>,
    private_blob: Vec<u8>,
    mac: Vec<u8>,
}

pub struct DecodedKey {
    pub key: PrivateKey,
    pub comment: String,
}

pub fn looks_like_ppk(data: &[u8]) -> bool {
    data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data).trim_ascii_start().starts_with(HEADER.as_bytes())
}

fn invalid(what: &str) -> String {
    format!("invalid: this PuTTY key file {what}")
}

/// The file's lines, read in the fixed order the format prescribes.
struct Lines<'a>(std::str::Lines<'a>);

impl<'a> Lines<'a> {
    fn next_line(&mut self) -> Res<&'a str> {
        self.0.next().map(|l| l.trim_end_matches('\r')).ok_or_else(|| invalid("ends too early"))
    }

    fn field(&mut self, name: &str) -> Res<&'a str> {
        self.next_line()?.split_once(": ").filter(|(k, _)| *k == name).map(|(_, v)| v).ok_or_else(|| invalid(&format!("has no {name} line where one belongs")))
    }

    fn number(&mut self, name: &str) -> Res<u32> {
        self.field(name)?.parse().map_err(|_| invalid(&format!("has a {name} value that is not a number")))
    }

    /// A line count followed by that many lines of base64.
    fn blob(&mut self, name: &str) -> Res<Vec<u8>> {
        let count = self.field(name)?.parse::<usize>().ok().filter(|n| *n <= MAX_FILE / 64).ok_or_else(|| invalid("gives an impossible line count"))?;
        let mut joined = String::new();
        for _ in 0..count {
            joined.push_str(self.next_line()?.trim());
        }
        unb64(&joined).map_err(|_| invalid("holds data that is not base64"))
    }
}

impl Envelope {
    pub fn parse(text: &str) -> Res<Envelope> {
        if text.len() > MAX_FILE {
            return Err(invalid("is too large to be a key"));
        }
        let mut lines = Lines(text.trim_start_matches('\u{feff}').trim_start().lines());
        // The first line names both the version and the key type.
        let first = lines.next_line()?;
        let (version, algorithm) = first.strip_prefix(HEADER).and_then(|r| r.split_once(": ")).ok_or_else(|| invalid("has no recognisable first line"))?;
        let version = match version {
            "2" => 2u8,
            "3" => 3,
            "1" => return Err("unsupported: PuTTY version 1 key files are not supported; open and save the key again with PuTTYgen".into()),
            other => return Err(format!("unsupported: PuTTY key file version {other} is newer than this app understands")),
        };
        let encrypted = match lines.field("Encryption")? {
            "none" => false,
            "aes256-cbc" => true,
            other => return Err(format!("unsupported: this PuTTY key is encrypted with {other}")),
        };
        let comment = lines.field("Comment")?.to_string();
        let public_blob = lines.blob("Public-Lines")?;
        let kdf = if version == 3 && encrypted {
            let flavour = lines.field("Key-Derivation")?.to_string();
            if !matches!(flavour.as_str(), "Argon2id" | "Argon2i" | "Argon2d") {
                return Err(format!("unsupported: this PuTTY key derives its key with {flavour}"));
            }
            let memory_kib = lines.number("Argon2-Memory")?;
            let passes = lines.number("Argon2-Passes")?;
            let parallelism = lines.number("Argon2-Parallelism")?;
            let salt = hex::decode(lines.field("Argon2-Salt")?).map_err(|_| invalid("has a salt that is not hexadecimal"))?;
            Some(Argon2Settings { flavour, memory_kib, passes, parallelism, salt })
        } else {
            None
        };
        let private_blob = lines.blob("Private-Lines")?;
        let mac = hex::decode(lines.field("Private-MAC")?).map_err(|_| invalid("has a MAC that is not hexadecimal"))?;
        let algorithm = algorithm.to_string();
        if openssh_type(&public_blob) != Some(algorithm.as_str()) {
            return Err(invalid("names one key type in its first line and another in its public key"));
        }
        Ok(Envelope { version, algorithm, encrypted, comment, kdf, public_blob, private_blob, mac })
    }

    /// What protects the private part, for display.
    pub fn protection(&self) -> String {
        match (&self.kdf, self.encrypted) {
            (_, false) => "none".into(),
            (Some(k), true) => format!("AES-256-CBC, {} ({} KiB, {} passes, parallelism {})", k.flavour, k.memory_kib, k.passes, k.parallelism),
            (None, true) => "AES-256-CBC with PuTTY's version 2 key derivation (one round of SHA-1)".into(),
        }
    }

    /// Checks the MAC, decrypting first when needed, and returns the key.
    pub fn open(&self, password: Option<&str>) -> Res<DecodedKey> {
        let password = if self.encrypted { password.filter(|p| !p.is_empty()).ok_or(NEEDS_PASSWORD)? } else { "" };
        let secrets = Secrets::derive(self.version, password, self.kdf.as_ref(), self.encrypted)?;
        let mut private = Zeroizing::new(self.private_blob.clone());
        if self.encrypted {
            if private.is_empty() || !private.len().is_multiple_of(16) {
                return Err(invalid("has an encrypted part that is not a whole number of blocks"));
            }
            cbc::Decryptor::<aes::Aes256>::new_from_slices(&secrets.key, &secrets.iv)
                .map_err(|_| invalid("cannot be decrypted"))?
                .decrypt_padded_mut::<NoPadding>(&mut private)
                .map_err(|_| invalid("cannot be decrypted"))?;
        }
        let data = mac_data(&self.algorithm, self.encrypted, &self.comment, &self.public_blob, &private);
        if !secrets.verify(self.version, &data, &self.mac) {
            return Err(if self.encrypted { WRONG_PASSWORD.into() } else { invalid("fails its integrity check: it was altered or is corrupt") });
        }
        let key = decode_private(&self.algorithm, &self.public_blob, &private)?;
        Ok(DecodedKey { key, comment: self.comment.clone() })
    }
}

/// The key type named at the start of an SSH public key blob.
fn openssh_type(blob: &[u8]) -> Option<&str> {
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    std::str::from_utf8(blob.get(4..4usize.checked_add(len)?)?).ok()
}

/// Cipher key, IV and MAC key.
struct Secrets {
    key: Zeroizing<Vec<u8>>,
    iv: Zeroizing<Vec<u8>>,
    mac: Zeroizing<Vec<u8>>,
}

impl Secrets {
    fn derive(version: u8, password: &str, kdf: Option<&Argon2Settings>, encrypted: bool) -> Res<Secrets> {
        let z = |v: &[u8]| Zeroizing::new(v.to_vec());
        if version == 2 {
            let mut key = Zeroizing::new(Vec::with_capacity(40));
            for counter in 0u32..2 {
                key.extend_from_slice(&Sha1::new().chain_update(counter.to_be_bytes()).chain_update(password).finalize());
            }
            let mac = Sha1::new().chain_update(b"putty-private-key-file-mac-key").chain_update(password).finalize();
            return Ok(Secrets { key: z(&key[..32]), iv: z(&[0u8; 16]), mac: z(&mac) });
        }
        if !encrypted {
            // Version 3 leaves the MAC key empty for an unencrypted file.
            return Ok(Secrets { key: z(&[]), iv: z(&[]), mac: z(&[]) });
        }
        let k = kdf.ok_or_else(|| invalid("has no key derivation settings"))?;
        if k.memory_kib > MAX_MEMORY_KIB || k.passes == 0 || k.passes > MAX_PASSES || k.parallelism == 0 || k.parallelism > MAX_PARALLELISM || u64::from(k.memory_kib) * u64::from(k.passes) > MAX_WORK
        {
            return Err(format!("unsupported: this key asks for {} KiB of memory, {} passes and parallelism {}, more than this app will spend", k.memory_kib, k.passes, k.parallelism));
        }
        let algorithm = match k.flavour.as_str() {
            "Argon2d" => argon2::Algorithm::Argon2d,
            "Argon2i" => argon2::Algorithm::Argon2i,
            _ => argon2::Algorithm::Argon2id,
        };
        let params = argon2::Params::new(k.memory_kib, k.passes, k.parallelism, Some(80)).map_err(|err| invalid(&format!("has unusable Argon2 settings ({err})")))?;
        let mut out = Zeroizing::new([0u8; 80]);
        argon2::Argon2::new(algorithm, argon2::Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &k.salt, out.as_mut())
            .map_err(|err| invalid(&format!("has unusable Argon2 settings ({err})")))?;
        Ok(Secrets { key: z(&out[..32]), iv: z(&out[32..48]), mac: z(&out[48..]) })
    }

    fn tag(&self, version: u8, data: &[u8]) -> Vec<u8> {
        if version == 2 {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&self.mac).expect("HMAC takes any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        } else {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.mac).expect("HMAC takes any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }

    fn verify(&self, version: u8, data: &[u8], tag: &[u8]) -> bool {
        let ours = self.tag(version, data);
        // Every byte is compared, whatever the first difference.
        ours.len() == tag.len() && ours.iter().zip(tag).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

fn mac_data(algorithm: &str, encrypted: bool, comment: &str, public: &[u8], private: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(Vec::with_capacity(public.len() + private.len() + comment.len() + 64));
    ssh_string(&mut data, algorithm.as_bytes());
    ssh_string(&mut data, if encrypted { b"aes256-cbc" } else { b"none" });
    ssh_string(&mut data, comment.as_bytes());
    ssh_string(&mut data, public);
    ssh_string(&mut data, private);
    data
}

fn take<'a>(data: &mut &'a [u8]) -> Res<&'a [u8]> {
    let bad = || invalid("holds a truncated key");
    let len = u32::from_be_bytes(data.get(..4).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    let value = data.get(4..4usize.checked_add(len).ok_or_else(bad)?).ok_or_else(bad)?;
    *data = &data[4 + len..];
    Ok(value)
}

/// The private blob ends in padding, which is ignored: the MAC has already covered it.
fn decode_private(algorithm: &str, public_blob: &[u8], private: &[u8]) -> Res<PrivateKey> {
    let spki = if algorithm == "ssh-ed448" { return Err("unsupported: Ed448 PuTTY keys are not supported".into()) } else { openssh::spki_from_blob(public_blob)? };
    let mut r = private;
    let key = match algorithm {
        "ssh-rsa" => {
            let public = keys::rsa_public_from_spki(&spki)?;
            let (d, p, q) = (BigUint::from_bytes_be(take(&mut r)?), BigUint::from_bytes_be(take(&mut r)?), BigUint::from_bytes_be(take(&mut r)?));
            let key = RsaPrivateKey::from_components(public.n().clone(), public.e().clone(), d, vec![p, q]).map_err(|err| invalid(&format!("holds an invalid RSA key ({err})")))?;
            PrivateKey::Rsa(Box::new(key))
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let scalar = trim_leading_zeros(take(&mut r)?);
            macro_rules! ec {
                ($m:ident, $variant:ident, $len:expr) => {{
                    if scalar.len() > $len {
                        return Err(invalid("holds an invalid EC key"));
                    }
                    let mut fixed = Zeroizing::new([0u8; $len]);
                    fixed[$len - scalar.len()..].copy_from_slice(scalar);
                    PrivateKey::$variant($m::SecretKey::from_slice(fixed.as_ref()).map_err(|_| invalid("holds an invalid EC key"))?)
                }};
            }
            match algorithm {
                "ecdsa-sha2-nistp256" => ec!(p256, P256, 32),
                "ecdsa-sha2-nistp384" => ec!(p384, P384, 48),
                _ => ec!(p521, P521, 66),
            }
        }
        "ssh-ed25519" => {
            // The seed, as a little-endian integer: a shorter string has zero high-order bytes.
            let stored = take(&mut r)?;
            if stored.len() > 32 {
                return Err(invalid("holds an invalid Ed25519 key"));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed[..stored.len()].copy_from_slice(stored);
            PrivateKey::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&seed)))
        }
        "ssh-dss" => {
            let x = take(&mut r)?;
            let mut blob = public_blob;
            take(&mut blob)?;
            let (p, q, g, y) = (take(&mut blob)?, take(&mut blob)?, take(&mut blob)?, take(&mut blob)?);
            if BigUint::from_bytes_be(g).modpow(&BigUint::from_bytes_be(x), &BigUint::from_bytes_be(p)) != BigUint::from_bytes_be(y) {
                return Err(invalid("holds a private key that does not match its public key"));
            }
            let zero = [0u8];
            let der = yasna::construct_der(|w| {
                w.write_sequence(|w| {
                    for v in [&zero[..], p, q, g, y, x] {
                        w.next().write_bigint_bytes(trim_leading_zeros(v), true);
                    }
                })
            });
            PrivateKey::from_bytes(&der, None)?
        }
        other => return Err(format!("unsupported: PuTTY {other} keys are not supported")),
    };
    // The public key is in the clear and could have been swapped (the MAC of an unencrypted file
    // can be recomputed by anyone), so the two halves must agree.
    if !keys::key_matches_spki(&key, &spki) {
        return Err(invalid("holds a private key that does not match its public key"));
    }
    Ok(key)
}

/// Decodes a `.ppk` file given as bytes.
pub fn decode(data: &[u8], password: Option<&str>) -> Res<DecodedKey> {
    Envelope::parse(&String::from_utf8_lossy(data))?.open(password)
}

fn private_blob(key: &PrivateKey) -> Res<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    match key {
        PrivateKey::Rsa(k) => {
            let [a, b] = k.primes() else { return Err("multi-prime RSA keys cannot be written as PuTTY keys".into()) };
            // PuTTY keeps p the larger prime, with iqmp = q^-1 mod p.
            let (p, q) = if a > b { (a, b) } else { (b, a) };
            let iqmp = num_bigint_dig::ModInverse::mod_inverse(q.clone(), p).and_then(|v| v.to_biguint()).ok_or("invalid RSA key")?;
            for value in [k.d(), p, q, &iqmp] {
                ssh_mpint(&mut out, &value.to_bytes_be());
            }
        }
        PrivateKey::P256(k) => ssh_mpint(&mut out, &k.to_bytes()),
        PrivateKey::P384(k) => ssh_mpint(&mut out, &k.to_bytes()),
        PrivateKey::P521(k) => ssh_mpint(&mut out, &k.to_bytes()),
        PrivateKey::Ed25519(k) => ssh_string(&mut out, &k.to_bytes()),
        other => match keys::dsa_private_value(other) {
            Some(x) => ssh_mpint(&mut out, &x),
            None => return Err(format!("the PuTTY format has no encoding here for {} keys (RSA, DSA, ECDSA P-256/384/521 and Ed25519 are supported)", other.algorithm())),
        },
    }
    Ok(out)
}

/// Writes `key` as a PuTTY key file, version 2 or 3, encrypted when a password is given.
pub fn encode(key: &PrivateKey, comment: &str, password: Option<&str>, version: u8) -> Res<String> {
    let kdf = (version == 3 && password.is_some_and(|p| !p.is_empty())).then(Argon2Settings::fresh);
    encode_with(key, comment, password, version, kdf)
}

/// [`encode`] with the version 3 derivation settings given, so that the output can be compared byte
/// for byte with files PuTTY wrote.
pub fn encode_with(key: &PrivateKey, comment: &str, password: Option<&str>, version: u8, kdf: Option<Argon2Settings>) -> Res<String> {
    if !matches!(version, 2 | 3) {
        return Err("PuTTY key files are written as version 2 or 3".into());
    }
    let password = password.filter(|p| !p.is_empty());
    let private = private_blob(key)?;
    let (algorithm, public) = keys::openssh_public_blob(&key.public_key_der()?)?;
    let comment = comment.trim().replace(['\r', '\n'], " ");
    let encrypted = password.is_some();
    let mut padded = Zeroizing::new(private.to_vec());
    if encrypted {
        // Padding up to the block size is taken from the SHA-1 of the unpadded blob.
        let filler = Sha1::digest(private.as_slice());
        let len = private.len().next_multiple_of(16);
        padded.extend_from_slice(&filler[..len - private.len()]);
    }
    let secrets = Secrets::derive(version, password.unwrap_or(""), kdf.as_ref(), encrypted)?;
    let tag = secrets.tag(version, &mac_data(algorithm, encrypted, &comment, &public, &padded));
    if encrypted {
        let len = padded.len();
        cbc::Encryptor::<aes::Aes256>::new_from_slices(&secrets.key, &secrets.iv)
            .map_err(|_| "invalid cipher key".to_string())?
            .encrypt_padded_mut::<NoPadding>(&mut padded, len)
            .map_err(|_| "encryption failed".to_string())?;
    }
    let lines = |data: &[u8]| -> (usize, String) {
        let text = b64(data);
        let wrapped: Vec<&str> = text.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ASCII")).collect();
        (wrapped.len(), wrapped.join("\n"))
    };
    let (public_lines, public_text) = lines(&public);
    let (private_lines, private_text) = lines(&padded);
    let cipher = if encrypted { "aes256-cbc" } else { "none" };
    let mut out = format!("{HEADER}{version}: {algorithm}\nEncryption: {cipher}\nComment: {comment}\nPublic-Lines: {public_lines}\n{public_text}\n");
    if let (3, true, Some(k)) = (version, encrypted, &kdf) {
        out.push_str(&format!(
            "Key-Derivation: {}\nArgon2-Memory: {}\nArgon2-Passes: {}\nArgon2-Parallelism: {}\nArgon2-Salt: {}\n",
            k.flavour,
            k.memory_kib,
            k.passes,
            k.parallelism,
            hex::encode(&k.salt)
        ));
    }
    out.push_str(&format!("Private-Lines: {private_lines}\n{private_text}\nPrivate-MAC: {}\n", hex::encode(tag)));
    Ok(out)
}
