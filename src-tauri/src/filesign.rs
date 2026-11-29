//! Checksums and detached signatures over arbitrary files, interchangeable with `openssl dgst`:
//! RSA (PKCS#1 v1.5 or PSS) and ECDSA signatures over a SHA-2 digest, and plain Ed25519 over the
//! file itself (`openssl pkeyutl -rawin`).

use crate::keys::{self, PrivateKey, SigAlg};
use crate::pbe::HashAlg;
use crate::util::{Res, e, looks_textual, unb64};
use md5::Md5;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::Read;
use std::path::Path;

/// Ed25519 hashes the message twice, so the whole file has to be in memory.
const MAX_ED25519_BYTES: u64 = 512 * 1024 * 1024;
/// No signature this app checks is longer, even written as base64 (SLH-DSA-256f is 49,856 bytes).
const MAX_SIGNATURE_BYTES: usize = 72 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct Digests {
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha384: String,
    pub sha512: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Signed {
    pub path: String,
    pub algorithm: String,
    pub byte_length: usize,
    pub base64: bool,
    /// An `openssl` command that checks this signature.
    pub openssl_check: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verified {
    pub valid: bool,
    pub algorithm: String,
    pub message: String,
}

/// Feeds a file through `sink` in pieces and returns its length.
fn stream(path: &str, mut sink: impl FnMut(&[u8])) -> Res<u64> {
    let mut file = std::fs::File::open(path).map_err(|err| format!("cannot open {path}: {err}"))?;
    if file.metadata().map_err(e)?.is_dir() {
        return Err(format!("{path} is a folder"));
    }
    let mut buffer = vec![0u8; 1 << 20];
    let mut total = 0;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                total += n as u64;
                sink(&buffer[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("cannot read {path}: {err}")),
        }
    }
}

pub fn digests(path: &str) -> Res<Digests> {
    let (mut md5, mut sha1, mut sha256, mut sha384, mut sha512) = (Md5::new(), Sha1::new(), Sha256::new(), Sha384::new(), Sha512::new());
    let size = stream(path, |data| {
        md5.update(data);
        sha1.update(data);
        sha256.update(data);
        sha384.update(data);
        sha512.update(data);
    })?;
    Ok(Digests {
        size,
        md5: hex::encode(md5.finalize()),
        sha1: hex::encode(sha1.finalize()),
        sha256: hex::encode(sha256.finalize()),
        sha384: hex::encode(sha384.finalize()),
        sha512: hex::encode(sha512.finalize()),
    })
}

fn file_digest(path: &str, hash: HashAlg) -> Res<Vec<u8>> {
    fn run<D: Digest>(path: &str) -> Res<Vec<u8>> {
        let mut h = D::new();
        stream(path, |data| h.update(data))?;
        Ok(h.finalize().to_vec())
    }
    match hash {
        HashAlg::Sha1 => run::<Sha1>(path),
        HashAlg::Sha224 => run::<sha2::Sha224>(path),
        HashAlg::Sha256 => run::<Sha256>(path),
        HashAlg::Sha384 => run::<Sha384>(path),
        HashAlg::Sha512 => run::<Sha512>(path),
    }
}

fn whole_file(path: &str) -> Res<Vec<u8>> {
    let length = std::fs::metadata(path).map_err(|err| format!("cannot read {path}: {err}"))?.len();
    if length > MAX_ED25519_BYTES {
        return Err("Ed25519 signatures cover files of at most 512 MB here".into());
    }
    std::fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))
}

/// The hash a signature may be made with. SHA-1 is only for checking old signatures.
fn hash_of(name: &str) -> Res<HashAlg> {
    keys::parse_hash_name(Some(name)).ok_or_else(|| format!("unknown hash '{name}'"))
}

fn command(public: &str, hash: HashAlg, alg: SigAlg, signature: &str, file: &str, base64: bool) -> String {
    let quote = |s: &str| format!("\"{}\"", s.replace(['"', '\\', '$', '`'], "_"));
    let decode = if base64 { format!("openssl base64 -d -in {} -out signature.bin && ", quote(signature)) } else { String::new() };
    let signature = if base64 { "signature.bin".to_string() } else { quote(signature) };
    let digest = format!("-{}", hash.name().to_ascii_lowercase().replace('-', ""));
    match alg {
        SigAlg::Ed25519 => format!("{decode}openssl pkeyutl -verify -rawin -pubin -inkey {public} -sigfile {signature} -in {}", quote(file)),
        SigAlg::RsaPss { .. } => format!("{decode}openssl dgst {digest} -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -verify {public} -signature {signature} {}", quote(file)),
        _ => format!("{decode}openssl dgst {digest} -verify {public} -signature {signature} {}", quote(file)),
    }
}

/// Signs `input` and writes the detached signature to `output`.
pub fn sign(input: &str, output: &str, key: &PrivateKey, hash: &str, pss: bool, base64: bool) -> Res<Signed> {
    let hash = hash_of(hash)?;
    if hash == HashAlg::Sha1 {
        return Err("SHA-1 signatures are no longer made; choose SHA-256 or stronger".into());
    }
    let same = |a: &str, b: &str| matches!((Path::new(a).canonicalize(), Path::new(b).canonicalize()), (Ok(a), Ok(b)) if a == b);
    if same(input, output) {
        return Err("write the signature to its own file, not over the file being signed".into());
    }
    let alg = match key {
        PrivateKey::Rsa(_) if pss => SigAlg::RsaPss { hash, salt_len: hash.output_len() },
        PrivateKey::Rsa(_) => SigAlg::Rsa(hash),
        PrivateKey::Ed25519(_) => SigAlg::Ed25519,
        PrivateKey::Opaque { .. } if key.is_usable() => SigAlg::Dsa(hash),
        PrivateKey::Opaque { algorithm, .. } => return Err(format!("{algorithm} keys cannot be used for signing in Keystore Studio")),
        _ => SigAlg::Ecdsa(hash),
    };
    let signature = if alg == SigAlg::Ed25519 { key.sign(alg, &whole_file(input)?)? } else { key.sign_digest(alg, &file_digest(input, hash)?)? };
    let bytes = if base64 { format!("{}\n", crate::util::b64(&signature)).into_bytes() } else { signature };
    crate::util::write_atomic(Path::new(output), &bytes)?;
    Ok(Signed { path: output.to_string(), algorithm: alg.name(), byte_length: bytes.len(), base64, openssl_check: command("public.pem", hash, alg, output, input, base64) })
}

/// The signature bytes, from a binary file or its base64 form.
fn signature_bytes(data: &[u8]) -> Res<Vec<u8>> {
    if data.is_empty() {
        return Err("the signature is empty".into());
    }
    if data.len() > MAX_SIGNATURE_BYTES {
        return Err("this is too large to be a signature; choose the signature file, not the signed file".into());
    }
    if looks_textual(data)
        && let Ok(decoded) = unb64(String::from_utf8_lossy(data).trim())
        && !decoded.is_empty()
    {
        return Ok(decoded);
    }
    Ok(data.to_vec())
}

/// Checks a detached `signature` over `input` with a public key given as PEM, DER, JWK, SSH or a
/// certificate.
pub fn verify(input: &str, signature: &[u8], key: &[u8], hash: &str, pss: bool) -> Res<Verified> {
    let hash = hash_of(hash)?;
    let signature = signature_bytes(signature)?;
    let (spki, source) = crate::convert::spki_from_any(key, None).map_err(|err| format!("no public key found: {err}"))?;
    let info = keys::public_key_info(&spki)?;
    let (alg, valid) = match info.algorithm.as_str() {
        "Ed25519" => (SigAlg::Ed25519, keys::verify(&spki, SigAlg::Ed25519, &whole_file(input)?, &signature)?),
        "RSA" | "RSASSA-PSS" if pss || info.algorithm == "RSASSA-PSS" => {
            // OpenSSL signs with the longest salt that fits unless told otherwise; most other
            // tools use one as long as the hash. Both are tried.
            let longest = (keys::rsa_public_from_spki(&spki)?.size()).saturating_sub(hash.output_len() + 2);
            let digest = file_digest(input, hash)?;
            let mut found = (SigAlg::RsaPss { hash, salt_len: hash.output_len() }, false);
            for salt_len in [hash.output_len(), longest] {
                let alg = SigAlg::RsaPss { hash, salt_len };
                if keys::verify_digest(&spki, alg, &digest, &signature)? {
                    found = (alg, true);
                    break;
                }
            }
            found
        }
        "RSA" => (SigAlg::Rsa(hash), keys::verify_digest(&spki, SigAlg::Rsa(hash), &file_digest(input, hash)?, &signature)?),
        "ECDSA" => (SigAlg::Ecdsa(hash), keys::verify_digest(&spki, SigAlg::Ecdsa(hash), &file_digest(input, hash)?, &signature)?),
        "DSA" => (SigAlg::Dsa(hash), keys::verify_digest(&spki, SigAlg::Dsa(hash), &file_digest(input, hash)?, &signature)?),
        other => match crate::pqc::by_oid(&keys::split_spki(&spki)?.0).filter(|p| p.signature_len > 0) {
            // ML-DSA and SLH-DSA sign the file itself; the chosen digest plays no part.
            Some(p) => (SigAlg::PostQuantum(p), keys::verify(&spki, SigAlg::PostQuantum(p), &whole_file(input)?, &signature)?),
            None => return Err(format!("signatures of {other} keys cannot be checked here")),
        },
    };
    let message = if valid {
        format!("Valid {} signature, checked with the key from {source}.", alg.name())
    } else {
        format!("The signature does not match: the file or signature differs, or it was made with another key, hash or padding (checked as {}).", alg.name())
    };
    Ok(Verified { valid, algorithm: alg.name(), message })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_every_key_type_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data");
        std::fs::write(&file, vec![9u8; 3_000_000]).unwrap();
        let (file, out) = (file.to_str().unwrap(), dir.path().join("sig"));
        let out = out.to_str().unwrap();
        for (alg, curve) in [("RSA", ""), ("ECDSA", "P-256"), ("ECDSA", "P-384"), ("ECDSA", "P-521"), ("Ed25519", "")] {
            let key = PrivateKey::generate(alg, 2048, Some(curve)).unwrap();
            let public = crate::util::to_pem("PUBLIC KEY", &key.public_key_der().unwrap());
            for hash in ["SHA-256", "SHA-384", "SHA-512"] {
                for pss in [false, alg == "RSA"] {
                    let r = sign(file, out, &key, hash, pss, pss).unwrap();
                    let signature = std::fs::read(out).unwrap();
                    assert!(verify(file, &signature, public.as_bytes(), hash, pss).unwrap().valid, "{alg} {curve} {hash} {}", r.algorithm);
                }
            }
        }
        let key = PrivateKey::generate("Ed25519", 0, None).unwrap();
        assert!(sign(file, file, &key, "SHA-256", false, false).is_err());
        assert!(sign(file, out, &key, "SHA-1", false, false).is_err());
        assert!(verify(file, b"", b"x", "SHA-256", false).is_err());
        assert!(digests(dir.path().to_str().unwrap()).is_err());
    }
}
