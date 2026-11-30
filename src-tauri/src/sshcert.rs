//! OpenSSH certificates (PROTOCOL.certkeys): what `ssh-keygen -L` shows, and whether the CA's
//! signature over the certificate verifies. These are not X.509.

use crate::keys::{self, SigAlg};
use crate::openssh;
use crate::pbe::HashAlg;
use crate::util::{Res, fmt_ts, now_ts, sha256, trim_leading_zeros, unb64};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};

const SUFFIX: &str = "-cert-v01@openssh.com";
/// Certificates are a few kilobytes; OpenSSH itself refuses far smaller things than this.
const MAX_BYTES: usize = 64 * 1024;
const MAX_ITEMS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertOption {
    pub name: String,
    /// Empty for a flag such as `permit-pty`.
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCertificate {
    pub key_type: String,
    /// `user` or `host` (`unknown (N)` otherwise).
    pub certificate_type: String,
    /// SHA-256 fingerprint of the certified public key.
    pub public_key_fingerprint: String,
    pub key_id: String,
    /// Decimal; 64-bit, so kept as text for JavaScript.
    pub serial: String,
    /// "forever" or UTC.
    pub valid_after: String,
    pub valid_before: String,
    /// `current`, `expired` or `not-yet-valid`.
    pub validity: String,
    /// Empty means the certificate is valid for any principal.
    pub principals: Vec<String>,
    pub critical_options: Vec<CertOption>,
    pub extensions: Vec<CertOption>,
    pub ca_key_type: String,
    pub ca_fingerprint: String,
    pub signature_algorithm: String,
    /// None when the signature uses an algorithm this app does not check.
    pub signature_valid: Option<bool>,
    pub comment: String,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Res<&'a [u8]> {
        if len > self.0.len() {
            return Err("invalid: the OpenSSH certificate is truncated or corrupt".into());
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "invalid".to_string())?))
    }

    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| "invalid".to_string())?))
    }

    fn string(&mut self) -> Res<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// Text from the file, made safe to show.
    fn text(&mut self) -> Res<String> {
        Ok(printable(self.string()?))
    }
}

fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().map(|c| if c.is_control() { '\u{FFFD}' } else { c }).collect()
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(sha256(blob)))
}

fn options(data: &[u8]) -> Res<Vec<CertOption>> {
    let mut r = Reader(data);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        if out.len() >= MAX_ITEMS {
            return Err("invalid: the certificate carries too many options".into());
        }
        let name = r.text()?;
        let data = r.string()?;
        // An option with a value holds it as a string inside the data string.
        let value = if data.is_empty() {
            String::new()
        } else {
            let mut inner = Reader(data);
            match inner.string() {
                Ok(v) if inner.0.is_empty() => printable(v),
                _ => hex::encode(data),
            }
        };
        out.push(CertOption { name, value });
    }
    Ok(out)
}

/// The signature check over `signed` with the CA key blob. None for algorithms not computed here.
fn check_signature(ca: &[u8], algorithm: &str, signature: &[u8], signed: &[u8]) -> Res<Option<bool>> {
    let alg = match algorithm {
        "ssh-ed25519" => SigAlg::Ed25519,
        "ssh-rsa" => SigAlg::Rsa(HashAlg::Sha1),
        "rsa-sha2-256" => SigAlg::Rsa(HashAlg::Sha256),
        "rsa-sha2-512" => SigAlg::Rsa(HashAlg::Sha512),
        "ecdsa-sha2-nistp256" => SigAlg::Ecdsa(HashAlg::Sha256),
        "ecdsa-sha2-nistp384" => SigAlg::Ecdsa(HashAlg::Sha384),
        "ecdsa-sha2-nistp521" => SigAlg::Ecdsa(HashAlg::Sha512),
        _ => return Ok(None),
    };
    // The signature algorithm has to belong to the CA key's type.
    let ca_type = Reader(ca).text()?;
    let belongs = match alg {
        SigAlg::Rsa(_) => ca_type == "ssh-rsa",
        _ => ca_type == algorithm,
    };
    if !belongs {
        return Ok(Some(false));
    }
    let spki = openssh::spki_from_blob(ca)?;
    let signature = match alg {
        // mpint r, mpint s: DER for the verifier.
        SigAlg::Ecdsa(_) => {
            let mut r = Reader(signature);
            let (a, b) = (r.string()?, r.string()?);
            yasna::construct_der(|w| {
                w.write_sequence(|w| {
                    w.next().write_bigint_bytes(trim_leading_zeros(a), true);
                    w.next().write_bigint_bytes(trim_leading_zeros(b), true);
                })
            })
        }
        _ => signature.to_vec(),
    };
    Ok(Some(keys::verify(&spki, alg, signed, &signature).unwrap_or(false)))
}

/// Parses the binary certificate.
pub fn parse_blob(blob: &[u8]) -> Res<SshCertificate> {
    if blob.len() > MAX_BYTES {
        return Err("invalid: too large to be an OpenSSH certificate".into());
    }
    let mut r = Reader(blob);
    let key_type = r.text()?;
    let base = key_type.strip_suffix(SUFFIX).ok_or("not an OpenSSH certificate")?.to_string();
    r.string()?; // nonce
    // The certified key's fields, which with the plain type name form its ordinary public blob.
    let (plain_type, fields) = match base.as_str() {
        "ssh-rsa" => ("ssh-rsa", 2),
        "ssh-dss" => ("ssh-dss", 4),
        "ssh-ed25519" => ("ssh-ed25519", 1),
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => (base.as_str(), 2),
        "sk-ssh-ed25519" => ("sk-ssh-ed25519@openssh.com", 2),
        "sk-ecdsa-sha2-nistp256" => ("sk-ecdsa-sha2-nistp256@openssh.com", 3),
        _ => return Err(format!("unsupported: OpenSSH certificate type {key_type}")),
    };
    let mut plain = Vec::new();
    keys::ssh_string(&mut plain, plain_type.as_bytes());
    for _ in 0..fields {
        keys::ssh_string(&mut plain, r.string()?);
    }
    let serial = r.u64()?;
    let certificate_type = match r.u32()? {
        1 => "user".to_string(),
        2 => "host".to_string(),
        n => format!("unknown ({n})"),
    };
    let key_id = r.text()?;
    let mut list = Reader(r.string()?);
    let mut principals = Vec::new();
    while !list.0.is_empty() {
        if principals.len() >= MAX_ITEMS {
            return Err("invalid: the certificate lists too many principals".into());
        }
        principals.push(list.text()?);
    }
    let after = r.u64()?;
    let before = r.u64()?;
    let critical_options = options(r.string()?)?;
    let extensions = options(r.string()?)?;
    r.string()?; // reserved
    let ca = r.string()?;
    let signed = &blob[..blob.len() - r.0.len()];
    let mut signature = Reader(r.string()?);
    if !r.0.is_empty() {
        return Err("invalid: data follows the certificate's signature".into());
    }
    let algorithm = signature.text()?;
    let value = signature.string()?;
    let signature_valid = check_signature(ca, &algorithm, value, signed)?;
    let now = now_ts().max(0) as u64;
    let validity = if now < after {
        "not-yet-valid"
    } else if now >= before {
        "expired"
    } else {
        "current"
    };
    // Past the year 9999 no date is meant.
    let time = |t: u64| if t >= 253_402_300_800 { "forever".to_string() } else { fmt_ts(t as i64) };
    Ok(SshCertificate {
        key_type,
        certificate_type,
        public_key_fingerprint: fingerprint(&plain),
        key_id,
        serial: serial.to_string(),
        valid_after: if after == 0 { "always".into() } else { time(after) },
        valid_before: time(before),
        validity: validity.into(),
        principals,
        critical_options,
        extensions,
        ca_key_type: Reader(ca).text()?,
        ca_fingerprint: fingerprint(ca),
        signature_algorithm: algorithm,
        signature_valid,
        comment: String::new(),
    })
}

/// Parses the line of an `id_*-cert.pub` file (options before the type are skipped).
pub fn parse_line(line: &str) -> Res<SshCertificate> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words.iter().position(|w| w.ends_with(SUFFIX)).ok_or("not an OpenSSH certificate line")?;
    let data = words.get(at + 1).ok_or("invalid OpenSSH certificate: missing data")?;
    if data.len() > MAX_BYTES * 2 {
        return Err("invalid: too large to be an OpenSSH certificate".into());
    }
    let blob = unb64(data).map_err(|_| "invalid OpenSSH certificate: the data is not base64".to_string())?;
    let mut certificate = parse_blob(&blob)?;
    if certificate.key_type != words[at] {
        return Err("invalid OpenSSH certificate: the key type does not match its data".into());
    }
    certificate.comment = words[at + 2..].join(" ");
    Ok(certificate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junk_is_rejected() {
        for line in ["", "ssh-ed25519 AAAA", "ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com !!!", "ssh-ed25519-cert-v01@openssh.com AAAA"] {
            assert!(parse_line(line).is_err(), "{line}");
        }
        assert!(parse_blob(&[0xFF; 40]).is_err());
    }
}
