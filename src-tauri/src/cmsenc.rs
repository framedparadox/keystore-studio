//! CMS encryption (RFC 5652 EnvelopedData, and RFC 5083 AuthEnvelopedData for AES-GCM): what
//! `openssl cms -encrypt` and `-decrypt` do, and the format inside an S/MIME `.p7m`.
//!
//! RSA recipients get the content key by key transport (PKCS#1 v1.5 or OAEP), EC recipients on
//! P-256, P-384 or P-521 by ephemeral-static ECDH with the X9.63 KDF and AES key wrap (RFC 5753).
//! Password, KEK and other recipient types are listed but cannot be opened.

use crate::keys::{self, PrivateKey};
use crate::oids::{self, oid};
use crate::pbe::{self, AlgorithmId, HashAlg};
use crate::util::{Res, check_der_lengths, looks_textual, pem_blocks, random_bytes, to_pem, trim_leading_zeros, unb64, upper_hex};
use crate::x509;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use rsa::{Oaep, Pkcs1v15Encrypt};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};
use yasna::{BERReader, DERWriter, Tag};
use zeroize::Zeroizing;

const AUTH_ENVELOPED_DATA: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 1, 23];
const RSAES_OAEP: &[u64] = &[1, 2, 840, 113549, 1, 1, 7];
const AES128_WRAP: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 5];
const AES192_WRAP: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 25];
const AES256_WRAP: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 45];
/// dhSinglePass-stdDH-*kdf-scheme (RFC 5753).
const ECDH_KDF: [(&[u64], HashAlg); 5] = [
    (&[1, 3, 133, 16, 840, 63, 0, 2], HashAlg::Sha1),
    (&[1, 3, 132, 1, 11, 0], HashAlg::Sha224),
    (&[1, 3, 132, 1, 11, 1], HashAlg::Sha256),
    (&[1, 3, 132, 1, 11, 2], HashAlg::Sha384),
    (&[1, 3, 132, 1, 11, 3], HashAlg::Sha512),
];
const MAX_RECIPIENTS: usize = 200;
pub const MAX_CONTENT: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EncryptOptions {
    /// "aes-256-cbc", "aes-128-cbc", "aes-256-gcm" or "aes-128-gcm".
    pub cipher: String,
    /// RSA key transport with OAEP and SHA-256 instead of PKCS#1 v1.5.
    pub oaep: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        EncryptOptions { cipher: "aes-256-cbc".into(), oaep: true }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Recipient {
    /// "RSA key transport", "ECDH key agreement", or the kind this app cannot open.
    pub kind: String,
    pub algorithm: String,
    /// Issuer and serial number, when the message names the certificate that way.
    pub issuer: Option<String>,
    pub serial_number: Option<String>,
    /// Subject key identifier (hex), when it is named that way.
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopeInfo {
    pub content_cipher: String,
    /// True for AES-GCM, whose tag detects any change to the content.
    pub authenticated: bool,
    pub encrypted_bytes: usize,
    pub recipients: Vec<Recipient>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Encrypted {
    #[serde(skip)]
    pub bytes: Vec<u8>,
    pub info: EnvelopeInfo,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------------------------------------------
// Input and output forms
// ------------------------------------------------------------------------------------------------

/// The DER or BER of a CMS message given as binary, PEM, base64 or an S/MIME message.
pub fn input_der(data: &[u8]) -> Res<Vec<u8>> {
    const NONE: &str = "no CMS message found (expected DER, a PEM \"CMS\" or \"PKCS7\" block, or an S/MIME application/pkcs7-mime message)";
    if !looks_textual(data) {
        return Ok(data.to_vec());
    }
    let text = String::from_utf8_lossy(data);
    if let Some(block) = pem_blocks(&text).into_iter().find(|b| b.tag == "CMS" || b.tag == "PKCS7") {
        return Ok(block.der);
    }
    let normal = text.replace("\r\n", "\n");
    if let Some((headers, body)) = normal.split_once("\n\n") {
        let headers = headers.to_ascii_lowercase();
        if headers.contains("pkcs7-mime") {
            let body: String = body.split_whitespace().collect();
            return unb64(&body).map_err(|_| "the S/MIME body is not base64".to_string());
        }
    }
    let compact: String = text.split_whitespace().collect();
    unb64(&compact).ok().filter(|d| d.first() == Some(&0x30)).ok_or_else(|| NONE.to_string())
}

/// An S/MIME message holding `der`, as `openssl cms -encrypt` writes it by default.
pub fn to_smime(der: &[u8], authenticated: bool) -> String {
    let kind = if authenticated { "authEnveloped-data" } else { "enveloped-data" };
    let body = crate::util::b64(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ASCII")).collect();
    format!(
        "MIME-Version: 1.0\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Type: application/pkcs7-mime; smime-type={kind}; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        lines.join("\r\n")
    )
}

// ------------------------------------------------------------------------------------------------
// Files
// ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct FileEncrypted {
    pub path: String,
    pub byte_length: usize,
    pub info: EnvelopeInfo,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileDecrypted {
    pub path: String,
    pub byte_length: usize,
}

/// Encrypts `content` to every certificate found in `recipients` and writes the message as
/// "der", "pem" or "smime".
pub fn encrypt_to_file(content: &[u8], recipients: &[Vec<u8>], output: &str, form: &str, options: &EncryptOptions) -> Res<FileEncrypted> {
    let mut certs = Vec::new();
    for source in recipients {
        certs.extend(x509::certificates_from_bytes(source)?);
    }
    // The same certificate chosen twice is one recipient.
    let mut seen = std::collections::HashSet::new();
    certs.retain(|c| seen.insert(c.clone()));
    let encrypted = encrypt(content, &certs, options)?;
    let bytes = match form {
        "der" => encrypted.bytes,
        "pem" => to_cms_pem(&encrypted.bytes).into_bytes(),
        "smime" => to_smime(&encrypted.bytes, encrypted.info.authenticated).into_bytes(),
        other => return Err(format!("unknown output form '{other}'")),
    };
    crate::util::write_atomic(std::path::Path::new(output), &bytes)?;
    Ok(FileEncrypted { path: output.to_string(), byte_length: bytes.len(), info: encrypted.info, warnings: encrypted.warnings })
}

/// Decrypts `message` with a keystore entry's key and writes the content to `output`.
pub fn decrypt_to_file(message: &[u8], entry: &crate::model::KeystoreEntry, output: &str) -> Res<FileDecrypted> {
    let key = crate::entry::private_key(entry)?;
    let leaf = crate::entry::chain_der(entry)?.into_iter().next();
    let plain = decrypt(&input_der(message)?, &key, leaf.as_deref())?;
    crate::util::write_atomic(std::path::Path::new(output), &plain)?;
    Ok(FileDecrypted { path: output.to_string(), byte_length: plain.len() })
}

// ------------------------------------------------------------------------------------------------
// Encryption
// ------------------------------------------------------------------------------------------------

struct ContentCipher {
    oid: &'static [u64],
    key_len: usize,
    gcm: bool,
}

fn content_cipher(name: &str) -> Res<ContentCipher> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "aes-256-cbc" => ContentCipher { oid: oids::AES256_CBC, key_len: 32, gcm: false },
        "aes-128-cbc" => ContentCipher { oid: oids::AES128_CBC, key_len: 16, gcm: false },
        "aes-256-gcm" => ContentCipher { oid: oids::AES256_GCM, key_len: 32, gcm: true },
        "aes-128-gcm" => ContentCipher { oid: oids::AES128_GCM, key_len: 16, gcm: true },
        other => return Err(format!("unsupported content cipher '{other}'")),
    })
}

fn gcm(key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8], encrypt: bool) -> Res<Vec<u8>> {
    if nonce.len() != 12 {
        return Err("unsupported: AES-GCM with a nonce that is not 12 bytes".into());
    }
    let failed = || "the message failed its authentication check: it was altered, or this is not the right key".to_string();
    let payload = Payload { msg, aad };
    let nonce = Nonce::from_slice(nonce);
    macro_rules! run {
        ($c:ty) => {{
            let cipher = <$c>::new_from_slice(key).map_err(|_| failed())?;
            if encrypt { cipher.encrypt(nonce, payload) } else { cipher.decrypt(nonce, payload) }.map_err(|_| failed())
        }};
    }
    match key.len() {
        16 => run!(Aes128Gcm),
        32 => run!(Aes256Gcm),
        _ => Err("unsupported: AES-192-GCM is not supported".into()),
    }
}

fn write_alg(w: DERWriter, arcs: &[u64], params: Option<&[u8]>) {
    w.write_sequence(|w| {
        w.next().write_oid(&oid(arcs));
        if let Some(p) = params {
            w.next().write_der(p);
        }
    })
}

fn oaep_params() -> Vec<u8> {
    let hash = |w: DERWriter| {
        w.write_sequence(|w| {
            w.next().write_oid(&oid(HashAlg::Sha256.digest_oid()));
            w.next().write_null();
        })
    };
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_tagged(Tag::context(0), hash);
            w.next().write_tagged(Tag::context(1), |w| {
                w.write_sequence(|w| {
                    w.next().write_oid(&oid(oids::MGF1));
                    hash(w.next());
                })
            });
        })
    })
}

fn issuer_and_serial(w: DERWriter, issuer: &[u8], serial: &[u8]) {
    w.write_sequence(|w| {
        w.next().write_der(issuer);
        w.next().write_bigint_bytes(serial, true);
    })
}

/// `ECC-CMS-SharedInfo`, the context the key derivation binds the wrapping key to.
fn shared_info(wrap_alg: &[u8], ukm: Option<&[u8]>, key_len: usize) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_der(wrap_alg);
            if let Some(ukm) = ukm {
                w.next().write_tagged(Tag::context(0), |w| w.write_bytes(ukm));
            }
            w.next().write_tagged(Tag::context(2), |w| w.write_bytes(&((key_len as u32) * 8).to_be_bytes()));
        })
    })
}

/// The ANSI X9.63 key derivation function.
fn x963_kdf(hash: HashAlg, z: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 64));
    let mut counter = 1u32;
    while out.len() < len {
        let input = Zeroizing::new([z, &counter.to_be_bytes(), info].concat());
        out.extend_from_slice(&hash.digest(&input));
        counter += 1;
    }
    out.truncate(len);
    out
}

fn wrap_len(arcs: &[u64]) -> Res<usize> {
    Ok(match arcs {
        a if a == AES128_WRAP => 16,
        a if a == AES192_WRAP => 24,
        a if a == AES256_WRAP => 32,
        other => return Err(format!("unsupported: the key wrap algorithm {} is not supported", oids::oid_str(other))),
    })
}

fn key_wrap(kek: &[u8], data: &[u8], wrap: bool) -> Res<Zeroizing<Vec<u8>>> {
    let failed = || "the content key could not be unwrapped: wrong key, or the message was altered".to_string();
    macro_rules! run {
        ($t:ty) => {{
            let kek = <$t>::try_from(kek).map_err(|_| failed())?;
            if wrap { kek.wrap_vec(data) } else { kek.unwrap_vec(data) }.map(Zeroizing::new).map_err(|_| failed())
        }};
    }
    match kek.len() {
        16 => run!(aes_kw::KekAes128),
        24 => run!(aes_kw::KekAes192),
        _ => run!(aes_kw::KekAes256),
    }
}

/// Ephemeral-static ECDH for one recipient: (ephemeral public point, shared secret, KDF hash).
fn ecdh_ephemeral(spki: &[u8]) -> Res<(Vec<u8>, Zeroizing<Vec<u8>>, HashAlg)> {
    let info = keys::public_key_info(spki)?;
    let (_, _, point) = keys::split_spki(spki)?;
    macro_rules! curve {
        ($m:ident, $hash:expr) => {{
            use $m::elliptic_curve::sec1::ToEncodedPoint;
            let peer = $m::PublicKey::from_sec1_bytes(&point).map_err(|_| "the recipient's public key is invalid".to_string())?;
            let ours = $m::ecdh::EphemeralSecret::random(&mut rand::rngs::OsRng);
            let shared = ours.diffie_hellman(&peer);
            Ok((ours.public_key().to_encoded_point(false).as_bytes().to_vec(), Zeroizing::new(shared.raw_secret_bytes().to_vec()), $hash))
        }};
    }
    match info.curve.as_deref() {
        Some("P-256") => curve!(p256, HashAlg::Sha256),
        Some("P-384") => curve!(p384, HashAlg::Sha384),
        Some("P-521") => curve!(p521, HashAlg::Sha512),
        other => Err(format!("unsupported: encryption to a key on {} is not supported (P-256, P-384, P-521 or RSA)", other.unwrap_or("this curve"))),
    }
}

/// One `RecipientInfo`.
fn recipient_info(cert: &[u8], cek: &[u8], oaep: bool) -> Res<Vec<u8>> {
    let summary = x509::cert_summary(cert)?;
    let info = keys::public_key_info(&summary.spki)?;
    let name = x509::cn_of(&x509::name_der_to_string(&summary.subject_raw));
    match info.algorithm.as_str() {
        "RSA" => {
            let key = keys::rsa_public_from_spki(&summary.spki)?;
            let mut rng = rand::rngs::OsRng;
            let wrapped =
                if oaep { key.encrypt(&mut rng, Oaep::new::<Sha256>(), cek) } else { key.encrypt(&mut rng, Pkcs1v15Encrypt, cek) }.map_err(|err| format!("cannot encrypt to '{name}': {err}"))?;
            Ok(yasna::construct_der(|w| {
                w.write_sequence(|w| {
                    w.next().write_u8(0);
                    issuer_and_serial(w.next(), &summary.issuer_raw, &summary.serial);
                    if oaep {
                        write_alg(w.next(), RSAES_OAEP, Some(&oaep_params()));
                    } else {
                        write_alg(w.next(), oids::RSA_ENCRYPTION, Some(&[0x05, 0x00]));
                    }
                    w.next().write_bytes(&wrapped);
                })
            }))
        }
        "ECDSA" => {
            let (ephemeral, z, hash) = ecdh_ephemeral(&summary.spki)?;
            let scheme = ECDH_KDF.iter().find(|(_, h)| *h == hash).map(|(arcs, _)| *arcs).expect("every hash has a scheme");
            let wrap_alg = yasna::construct_der(|w| write_alg(w, AES256_WRAP, None));
            let kek = x963_kdf(hash, &z, &shared_info(&wrap_alg, None, 32), 32);
            let wrapped = key_wrap(&kek, cek, true)?;
            Ok(yasna::construct_der(|w| {
                // [1] IMPLICIT KeyAgreeRecipientInfo
                w.write_tagged_implicit(Tag::context(1), |w| {
                    w.write_sequence(|w| {
                        w.next().write_u8(3);
                        w.next().write_tagged(Tag::context(0), |w| {
                            w.write_tagged_implicit(Tag::context(1), |w| {
                                w.write_sequence(|w| {
                                    write_alg(w.next(), oids::EC_PUBLIC_KEY, None);
                                    w.next().write_bitvec_bytes(&ephemeral, ephemeral.len() * 8);
                                })
                            })
                        });
                        write_alg(w.next(), scheme, Some(&wrap_alg));
                        w.next().write_sequence(|w| {
                            w.next().write_sequence(|w| {
                                issuer_and_serial(w.next(), &summary.issuer_raw, &summary.serial);
                                w.next().write_bytes(&wrapped);
                            })
                        });
                    })
                })
            }))
        }
        other => Err(format!("'{name}' has an {other} key, which cannot receive a CMS message here (RSA, or ECDSA on P-256, P-384 or P-521)")),
    }
}

/// Reasons a recipient's certificate looks wrong for encryption. The message is still made.
fn recipient_warnings(cert: &[u8]) -> Res<Vec<String>> {
    let info = x509::parse_certificate(cert)?;
    let name = x509::cn_of(&info.subject);
    let mut out = Vec::new();
    if info.days_remaining < 0 {
        out.push(format!("the certificate of '{name}' expired on {}", info.valid_to));
    }
    let needed = if info.public_key_algorithm == "RSA" { "Key Encipherment" } else { "Key Agreement" };
    if !info.key_usage.is_empty() && !info.key_usage.iter().any(|u| u == needed) {
        out.push(format!("the certificate of '{name}' does not allow {}; some software will refuse to use it", needed.to_lowercase()));
    }
    Ok(out)
}

/// Encrypts `content` so that any one of the recipient certificates' keys can open it.
pub fn encrypt(content: &[u8], recipients: &[Vec<u8>], options: &EncryptOptions) -> Res<Encrypted> {
    if recipients.is_empty() {
        return Err("choose at least one recipient certificate".into());
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(format!("at most {MAX_RECIPIENTS} recipients"));
    }
    if content.len() > MAX_CONTENT {
        return Err(format!("the content is larger than {} MB", MAX_CONTENT / 1024 / 1024));
    }
    let cipher = content_cipher(&options.cipher)?;
    let cek = Zeroizing::new(random_bytes(cipher.key_len));
    let mut infos = Vec::new();
    let mut warnings = Vec::new();
    for cert in recipients {
        infos.push(recipient_info(cert, &cek, options.oaep)?);
        warnings.extend(recipient_warnings(cert)?);
    }
    // DER SET OF is ordered by encoding.
    infos.sort();
    let any_kari = infos.iter().any(|i| i.first() == Some(&0xA1));
    let (params, encrypted, tag) = if cipher.gcm {
        let nonce = random_bytes(12);
        let mut sealed = gcm(&cek, &nonce, content, &[], true)?;
        let tag = sealed.split_off(sealed.len() - 16);
        let params = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_bytes(&nonce);
                w.next().write_u8(16);
            })
        });
        (params, sealed, Some(tag))
    } else {
        let iv = random_bytes(16);
        let params = yasna::construct_der(|w| w.write_bytes(&iv));
        let scheme = AlgorithmId { oid: cipher.oid.to_vec(), params: Some(params.clone()) };
        (params, pbe::scheme_encrypt(&scheme, &cek, content)?, None)
    };
    let body = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            // RFC 5652 6.1: version 2 when any recipient is not a version 0 key transport.
            w.next().write_u8(if cipher.gcm || !any_kari { 0 } else { 2 });
            w.next().write_set(|w| {
                for info in &infos {
                    w.next().write_der(info);
                }
            });
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid(oids::PKCS7_DATA));
                write_alg(w.next(), cipher.oid, Some(&params));
                w.next().write_tagged_implicit(Tag::context(0), |w| w.write_bytes(&encrypted));
            });
            if let Some(tag) = &tag {
                w.next().write_bytes(tag);
            }
        })
    });
    let content_type = if cipher.gcm { AUTH_ENVELOPED_DATA } else { oids::PKCS7_ENVELOPED_DATA };
    let bytes = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_oid(&oid(content_type));
            w.next().write_tagged(Tag::context(0), |w| w.write_der(&body));
        })
    });
    let info = inspect(&bytes)?;
    Ok(Encrypted { bytes, info, warnings })
}

// ------------------------------------------------------------------------------------------------
// Parsing
// ------------------------------------------------------------------------------------------------

#[derive(Debug)]
enum RecipientId {
    IssuerSerial { issuer: Vec<u8>, serial: Vec<u8> },
    KeyId(Vec<u8>),
}

enum Parsed {
    Transport { id: RecipientId, alg: AlgorithmId, key: Vec<u8> },
    Agreement { originator: Vec<u8>, ukm: Option<Vec<u8>>, scheme: Vec<u64>, wrap_alg: Option<Vec<u8>>, keys: Vec<(RecipientId, Vec<u8>)> },
    Other(&'static str),
}

struct Envelope {
    recipients: Vec<Parsed>,
    cipher: AlgorithmId,
    content: Vec<u8>,
    /// GCM only: the tag and the authenticated attributes (as the SET that was authenticated).
    mac: Option<Vec<u8>>,
    aad: Vec<u8>,
}

fn bad<T>() -> yasna::ASN1Result<T> {
    Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid))
}

fn read_issuer_serial(der: &[u8]) -> yasna::ASN1Result<RecipientId> {
    yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            let issuer = r.next().read_der()?;
            let (serial, _) = r.next().read_bigint_bytes()?;
            Ok(RecipientId::IssuerSerial { issuer, serial })
        })
    })
}

fn read_recipient(r: BERReader) -> yasna::ASN1Result<Parsed> {
    let tag = r.lookahead_tag()?;
    if tag == Tag::context(1) {
        return r.read_tagged_implicit(Tag::context(1), |r| {
            r.read_sequence(|r| {
                let _version = r.next().read_u8()?;
                // [0] EXPLICIT OriginatorIdentifierOrKey; only an ephemeral key is of use.
                let originator = r.next().read_tagged(Tag::context(0), |r| {
                    if r.lookahead_tag()? == Tag::context(1) {
                        r.read_tagged_implicit(Tag::context(1), |r| {
                            r.read_sequence(|r| {
                                r.next().read_der()?;
                                r.next().read_bitvec_bytes().map(|(point, _)| point)
                            })
                        })
                    } else {
                        r.read_der().map(|_| Vec::new())
                    }
                })?;
                let ukm = r.read_optional(|r| r.read_tagged(Tag::context(1), |r| r.read_bytes()))?;
                let alg = pbe::read_algorithm_id(r.next())?;
                let mut keys = Vec::new();
                r.next().read_sequence_of(|r| {
                    r.read_sequence(|r| {
                        let rid = r.next();
                        let id = if rid.lookahead_tag()? == Tag::context(0) {
                            rid.read_tagged_implicit(Tag::context(0), |r| {
                                r.read_sequence(|r| {
                                    let ski = r.next().read_bytes()?;
                                    while r.read_optional(|r| r.read_der())?.is_some() {}
                                    Ok(RecipientId::KeyId(ski))
                                })
                            })?
                        } else {
                            read_issuer_serial(&rid.read_der()?)?
                        };
                        keys.push((id, r.next().read_bytes()?));
                        if keys.len() > MAX_RECIPIENTS {
                            return bad();
                        }
                        Ok(())
                    })
                })?;
                Ok(Parsed::Agreement { originator, ukm, scheme: alg.oid, wrap_alg: alg.params, keys })
            })
        });
    }
    if tag == yasna::tags::TAG_SEQUENCE {
        return r.read_sequence(|r| {
            let _version = r.next().read_u8()?;
            let rid = r.next();
            let id = if rid.lookahead_tag()? == Tag::context(0) { RecipientId::KeyId(rid.read_tagged_implicit(Tag::context(0), |r| r.read_bytes())?) } else { read_issuer_serial(&rid.read_der()?)? };
            let alg = pbe::read_algorithm_id(r.next())?;
            let key = r.next().read_bytes()?;
            Ok(Parsed::Transport { id, alg, key })
        });
    }
    r.read_der()?;
    Ok(Parsed::Other(match tag.tag_number {
        2 => "pre-shared key (KEK)",
        3 => "password",
        _ => "other",
    }))
}

fn parse(der: &[u8]) -> Res<Envelope> {
    check_der_lengths(der)?;
    let parsed = yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            let content_type = r.next().read_oid()?.components().to_vec();
            let authenticated = content_type == AUTH_ENVELOPED_DATA;
            if !authenticated && content_type != oids::PKCS7_ENVELOPED_DATA {
                return bad();
            }
            r.next().read_tagged(Tag::context(0), |r| {
                r.read_sequence(|r| {
                    let _version = r.next().read_u8()?;
                    // [0] originatorInfo, optional.
                    let mut set = r.next();
                    if set.lookahead_tag()? == Tag::context(0) {
                        set.read_der()?;
                        set = r.next();
                    }
                    let mut recipients = Vec::new();
                    set.read_set_of(|r| {
                        if recipients.len() >= MAX_RECIPIENTS {
                            return bad();
                        }
                        recipients.push(read_recipient(r)?);
                        Ok(())
                    })?;
                    let (cipher, content) = r.next().read_sequence(|r| {
                        let _content_type = r.next().read_oid()?;
                        let cipher = pbe::read_algorithm_id(r.next())?;
                        let content = r.read_optional(|r| r.read_tagged_implicit(Tag::context(0), |r| r.read_bytes()))?;
                        Ok((cipher, content.unwrap_or_default()))
                    })?;
                    let (mut mac, mut aad) = (None, Vec::new());
                    if authenticated {
                        if let Some(attrs) = r.read_optional(|r| r.read_tagged_implicit(Tag::context(1), |r| r.collect_set_of(|r| r.read_der())))? {
                            // The tag covers the attributes encoded as a SET OF (RFC 5083 2.2).
                            let body = attrs.concat();
                            aad = vec![0x31];
                            let len = body.len();
                            if len < 0x80 {
                                aad.push(len as u8);
                            } else {
                                let bytes = trim_leading_zeros(&(len as u64).to_be_bytes()).to_vec();
                                aad.push(0x80 | bytes.len() as u8);
                                aad.extend(bytes);
                            }
                            aad.extend(body);
                        }
                        mac = Some(r.next().read_bytes()?);
                    }
                    // [1] unprotectedAttrs, or [2] unauthAttrs.
                    while r.read_optional(|r| r.read_der())?.is_some() {}
                    Ok(Envelope { recipients, cipher, content, mac, aad })
                })
            })
        })
    });
    parsed.map_err(|err| format!("not a CMS EnvelopedData message: {err}"))
}

fn describe_id(id: &RecipientId, kind: &str, algorithm: String) -> Recipient {
    let (issuer, serial_number, key_id) = match id {
        RecipientId::IssuerSerial { issuer, serial } => (Some(x509::name_der_to_string(issuer)), Some(upper_hex(trim_leading_zeros(serial))), None),
        RecipientId::KeyId(k) => (None, None, Some(upper_hex(k))),
    };
    Recipient { kind: kind.into(), algorithm, issuer, serial_number, key_id }
}

fn transport_name(alg: &AlgorithmId) -> String {
    match alg.oid.as_slice() {
        a if a == oids::RSA_ENCRYPTION => "RSA PKCS#1 v1.5".into(),
        a if a == RSAES_OAEP => match oaep_hashes(alg.params.as_deref()) {
            Ok((hash, mgf)) if hash == mgf => format!("RSA-OAEP with {}", hash.name()),
            Ok((hash, mgf)) => format!("RSA-OAEP with {} (MGF1 {})", hash.name(), mgf.name()),
            Err(_) => "RSA-OAEP".into(),
        },
        other => oids::oid_str(other),
    }
}

/// The envelope's cipher and recipients. Needs no key.
pub fn inspect(der: &[u8]) -> Res<EnvelopeInfo> {
    let envelope = parse(der)?;
    let mut recipients = Vec::new();
    for r in &envelope.recipients {
        match r {
            Parsed::Transport { id, alg, .. } => recipients.push(describe_id(id, "Key transport", transport_name(alg))),
            Parsed::Agreement { scheme, wrap_alg, keys, .. } => {
                let kdf = ECDH_KDF.iter().find(|(arcs, _)| *arcs == scheme.as_slice()).map(|(_, h)| format!("ECDH, X9.63 KDF with {}", h.name())).unwrap_or_else(|| oids::oid_str(scheme));
                let wrap = wrap_alg.as_deref().and_then(|d| pbe::parse_algorithm_id(d).ok()).and_then(|a| wrap_len(&a.oid).ok()).map(|n| format!(", AES-{} key wrap", n * 8)).unwrap_or_default();
                recipients.extend(keys.iter().map(|(id, _)| describe_id(id, "Key agreement", format!("{kdf}{wrap}"))));
            }
            Parsed::Other(kind) => recipients.push(Recipient { kind: format!("{kind} recipient (cannot be opened here)"), algorithm: String::new(), issuer: None, serial_number: None, key_id: None }),
        }
    }
    Ok(EnvelopeInfo { content_cipher: pbe::scheme_name(&envelope.cipher.oid), authenticated: envelope.mac.is_some(), encrypted_bytes: envelope.content.len(), recipients })
}

// ------------------------------------------------------------------------------------------------
// Decryption
// ------------------------------------------------------------------------------------------------

/// (OAEP hash, MGF1 hash) from `RSAES-OAEP-params`; both default to SHA-1.
fn oaep_hashes(params: Option<&[u8]>) -> Res<(HashAlg, HashAlg)> {
    let unsupported = || "unsupported: these RSA-OAEP parameters are not supported".to_string();
    let Some(der) = params else { return Ok((HashAlg::Sha1, HashAlg::Sha1)) };
    let (hash, mgf, source) = yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            let hash = r.read_optional(|r| r.read_tagged(Tag::context(0), pbe::read_algorithm_id))?;
            let mgf = r.read_optional(|r| r.read_tagged(Tag::context(1), pbe::read_algorithm_id))?;
            let source = r.read_optional(|r| r.read_tagged(Tag::context(2), pbe::read_algorithm_id))?;
            Ok((hash, mgf, source))
        })
    })
    .map_err(|_| unsupported())?;
    // A non-empty label is allowed by the standard and used by no tool.
    if source.is_some_and(|s| s.params.as_deref().is_some_and(|p| p != [0x04, 0x00])) {
        return Err(unsupported());
    }
    let hash = match hash {
        None => HashAlg::Sha1,
        Some(a) => HashAlg::from_digest_oid(&a.oid).ok_or_else(unsupported)?,
    };
    let mgf = match mgf {
        None => HashAlg::Sha1,
        Some(a) if a.oid == oids::MGF1 => HashAlg::from_digest_oid(&pbe::parse_algorithm_id(a.params.as_deref().ok_or_else(unsupported)?)?.oid).ok_or_else(unsupported)?,
        Some(_) => return Err(unsupported()),
    };
    Ok((hash, mgf))
}

fn oaep(hash: HashAlg, mgf: HashAlg) -> Oaep {
    macro_rules! with {
        ($h:ty) => {
            match mgf {
                HashAlg::Sha1 => Oaep::new_with_mgf_hash::<$h, Sha1>(),
                HashAlg::Sha224 => Oaep::new_with_mgf_hash::<$h, Sha224>(),
                HashAlg::Sha256 => Oaep::new_with_mgf_hash::<$h, Sha256>(),
                HashAlg::Sha384 => Oaep::new_with_mgf_hash::<$h, Sha384>(),
                HashAlg::Sha512 => Oaep::new_with_mgf_hash::<$h, Sha512>(),
            }
        };
    }
    match hash {
        HashAlg::Sha1 => with!(Sha1),
        HashAlg::Sha224 => with!(Sha224),
        HashAlg::Sha256 => with!(Sha256),
        HashAlg::Sha384 => with!(Sha384),
        HashAlg::Sha512 => with!(Sha512),
    }
}

fn transport_key(key: &PrivateKey, alg: &AlgorithmId, wrapped: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let PrivateKey::Rsa(rsa) = key else { return Err(format!("this recipient needs an RSA key, not {}", key.algorithm())) };
    let failed = |_| "the content key could not be decrypted with this key".to_string();
    // Blinded, so the private operation's timing does not follow the input.
    let mut rng = rand::rngs::OsRng;
    match alg.oid.as_slice() {
        a if a == oids::RSA_ENCRYPTION => rsa.decrypt_blinded(&mut rng, Pkcs1v15Encrypt, wrapped).map(Zeroizing::new).map_err(failed),
        a if a == RSAES_OAEP => {
            let (hash, mgf) = oaep_hashes(alg.params.as_deref())?;
            rsa.decrypt_blinded(&mut rng, oaep(hash, mgf), wrapped).map(Zeroizing::new).map_err(failed)
        }
        other => Err(format!("unsupported: key transport with {}", oids::oid_str(other))),
    }
}

fn agreed_key(key: &PrivateKey, originator: &[u8], ukm: Option<&[u8]>, scheme: &[u64], wrap_alg: Option<&[u8]>, wrapped: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let hash = ECDH_KDF.iter().find(|(arcs, _)| *arcs == scheme).map(|(_, h)| *h).ok_or_else(|| format!("unsupported: key agreement scheme {}", oids::oid_str(scheme)))?;
    let wrap_alg = wrap_alg.ok_or("invalid: the message names no key wrap algorithm")?;
    let kek_len = wrap_len(&pbe::parse_algorithm_id(wrap_alg)?.oid)?;
    macro_rules! shared {
        ($m:ident, $k:ident) => {{
            let peer = $m::PublicKey::from_sec1_bytes(originator).map_err(|_| "the sender's ephemeral key is not on this key's curve".to_string())?;
            Zeroizing::new($m::ecdh::diffie_hellman($k.to_nonzero_scalar(), peer.as_affine()).raw_secret_bytes().to_vec())
        }};
    }
    let z = match key {
        PrivateKey::P256(k) => shared!(p256, k),
        PrivateKey::P384(k) => shared!(p384, k),
        PrivateKey::P521(k) => shared!(p521, k),
        other => return Err(format!("this recipient needs an EC key on P-256, P-384 or P-521, not {}", other.describe())),
    };
    let kek = x963_kdf(hash, &z, &shared_info(wrap_alg, ukm, kek_len), kek_len);
    key_wrap(&kek, wrapped, false)
}

fn names_certificate(id: &RecipientId, cert: &[u8]) -> bool {
    let Ok((_, x)) = X509Certificate::from_der(cert) else { return false };
    match id {
        RecipientId::IssuerSerial { issuer, serial } => x.issuer().as_raw() == issuer.as_slice() && trim_leading_zeros(x.raw_serial()) == trim_leading_zeros(serial),
        RecipientId::KeyId(ski) => x.iter_extensions().any(|e| matches!(e.parsed_extension(), ParsedExtension::SubjectKeyIdentifier(k) if k.0 == ski.as_slice())),
    }
}

/// One recipient the key could open: tries to recover the content key.
type Attempt<'a> = Box<dyn Fn() -> Res<Zeroizing<Vec<u8>>> + 'a>;

/// Decrypts the message with `key`. `cert` is the key's certificate, used to pick the recipient;
/// without it, or when it names no recipient, every recipient the key could serve is tried.
pub fn decrypt(der: &[u8], key: &PrivateKey, cert: Option<&[u8]>) -> Res<Zeroizing<Vec<u8>>> {
    let envelope = parse(der)?;
    if envelope.content.len() > MAX_CONTENT + 16 {
        return Err(format!("the content is larger than {} MB", MAX_CONTENT / 1024 / 1024));
    }
    // (named for this certificate, attempt)
    let mut candidates: Vec<(bool, Attempt)> = Vec::new();
    let named = |id: &RecipientId| cert.is_some_and(|c| names_certificate(id, c));
    for r in &envelope.recipients {
        match r {
            Parsed::Transport { id, alg, key: wrapped } if matches!(key, PrivateKey::Rsa(_)) => candidates.push((named(id), Box::new(move || transport_key(key, alg, wrapped)))),
            Parsed::Agreement { originator, ukm, scheme, wrap_alg, keys } if matches!(key, PrivateKey::P256(_) | PrivateKey::P384(_) | PrivateKey::P521(_)) => {
                for (id, wrapped) in keys {
                    candidates.push((named(id), Box::new(move || agreed_key(key, originator, ukm.as_deref(), scheme, wrap_alg.as_deref(), wrapped))));
                }
            }
            _ => {}
        }
    }
    if candidates.iter().any(|(named, _)| *named) {
        candidates.retain(|(named, _)| *named);
    }
    if candidates.is_empty() {
        return Err(format!("no recipient of this message can be opened with an {} key", key.algorithm()));
    }
    let mut last = String::new();
    for (_, attempt) in &candidates {
        match attempt().and_then(|cek| open_content(&envelope, &cek)) {
            Ok(plain) => return Ok(plain),
            Err(err) => last = err,
        }
    }
    Err(format!("this key cannot open the message: {last}"))
}

fn open_content(envelope: &Envelope, cek: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let alg = &envelope.cipher;
    if let Some(mac) = &envelope.mac {
        if ![oids::AES128_GCM, oids::AES256_GCM].contains(&alg.oid.as_slice()) {
            return Err(format!("unsupported: {} content encryption is not supported", pbe::scheme_name(&alg.oid)));
        }
        let params = alg.params.as_deref().ok_or("invalid: the GCM parameters are missing")?;
        let (nonce, tag_len) = yasna::parse_ber(params, |r| {
            r.read_sequence(|r| {
                let nonce = r.next().read_bytes()?;
                let tag_len = r.read_optional(|r| r.read_u64())?.unwrap_or(12);
                Ok((nonce, tag_len))
            })
        })
        .map_err(|_| "invalid: malformed GCM parameters".to_string())?;
        // Only the full tag: a shortened one is weaker than anyone should accept silently.
        if tag_len != 16 || mac.len() != 16 {
            return Err("unsupported: only 16-byte GCM tags are accepted".into());
        }
        let sealed = [envelope.content.as_slice(), mac].concat();
        return gcm(cek, &nonce, &sealed, &envelope.aad, false).map(Zeroizing::new);
    }
    let expected = match alg.oid.as_slice() {
        a if a == oids::AES128_CBC => 16,
        a if a == oids::AES192_CBC => 24,
        a if a == oids::AES256_CBC => 32,
        a if a == oids::DES_EDE3_CBC => 24,
        other => return Err(format!("unsupported: {} content encryption is not supported", pbe::scheme_name(other))),
    };
    if cek.len() != expected {
        return Err("the content key has the wrong length".into());
    }
    pbe::scheme_decrypt(alg, cek, &envelope.content).map(Zeroizing::new).map_err(|_| "the content could not be decrypted: wrong key, or the message was altered".to_string())
}

/// PEM form of a DER message, labelled as OpenSSL labels it.
pub fn to_cms_pem(der: &[u8]) -> String {
    to_pem("CMS", der)
}
