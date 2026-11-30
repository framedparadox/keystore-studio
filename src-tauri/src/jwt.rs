//! JSON Web Tokens (RFC 7519) signed with real keystore keys: RS256/384/512, PS256/384/512,
//! ES256/384/512, EdDSA and HS256/384/512 (secret key entries). Verification also takes a pasted
//! public key, certificate, JWK or JWK set.

use crate::keys::{self, SigAlg};
use crate::model::{JwtExample, JwtInfo, JwtVerifyResult, KeystoreEntry};
use crate::pbe::HashAlg;
use crate::util::*;
use crate::{convert, entry};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use serde_json::{Map, Value};

enum Jws {
    Asym(SigAlg),
    Hmac(HashAlg),
}

fn jws_for(name: &str) -> Res<Jws> {
    Ok(match name {
        "RS256" => Jws::Asym(SigAlg::Rsa(HashAlg::Sha256)),
        "RS384" => Jws::Asym(SigAlg::Rsa(HashAlg::Sha384)),
        "RS512" => Jws::Asym(SigAlg::Rsa(HashAlg::Sha512)),
        // RFC 7518 §3.5: MGF1 over the same hash, with a salt as long as the hash.
        "PS256" => Jws::Asym(SigAlg::RsaPss { hash: HashAlg::Sha256, salt_len: 32 }),
        "PS384" => Jws::Asym(SigAlg::RsaPss { hash: HashAlg::Sha384, salt_len: 48 }),
        "PS512" => Jws::Asym(SigAlg::RsaPss { hash: HashAlg::Sha512, salt_len: 64 }),
        "ES256" => Jws::Asym(SigAlg::Ecdsa(HashAlg::Sha256)),
        "ES384" => Jws::Asym(SigAlg::Ecdsa(HashAlg::Sha384)),
        "ES512" => Jws::Asym(SigAlg::Ecdsa(HashAlg::Sha512)),
        "EdDSA" => Jws::Asym(SigAlg::Ed25519),
        "HS256" => Jws::Hmac(HashAlg::Sha256),
        "HS384" => Jws::Hmac(HashAlg::Sha384),
        "HS512" => Jws::Hmac(HashAlg::Sha512),
        other => return Err(format!("unsupported JWS algorithm '{other}'")),
    })
}

/// The JWS algorithms an entry can produce; the first is the default.
pub fn algorithms_for(e: &KeystoreEntry) -> Vec<&'static str> {
    match (e.entry_type.as_str(), e.algorithm.as_str(), e.curve.as_deref()) {
        ("SecretKey", a, _) if a.starts_with("Hmac") || a == "AES" || a == "Generic" => match a {
            "HmacSHA384" => vec!["HS384", "HS256", "HS512"],
            "HmacSHA512" => vec!["HS512", "HS256", "HS384"],
            _ => vec!["HS256", "HS384", "HS512"],
        },
        ("SecretKey", _, _) => vec![],
        (_, "RSA", _) => vec!["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
        (_, "ECDSA", Some("P-256")) => vec!["ES256"],
        (_, "ECDSA", Some("P-384")) => vec!["ES384"],
        (_, "ECDSA", Some("P-521")) => vec!["ES512"],
        (_, "Ed25519", _) => vec!["EdDSA"],
        _ => vec![],
    }
}

pub struct JwtClaims<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub audience: &'a str,
    pub validity_minutes: u32,
    pub custom_claims_json: &'a str,
}

pub fn sign(claims: &JwtClaims, signer: &KeystoreEntry, algorithm: Option<&str>) -> Res<String> {
    let supported = algorithms_for(signer);
    let alg = match algorithm.filter(|a| !a.is_empty()) {
        Some(a) if supported.contains(&a) => a,
        Some(a) => return Err(format!("'{}' cannot sign {a} tokens (supported: {})", signer.alias, supported.join(", "))),
        None => supported.first().copied().ok_or_else(|| format!("'{}' ({}) cannot sign JWTs", signer.alias, signer.algorithm))?,
    };
    if claims.validity_minutes == 0 {
        return Err("validity must be at least one minute".into());
    }
    let mut payload = Map::new();
    let custom = claims.custom_claims_json.trim();
    if !custom.is_empty() {
        match serde_json::from_str::<Value>(custom) {
            Ok(Value::Object(map)) => payload.extend(map),
            Ok(_) => return Err("custom claims must be a JSON object, e.g. {\"scope\":\"read\"}".into()),
            Err(err) => return Err(format!("custom claims are not valid JSON: {err}")),
        }
    }
    let now = now_ts();
    for (k, v) in [("iss", claims.issuer), ("sub", claims.subject), ("aud", claims.audience)] {
        if !v.trim().is_empty() {
            payload.insert(k.into(), Value::String(v.trim().into()));
        }
    }
    payload.insert("iat".into(), now.into());
    payload.insert("nbf".into(), now.into());
    payload.insert("exp".into(), (now + claims.validity_minutes as i64 * 60).into());
    payload.entry("jti").or_insert_with(|| Value::String(uuid::Uuid::new_v4().to_string()));
    let header = serde_json::json!({ "alg": alg, "typ": "JWT", "kid": signer.alias });
    let signing_input = format!("{}.{}", B64URL.encode(serde_json::to_vec(&header).map_err(e)?), B64URL.encode(serde_json::to_vec(&Value::Object(payload)).map_err(e)?));
    let sig = match jws_for(alg)? {
        Jws::Hmac(hash) => hash.hmac(&entry::secret_bytes(signer)?, signing_input.as_bytes()),
        Jws::Asym(sig_alg) => entry::private_key(signer)?.sign_jws(sig_alg, signing_input.as_bytes())?,
    };
    Ok(format!("{signing_input}.{}", B64URL.encode(sig)))
}

fn split(token: &str) -> Res<(&str, &str, &str)> {
    let mut parts = token.trim().split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => Ok((h, p, s)),
        _ => Err("a JWT has three dot-separated parts (header.payload.signature)".into()),
    }
}

fn b64url_json(part: &str, what: &str) -> Res<Value> {
    let bytes = B64URL.decode(part.trim_end_matches('=')).map_err(|_| format!("the JWT {what} is not valid base64url"))?;
    serde_json::from_slice(&bytes).map_err(|_| format!("the JWT {what} is not valid JSON"))
}

pub fn decode(token: &str) -> Res<JwtInfo> {
    let (h, p, s) = split(token)?;
    let header = b64url_json(h, "header")?;
    let payload = b64url_json(p, "payload")?;
    let time = |k: &str| payload.get(k).and_then(Value::as_i64);
    let now = now_ts();
    Ok(JwtInfo {
        header_json: serde_json::to_string_pretty(&header).unwrap_or_default(),
        payload_json: serde_json::to_string_pretty(&payload).unwrap_or_default(),
        algorithm: header.get("alg").and_then(Value::as_str).unwrap_or("none").to_string(),
        key_id: header.get("kid").and_then(Value::as_str).map(String::from),
        issued_at: time("iat").map(fmt_ts),
        not_before: time("nbf").map(fmt_ts),
        expires_at: time("exp").map(fmt_ts),
        expired: time("exp").map(|exp| exp < now),
        signature_b64url: s.to_string(),
    })
}

/// A key the debugger signs an edited token with.
pub enum SigningKey<'a> {
    Secret(zeroize::Zeroizing<Vec<u8>>),
    Private(keys::PrivateKey),
    Entry(&'a KeystoreEntry),
}

/// A shared secret as typed: the text's own bytes, or base64 / base64url of the bytes. PEM text is
/// refused, so that a public key is never turned into an HMAC key by mistake.
pub fn secret_from_text(text: &str, base64: bool) -> Res<zeroize::Zeroizing<Vec<u8>>> {
    let bytes = zeroize::Zeroizing::new(if base64 {
        let compact: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
            text.chars()
                .filter(|c| !c.is_whitespace() && *c != '=')
                .map(|c| match c {
                    '+' => '-',
                    '/' => '_',
                    c => c,
                })
                .collect(),
        );
        B64URL.decode(compact.as_bytes()).map_err(|_| "the secret is not valid base64".to_string())?
    } else {
        text.as_bytes().to_vec()
    });
    if bytes.is_empty() {
        return Err("enter a secret".into());
    }
    if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        return Err("that is a PEM key, not a shared secret".into());
    }
    Ok(bytes)
}

/// `text` without the white space between its tokens. Member order and the way numbers are written
/// stay as typed, which re-serialising a parsed value would not do.
fn compact_object(text: &str, what: &str) -> Res<(String, Map<String, Value>)> {
    let map = match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Err(format!("the {what} must be a JSON object")),
        Err(err) => return Err(format!("the {what} is not valid JSON: {err}")),
    };
    let (mut out, mut quoted, mut escaped) = (String::with_capacity(text.len()), false, false);
    for c in text.chars() {
        if quoted {
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
        } else if c.is_ascii_whitespace() {
            continue;
        } else {
            quoted = c == '"';
        }
        out.push(c);
    }
    Ok((out, map))
}

/// Signs exactly the header and payload given: unlike [`sign`], no claim is added or changed. The
/// header's `alg` picks the algorithm, and the key has to be able to produce it.
pub fn encode(header_json: &str, payload_json: &str, key: &SigningKey) -> Res<String> {
    let (header, members) = compact_object(header_json, "header")?;
    let (payload, _) = compact_object(payload_json, "payload")?;
    let name = members.get("alg").and_then(Value::as_str).ok_or("the header needs an \"alg\", for example \"HS256\"")?;
    if name.eq_ignore_ascii_case("none") {
        return Err("unsigned tokens (alg \"none\") are not created".into());
    }
    let alg = jws_for(name)?;
    let input = format!("{}.{}", B64URL.encode(header), B64URL.encode(payload));
    let sig = match (key, &alg) {
        (SigningKey::Secret(secret), Jws::Hmac(hash)) => hash.hmac(secret, input.as_bytes()),
        (SigningKey::Secret(_), Jws::Asym(_)) => return Err(format!("{name} is signed with a private key, not a shared secret")),
        (SigningKey::Private(_), Jws::Hmac(_)) => return Err(format!("{name} is signed with a shared secret, not a private key")),
        (SigningKey::Private(private), Jws::Asym(sig_alg)) => {
            // The same rules as verifying: the right key type and, for ECDSA, the right curve.
            let candidate = Candidate { label: "this key".into(), key: Key::Public(private.public_key_der()?), only: None };
            usable(&candidate, name, &alg).map_err(|_| format!("this private key cannot sign {name} tokens"))?;
            private.sign_jws(*sig_alg, input.as_bytes())?
        }
        (SigningKey::Entry(signer), _) => {
            let supported = algorithms_for(signer);
            if !supported.contains(&name) {
                let list = if supported.is_empty() { "none".to_string() } else { supported.join(", ") };
                return Err(format!("'{}' cannot sign {name} tokens (supported: {list})", signer.alias));
            }
            match &alg {
                Jws::Hmac(hash) => hash.hmac(&entry::secret_bytes(signer)?, input.as_bytes()),
                Jws::Asym(sig_alg) => entry::private_key(signer)?.sign_jws(*sig_alg, input.as_bytes())?,
            }
        }
    };
    Ok(format!("{input}.{}", B64URL.encode(sig)))
}

/// A new random key for `algorithm` and a token, valid for an hour, signed with it.
pub fn example(algorithm: &str) -> Res<JwtExample> {
    let alg = jws_for(algorithm)?;
    let now = now_ts();
    let header = format!(r#"{{"alg":"{algorithm}","typ":"JWT"}}"#);
    let payload = format!(r#"{{"sub":"1234567890","name":"John Doe","admin":true,"iat":{now},"exp":{}}}"#, now + 3600);
    match alg {
        Jws::Hmac(hash) => {
            // As many random bytes as the hash is long (RFC 7518 §3.2), written as text.
            let mut random = zeroize::Zeroizing::new(vec![0u8; hash.hmac(b"", b"").len()]);
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
            let secret = B64URL.encode(random.as_slice());
            let token = encode(&header, &payload, &SigningKey::Secret(secret_from_text(&secret, false)?))?;
            Ok(JwtExample { token, secret: Some(secret), private_key_pem: None, public_key_pem: None })
        }
        Jws::Asym(sig) => {
            let (kind, curve) = match sig {
                SigAlg::Ecdsa(HashAlg::Sha256) => ("ECDSA", Some("P-256")),
                SigAlg::Ecdsa(HashAlg::Sha384) => ("ECDSA", Some("P-384")),
                SigAlg::Ecdsa(_) => ("ECDSA", Some("P-521")),
                SigAlg::Ed25519 => ("Ed25519", None),
                _ => ("RSA", None),
            };
            let key = keys::PrivateKey::generate(kind, 2048, curve)?;
            let (private, public) = (key.to_pkcs8_pem()?, to_pem("PUBLIC KEY", &key.public_key_der()?));
            let token = encode(&header, &payload, &SigningKey::Private(key))?;
            Ok(JwtExample { token, secret: None, private_key_pem: Some(private), public_key_pem: Some(public) })
        }
    }
}

/// Verifies an HS token with a shared secret the user typed.
pub fn verify_with_secret(token: &str, secret: zeroize::Zeroizing<Vec<u8>>) -> Res<JwtVerifyResult> {
    check(token, &[Candidate { label: "the shared secret".into(), key: Key::Secret(secret), only: None }])
}

/// Compares two MACs in time that depends only on their length, so a mismatch does not reveal how
/// many leading bytes were right.
fn macs_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A key a token may be checked against, and what it is called in the verdict.
struct Candidate {
    label: String,
    key: Key,
    /// The only algorithm the key may be used with, when it says so (a JWK's `alg`).
    only: Option<String>,
}

enum Key {
    /// A `SubjectPublicKeyInfo`: verifies signatures, never a MAC.
    Public(Vec<u8>),
    /// A symmetric key that was supplied as one: verifies MACs only.
    Secret(zeroize::Zeroizing<Vec<u8>>),
}

/// Whether `candidate` may check a token of algorithm `name`. The key decides which algorithms
/// are acceptable, never the token's header alone: otherwise a public key, which anyone has,
/// could be used as an HMAC secret to forge tokens.
fn usable(candidate: &Candidate, name: &str, alg: &Jws) -> Res<()> {
    if let Some(only) = candidate.only.as_deref()
        && only != name
    {
        return Err(format!("{} is declared for {only} only", candidate.label));
    }
    match (&candidate.key, alg) {
        (Key::Secret(_), Jws::Hmac(_)) => Ok(()),
        (Key::Secret(_), _) => Err(format!("{name} needs a public key, and {} is a symmetric key", candidate.label)),
        (Key::Public(_), Jws::Hmac(_)) => Err(format!("{name} is a shared-secret algorithm: a public key or certificate can never verify it")),
        (Key::Public(spki), Jws::Asym(sig)) => {
            let info = keys::public_key_info(spki)?;
            let fits = match sig {
                SigAlg::PostQuantum(_) => false,
                SigAlg::Rsa(_) => info.algorithm == "RSA",
                SigAlg::RsaPss { .. } => info.algorithm == "RSA" || info.algorithm == "RSASSA-PSS",
                SigAlg::Ecdsa(_) => {
                    let curve = match name {
                        "ES256" => "P-256",
                        "ES384" => "P-384",
                        _ => "P-521",
                    };
                    info.algorithm == "ECDSA" && info.curve.as_deref() == Some(curve)
                }
                SigAlg::Ed25519 => info.algorithm == "Ed25519",
                SigAlg::Dsa(_) => false,
            };
            if fits {
                Ok(())
            } else {
                let kind = match &info.curve {
                    Some(curve) => format!("{} {curve}", info.algorithm),
                    None => info.algorithm.clone(),
                };
                Err(format!("{name} cannot be verified with {}, which is a {kind} key", candidate.label))
            }
        }
    }
}

/// Checks the signature and the time claims of `token` against the candidates.
fn check(token: &str, candidates: &[Candidate]) -> Res<JwtVerifyResult> {
    let info = decode(token)?;
    let (h, p, s) = split(token)?;
    let signing_input = format!("{h}.{p}");
    let sig = B64URL.decode(s.trim_end_matches('=')).map_err(|_| "the JWT signature is not valid base64url".to_string())?;
    let rejected = |message: String, info| Ok(JwtVerifyResult { valid: false, message, info });
    if info.algorithm.eq_ignore_ascii_case("none") {
        return rejected("Unsigned token (alg \"none\") — rejected.".into(), info);
    }
    // RFC 7515 §4.1.11: a verifier must reject a token whose "crit" lists extensions it does not
    // implement. Keystore Studio implements none, so any "crit" (even an empty or malformed one) fails.
    if let Some(crit) = b64url_json(h, "header")?.get("crit") {
        let names = crit.as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        return rejected(format!("The token marks header parameters as critical ({}), which Keystore Studio does not implement — rejected.", if names.is_empty() { "crit" } else { &names }), info);
    }
    let alg = jws_for(&info.algorithm)?;
    let mut refused = Vec::new();
    let mut tried = Vec::new();
    let mut signer = None;
    for candidate in candidates {
        if let Err(why) = usable(candidate, &info.algorithm, &alg) {
            refused.push(why);
            continue;
        }
        tried.push(candidate.label.as_str());
        let ok = match (&candidate.key, &alg) {
            (Key::Secret(secret), Jws::Hmac(hash)) => macs_equal(&hash.hmac(secret, signing_input.as_bytes()), &sig),
            (Key::Public(spki), Jws::Asym(a)) => keys::verify_jws(spki, *a, signing_input.as_bytes(), &sig)?,
            _ => false,
        };
        if ok {
            signer = Some(candidate.label.clone());
            break;
        }
    }
    let Some(signer) = signer else {
        let message = if tried.is_empty() {
            format!("Not verified: {}.", refused.first().map(String::as_str).unwrap_or("there is no key to check it with"))
        } else {
            format!("Invalid signature: the token was not signed by {} or was modified.", tried.join(" or "))
        };
        return rejected(message, info);
    };
    let now = now_ts();
    let payload: Value = b64url_json(p, "payload")?;
    // NumericDate may carry a fraction (RFC 7519 §2). A claim that is not a number is an error,
    // not an absent claim.
    let time = |name: &str| -> Result<Option<f64>, ()> { payload.get(name).map(|v| v.as_f64().ok_or(())).transpose() };
    let message = match (time("exp"), time("nbf")) {
        (Err(()), _) | (_, Err(())) => Some("Signature valid, but \"exp\" or \"nbf\" is not a number, so the token is rejected.".to_string()),
        (Ok(Some(exp)), _) if exp < now as f64 => Some(format!("Signature valid, but the token expired at {}.", fmt_ts(exp as i64))),
        (_, Ok(Some(nbf))) if nbf > (now + 60) as f64 => Some("Signature valid, but the token is not valid yet (nbf in the future).".to_string()),
        _ => None,
    };
    Ok(JwtVerifyResult { valid: message.is_none(), message: message.unwrap_or_else(|| format!("Valid {} signature by {signer}.", info.algorithm)), info })
}

pub fn verify(token: &str, key: &KeystoreEntry) -> Res<JwtVerifyResult> {
    let algorithm = decode(token)?.algorithm;
    let label = format!("'{}'", key.alias);
    let candidate = if key.entry_type == "SecretKey" {
        Candidate { label, key: Key::Secret(entry::secret_bytes(key)?), only: None }
    } else if algorithm.starts_with("HS") {
        return Err(format!("{algorithm} tokens need a secret key entry"));
    } else {
        let pem_text = key.public_key_pem.as_ref().ok_or_else(|| format!("'{}' has no public key", key.alias))?;
        let spki = pem::parse(pem_text.as_bytes()).map_err(e)?.contents().to_vec();
        Candidate { label, key: Key::Public(spki), only: None }
    };
    check(token, &[candidate])
}

/// Most keys read from one JWK set.
const MAX_JWKS_KEYS: usize = 100;

/// The keys in one JWK, which must be meant for verifying signatures.
fn jwk_candidate(jwk: &Value, index: usize) -> Res<Candidate> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let label = match text("kid") {
        Some(kid) => format!("the JWK '{}'", kid.chars().take(80).collect::<String>()),
        None => format!("JWK number {}", index + 1),
    };
    if text("use").is_some_and(|u| u != "sig") {
        return Err(format!("{label} is not for signatures (\"use\")"));
    }
    if jwk.get("key_ops").and_then(Value::as_array).is_some_and(|ops| !ops.iter().any(|o| o.as_str() == Some("verify"))) {
        return Err(format!("{label} does not allow verifying (\"key_ops\")"));
    }
    let key = if text("kty") == Some("oct") {
        let k = text("k").ok_or_else(|| format!("{label} has no \"k\""))?;
        let secret = B64URL.decode(k.trim_end_matches('=')).map_err(|_| format!("{label}: \"k\" is not base64url"))?;
        if secret.is_empty() {
            return Err(format!("{label} is empty"));
        }
        Key::Secret(zeroize::Zeroizing::new(secret))
    } else {
        Key::Public(convert::spki_from_any(jwk.to_string().as_bytes(), None).map_err(|err| format!("{label}: {err}"))?.0)
    };
    Ok(Candidate { label, key, only: text("alg").map(String::from) })
}

/// Verifies `token` with key material as pasted: a PEM or DER public key or certificate, a JWK or
/// a JWK set. In a set the token's `kid` picks the key; without one every key is tried.
pub fn verify_with_key(token: &str, material: &[u8]) -> Res<JwtVerifyResult> {
    let kid = decode(token)?.key_id;
    let text = String::from_utf8_lossy(material);
    let candidates = if text.trim_start().starts_with('{') {
        let value: Value = serde_json::from_str(text.trim()).map_err(|err| format!("the key is not valid JSON: {err}"))?;
        match value.get("keys") {
            None => vec![jwk_candidate(&value, 0)?],
            Some(keys) => {
                let keys = keys.as_array().ok_or("\"keys\" is not a list")?;
                if keys.len() > MAX_JWKS_KEYS {
                    return Err(format!("the JWK set holds more than {MAX_JWKS_KEYS} keys"));
                }
                let named: Vec<(usize, &Value)> = keys.iter().enumerate().filter(|(_, k)| kid.is_some() && k.get("kid").and_then(Value::as_str) == kid.as_deref()).collect();
                // A set whose keys carry ids has to hold the one the token names.
                if kid.is_some() && named.is_empty() && keys.iter().all(|k| k.get("kid").is_some()) {
                    return Err(format!("the JWK set has no key with the token's kid '{}'", kid.unwrap_or_default().chars().take(80).collect::<String>()));
                }
                let chosen = if named.is_empty() { keys.iter().enumerate().collect() } else { named };
                // A key this app cannot use does not spoil the rest of a set.
                let mut first_error = None;
                let usable: Vec<Candidate> = chosen.into_iter().filter_map(|(i, k)| jwk_candidate(k, i).map_err(|e| first_error.get_or_insert(e)).ok()).collect();
                if usable.is_empty() {
                    return Err(first_error.unwrap_or_else(|| "the JWK set is empty".into()));
                }
                usable
            }
        }
    } else {
        let (spki, source) = convert::spki_from_any(material, None).map_err(|err| format!("no public key found: {err}"))?;
        let subject =
            crate::x509::certificates_from_bytes(material).ok().filter(|_| source.contains("certificate") && !source.contains("request")).and_then(|c| crate::x509::parse_certificate(c.first()?).ok());
        let label = match &subject {
            Some(c) => {
                let expired = if c.not_after < now_ts() { format!(" (which expired on {})", c.valid_to) } else { String::new() };
                format!("the key of certificate '{}'{expired}", crate::x509::cn_of(&c.subject))
            }
            None => source.replacen("the ", "the pasted ", 1).replace("pasted private key", "pasted private key's public half"),
        };
        vec![Candidate { label, key: Key::Public(spki), only: None }]
    };
    check(token, &candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GenerateKeyPairInput;

    fn kp(alg: &str, curve: &str) -> KeystoreEntry {
        crate::ops::generate_key_pair(
            &GenerateKeyPairInput {
                alias: "jwt".into(),
                algorithm: alg.into(),
                key_size: 2048,
                curve: Some(curve.into()),
                signature_hash: None,
                subject_dn: "CN=jwt".into(),
                common_name: String::new(),
                organization: String::new(),
                organizational_unit: String::new(),
                locality: String::new(),
                state: String::new(),
                country: String::new(),
                email: String::new(),
                validity_days: 10,
                is_ca: false,
                path_len: None,
                sans: vec![],
                key_usage: vec![],
                extended_key_usage: vec![],
                labels: vec![],
                not_before: String::new(),
                not_after: String::new(),
                crl_distribution_points: vec![],
                ocsp_urls: vec![],
                ca_issuer_urls: vec![],
                extra: Default::default(),
            },
            None,
        )
        .unwrap()
    }

    #[test]
    fn sign_verify_every_key_type() {
        let claims = JwtClaims { issuer: "iss", subject: "sub", audience: "aud", validity_minutes: 5, custom_claims_json: r#"{"scope":"read"}"# };
        let hmac = entry::secret_key_entry("h", "HmacSHA256", &[1u8; 32], None);
        for e in [kp("RSA", ""), kp("ECDSA", "P-256"), kp("ECDSA", "P-384"), kp("ECDSA", "P-521"), kp("Ed25519", ""), hmac] {
            let token = sign(&claims, &e, None).unwrap();
            let r = verify(&token, &e).unwrap();
            assert!(r.valid, "{} {}", e.algorithm, r.message);
            assert!(r.info.payload_json.contains("\"scope\""));
            let mut tampered = token.clone();
            tampered.push('A');
            assert!(!verify(&tampered, &e).map(|r| r.valid).unwrap_or(false));
        }
        assert!(sign(&JwtClaims { custom_claims_json: "[1]", ..claims }, &kp("Ed25519", ""), None).is_err());
    }

    /// Re-signs `header` + the payload of `token` with an HMAC key, as an attacker holding it could.
    fn hs256_with_header(token: &str, header: &Value, key: &[u8]) -> String {
        let payload = token.split('.').nth(1).unwrap();
        let input = format!("{}.{payload}", B64URL.encode(serde_json::to_vec(header).unwrap()));
        format!("{input}.{}", B64URL.encode(HashAlg::Sha256.hmac(key, input.as_bytes())))
    }

    #[test]
    fn unknown_critical_header_parameters_are_rejected() {
        let claims = JwtClaims { issuer: "iss", subject: "sub", audience: "aud", validity_minutes: 5, custom_claims_json: "" };
        let secret = [7u8; 32];
        let hmac = entry::secret_key_entry("h", "HmacSHA256", &secret, None);
        let token = sign(&claims, &hmac, None).unwrap();
        // Correctly signed, but it demands an extension the verifier does not know.
        let crit = hs256_with_header(&token, &serde_json::json!({ "alg": "HS256", "crit": ["exp-v2"], "exp-v2": 1 }), &secret);
        let r = verify(&crit, &hmac).unwrap();
        assert!(!r.valid);
        assert!(r.message.contains("exp-v2"), "{}", r.message);
        // The same header without "crit" verifies: the rejection is about "crit", not the signature.
        let plain = hs256_with_header(&token, &serde_json::json!({ "alg": "HS256", "exp-v2": 1 }), &secret);
        assert!(verify(&plain, &hmac).unwrap().valid);
    }

    #[test]
    fn hmac_tokens_never_verify_with_a_key_pair() {
        // Algorithm confusion: an HS256 token "signed" with the RSA public key as the HMAC secret
        // must not verify against that key pair.
        let rsa = kp("RSA", "");
        let token = sign(&JwtClaims { issuer: "", subject: "", audience: "", validity_minutes: 5, custom_claims_json: "" }, &rsa, None).unwrap();
        let forged = hs256_with_header(&token, &serde_json::json!({ "alg": "HS256" }), rsa.public_key_pem.as_deref().unwrap().as_bytes());
        assert!(verify(&forged, &rsa).map(|r| !r.valid).unwrap_or(true));
    }

    #[test]
    fn debugger_signs_what_is_typed() {
        let header = "{ \"typ\": \"JWT\",\n  \"alg\": \"HS256\" }";
        let payload = "{ \"z\": 12345678901234567890, \"a\": \"two  spaces \\\" } \" }";
        let secret = || secret_from_text("correct horse battery staple, long enough", false).unwrap();
        let token = encode(header, payload, &SigningKey::Secret(secret())).unwrap();
        let decoded = |i: usize| String::from_utf8(B64URL.decode(token.split('.').nth(i).unwrap()).unwrap()).unwrap();
        assert_eq!(decoded(0), r#"{"typ":"JWT","alg":"HS256"}"#);
        assert_eq!(decoded(1), r#"{"z":12345678901234567890,"a":"two  spaces \" } "}"#);
        assert!(verify_with_secret(&token, secret()).unwrap().valid);
        assert!(!verify_with_secret(&token, secret_from_text("wrong", false).unwrap()).unwrap().valid);

        // A pasted private key and a keystore entry; the key has to fit the algorithm.
        let p256 = kp("ECDSA", "P-256");
        let private = || SigningKey::Private(keys::PrivateKey::from_bytes(p256.private_key_pem.as_deref().unwrap().as_bytes(), None).unwrap());
        for key in [private(), SigningKey::Entry(&p256)] {
            let es = encode(r#"{"alg":"ES256"}"#, "{}", &key).unwrap();
            assert!(verify(&es, &p256).unwrap().valid);
            for alg in ["ES384", "RS256", "HS256", "none"] {
                assert!(encode(&format!(r#"{{"alg":"{alg}"}}"#), "{}", &key).is_err(), "{alg}");
            }
        }
        assert!(encode(r#"{"alg":"ES256"}"#, "{}", &SigningKey::Secret(secret())).is_err());
        for (h, p) in [("{}", "{}"), ("[1]", "{}"), (r#"{"alg":"HS256"}"#, "[1]"), (r#"{"alg":"HS256"}"#, "{")] {
            assert!(encode(h, p, &SigningKey::Secret(secret())).is_err(), "{h} {p}");
        }
    }

    #[test]
    fn every_algorithm_has_a_working_example() {
        for alg in ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"] {
            let x = example(alg).unwrap();
            assert_eq!(decode(&x.token).unwrap().algorithm, alg);
            let verdict = match (&x.secret, &x.public_key_pem) {
                (Some(secret), None) => {
                    assert!(secret.len() >= alg[2..].parse::<usize>().unwrap() / 8, "{alg}");
                    verify_with_secret(&x.token, secret_from_text(secret, false).unwrap())
                }
                (None, Some(public)) => verify_with_key(&x.token, public.as_bytes()),
                _ => panic!("{alg}: one kind of key expected"),
            }
            .unwrap();
            assert!(verdict.valid, "{alg}: {}", verdict.message);
        }
        assert_ne!(example("HS256").unwrap().secret, example("HS256").unwrap().secret);
        assert!(example("none").is_err());
    }

    #[test]
    fn typed_secrets() {
        assert_eq!(secret_from_text(" a ", false).unwrap().as_slice(), b" a ");
        for encoded in ["+/8=", "-_8", " +/\n8= "] {
            assert_eq!(secret_from_text(encoded, true).unwrap().as_slice(), [0xfb, 0xff], "{encoded}");
        }
        assert!(secret_from_text("", false).is_err());
        assert!(secret_from_text("!!", true).is_err());
        assert!(secret_from_text("-----BEGIN PUBLIC KEY-----", false).is_err());
        assert!(secret_from_text(&B64URL.encode("-----BEGIN PUBLIC KEY-----"), true).is_err());
    }

    #[test]
    fn mac_comparison() {
        assert!(macs_equal(b"abc", b"abc"));
        assert!(!macs_equal(b"abc", b"abd"));
        assert!(!macs_equal(b"abc", b"ab"));
        assert!(macs_equal(b"", b""));
    }

    #[test]
    fn pasted_keys_only_verify_what_they_are_for() {
        let claims = JwtClaims { issuer: "", subject: "", audience: "", validity_minutes: 5, custom_claims_json: "" };
        let secret = [3u8; 32];
        let hmac = entry::secret_key_entry("h", "HmacSHA256", &secret, None);
        let token = sign(&claims, &hmac, None).unwrap();
        let oct = serde_json::json!({ "kty": "oct", "k": B64URL.encode(secret), "kid": "h" });
        assert!(verify_with_key(&token, oct.to_string().as_bytes()).unwrap().valid);
        // Declared for another algorithm, or for encryption.
        let mut other = oct.clone();
        other["alg"] = "HS512".into();
        assert!(!verify_with_key(&token, other.to_string().as_bytes()).unwrap().valid);
        other = oct.clone();
        other["use"] = "enc".into();
        assert!(verify_with_key(&token, other.to_string().as_bytes()).is_err());
        // A set without the token's kid.
        let set = serde_json::json!({ "keys": [{ "kty": "oct", "k": "AAAA", "kid": "else" }] });
        assert!(verify_with_key(&token, set.to_string().as_bytes()).unwrap_err().contains("kid"));
        // An ES token against a key on another curve.
        let p256 = kp("ECDSA", "P-256");
        let es = sign(&claims, &p256, None).unwrap();
        let r = verify_with_key(&es, kp("ECDSA", "P-384").public_key_pem.unwrap().as_bytes()).unwrap();
        assert!(!r.valid && r.message.contains("P-384"), "{}", r.message);
        // "none" never passes, and a non-numeric expiry is not read as no expiry.
        let none = format!("{}.{}.", B64URL.encode(r#"{"alg":"none"}"#), B64URL.encode("{}"));
        assert!(!verify_with_key(&none, oct.to_string().as_bytes()).unwrap().valid);
        let input = format!("{}.{}", B64URL.encode(r#"{"alg":"HS256"}"#), B64URL.encode(r#"{"exp":"1"}"#));
        let odd = format!("{input}.{}", B64URL.encode(HashAlg::Sha256.hmac(&secret, input.as_bytes())));
        assert!(!verify_with_key(&odd, oct.to_string().as_bytes()).unwrap().valid);
        for junk in ["", "{}", "[1]", "{\"keys\":[]}", "{\"keys\":1}", "-----BEGIN PUBLIC KEY-----"] {
            assert!(verify_with_key(&token, junk.as_bytes()).map(|r| !r.valid).unwrap_or(true), "{junk}");
        }
    }
}
