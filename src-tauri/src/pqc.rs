//! Post-quantum algorithms, **experimental**: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signatures
//! are verified, in certificates, requests, CRLs, CMS and file signatures; ML-KEM (FIPS 203), and
//! all three kinds of key, are identified and measured. Nothing is generated or signed.
//!
//! Verification rests on the `fips204` and `fips205` crates, which have not been independently
//! audited; it is checked here against OpenSSL.

use crate::util::Res;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub name: &'static str,
    /// The last arc of the OID under `2.16.840.1.101.3.4`: 3 for signatures, 4 for ML-KEM.
    pub arcs: &'static [u64],
    pub public_key_len: usize,
    /// Zero for ML-KEM, which does not sign.
    pub signature_len: usize,
}

macro_rules! p {
    ($name:literal, $group:literal, $n:literal, $pk:literal, $sig:literal) => {
        Parameters { name: $name, arcs: &[2, 16, 840, 1, 101, 3, 4, $group, $n], public_key_len: $pk, signature_len: $sig }
    };
}

/// Every parameter set of the three standards.
pub const ALL: [Parameters; 18] = [
    p!("ML-DSA-44", 3, 17, 1312, 2420),
    p!("ML-DSA-65", 3, 18, 1952, 3309),
    p!("ML-DSA-87", 3, 19, 2592, 4627),
    p!("SLH-DSA-SHA2-128s", 3, 20, 32, 7856),
    p!("SLH-DSA-SHA2-128f", 3, 21, 32, 17088),
    p!("SLH-DSA-SHA2-192s", 3, 22, 48, 16224),
    p!("SLH-DSA-SHA2-192f", 3, 23, 48, 35664),
    p!("SLH-DSA-SHA2-256s", 3, 24, 64, 29792),
    p!("SLH-DSA-SHA2-256f", 3, 25, 64, 49856),
    p!("SLH-DSA-SHAKE-128s", 3, 26, 32, 7856),
    p!("SLH-DSA-SHAKE-128f", 3, 27, 32, 17088),
    p!("SLH-DSA-SHAKE-192s", 3, 28, 48, 16224),
    p!("SLH-DSA-SHAKE-192f", 3, 29, 48, 35664),
    p!("SLH-DSA-SHAKE-256s", 3, 30, 64, 29792),
    p!("SLH-DSA-SHAKE-256f", 3, 31, 64, 49856),
    p!("ML-KEM-512", 4, 1, 800, 0),
    p!("ML-KEM-768", 4, 2, 1184, 0),
    p!("ML-KEM-1024", 4, 3, 1568, 0),
];

pub fn by_oid(arcs: &[u64]) -> Option<&'static Parameters> {
    ALL.iter().find(|p| p.arcs == arcs)
}

/// Verifies a pure (not pre-hashed) ML-DSA or SLH-DSA signature with an empty context string, which
/// is how X.509 and CMS use them.
pub fn verify(parameters: &Parameters, public_key: &[u8], message: &[u8], signature: &[u8]) -> Res<bool> {
    if parameters.signature_len == 0 {
        return Err(format!("{} establishes keys; it does not sign", parameters.name));
    }
    if public_key.len() != parameters.public_key_len {
        return Err(format!("invalid {} public key: {} bytes instead of {}", parameters.name, public_key.len(), parameters.public_key_len));
    }
    if signature.len() != parameters.signature_len {
        return Ok(false);
    }
    macro_rules! check {
        ($krate:ident, $set:ident) => {{
            use $krate::traits::{SerDes, Verifier};
            let key = $krate::$set::PublicKey::try_from_bytes(public_key.try_into().map_err(|_| "invalid public key".to_string())?)
                .map_err(|err| format!("invalid {} public key: {err}", parameters.name))?;
            Ok(key.verify(message, signature.try_into().map_err(|_| "invalid signature".to_string())?, &[]))
        }};
    }
    match parameters.name {
        "ML-DSA-44" => check!(fips204, ml_dsa_44),
        "ML-DSA-65" => check!(fips204, ml_dsa_65),
        "ML-DSA-87" => check!(fips204, ml_dsa_87),
        "SLH-DSA-SHA2-128s" => check!(fips205, slh_dsa_sha2_128s),
        "SLH-DSA-SHA2-128f" => check!(fips205, slh_dsa_sha2_128f),
        "SLH-DSA-SHA2-192s" => check!(fips205, slh_dsa_sha2_192s),
        "SLH-DSA-SHA2-192f" => check!(fips205, slh_dsa_sha2_192f),
        "SLH-DSA-SHA2-256s" => check!(fips205, slh_dsa_sha2_256s),
        "SLH-DSA-SHA2-256f" => check!(fips205, slh_dsa_sha2_256f),
        "SLH-DSA-SHAKE-128s" => check!(fips205, slh_dsa_shake_128s),
        "SLH-DSA-SHAKE-128f" => check!(fips205, slh_dsa_shake_128f),
        "SLH-DSA-SHAKE-192s" => check!(fips205, slh_dsa_shake_192s),
        "SLH-DSA-SHAKE-192f" => check!(fips205, slh_dsa_shake_192f),
        "SLH-DSA-SHAKE-256s" => check!(fips205, slh_dsa_shake_256s),
        "SLH-DSA-SHAKE-256f" => check!(fips205, slh_dsa_shake_256f),
        other => Err(format!("unsupported: {other}")),
    }
}
