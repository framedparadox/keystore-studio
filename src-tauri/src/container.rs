//! How a keystore file protects what it holds: integrity check, encryption of the contents and of
//! each key, key derivation and iteration counts. Everything here is metadata; no key, password or
//! derived value is ever part of a report.
//!
//! Without a password the report covers what the file shows in the clear. With one, encrypted
//! parts are opened so their contents can be listed as well.

use crate::keystore::{self, Format};
use crate::oids;
use crate::pbe::{self, AlgorithmId, Kdf};
use crate::util::Res;
use serde::{Deserialize, Serialize};

/// Fewer key-derivation rounds than this is flagged. OpenSSL writes 2048, Java 10000 or more.
pub const MIN_ITERATIONS: u64 = 2048;
/// Most rows one section holds, so a truststore of thousands stays readable.
const MAX_ROWS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Row {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Section {
    pub title: String,
    pub rows: Vec<Row>,
}

impl Section {
    pub fn new(title: impl Into<String>) -> Self {
        Self { title: title.into(), rows: Vec::new() }
    }

    pub fn row(&mut self, label: impl Into<String>, value: impl Into<String>) {
        if self.rows.len() < MAX_ROWS {
            self.rows.push(Row { label: label.into(), value: value.into() });
        } else if self.rows.len() == MAX_ROWS {
            self.rows.push(Row { label: "…".into(), value: "further rows are not listed".into() });
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    /// `high`, `medium` or `low`.
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Report {
    pub format: String,
    pub sections: Vec<Section>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

impl Report {
    /// One finding per title; the first place it was seen is the one described.
    pub fn finding(&mut self, severity: &str, title: &str, detail: impl Into<String>) {
        if !self.findings.iter().any(|f| f.title == title) {
            self.findings.push(Finding { severity: severity.into(), title: title.into(), detail: detail.into() });
        }
    }

    pub fn iterations(&mut self, iterations: u64, what: &str) {
        if iterations < MIN_ITERATIONS {
            self.finding("medium", "Low iteration count", format!("{what} uses {iterations} key-derivation iterations, which makes the password cheap to guess."));
        }
    }

    /// Describes a password-based encryption algorithm and raises what is weak about it.
    pub fn protection(&mut self, alg: &AlgorithmId, what: &str) -> String {
        let oid = alg.oid.as_slice();
        let (mut description, mut iterations, mut cipher) = (pbe::describe_algorithm(alg), None, oid.to_vec());
        if oid == oids::PBES2 {
            if let Some(Ok(p)) = alg.params.as_deref().map(pbe::parse_pbes2_params) {
                if let Kdf::Pbkdf2 { iterations: n, .. } = p.kdf {
                    iterations = Some(n);
                }
                cipher = p.scheme.oid;
            }
        } else if let Some(n) = alg.params.as_deref().and_then(pbe_iterations) {
            iterations = Some(n);
            description = format!("{description}, {n} iterations");
        }
        let c = cipher.as_slice();
        if c == oids::PBE_SHA1_RC2_40 || c == oids::PBE_SHA1_RC2_128 || c == oids::PBE_SHA1_RC2 || c == oids::PBE_MD5_RC2 || c == oids::RC2_CBC {
            self.finding("high", "RC2 encryption", format!("{what} is encrypted with RC2 ({description}). RC2 is obsolete, and current OpenSSL needs its legacy provider to read it."));
        } else if c == oids::PBE_SHA1_RC4_40 || c == oids::PBE_SHA1_RC4_128 {
            self.finding("high", "RC4 encryption", format!("{what} is encrypted with RC4 ({description}), which is broken."));
        } else if c == oids::PBE_MD5_DES || c == oids::PBE_SHA1_DES || c == oids::DES_CBC {
            self.finding("high", "Single DES encryption", format!("{what} is encrypted with a 56-bit DES key ({description})."));
        } else if c == oids::PBE_SHA1_3DES || c == oids::PBE_SHA1_2DES || c == oids::DES_EDE3_CBC {
            self.finding("low", "Triple DES encryption", format!("{what} is encrypted with Triple DES ({description}), an old default. AES is preferred where every reader supports it."));
        } else if c == oids::PBE_MD5_3DES {
            self.finding("low", "MD5-based key protection", format!("{what} is protected with {description}, a scheme specific to Java built on MD5 and Triple DES."));
        }
        if let Some(n) = iterations {
            self.iterations(n, what);
        }
        description
    }
}

/// The count in `PBEParameter ::= SEQUENCE { salt, iterationCount }`.
fn pbe_iterations(params: &[u8]) -> Option<u64> {
    yasna::parse_ber(params, |r| {
        r.read_sequence(|r| {
            r.next().read_bytes()?;
            r.next().read_u64()
        })
    })
    .ok()
}

/// Describes the keystore in `bytes`.
pub fn report(bytes: &[u8], password: Option<&str>) -> Res<Report> {
    let format = keystore::detect(bytes).ok_or_else(|| "unrecognized: not a recognised keystore (expected PKCS#12, JKS, JCEKS or BCFKS)".to_string())?;
    let mut report = Report { format: format.name().into(), ..Default::default() };
    let password = password.filter(|p| !p.is_empty());
    match format {
        Format::Pkcs12 => crate::pkcs12::describe(bytes, password, &mut report)?,
        Format::Jks | Format::Jceks => crate::jks::describe(bytes, password, &mut report)?,
        Format::Bcfks => crate::bcfks::describe(bytes, password, &mut report)?,
        Format::Bks | Format::Uber => return Err(format!("unsupported: container details cover PKCS#12, JKS, JCEKS and BCFKS, not {}", format.name())),
    }
    if password.is_none() {
        report.notes.push("No password was used: this is what the file shows in the clear, and nothing was verified.".into());
    }
    Ok(report)
}
