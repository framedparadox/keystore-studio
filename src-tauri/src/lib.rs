//! Keystore Studio: native keystore and X.509 workbench.
//!
//! The modules below are the engine: keystore codecs, X.509, CMS, keys and the operations built
//! on them. They depend on no GUI toolkit and can be used on their own.
//!
//! The Tauri command layer lives in `commands` behind the default `tauri-app` feature. Building
//! with `--no-default-features` gives the engine alone, which is how the fuzz targets link it.

pub mod aia;
pub mod apk;
pub mod asn1;
pub mod authenticode;
pub mod bcfks;
pub mod bks;
pub mod certtext;
pub mod cli;
pub mod cms;
pub mod cmsenc;
pub mod container;
pub mod convert;
pub mod ct;
pub mod detect;
pub mod dh;
pub mod dnsrec;
pub mod entry;
pub mod export;
mod ffdhe;
pub mod filesign;
pub mod folder;
pub mod issueext;
pub mod jar;
pub mod jarverify;
pub mod javaser;
pub mod jks;
pub mod jwt;
pub mod keys;
pub mod keystore;
pub mod lint;
pub mod matcher;
pub mod model;
pub mod modes;
pub mod monitor;
pub mod netcheck;
pub mod ocsp;
pub mod oids;
pub mod openssh;
pub mod ops;
pub mod osstore;
pub mod pbe;
pub mod pkcs12;
pub mod ppk;
pub mod pqc;
pub mod pvk;
pub mod revocation;
pub mod spkac;
pub mod sshcert;
pub mod starttls;
pub mod templates;
pub mod terminal;
pub mod tls;
pub mod tlsscan;
pub mod tools;
pub mod tsa;
pub mod util;
pub mod vault;
pub mod weakkey;
pub mod x509;

#[cfg(feature = "tauri-app")]
mod commands;
#[cfg(feature = "e2e")]
mod e2e_bridge;
#[cfg(feature = "tauri-app")]
pub use commands::{DataSource, run};
