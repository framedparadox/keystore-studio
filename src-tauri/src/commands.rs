//! The Tauri command layer: every function the frontend can call.
//!
//! This is separated from the engine modules so the engine can be built and fuzzed without the
//! GUI toolchain. Fuzz targets link the library with `--no-default-features`, which drops this
//! module along with Tauri, WebKit and the dialog plugin; linking those into a sanitizer build
//! fails, and none of them are needed to parse a file.

use crate::model::*;
use crate::util::Res;
use crate::vault::{SecretSummary, VaultState, VaultStatus};
use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
#[cfg(any(windows, target_os = "macos"))]
use tauri::Manager;
use tauri::State;
use zeroize::Zeroize;

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Largest persisted UI state. It holds the open certificates (about 2 KB each) among other things.
const MAX_STATE_BYTES: usize = 32 * 1024 * 1024;

fn e2e_active() -> bool {
    #[cfg(feature = "e2e")]
    return crate::e2e_bridge::requested();
    #[cfg(not(feature = "e2e"))]
    false
}

async fn blocking<T, F>(f: F) -> Res<T>
where
    T: Send + 'static,
    F: FnOnce() -> Res<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f).await.map_err(|err| format!("background task failed: {err}"))?
}

/// Input that may come from a file the user picked, pasted text, or base64 bytes.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct DataSource {
    pub path: Option<String>,
    pub text: Option<String>,
    pub base64: Option<String>,
}

impl DataSource {
    pub fn bytes(&self) -> Res<Vec<u8>> {
        if let Some(path) = self.path.as_deref().filter(|p| !p.is_empty()) {
            let meta = std::fs::metadata(path).map_err(|err| format!("cannot read {path}: {err}"))?;
            if meta.len() > MAX_INPUT_BYTES {
                return Err(format!("{path} is larger than 64 MB"));
            }
            return std::fs::read(path).map_err(|err| format!("cannot read {path}: {err}"));
        }
        if let Some(b) = self.base64.as_deref().filter(|b| !b.is_empty()) {
            return util::unb64(b);
        }
        if let Some(t) = self.text.as_deref() {
            return Ok(t.as_bytes().to_vec());
        }
        Err("no input provided".into())
    }

    fn is_empty(&self) -> bool {
        self.path.as_deref().unwrap_or("").is_empty() && self.text.as_deref().unwrap_or("").trim().is_empty() && self.base64.as_deref().unwrap_or("").is_empty()
    }
}

struct AppPaths {
    data_dir: std::path::PathBuf,
    /// Held across each read-modify-write of `crl_numbers.json` and `issuance.jsonl`. Commands run
    /// on separate threads, so two unsynchronised writers could each read the file and the slower
    /// one would drop the other's update (the same reason as `VaultState::files`).
    data_files: Arc<std::sync::Mutex<()>>,
}

impl AppPaths {
    fn data_lock(&self) -> Arc<std::sync::Mutex<()>> {
        self.data_files.clone()
    }
}

/// A poisoned lock only means another command panicked mid-write; the files are still usable.
fn lock_data(lock: &std::sync::Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ------------------------------------------------------------------------------------------------
// App info & persisted UI state
// ------------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct AppInfo {
    version: String,
    data_dir: String,
    platform: String,
    home_dir: String,
    /// True only in a build with the `e2e` feature that the test harness started; the page then
    /// lets the harness script file dialogs. Always false in a shipped build.
    e2e: bool,
}

#[tauri::command]
fn app_info(paths: State<Arc<AppPaths>>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        data_dir: paths.data_dir.to_string_lossy().into(),
        platform: std::env::consts::OS.into(),
        home_dir: dirs::home_dir().map(|h| h.to_string_lossy().to_string()).unwrap_or_default(),
        e2e: e2e_active(),
    }
}

#[tauri::command]
async fn load_app_state(paths: State<'_, Arc<AppPaths>>) -> Res<serde_json::Value> {
    let path = paths.data_dir.join("state.json");
    blocking(move || match std::fs::read_to_string(&path) {
        Ok(raw) => Ok(serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null)),
        Err(_) => Ok(serde_json::Value::Null),
    })
    .await
}

#[tauri::command]
async fn save_app_state(paths: State<'_, Arc<AppPaths>>, state: serde_json::Value) -> Res<()> {
    let path = paths.data_dir.join("state.json");
    blocking(move || {
        let json = serde_json::to_vec_pretty(&state).map_err(util::e)?;
        if json.len() > MAX_STATE_BYTES {
            return Err("the open certificates and settings are too large to remember (over 32 MB); remove some certificates from the Certificates page".into());
        }
        util::write_atomic(&path, &json)
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Keystore files
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn probe_file(path: String) -> Res<FileProbe> {
    blocking(move || probe(path)).await
}

/// What a file is, for Open and drag and drop.
fn probe(path: String) -> Res<FileProbe> {
    let meta = std::fs::metadata(&path).map_err(|err| format!("cannot read {path}: {err}"))?;
    if meta.is_dir() {
        return Err(format!("{path} is a folder"));
    }
    let mut f = std::fs::File::open(&path).map_err(util::e)?;
    // Everything that can be opened is read whole: recognising a PKCS#12 or BCFKS store needs the
    // complete DER structure. Anything larger than that is identified from its beginning.
    let length = if meta.len() <= MAX_INPUT_BYTES { meta.len() } else { 1024 * 1024 };
    let mut head = vec![0u8; length as usize];
    f.read_exact(&mut head).map_err(util::e)?;
    let name = util::file_name_of(&path);
    let lower = name.to_ascii_lowercase();
    let (kind, keystore_format) = if let Some(fmt) = keystore::detect(&head) {
        ("keystore".to_string(), Some(fmt.name().to_string()))
    } else if lower.ends_with(".apk") {
        ("apk".to_string(), None)
    } else if lower.ends_with(".jar") || lower.ends_with(".war") || lower.ends_with(".ear") {
        ("jar".to_string(), None)
    } else {
        match detect::examine(&head, None) {
            Ok(r) => (r.kind, None),
            Err(_) => ("unknown".to_string(), None),
        }
    };
    Ok(FileProbe { path, name, size: meta.len(), kind, keystore_format })
}

#[tauri::command]
async fn scan_folder(path: String) -> Res<folder::FolderScan> {
    blocking(move || folder::scan(&path)).await
}

#[tauri::command]
async fn open_keystore(path: String, mut password: String, key_passwords: Option<HashMap<String, String>>) -> Res<KeystoreFile> {
    blocking(move || {
        let mut key_passwords = key_passwords.unwrap_or_default();
        let result = keystore::open(&path, &password, &key_passwords);
        password.zeroize();
        key_passwords.values_mut().for_each(Zeroize::zeroize);
        result
    })
    .await
}

#[derive(Serialize)]
struct SaveResult {
    path: String,
    name: String,
    format: String,
    byte_length: usize,
    mtime_ms: Option<i64>,
    /// Describes the file just written; absent when the format has no report.
    #[serde(skip_serializing_if = "Option::is_none")]
    container: Option<container::Report>,
}

#[tauri::command]
async fn save_keystore(mut ks: KeystoreFile, path: String, mut password: String, format: String, mac: Option<String>, force: Option<bool>) -> Res<SaveResult> {
    blocking(move || {
        let fmt = keystore::Format::parse(&format)?;
        let mac_kind = pkcs12::MacKind::parse(mac.as_deref());
        let saved = keystore::save_with(&ks, &path, &password, fmt, keystore::SavePolicy { mac: mac_kind, force: force.unwrap_or(false) });
        password.zeroize();
        for entry in &mut ks.entries {
            if let Some(kp) = entry.key_password.as_mut() {
                kp.zeroize();
            }
        }
        let n = saved?;
        let mtime_ms = keystore::mtime_ms(std::path::Path::new(&path));
        let container = std::fs::read(&path).ok().and_then(|bytes| container::report(&bytes, None).ok());
        Ok(SaveResult { name: util::file_name_of(&path), path, format: fmt.name().into(), byte_length: n, mtime_ms, container })
    })
    .await
}

#[tauri::command]
async fn export_keystore_csv(ks: KeystoreFile, path: String) -> Res<ExportResult> {
    blocking(move || {
        let csv = export::inventory_csv(&ks);
        util::write_atomic(std::path::Path::new(&path), csv.as_bytes())?;
        Ok(ExportResult { path, format: "CSV inventory".into(), byte_length: csv.len(), text: None })
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Entries
// ------------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct GeneratedKeyPair {
    #[serde(flatten)]
    entry: KeystoreEntry,
    /// Set when the requested lifetime was shortened to the CA certificate's expiry.
    #[serde(skip_serializing_if = "Option::is_none")]
    validity_note: Option<String>,
}

#[tauri::command]
async fn generate_key_pair(input: GenerateKeyPairInput, issuer: Option<KeystoreEntry>, paths: State<'_, Arc<AppPaths>>) -> Res<GeneratedKeyPair> {
    let (dir, lock) = (paths.data_dir.clone(), paths.data_lock());
    blocking(move || {
        let (entry, validity_note) = ops::issue_key_pair(&input, issuer.as_ref())?;
        if let Some(ca) = &issuer {
            let _guard = lock_data(&lock);
            record_issuance(&dir, entry.certificate_chain.first(), ca.certificate_chain.first(), "generate");
        }
        Ok(GeneratedKeyPair { entry, validity_note })
    })
    .await
}

#[tauri::command]
async fn generate_secret_key(input: GenerateSecretKeyInput) -> Res<KeystoreEntry> {
    blocking(move || ops::generate_secret_key(&input)).await
}

#[tauri::command]
async fn import_trusted_certificates(alias: String, data: DataSource, existing_aliases: Vec<String>) -> Res<Vec<KeystoreEntry>> {
    blocking(move || ops::import_trusted_certificates(&alias, &data.bytes()?, &existing_aliases)).await
}

#[tauri::command]
async fn import_key_pair(alias: String, key: DataSource, mut key_password: Option<String>, certificates: Option<DataSource>) -> Res<KeystoreEntry> {
    blocking(move || {
        let result = (|| {
            let cert_bytes = match &certificates {
                Some(c) if !c.is_empty() => Some(c.bytes()?),
                _ => None,
            };
            ops::import_key_pair(&alias, &key.bytes()?, key_password.as_deref(), cert_bytes.as_deref())
        })();
        key_password.zeroize();
        result
    })
    .await
}

/// Builds a PKCS#12 (.p12/.pfx) from a certificate, a private key and a passphrase, and writes it
/// to `path`. The standalone counterpart to importing a key pair and then exporting it.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn build_pkcs12(
    path: String,
    key: DataSource,
    certificate: Option<DataSource>,
    key_password: Option<String>,
    passphrase: String,
    alias: Option<String>,
    mac: Option<String>,
) -> Res<ExportResult> {
    blocking(move || {
        let cert_bytes = match &certificate {
            Some(c) if !c.is_empty() => Some(c.bytes()?),
            _ => None,
        };
        let mut input = BuildPkcs12Input { alias: alias.unwrap_or_default(), key: key.bytes()?, certificate: cert_bytes, key_password, passphrase, mac };
        let der = ops::build_pkcs12(&input);
        input.passphrase.zeroize();
        input.key_password.zeroize();
        input.key.zeroize();
        let der = der?;
        util::write_atomic(std::path::Path::new(&path), &der)?;
        Ok(ExportResult { path, format: "PKCS#12 (certificate and private key)".into(), byte_length: der.len(), text: None })
    })
    .await
}

#[tauri::command]
async fn generate_csr(entry: KeystoreEntry, options: CsrOptions) -> Res<CsrResult> {
    blocking(move || ops::generate_csr(&entry, &options)).await
}

#[tauri::command]
async fn import_ca_reply(entry: KeystoreEntry, reply: DataSource) -> Res<KeystoreEntry> {
    blocking(move || ops::import_ca_reply(&entry, &reply.bytes()?)).await
}

#[tauri::command]
async fn rotate_key(entry: KeystoreEntry, algorithm: String, key_size: u32, curve: Option<String>, issuer: Option<KeystoreEntry>, paths: State<'_, Arc<AppPaths>>) -> Res<KeystoreEntry> {
    let (dir, lock) = (paths.data_dir.clone(), paths.data_lock());
    blocking(move || {
        let rotated = ops::rotate_key(&entry, &algorithm, key_size, curve.as_deref(), issuer.as_ref())?;
        if let Some(ca) = &issuer {
            let _guard = lock_data(&lock);
            record_issuance(&dir, rotated.certificate_chain.first(), ca.certificate_chain.first(), "rotate");
        }
        Ok(rotated)
    })
    .await
}

#[tauri::command]
async fn export_entry(entry: KeystoreEntry, target: String, path: String, mut password: Option<String>) -> Res<ExportResult> {
    blocking(move || {
        let result = export::export_entry(&entry, &target, &path, password.as_deref());
        password.zeroize();
        result
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Conversions
// ------------------------------------------------------------------------------------------------

/// Certificates (PEM, DER, PKCS#7, PkiPath) to another certificate format. Without `path` this is
/// a preview and nothing is written.
#[tauri::command]
async fn convert_certificates(data: DataSource, target: String, order: Option<bool>, path: Option<String>, chain_pem: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || {
        let extra = chain_pem.unwrap_or_default();
        convert::deliver(convert::certificates_with_chain(&data.bytes()?, extra.as_bytes(), &target, order.unwrap_or(true))?, path.as_deref())
    })
    .await
}

#[tauri::command]
async fn convert_private_key(data: DataSource, password: Option<String>, target: String, out_password: Option<String>, comment: Option<String>, path: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || {
        let (mut password, mut out_password) = (password, out_password);
        let result = data.bytes().map(zeroize::Zeroizing::new).and_then(|bytes| convert::private_key(&bytes, password.as_deref(), &target, out_password.as_deref(), comment.as_deref().unwrap_or("")));
        password.zeroize();
        out_password.zeroize();
        convert::deliver(result?, path.as_deref())
    })
    .await
}

#[tauri::command]
async fn convert_public_key(data: DataSource, mut password: Option<String>, target: String, comment: Option<String>, path: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || {
        let result = data.bytes().map(zeroize::Zeroizing::new).and_then(|bytes| convert::public_key(&bytes, password.as_deref(), &target, comment.as_deref().unwrap_or("")));
        password.zeroize();
        convert::deliver(result?, path.as_deref())
    })
    .await
}

#[tauri::command]
async fn convert_encoding(data: DataSource, label: Option<String>, path: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || convert::deliver(convert::encoding(&data.bytes()?, label.as_deref())?, path.as_deref())).await
}

/// Certificates (any format) written as a truststore in any keystore format.
#[tauri::command]
async fn convert_truststore(data: DataSource, format: String, password: String, alias: Option<String>, path: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || {
        let mut password = password;
        let result = convert::truststore(&data.bytes()?, &format, &password, alias.as_deref().unwrap_or(""));
        password.zeroize();
        convert::deliver(result?, path.as_deref())
    })
    .await
}

/// Certificates and private keys of keystore entries as one PEM file.
#[tauri::command]
async fn entries_to_pem(entries: Vec<KeystoreEntry>, options: convert::PemBundleOptions, path: Option<String>) -> Res<convert::ConvertResult> {
    blocking(move || {
        let mut options = options;
        let result = convert::entries_to_pem(&entries, &options);
        if let Some(pw) = options.password.as_mut() {
            pw.zeroize();
        }
        convert::deliver(result?, path.as_deref())
    })
    .await
}

#[tauri::command]
async fn jwt_algorithms(entry: KeystoreEntry) -> Res<Vec<String>> {
    Ok(jwt::algorithms_for(&entry).into_iter().map(String::from).collect())
}

// ------------------------------------------------------------------------------------------------
// CA & signing
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn sign_csr(input: SignCsrInput, ca_entry: KeystoreEntry, paths: State<'_, Arc<AppPaths>>) -> Res<SignedCertificateResult> {
    let (dir, lock) = (paths.data_dir.clone(), paths.data_lock());
    blocking(move || {
        let signed = ops::sign_csr(&input, &ca_entry)?;
        let _guard = lock_data(&lock);
        record_issuance(&dir, Some(&signed.certificate), ca_entry.certificate_chain.first(), "sign-csr");
        Ok(signed)
    })
    .await
}

/// Re-issues or cross-signs an existing certificate under a CA.
#[tauri::command]
async fn cross_sign(input: CrossSignInput, ca_entry: KeystoreEntry, paths: State<'_, Arc<AppPaths>>) -> Res<SignedCertificateResult> {
    let (dir, lock) = (paths.data_dir.clone(), paths.data_lock());
    blocking(move || {
        let signed = ops::cross_sign(&input, &ca_entry)?;
        let _guard = lock_data(&lock);
        record_issuance(&dir, Some(&signed.certificate), ca_entry.certificate_chain.first(), "cross-sign");
        Ok(signed)
    })
    .await
}

#[tauri::command]
async fn inspect_csr(data: DataSource) -> Res<CsrInfo> {
    blocking(move || x509::parse_csr(&x509::csr_der_from_bytes(&data.bytes()?)?)).await
}

#[tauri::command]
async fn generate_crl(
    ca_entry: KeystoreEntry,
    next_update_days: u32,
    crl_number: u64,
    revoked_entries: Vec<RevokedCertEntry>,
    signature_hash: Option<String>,
    paths: State<'_, Arc<AppPaths>>,
) -> Res<CrlInfo> {
    let (dir, lock) = (paths.data_dir.clone(), paths.data_lock());
    blocking(move || {
        let crl = ops::generate_crl(&ca_entry, next_update_days, crl_number, &revoked_entries, signature_hash.as_deref())?;
        let _guard = lock_data(&lock);
        if let Some(ski) = ca_entry.certificate_chain.first().and_then(|c| c.subject_key_id.as_deref()).filter(|s| !s.is_empty()) {
            let path = dir.join("crl_numbers.json");
            let mut map: HashMap<String, u64> = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
            let entry = map.entry(ski.to_string()).or_insert(0);
            if crl_number > *entry {
                *entry = crl_number;
            }
            if let Ok(json) = serde_json::to_vec_pretty(&map) {
                let _ = util::write_atomic(&path, &json);
            }
        }
        Ok(crl)
    })
    .await
}

#[tauri::command]
async fn ca_next_crl_number(paths: State<'_, Arc<AppPaths>>, ca_ski: String) -> Res<u64> {
    let (path, lock) = (paths.data_dir.join("crl_numbers.json"), paths.data_lock());
    blocking(move || {
        let _guard = lock_data(&lock);
        let map: HashMap<String, u64> = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        Ok(map.get(&ca_ski).copied().unwrap_or(0).saturating_add(1))
    })
    .await
}

#[tauri::command]
async fn cms_sign(content: DataSource, signer_entry: KeystoreEntry, detached: bool, tsa_url: Option<String>, tsa_trust_pem: Option<String>) -> Res<CmsSignResult> {
    blocking(move || {
        let data = content.bytes()?;
        let key = entry::private_key(&signer_entry)?;
        let chain = entry::chain_der(&signer_entry)?;
        let (der, timestamp) = cms::sign_timestamped(&data, &key, &chain, detached, tsa_url.as_deref())?;
        let (_, alg) = cms::cms_algorithms(&key)?;
        Ok(CmsSignResult {
            signer_alias: signer_entry.alias.clone(),
            algorithm: alg.name(),
            detached,
            content_sha256: util::upper_hex(&util::sha256(&data)),
            cms_pem: util::to_pem("PKCS7", &der),
            byte_length: der.len(),
            signed_at: util::fmt_ts(util::now_ts()),
            timestamp: timestamp.map(|ts| {
                let mut info = ts.info(true, None);
                if let Some(pem) = tsa_trust_pem.as_deref() {
                    info.chain_trusted = tsa::chain_trusted(&ts, pem);
                }
                info
            }),
        })
    })
    .await
}

#[tauri::command]
async fn cms_verify(signature: DataSource, content: Option<DataSource>, entry: Option<KeystoreEntry>, tsa_trust_pem: Option<String>) -> Res<CmsVerifyResult> {
    blocking(move || {
        let der = cms::cms_der_from_bytes(&signature.bytes()?)?;
        let content_bytes = match &content {
            Some(c) if !c.is_empty() => Some(c.bytes()?),
            _ => None,
        };
        let extra = match &entry {
            Some(e) => entry::chain_der(e)?,
            None => vec![],
        };
        cms::verify_with_trust(&der, content_bytes.as_deref(), &extra, tsa_trust_pem.as_deref())
    })
    .await
}

#[derive(Deserialize)]
struct JwtSignInput {
    issuer: String,
    subject: String,
    audience: String,
    validity_minutes: u32,
    custom_claims_json: String,
    algorithm: Option<String>,
}

#[tauri::command]
async fn jwt_sign(input: JwtSignInput, signer_entry: KeystoreEntry) -> Res<String> {
    blocking(move || {
        jwt::sign(
            &jwt::JwtClaims { issuer: &input.issuer, subject: &input.subject, audience: &input.audience, validity_minutes: input.validity_minutes, custom_claims_json: &input.custom_claims_json },
            &signer_entry,
            input.algorithm.as_deref(),
        )
    })
    .await
}

#[tauri::command]
async fn jwt_verify(token: String, entry: KeystoreEntry) -> Res<JwtVerifyResult> {
    blocking(move || jwt::verify(&token, &entry)).await
}

/// Verifies a token against a pasted public key, certificate, JWK or JWK set.
#[tauri::command]
async fn jwt_verify_key(token: String, key: DataSource) -> Res<JwtVerifyResult> {
    blocking(move || jwt::verify_with_key(token.trim(), &key.bytes()?)).await
}

/// What the JWT debugger signs an edited token with.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum JwtKeyInput {
    Secret { secret: String, base64: bool },
    Private { data: DataSource, password: Option<String> },
    Entry { entry: Box<KeystoreEntry> },
}

#[tauri::command]
async fn jwt_encode(header_json: String, payload_json: String, key: JwtKeyInput) -> Res<String> {
    blocking(move || {
        let signing = match &key {
            JwtKeyInput::Secret { secret, base64 } => jwt::SigningKey::Secret(jwt::secret_from_text(secret, *base64)?),
            JwtKeyInput::Private { data, password } => jwt::SigningKey::Private(keys::PrivateKey::from_bytes(&data.bytes()?, password.as_deref())?),
            JwtKeyInput::Entry { entry } => jwt::SigningKey::Entry(entry),
        };
        jwt::encode(&header_json, &payload_json, &signing)
    })
    .await
}

/// Verifies an HS token with a typed shared secret.
#[tauri::command]
async fn jwt_verify_secret(token: String, secret: String, base64: bool) -> Res<JwtVerifyResult> {
    blocking(move || jwt::verify_with_secret(token.trim(), jwt::secret_from_text(&secret, base64)?)).await
}

/// A throwaway token with a newly made key.
#[tauri::command]
async fn jwt_example(algorithm: String) -> Res<JwtExample> {
    blocking(move || jwt::example(&algorithm)).await
}

#[tauri::command]
async fn dh_params(bits: u32, mode: String) -> Res<DhParamsResult> {
    blocking(move || if mode == "generate" { dh::generate(bits) } else { dh::ffdhe(bits) }).await
}

#[tauri::command]
async fn jar_sign(input_path: String, output_path: String, signer_entry: KeystoreEntry, tsa_url: Option<String>, tsa_trust_pem: Option<String>) -> Res<JarSignResult> {
    blocking(move || {
        if input_path.to_ascii_lowercase().ends_with(".apk") || output_path.to_ascii_lowercase().ends_with(".apk") {
            return Err("apk: Android APKs use APK Signature Scheme v2 or v3. A JAR signature is ignored by Android, so this tool will not write one.".into());
        }
        jar::sign_jar_with_trust(&input_path, &output_path, &signer_entry, tsa_url.as_deref(), tsa_trust_pem.as_deref())
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Examine
// ------------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
struct IssuanceRecord {
    serial: String,
    subject: String,
    ski: String,
    not_after: String,
    profile: String,
    issuer_ski: String,
}

fn record_issuance(dir: &std::path::Path, leaf: Option<&CertificateInfo>, issuer: Option<&CertificateInfo>, profile: &str) {
    let Some(leaf) = leaf else { return };
    let rec = IssuanceRecord {
        serial: leaf.serial_number.clone(),
        subject: leaf.subject.clone(),
        ski: leaf.subject_key_id.clone().unwrap_or_default(),
        not_after: leaf.valid_to.clone(),
        profile: profile.into(),
        issuer_ski: issuer.and_then(|c| c.subject_key_id.clone()).unwrap_or_default(),
    };
    let Ok(line) = serde_json::to_string(&rec) else { return };
    let path = dir.join("issuance.jsonl");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = writeln!(file, "{line}");
    }
}

#[tauri::command]
async fn ledger_search(paths: State<'_, Arc<AppPaths>>, query: String) -> Res<Vec<IssuanceRecord>> {
    let (path, lock) = (paths.data_dir.join("issuance.jsonl"), paths.data_lock());
    blocking(move || {
        let text = {
            let _guard = lock_data(&lock);
            std::fs::read_to_string(&path).unwrap_or_default()
        };
        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for line in text.lines() {
            if let Ok(rec) = serde_json::from_str::<IssuanceRecord>(line) {
                let blob = format!("{} {} {}", rec.serial, rec.subject, rec.ski).to_ascii_lowercase();
                if q.is_empty() || blob.contains(&q) {
                    out.push(rec);
                }
            }
        }
        Ok(out)
    })
    .await
}

#[tauri::command]
async fn ledger_delete(paths: State<'_, Arc<AppPaths>>, serial: String) -> Res<()> {
    let (path, lock) = (paths.data_dir.join("issuance.jsonl"), paths.data_lock());
    blocking(move || {
        let _guard = lock_data(&lock);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut kept = String::new();
        for line in text.lines() {
            if let Ok(rec) = serde_json::from_str::<IssuanceRecord>(line)
                && rec.serial.eq_ignore_ascii_case(serial.trim())
            {
                continue;
            }
            kept.push_str(line);
            kept.push('\n');
        }
        util::write_atomic(&path, kept.as_bytes())
    })
    .await
}

/// The operating system's trust anchors as PEM, for `validate_chain` against the same roots a
/// live TLS handshake (`examine_tls`) would trust.
#[tauri::command]
async fn system_trust_anchors() -> Res<String> {
    blocking(|| Ok(tls::system_trust_anchors_pem())).await
}

#[tauri::command]
async fn validate_chain(leaf_pem: String, intermediates_pem: String, anchors_pem: String, hostname: Option<String>, check_revocation: Option<bool>) -> Res<Vec<String>> {
    blocking(move || {
        let leaf = x509::certificates_from_bytes(leaf_pem.as_bytes())?;
        let leaf = leaf.first().cloned().ok_or("no leaf certificate")?;
        let intermediates = if intermediates_pem.trim().is_empty() {
            Vec::new()
        } else {
            x509::certificates_from_bytes(intermediates_pem.as_bytes()).map_err(|err| format!("invalid intermediate certificate(s): {err}"))?
        };
        let anchors =
            if anchors_pem.trim().is_empty() { Vec::new() } else { x509::certificates_from_bytes(anchors_pem.as_bytes()).map_err(|err| format!("invalid trust anchor certificate(s): {err}"))? };
        let (mut problems, path) = x509::validate_chain_path(&leaf, &intermediates, &anchors, hostname.as_deref());
        // Opt-in: it goes online. A chain that is already broken is not worth the requests.
        if check_revocation.unwrap_or(false) && problems.is_empty() {
            problems.extend(revocation::check_path(&path, &revocation::network()));
        }
        Ok(problems)
    })
    .await
}

#[tauri::command]
async fn read_crl(data: DataSource, issuer_pem: Option<String>) -> Res<CrlInfo> {
    blocking(move || {
        let bytes = data.bytes()?;
        let der = if util::looks_textual(&bytes) {
            let text = String::from_utf8_lossy(&bytes);
            util::pem_blocks(&text).into_iter().find(|b| b.tag.contains("CRL")).map(|b| b.der).ok_or("no CRL found in the PEM data")?
        } else {
            bytes
        };
        let issuer_spki = match issuer_pem.filter(|p| !p.trim().is_empty()) {
            Some(pem) => Some(x509::cert_summary(&x509::certificates_from_bytes(pem.as_bytes())?.remove(0))?.spki),
            None => None,
        };
        x509::parse_crl(&der, issuer_spki.as_deref())
    })
    .await
}

/// The issuers of a certificate among `pool_pem`, nearest first, as SHA-256 fingerprints. Every
/// step is checked by signature, not only by name and key identifier.
#[tauri::command]
async fn issuer_path(leaf_pem: String, pool_pem: String) -> Res<Vec<String>> {
    blocking(move || {
        let leaf = x509::certificates_from_bytes(leaf_pem.as_bytes())?.remove(0);
        let pool = if pool_pem.trim().is_empty() { vec![] } else { x509::certificates_from_bytes(pool_pem.as_bytes())? };
        Ok(x509::issuer_path(&leaf, &pool).iter().map(|c| util::colon_hex(&util::sha256(c))).collect())
    })
    .await
}

/// Live revocation check for one certificate by each method it names: every OCSP responder and
/// every CRL distribution point, each reported on its own. `methods` defaults to both.
#[tauri::command]
async fn check_revocation(subject_pem: String, issuer_pem: String, methods: Option<Vec<String>>) -> Res<Vec<revocation::MethodResult>> {
    blocking(move || {
        let subject = x509::certificates_from_bytes(subject_pem.as_bytes())?.into_iter().next().ok_or("no subject certificate")?;
        let issuer = x509::certificates_from_bytes(issuer_pem.as_bytes())?.into_iter().next().ok_or("no issuer certificate")?;
        let methods = methods.unwrap_or_else(|| vec!["ocsp".into(), "crl".into()]);
        let methods: Vec<&str> = methods.iter().map(String::as_str).collect();
        revocation::check_each(&subject, &issuer, &methods, &revocation::network())
    })
    .await
}

/// Live revocation check for one certificate against an OCSP responder (RFC 6960).
///
/// `subject_pem` and `issuer_pem` are each a single PEM certificate. `url` defaults to the first
/// of the subject certificate's `ocsp_urls` (its Authority Information Access extension) when
/// empty.
#[tauri::command]
async fn check_ocsp(subject_pem: String, issuer_pem: String, url: Option<String>) -> Res<OcspInfo> {
    blocking(move || {
        let subject = x509::certificates_from_bytes(subject_pem.as_bytes())?.into_iter().next().ok_or("no subject certificate")?;
        let issuer = x509::certificates_from_bytes(issuer_pem.as_bytes())?.into_iter().next().ok_or("no issuer certificate")?;
        let url = match url.filter(|u| !u.trim().is_empty()) {
            Some(u) => u,
            None => x509::parse_certificate(&subject)?.ocsp_urls.into_iter().next().ok_or("this certificate carries no OCSP responder URL")?,
        };
        Ok(ocsp::check(&url, &subject, &issuer)?.info())
    })
    .await
}

/// Inspects a TLS server. `client_entry` is sent only to a server that asks for a client
/// certificate, and only for this one call; nothing about it is kept.
#[tauri::command]
async fn examine_tls(host: String, port: u16, options: Option<tls::TlsOptions>, client_entry: Option<KeystoreEntry>) -> Res<TlsInspectionResult> {
    blocking(move || {
        let identity = client_entry.as_ref().map(tls::ClientIdentity::from_entry).transpose()?;
        tls::inspect_with(&host, port, &options.unwrap_or_default(), identity.as_ref())
    })
    .await
}

/// Expiry, trust and name checks for a list of endpoints, only when asked.
#[tauri::command]
async fn check_endpoints(endpoints: Vec<monitor::Endpoint>, trust_anchors_pem: Option<String>) -> Res<Vec<monitor::EndpointCheck>> {
    blocking(move || monitor::check_all(&endpoints, trust_anchors_pem.as_deref(), 10)).await
}

/// One protocol version of a TLS configuration scan, so the window can show progress.
#[tauri::command]
async fn tls_scan_version(host: String, port: u16, version: String, options: Option<tlsscan::ScanOptions>) -> Res<tlsscan::VersionResult> {
    blocking(move || tlsscan::scan_version(&host, port, &version, &options.unwrap_or_default())).await
}

#[tauri::command]
fn tls_scan_assess(versions: Vec<tlsscan::VersionResult>) -> tlsscan::Assessment {
    tlsscan::assess(&versions)
}

#[tauri::command]
fn tls_scan_cancel(scan_id: u64) {
    tlsscan::cancel(scan_id);
}

/// Fetches missing intermediates from the certificate's "CA Issuers" addresses. Goes online only
/// when asked; the system trust store closes and judges the chain.
#[tauri::command]
async fn aia_repair(leaf_pem: String, others_pem: String, allow_private: bool) -> Res<aia::ChainRepair> {
    blocking(move || aia::repair(&leaf_pem, &others_pem, &tls::system_trust_anchors_pem(), aia::Policy { allow_private })).await
}

/// Certificate Transparency search at crt.sh: sends the domain to that third party.
#[tauri::command]
async fn ct_search(domain: String, include_expired: bool) -> Res<ct::CtSearch> {
    blocking(move || ct::search(&domain, include_expired)).await
}

/// TLSA record text for the certificates given. Offline.
#[tauri::command]
async fn dns_tlsa(data: DataSource, input: dnsrec::TlsaInput) -> Res<Vec<dnsrec::DnsRecord>> {
    blocking(move || dnsrec::tlsa(&data.bytes()?, &input)).await
}

/// CAA record text. Offline.
#[tauri::command]
async fn dns_caa(domain: String, entries: Vec<dnsrec::CaaEntry>) -> Res<Vec<dnsrec::DnsRecord>> {
    blocking(move || dnsrec::caa(&domain, &entries)).await
}

#[tauri::command]
async fn resolve_addresses(host: String, port: u16) -> Res<Vec<String>> {
    blocking(move || tls::resolve_target(&host, port)).await
}

/// A TCP reachability test, as `Test-NetConnection -Port` (Examine, and the terminal's built-in).
#[tauri::command]
async fn test_connection(target: String, port: u16, timeout_secs: Option<u64>) -> Res<netcheck::ConnectionTest> {
    blocking(move || netcheck::test(&target, port, timeout_secs.unwrap_or(5))).await
}

#[tauri::command]
async fn examine_data(data: DataSource, mut password: Option<String>) -> Res<DetectionResult> {
    blocking(move || {
        let result = data.bytes().and_then(|bytes| detect::examine(&bytes, password.as_deref()));
        password.zeroize();
        result
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Toolbox: offline inspection of keys, certificates and files
// ------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct MatchInput {
    name: String,
    data: DataSource,
    password: Option<String>,
}

#[tauri::command]
async fn match_keys(sources: Vec<MatchInput>) -> Res<matcher::MatchResult> {
    blocking(move || {
        let mut read = sources.into_iter().map(|s| Ok(matcher::MatchSource { data: s.data.bytes()?, name: s.name, password: s.password })).collect::<Res<Vec<_>>>()?;
        let result = matcher::compare(&read);
        read.iter_mut().for_each(|s| s.password.zeroize());
        result
    })
    .await
}

#[tauri::command]
async fn parse_asn1(data: DataSource, block: Option<usize>, reveal: Option<bool>) -> Res<asn1::Tree> {
    blocking(move || asn1::parse(&data.bytes()?, block.unwrap_or(0), reveal.unwrap_or(false))).await
}

#[tauri::command]
async fn container_report(data: DataSource, mut password: Option<String>) -> Res<container::Report> {
    blocking(move || {
        let result = data.bytes().and_then(|bytes| container::report(&bytes, password.as_deref()));
        password.zeroize();
        result
    })
    .await
}

/// Runs the selected checks on every certificate in `data`.
#[tauri::command]
async fn lint_certificates(data: DataSource, profile: String) -> Res<Vec<lint::Report>> {
    blocking(move || lint::lint_all(&data.bytes()?, &profile)).await
}

/// CMS (S/MIME) encryption to the certificates in `recipients`.
#[tauri::command]
async fn cms_encrypt(data: DataSource, recipients: Vec<DataSource>, output_path: String, form: String, options: cmsenc::EncryptOptions) -> Res<cmsenc::FileEncrypted> {
    blocking(move || {
        refuse_overwriting_input(&data, &output_path)?;
        let certs = recipients.iter().map(DataSource::bytes).collect::<Res<Vec<_>>>()?;
        cmsenc::encrypt_to_file(&data.bytes()?, &certs, &output_path, &form, &options)
    })
    .await
}

#[tauri::command]
async fn cms_envelope_info(data: DataSource) -> Res<cmsenc::EnvelopeInfo> {
    blocking(move || cmsenc::inspect(&cmsenc::input_der(&data.bytes()?)?)).await
}

#[tauri::command]
async fn cms_decrypt(data: DataSource, signer_entry: KeystoreEntry, output_path: String) -> Res<cmsenc::FileDecrypted> {
    blocking(move || {
        refuse_overwriting_input(&data, &output_path)?;
        cmsenc::decrypt_to_file(&data.bytes()?, &signer_entry, &output_path)
    })
    .await
}

/// Writing a result over the file it was made from would destroy the original.
fn refuse_overwriting_input(data: &DataSource, output: &str) -> Res<()> {
    let same = data.path.as_deref().is_some_and(|input| matches!((std::fs::canonicalize(input), std::fs::canonicalize(output)), (Ok(a), Ok(b)) if a == b));
    if same { Err("choose an output file other than the input file".into()) } else { Ok(()) }
}

/// The operating system's certificate stores. Reading only; private keys are never touched.
#[tauri::command]
async fn os_cert_stores() -> Res<Vec<osstore::Store>> {
    blocking(|| Ok(osstore::list())).await
}

#[tauri::command]
async fn os_cert_store(id: String) -> Res<osstore::StoreContents> {
    blocking(move || osstore::read(&id)).await
}

/// APK or Authenticode signature verification. Nothing is signed and no trust decision is made.
#[tauri::command]
async fn verify_app_signature(path: String) -> Res<apk::AppReport> {
    blocking(move || apk::verify_app(&path)).await
}

#[tauri::command]
async fn jar_verify(path: String, tsa_trust_pem: Option<String>) -> Res<jarverify::Verification> {
    blocking(move || jarverify::verify(&path, tsa_trust_pem.as_deref().filter(|p| !p.trim().is_empty()))).await
}

#[tauri::command]
async fn file_digests(path: String) -> Res<filesign::Digests> {
    blocking(move || filesign::digests(&path)).await
}

/// A detached signature over a file with the key of a keystore entry.
#[tauri::command]
async fn file_sign(input_path: String, output_path: String, signer_entry: KeystoreEntry, hash: String, pss: bool, base64: bool) -> Res<filesign::Signed> {
    blocking(move || filesign::sign(&input_path, &output_path, &entry::private_key(&signer_entry)?, &hash, pss, base64)).await
}

#[tauri::command]
async fn file_verify(input_path: String, signature: DataSource, key: DataSource, hash: String, pss: bool) -> Res<filesign::Verified> {
    blocking(move || filesign::verify(&input_path, &signature.bytes()?, &key.bytes()?, &hash, pss)).await
}

#[tauri::command]
async fn template_from_certificate(data: DataSource) -> Res<templates::FromCertificate> {
    blocking(move || templates::from_certificate(&data.bytes()?)).await
}

// ------------------------------------------------------------------------------------------------
// Files
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn write_text_file(path: String, content: String) -> Res<()> {
    blocking(move || util::write_atomic(std::path::Path::new(&path), content.as_bytes())).await
}

#[tauri::command]
async fn read_text_file(path: String) -> Res<String> {
    blocking(move || {
        let bytes = DataSource { path: Some(path.clone()), ..Default::default() }.bytes()?;
        if util::looks_textual(&bytes) {
            Ok(String::from_utf8_lossy(&bytes).to_string())
        } else {
            // Binary DER: hand back PEM so it can be shown in a text box.
            match detect::examine(&bytes, None)?.kind.as_str() {
                "certificate" | "certificate_chain" => Ok(x509::certificates_from_bytes(&bytes)?.iter().map(|c| util::to_pem("CERTIFICATE", c)).collect()),
                "csr" => Ok(util::to_pem("CERTIFICATE REQUEST", &bytes)),
                "crl" => Ok(util::to_pem("X509 CRL", &bytes)),
                "pkcs7" => Ok(util::to_pem("PKCS7", &bytes)),
                "private_key" => Ok(util::to_pem("PRIVATE KEY", &bytes)),
                "public_key" => Ok(util::to_pem("PUBLIC KEY", &bytes)),
                _ => Err(format!("{path} is a binary file that cannot be shown as text")),
            }
        }
    })
    .await
}

// ------------------------------------------------------------------------------------------------
// Vault
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn vault_status(state: State<'_, Arc<VaultState>>) -> Res<VaultStatus> {
    let v = state.inner().clone();
    blocking(move || v.status()).await
}

#[tauri::command]
async fn vault_init(state: State<'_, Arc<VaultState>>, mut master_key: String) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || {
        let result = v.init(&master_key);
        master_key.zeroize();
        result
    })
    .await
}

#[tauri::command]
async fn vault_unlock(state: State<'_, Arc<VaultState>>, mut master_key: String) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || {
        let result = v.unlock(&master_key);
        master_key.zeroize();
        if result.is_err() {
            // Slow down guessing a little beyond Argon2's own cost.
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
        result
    })
    .await
}

#[tauri::command]
async fn vault_lock(state: State<'_, Arc<VaultState>>) -> Res<()> {
    state.lock()
}

#[tauri::command]
async fn vault_change_master_key(state: State<'_, Arc<VaultState>>, mut old_master_key: String, mut new_master_key: String) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || {
        let result = v.change_master_key(&old_master_key, &new_master_key);
        old_master_key.zeroize();
        new_master_key.zeroize();
        result
    })
    .await
}

#[tauri::command]
async fn vault_reset(state: State<'_, Arc<VaultState>>) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || v.reset()).await
}

#[tauri::command]
async fn vault_store_secret(state: State<'_, Arc<VaultState>>, id: String, label: String, mut secret: String) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || {
        let result = v.store_secret(&id, &label, &secret);
        secret.zeroize();
        result
    })
    .await
}

#[tauri::command]
async fn vault_get_secret(state: State<'_, Arc<VaultState>>, id: String) -> Res<Option<String>> {
    let v = state.inner().clone();
    blocking(move || v.get_secret(&id)).await
}

#[tauri::command]
async fn vault_delete_secret(state: State<'_, Arc<VaultState>>, id: String) -> Res<()> {
    let v = state.inner().clone();
    blocking(move || v.delete_secret(&id)).await
}

#[tauri::command]
async fn vault_list_secrets(state: State<'_, Arc<VaultState>>) -> Res<Vec<SecretSummary>> {
    let v = state.inner().clone();
    blocking(move || v.list_secrets()).await
}

// ------------------------------------------------------------------------------------------------
// Terminal
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn run_terminal_command(command: String, cwd: Option<String>, timeout_secs: Option<u64>) -> Res<terminal::TerminalOutput> {
    blocking(move || terminal::run(&command, cwd, timeout_secs.unwrap_or(120))).await
}

// ------------------------------------------------------------------------------------------------
// Window
// ------------------------------------------------------------------------------------------------

/// Marks the window as having unsaved changes: on macOS the dot in the close button, the native
/// cue now that the title bar shows no title. Nothing to do elsewhere.
#[tauri::command]
fn set_document_edited(window: tauri::WebviewWindow, edited: bool) -> Res<()> {
    #[cfg(target_os = "macos")]
    {
        let ns_window = window.ns_window().map_err(|err| err.to_string())? as usize;
        // AppKit wants the main thread; the pointer is carried as an integer to cross threads.
        window
            .run_on_main_thread(move || {
                // SAFETY: Tauri hands back the live NSWindow of this webview window, which outlives
                // this call on the main thread; setDocumentEdited: takes a BOOL and returns nothing.
                unsafe {
                    let obj = &*(ns_window as *const objc2::runtime::AnyObject);
                    let _: () = objc2::msg_send![obj, setDocumentEdited: edited];
                }
            })
            .map_err(|err| err.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (window, edited);
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Tools
// ------------------------------------------------------------------------------------------------

#[tauri::command]
async fn tool_status(overrides: Option<std::collections::HashMap<String, String>>) -> Vec<tools::ToolStatus> {
    let overrides = overrides.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || tools::status(&overrides)).await.unwrap_or_default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = std::env::var_os("KEYSTORE_STUDIO_DATA_DIR").map(std::path::PathBuf::from).unwrap_or_else(VaultState::default_dir);
    let builder = tauri::Builder::default();
    #[cfg(feature = "e2e")]
    let builder = crate::e2e_bridge::install(builder, data_dir.clone());
    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(VaultState::new(data_dir.clone())))
        .manage(Arc::new(AppPaths { data_dir: data_dir.clone(), data_files: Arc::default() }))
        .setup(move |_app| {
            // Windows only: show just the app logo in the title bar, without the title text.
            // macOS: same, so only the traffic lights remain.
            #[cfg(any(windows, target_os = "macos"))]
            if let Some(window) = _app.get_webview_window("main") {
                let _ = window.set_title("");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            load_app_state,
            save_app_state,
            probe_file,
            scan_folder,
            open_keystore,
            save_keystore,
            export_keystore_csv,
            generate_key_pair,
            generate_secret_key,
            import_trusted_certificates,
            import_key_pair,
            build_pkcs12,
            generate_csr,
            import_ca_reply,
            rotate_key,
            export_entry,
            jwt_algorithms,
            convert_certificates,
            convert_private_key,
            convert_public_key,
            convert_encoding,
            convert_truststore,
            entries_to_pem,
            sign_csr,
            cross_sign,
            inspect_csr,
            generate_crl,
            ca_next_crl_number,
            read_crl,
            ledger_search,
            ledger_delete,
            validate_chain,
            issuer_path,
            system_trust_anchors,
            check_ocsp,
            check_revocation,
            cms_sign,
            cms_verify,
            jwt_sign,
            jwt_verify,
            jwt_verify_key,
            jwt_encode,
            jwt_verify_secret,
            jwt_example,
            dh_params,
            jar_sign,
            examine_tls,
            resolve_addresses,
            check_endpoints,
            tls_scan_version,
            tls_scan_assess,
            tls_scan_cancel,
            aia_repair,
            ct_search,
            dns_tlsa,
            dns_caa,
            test_connection,
            examine_data,
            match_keys,
            parse_asn1,
            container_report,
            lint_certificates,
            cms_encrypt,
            cms_envelope_info,
            cms_decrypt,
            os_cert_stores,
            os_cert_store,
            verify_app_signature,
            jar_verify,
            file_digests,
            file_sign,
            file_verify,
            template_from_certificate,
            write_text_file,
            read_text_file,
            vault_status,
            vault_init,
            vault_unlock,
            vault_lock,
            vault_change_master_key,
            vault_reset,
            vault_store_secret,
            vault_get_secret,
            vault_delete_secret,
            vault_list_secrets,
            run_terminal_command,
            tool_status,
            set_document_edited,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Keystore Studio");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keystore_over_one_mebibyte_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let big = entry::secret_key_entry("big", "HmacSHA256", &vec![7u8; 1_500_000], None);
        let ks = KeystoreFile { entries: vec![big], ..Default::default() };
        for (format, name) in [(keystore::Format::Pkcs12, "big.p12"), (keystore::Format::Bcfks, "big.bcfks")] {
            let path = dir.path().join(name);
            keystore::save(&ks, path.to_str().unwrap(), "probe-password", format).unwrap();
            assert!(std::fs::metadata(&path).unwrap().len() > 1024 * 1024);
            let found = probe(path.to_string_lossy().into_owned()).unwrap();
            assert_eq!((found.kind.as_str(), found.keystore_format.as_deref()), ("keystore", Some(format.name())), "{name}");
        }
    }
}
