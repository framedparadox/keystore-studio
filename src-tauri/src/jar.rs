//! JAR signing compatible with `jarsigner -verify`: per-entry SHA-256 manifest digests, a
//! signature file (.SF) and a detached CMS signature block (.RSA/.EC) over the .SF.

use crate::entry;
use crate::model::{JarSignResult, KeystoreEntry};
use crate::util::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::io::{Read, Write};

fn is_signature_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let Some(rest) = upper.strip_prefix("META-INF/") else { return false };
    !rest.contains('/') && (rest.ends_with(".SF") || rest.ends_with(".RSA") || rest.ends_with(".DSA") || rest.ends_with(".EC") || rest.starts_with("SIG-"))
}

/// One manifest header, wrapped at 72 bytes with single-space continuation lines.
fn header(key: &str, value: &str) -> String {
    let line = format!("{key}: {value}");
    let mut out = String::new();
    let mut current = String::new();
    let mut limit = 72;
    for ch in line.chars() {
        if current.len() + ch.len_utf8() > limit {
            out.push_str(&current);
            out.push_str("\r\n ");
            current.clear();
            limit = 71;
        }
        current.push(ch);
    }
    out.push_str(&current);
    out.push_str("\r\n");
    out
}

/// Attributes of one manifest section, in file order.
type Attributes = Vec<(String, String)>;

/// The sections of an existing manifest, continuation lines joined. The first is the main
/// section. Lines are joined as bytes: a continuation may split a multi-byte character.
fn parse_manifest(data: &[u8]) -> Vec<Attributes> {
    let mut sections = Vec::new();
    let mut logical: Vec<Vec<u8>> = Vec::new();
    let mut finish = |logical: &mut Vec<Vec<u8>>, main: bool| {
        let attrs: Attributes = logical.drain(..).filter_map(|l| String::from_utf8_lossy(&l).split_once(": ").map(|(k, v)| (k.to_string(), v.to_string()))).collect();
        if main || !attrs.is_empty() {
            sections.push(attrs);
        }
    };
    let mut main = true;
    for line in data.split(|b| *b == b'\n').flat_map(|l| l.strip_suffix(b"\r").unwrap_or(l).split(|b| *b == b'\r')) {
        if line.is_empty() {
            finish(&mut logical, main);
            main = false;
        } else if let Some(continued) = line.strip_prefix(b" ") {
            if let Some(last) = logical.last_mut() {
                last.extend_from_slice(continued);
            }
        } else {
            logical.push(line.to_vec());
        }
    }
    finish(&mut logical, main);
    sections
}

/// The main section: the existing attributes (re-wrapped) under this app's version headers.
fn main_section(existing: Option<&Attributes>) -> String {
    let mut out = header("Manifest-Version", "1.0");
    out.push_str(&header("Created-By", &format!("Keystore Studio {}", env!("CARGO_PKG_VERSION"))));
    for (k, v) in existing.into_iter().flatten() {
        if !k.eq_ignore_ascii_case("Manifest-Version") && !k.eq_ignore_ascii_case("Created-By") {
            out.push_str(&header(k, v));
        }
    }
    out.push_str("\r\n");
    out
}

/// `SHA-256-Digest`, `SHA1-Digest`, `SHA-256-Digest-ja` and the like: replaced by signing.
fn is_digest_attribute(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.ends_with("-digest") || lower.contains("-digest-") || lower == "digest-algorithms"
}

/// The per-name sections of the new manifest. Everything an existing section says apart from its
/// digests is kept (`Sealed`, package version attributes, OSGi and JavaFX headers), for files and
/// for package or other sections alike; each file gets its new digest.
fn entry_sections(existing: &[Attributes], digests: &[(String, String)]) -> Vec<(String, String)> {
    let mut order: Vec<String> = Vec::new();
    let mut kept: std::collections::HashMap<String, Attributes> = Default::default();
    for section in existing {
        let Some((_, name)) = section.iter().find(|(k, _)| k.eq_ignore_ascii_case("Name")) else { continue };
        let attrs = kept.entry(name.clone()).or_insert_with(|| {
            order.push(name.clone());
            Vec::new()
        });
        for (k, v) in section {
            if !k.eq_ignore_ascii_case("Name") && !is_digest_attribute(k) {
                attrs.retain(|(have, _)| !have.eq_ignore_ascii_case(k));
                attrs.push((k.clone(), v.clone()));
            }
        }
    }
    let digest_of: std::collections::HashMap<&str, &str> = digests.iter().map(|(n, d)| (n.as_str(), d.as_str())).collect();
    for (name, _) in digests {
        if !kept.contains_key(name) {
            order.push(name.clone());
            kept.insert(name.clone(), Vec::new());
        }
    }
    order
        .into_iter()
        .filter_map(|name| {
            let attrs = kept.remove(&name)?;
            let digest = digest_of.get(name.as_str());
            if attrs.is_empty() && digest.is_none() {
                return None;
            }
            let mut section = header("Name", &name);
            for (k, v) in &attrs {
                section.push_str(&header(k, v));
            }
            if let Some(digest) = digest {
                section.push_str(&header("SHA-256-Digest", digest));
            }
            section.push_str("\r\n");
            Some((name, section))
        })
        .collect()
}

fn block_base_name(alias: &str) -> String {
    let mut name: String = alias.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).take(8).collect();
    if name.is_empty() {
        name = "SIGNER".into();
    }
    name
}

pub fn sign_jar(input: &str, output: &str, signer: &KeystoreEntry) -> Res<JarSignResult> {
    sign_jar_timestamped(input, output, signer, None)
}

/// Signs a JAR, optionally adding an RFC 3161 timestamp from `tsa_url`.
///
/// Timestamping matters most here: a signed JAR outlives its signing certificate, and without a
/// timestamp `jarsigner -verify` warns that the signer certificate has expired once it does.
pub fn sign_jar_timestamped(input: &str, output: &str, signer: &KeystoreEntry, tsa_url: Option<&str>) -> Res<JarSignResult> {
    sign_jar_with_trust(input, output, signer, tsa_url, None)
}

pub fn sign_jar_with_trust(input: &str, output: &str, signer: &KeystoreEntry, tsa_url: Option<&str>, tsa_trust_pem: Option<&str>) -> Res<JarSignResult> {
    if signer.entry_type != "KeyPair" {
        return Err("JAR signing needs a key pair entry".into());
    }
    // Only when both exist: two missing paths both canonicalize to None, which is not "the same file".
    if let (Ok(a), Ok(b)) = (std::path::Path::new(input).canonicalize(), std::path::Path::new(output).canonicalize())
        && a == b
    {
        return Err("choose a different output file; the original JAR is never modified in place".into());
    }
    let key = entry::private_key(signer)?;
    let chain = entry::chain_der(signer)?;
    if chain.is_empty() {
        return Err(format!("'{}' has no certificate", signer.alias));
    }
    if let Some(leaf) = signer.certificate_chain.first()
        && leaf.not_after < now_ts()
    {
        return Err(format!("the certificate of '{}' has expired", signer.alias));
    }
    let file = std::fs::File::open(input).map_err(|err| format!("cannot open {input}: {err}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| format!("{input} is not a valid JAR/ZIP file: {err}"))?;

    let mut existing_manifest = None;
    let mut digests: Vec<(String, String)> = Vec::new();
    let mut removed_signatures = Vec::new();
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).map_err(e)?;
        let name = f.name().map_err(e)?.to_string();
        if f.is_dir() {
            continue;
        }
        let mut data = Vec::new();
        f.read_to_end(&mut data).map_err(|err| format!("cannot read {name}: {err}"))?;
        if name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            existing_manifest = Some(parse_manifest(&data));
            continue;
        }
        if is_signature_file(&name) {
            removed_signatures.push(name);
            continue;
        }
        digests.push((name, B64.encode(sha256(&data))));
    }
    if digests.is_empty() {
        return Err("the archive contains no files to sign".into());
    }

    let existing = existing_manifest.unwrap_or_default();
    let main = main_section(existing.first());
    let mut manifest = main.clone();
    let sections = entry_sections(existing.get(1..).unwrap_or_default(), &digests);
    for (_, section) in &sections {
        manifest.push_str(section);
    }

    let (cms_hash, sig_alg) = crate::cms::cms_algorithms(&key)?;
    let mut sf = header("Signature-Version", "1.0");
    sf.push_str(&header("SHA-256-Digest-Manifest-Main-Attributes", &B64.encode(sha256(main.as_bytes()))));
    sf.push_str(&header("SHA-256-Digest-Manifest", &B64.encode(sha256(manifest.as_bytes()))));
    sf.push_str(&header("Created-By", &format!("Keystore Studio {}", env!("CARGO_PKG_VERSION"))));
    sf.push_str("\r\n");
    for (name, section) in &sections {
        sf.push_str(&header("Name", name));
        sf.push_str(&header("SHA-256-Digest", &B64.encode(sha256(section.as_bytes()))));
        sf.push_str("\r\n");
    }
    let (block, timestamp) = crate::cms::sign_timestamped(sf.as_bytes(), &key, &chain, true, tsa_url)?;
    let base = block_base_name(&signer.alias);
    let ext = match key.algorithm().as_str() {
        "RSA" => "RSA",
        "DSA" => "DSA",
        _ => "EC",
    };
    let sf_name = format!("META-INF/{base}.SF");
    let block_name = format!("META-INF/{base}.{ext}");

    let tmp_out = format!("{output}.xks-tmp");
    let written = (|| -> Res<()> {
        let out_file = std::fs::File::create(&tmp_out).map_err(|err| format!("cannot create {output}: {err}"))?;
        let mut w = zip::ZipWriter::new(out_file);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let had_meta_dir = (0..archive.len()).any(|i| archive.by_index_raw(i).ok().and_then(|f| f.name().ok().map(|n| n == "META-INF/")).unwrap_or(false));
        if had_meta_dir {
            w.add_directory("META-INF/", opts).map_err(e)?;
        }
        for (name, data) in [("META-INF/MANIFEST.MF", manifest.as_bytes()), (sf_name.as_str(), sf.as_bytes()), (block_name.as_str(), block.as_slice())] {
            w.start_file(name, opts).map_err(e)?;
            w.write_all(data).map_err(e)?;
        }
        for i in 0..archive.len() {
            let f = archive.by_index_raw(i).map_err(e)?;
            let name = f.name().map_err(e)?.to_string();
            if name == "META-INF/" || name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") || is_signature_file(&name) {
                continue;
            }
            w.raw_copy_file(f).map_err(|err| format!("cannot copy {name}: {err}"))?;
        }
        w.finish().map_err(e)?;
        Ok(())
    })();
    drop(archive);
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp_out);
        return Err(err);
    }
    std::fs::rename(&tmp_out, output).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_out);
        format!("cannot write {output}: {err}")
    })?;

    Ok(JarSignResult {
        output_path: output.to_string(),
        signer_alias: signer.alias.clone(),
        signature_algorithm: sig_alg.name(),
        digest_algorithm: format!("SHA-256 (manifest), {} (signature)", cms_hash.name()),
        entries_signed: digests.len(),
        removed_signatures,
        manifest_preview: manifest.chars().take(4000).collect(),
        signature_file_name: sf_name,
        signed_at: fmt_ts(now_ts()),
        timestamp: timestamp.map(|ts| {
            let mut info = ts.info(true, None);
            if let Some(pem) = tsa_trust_pem {
                info.chain_trusted = crate::tsa::chain_trusted(&ts, pem);
            }
            info
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_lines_wrap_at_72_bytes() {
        let long = "a".repeat(150);
        let h = header("Name", &long);
        for line in h.split("\r\n").filter(|l| !l.is_empty()) {
            assert!(line.len() <= 72, "{}", line.len());
        }
        assert_eq!(h.replace("\r\n ", "").trim_end(), format!("Name: {long}"));
    }

    #[test]
    fn existing_sections_keep_their_attributes_and_get_new_digests() {
        let old = b"Manifest-Version: 1.0\r\nMain-Class: a.B\r\n\r\nName: a/\r\nSealed: true\r\n\r\nName: a/B.cla\r\n ss\r\nSHA1-Digest: old\r\nContent-Type: x\r\n\r\nName: gone.txt\r\nSHA-256-Digest: old\r\n\r\n";
        let parsed = parse_manifest(old);
        let sections = entry_sections(&parsed[1..], &[("a/B.class".into(), "new".into()), ("c.txt".into(), "c".into())]);
        let text: String = sections.iter().map(|s| s.1.as_str()).collect();
        assert_eq!(text, "Name: a/\r\nSealed: true\r\n\r\nName: a/B.class\r\nContent-Type: x\r\nSHA-256-Digest: new\r\n\r\nName: c.txt\r\nSHA-256-Digest: c\r\n\r\n");
        assert!(main_section(parsed.first()).contains("Main-Class: a.B\r\n"));
    }

    #[test]
    fn signature_file_detection() {
        assert!(is_signature_file("META-INF/SIGNER.SF"));
        assert!(is_signature_file("META-INF/x.rsa"));
        assert!(!is_signature_file("META-INF/services/x.SF"));
        assert!(!is_signature_file("com/App.class"));
    }
}
