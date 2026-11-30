//! Authenticode against the test files of google/authenticode-rs (Apache-2.0 or MIT), signed with
//! `sbsign`, with the digests that crate's tests expect. If the `webview2-com-sys` crate's sources
//! are on this machine, Microsoft's signed `WebView2Loader.dll` is checked too.

use keystore_studio_lib::authenticode;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe").join(name)
}

fn check(path: &std::path::Path) -> authenticode::Report {
    authenticode::verify(path.to_str().unwrap()).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn signed_files_verify_with_the_expected_digests() {
    for (name, kind, expected) in [
        ("tiny32.signed.efi", "PE32", "4F5B3633FC51D9447BEB5C546E9AE6E58D6EB42D1E96D623DC168D97013C08A8"),
        ("tiny64.signed.efi", "PE32+", "A82D7E4F091C44EC75D97746B3461C8EA9151E2313F8E9A4330432EE5F25B2AE"),
    ] {
        let r = check(&fixture(name));
        // The test certificate expired in 2023 and the files carry no timestamp.
        assert_eq!((r.status, r.kind.as_str()), ("expired", kind), "{name}: {} {:?}", r.message, r.signatures.first().map(|s| &s.problems));
        let s = &r.signatures[0];
        assert_eq!((s.file_digest.as_str(), s.signed_digest.as_str(), s.digest_algorithm.as_str()), (expected, expected, "SHA-256"));
        assert_eq!(s.signer_subject, "CN=TestKey");
        assert_eq!(s.certificates[0].serial_number.trim_start_matches('0'), "2A5B9F8557D6D5E860E3409D42FC1CB21F3F1B6F");
    }
    for name in ["tiny32.efi", "tiny64.efi"] {
        assert_eq!(check(&fixture(name)).status, "unsigned", "{name}");
    }
}

#[test]
fn any_change_to_a_signed_file_is_noticed() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("t.efi");
    let original = std::fs::read(fixture("tiny64.signed.efi")).unwrap();
    let pe = u32::from_le_bytes(original[0x3c..0x40].try_into().unwrap()) as usize;
    let checksum = pe + 24 + 64;
    let table = 2048;
    let mut noticed = 0;
    // Every byte before the signature, except the checksum, which is outside the digest.
    for i in (0..table).step_by(7) {
        let mut bytes = original.clone();
        bytes[i] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();
        let result = authenticode::verify(path.to_str().unwrap());
        if (checksum..checksum + 4).contains(&i) {
            assert_eq!(result.unwrap().status, "expired");
        } else {
            assert!(result.map_or(true, |r| r.status == "failed" || r.status == "unsigned"), "a change at byte {i} went unnoticed");
            noticed += 1;
        }
    }
    assert!(noticed > 250);
    // Bytes appended after the signature, and a damaged or truncated signature.
    let mut appended = original.clone();
    appended.extend_from_slice(b"payload!");
    std::fs::write(&path, &appended).unwrap();
    assert!(authenticode::verify(path.to_str().unwrap()).unwrap_err().contains("unsigned"));
    for i in (table..original.len()).step_by(3) {
        let mut bytes = original.clone();
        bytes[i] ^= 0x10;
        std::fs::write(&path, &bytes).unwrap();
        // Padding and certificate fields outside the signature may change; nothing may panic.
        let _ = authenticode::verify(path.to_str().unwrap());
    }
    for end in (0..original.len()).step_by(13) {
        std::fs::write(&path, &original[..end]).unwrap();
        assert!(authenticode::verify(path.to_str().unwrap()).map_or(true, |r| r.status == "failed" || r.status == "unsigned"), "truncated at {end}");
    }
    assert!(authenticode::verify(fixture("../apk/golden-rsa-out.apk").to_str().unwrap()).is_err());
}

#[test]
fn microsofts_own_signature_verifies() {
    let Some(home) = std::env::var_os("CARGO_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo"))) else { return };
    let found: Vec<PathBuf> = std::fs::read_dir(home.join("registry/src"))
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|index| std::fs::read_dir(index.path()).into_iter().flatten().flatten())
        .filter(|c| c.file_name().to_string_lossy().starts_with("webview2-com-sys-"))
        .flat_map(|c| ["x64", "x86", "arm64"].map(|arch| c.path().join(arch).join("WebView2Loader.dll")))
        .filter(|p| p.is_file())
        .collect();
    if found.is_empty() {
        eprintln!("skipping: no WebView2Loader.dll on this machine");
        return;
    }
    for path in found {
        let r = check(&path);
        assert_eq!(r.status, "verified", "{}: {} {:#?}", path.display(), r.message, r.signatures);
        assert!(r.signatures[0].signer_subject.contains("Microsoft"), "{}", r.signatures[0].signer_subject);
        eprintln!("{}: {} signature(s), timestamp {:?}", path.display(), r.signatures.len(), r.signatures[0].timestamp.as_ref().map(|t| (t.valid, &t.time)));
    }
}
