//! APK signature verification against the test files of Android's own verifier, `apksig`
//! (Apache-2.0), with the outcome `ApkVerifierTest.java` expects for each. `tests/fixtures/apk/`
//! holds a selection; set `APKSIG_FIXTURES` to apksig's whole resource folder to run them all.

use keystore_studio_lib::apk;
use std::path::PathBuf;

fn dir() -> PathBuf {
    std::env::var_os("APKSIG_FIXTURES").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apk"))
}

/// (file, whether apksig accepts it, text our report has to contain)
const CASES: &[(&str, bool, &str)] = &[
    ("v2-only-10-signers.apk", true, ""),
    ("v2-only-max-sized-eocd-comment.apk", true, ""),
    ("v2-only-targetSandboxVersion-3.apk", true, ""),
    ("v2-only-two-signers.apk", true, ""),
    ("v2-only-unknown-additional-attr.apk", true, ""),
    ("v2-only-unknown-pair-in-apk-sig-block.apk", true, ""),
    ("v2-only-with-ignorable-unsupported-sig-algs.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-1024-cert-not-der.apk", true, ""),
    ("v2-only-with-stamp.apk", true, ""),
    ("v2-ec-p256-targetSdk-30.apk", true, ""),
    ("v2-only-with-dsa-sha256-1024.apk", true, ""),
    ("v3-only-with-dsa-sha256-1024.apk", true, ""),
    ("v2-only-with-dsa-sha256-2048.apk", true, ""),
    ("v3-only-with-dsa-sha256-2048.apk", true, ""),
    ("v2-only-with-dsa-sha256-3072.apk", true, ""),
    ("v3-only-with-dsa-sha256-3072.apk", true, ""),
    ("v2-only-with-ecdsa-sha256-p256.apk", true, ""),
    ("v3-only-with-ecdsa-sha256-p256.apk", true, ""),
    ("v2-only-with-ecdsa-sha256-p384.apk", true, ""),
    ("v3-only-with-ecdsa-sha256-p384.apk", true, ""),
    ("v2-only-with-ecdsa-sha256-p521.apk", true, ""),
    ("v3-only-with-ecdsa-sha256-p521.apk", true, ""),
    ("v2-only-with-ecdsa-sha512-p256.apk", true, ""),
    ("v3-only-with-ecdsa-sha512-p256.apk", true, ""),
    ("v2-only-with-ecdsa-sha512-p384.apk", true, ""),
    ("v3-only-with-ecdsa-sha512-p384.apk", true, ""),
    ("v2-only-with-ecdsa-sha512-p521.apk", true, ""),
    ("v3-only-with-ecdsa-sha512-p521.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-1024.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-1024.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-2048.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-2048.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-3072.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-3072.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-4096.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-4096.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-8192.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-8192.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha256-16384.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha256-16384.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-1024.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-1024.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-2048.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-2048.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-3072.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-3072.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-4096.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-4096.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-8192.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-8192.apk", true, ""),
    ("v2-only-with-rsa-pkcs1-sha512-16384.apk", true, ""),
    ("v3-only-with-rsa-pkcs1-sha512-16384.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-1024.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-2048.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-3072.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-4096.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-8192.apk", true, ""),
    ("v2-only-with-rsa-pss-sha256-16384.apk", true, ""),
    ("v2-only-with-rsa-pss-sha512-2048.apk", true, ""),
    ("v2-only-with-rsa-pss-sha512-3072.apk", true, ""),
    ("v2-only-with-rsa-pss-sha512-4096.apk", true, ""),
    ("v2-only-with-rsa-pss-sha512-8192.apk", true, ""),
    ("v2-only-with-rsa-pss-sha512-16384.apk", true, ""),
    ("v2-only-11-signers.apk", false, "more than 10 signers"),
    ("v2-only-apk-sig-block-size-mismatch.apk", false, ""),
    ("v2-only-cert-and-public-key-mismatch.apk", false, "public key does not match"),
    ("v2-only-empty.apk", false, ""),
    ("v2-only-garbage-between-cd-and-eocd.apk", false, ""),
    ("v2-only-no-certs-in-sig.apk", false, "no certificate"),
    ("v2-only-signatures-and-digests-block-mismatch.apk", false, "do not match"),
    ("v2-only-truncated-cd.apk", false, ""),
    ("v2-only-two-signers-second-signer-no-sig.apk", false, "no signatures"),
    ("v2-only-two-signers-second-signer-no-supported-sig.apk", false, "supported algorithm"),
    ("v2-only-with-dsa-sha256-1024-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v2-only-with-ecdsa-sha256-p256-digest-mismatch.apk", false, "content digest"),
    ("v2-only-with-ecdsa-sha256-p256-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v2-only-with-rsa-pkcs1-sha512-4096-digest-mismatch.apk", false, "content digest"),
    ("v2-only-with-rsa-pss-sha256-2048-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v2-only-wrong-apk-sig-block-magic.apk", false, "not signed"),
    ("v2-stripped.apk", false, "was removed"),
    ("v2-stripped-with-ignorable-signing-schemes.apk", false, "was removed"),
    ("v2v3-signed-v3-block-stripped.apk", false, "was removed"),
    ("v3-only-cert-and-public-key-mismatch.apk", false, "public key does not match"),
    ("v3-only-empty.apk", false, ""),
    ("v3-only-no-certs-in-sig.apk", false, "no certificate"),
    ("v3-only-no-supported-sig-algs.apk", false, "supported algorithm"),
    ("v3-only-signatures-and-digests-block-mismatch.apk", false, "do not match"),
    ("v3-only-with-dsa-sha256-2048-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v3-only-with-dsa-sha256-3072-digest-mismatch.apk", false, "content digest"),
    ("v3-only-with-ecdsa-sha512-p384-wrong-apk-sig-block-magic.apk", false, "not signed"),
    ("v3-only-with-ecdsa-sha512-p521-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v3-only-with-rsa-pkcs1-sha256-3072-sig-does-not-verify.apk", false, "signature does not verify"),
    ("v3-only-with-rsa-pkcs1-sha512-4096-apk-sig-block-size-mismatch.apk", false, ""),
    ("v3-only-with-rsa-pkcs1-sha512-8192-digest-mismatch.apk", false, "content digest"),
    ("v3-stripped.apk", false, "was removed"),
    ("v31-block-stripped-v3-attr-value-33.apk", false, "was removed"),
    ("v31-tgt-33-no-v3-block.apk", false, "without a v3"),
    ("v31-tgt-34-v3-attr-value-33.apk", false, "starts at"),
    ("v31-2elem-incorrect-lineage.apk", false, "history"),
    ("v31-2elem-lineage-incorrect-digest.apk", false, ""),
    ("v2v3-unknown-additional-attr.apk", true, ""),
    ("v3-only-unknown-additional-attr.apk", true, ""),
    ("v3-only-unknown-pair-in-apk-sig-block.apk", true, ""),
    ("v3-only-with-ignorable-unsupported-sig-algs.apk", true, ""),
    ("v3-ec-p256-targetSdk-30.apk", true, ""),
    ("v3-rsa-2048_2-tgt-dev-release.apk", true, ""),
    ("v31-tgt-33-no-v3-attr.apk", true, ""),
    ("v31-rsa-2048_2-tgt-10000-1-tgt-28.apk", true, ""),
    ("v31-rsa-2048_2-tgt-33-1-tgt-28.apk", true, ""),
    ("v31-rsa-2048_2-tgt-34-1-tgt-28.apk", true, ""),
    ("v31-ec-p256-2-tgt-33-1-tgt-28-targetSdk-30.apk", true, ""),
    ("v31-rsa-2048_2-tgt-10000-dev-release.apk", true, ""),
    ("golden-aligned-v1-out.apk", true, ""),
    ("golden-aligned-v1v2-out.apk", true, ""),
    ("golden-aligned-v1v2v3-out.apk", true, ""),
    ("golden-aligned-v1v2v3-lineage-out.apk", true, ""),
    ("golden-aligned-v2-out.apk", true, ""),
    ("golden-aligned-v2v3-out.apk", true, ""),
    ("golden-aligned-v2v3-lineage-out.apk", true, ""),
    ("golden-aligned-v3-out.apk", true, ""),
    ("golden-aligned-v3-lineage-out.apk", true, ""),
    ("golden-unaligned-v1-out.apk", true, ""),
    ("golden-unaligned-v1v2-out.apk", true, ""),
    ("golden-unaligned-v1v2v3-out.apk", true, ""),
    ("golden-unaligned-v1v2v3-lineage-out.apk", true, ""),
    ("golden-unaligned-v2-out.apk", true, ""),
    ("golden-unaligned-v2v3-out.apk", true, ""),
    ("golden-unaligned-v2v3-lineage-out.apk", true, ""),
    ("golden-unaligned-v3-out.apk", true, ""),
    ("golden-unaligned-v3-lineage-out.apk", true, ""),
    ("golden-legacy-aligned-v1-out.apk", true, ""),
    ("golden-legacy-aligned-v1v2-out.apk", true, ""),
    ("golden-legacy-aligned-v1v2v3-out.apk", true, ""),
    ("golden-legacy-aligned-v1v2v3-lineage-out.apk", true, ""),
    ("golden-legacy-aligned-v2-out.apk", true, ""),
    ("golden-legacy-aligned-v2v3-out.apk", true, ""),
    ("golden-legacy-aligned-v2v3-lineage-out.apk", true, ""),
    ("golden-legacy-aligned-v3-out.apk", true, ""),
    ("golden-legacy-aligned-v3-lineage-out.apk", true, ""),
    ("golden-rsa-out.apk", true, ""),
    ("golden-rsa-verity-out.apk", true, ""),
    ("golden-rsa-no-verity-out.apk", true, ""),
    ("golden-rsa-minSdkVersion-1-out.apk", true, ""),
    ("golden-rsa-minSdkVersion-18-out.apk", true, ""),
    ("golden-rsa-minSdkVersion-24-out.apk", true, ""),
];

#[test]
fn apksig_fixtures_get_the_verdict_apksig_expects() {
    let dir = dir();
    let full = std::env::var_os("APKSIG_FIXTURES").is_some();
    let mut run = 0;
    let mut wrong = Vec::new();
    for (name, expected, text) in CASES {
        let path = dir.join(name);
        if !path.exists() {
            assert!(!full, "{name} is missing");
            continue;
        }
        run += 1;
        match apk::verify(path.to_str().unwrap()) {
            Ok(report) => {
                let all = format!("{} {:?} {:?}", report.message, report.warnings, report.schemes.iter().flat_map(|s| &s.problems).collect::<Vec<_>>());
                if report.verified != *expected || !all.contains(text) {
                    wrong.push(format!("{name}: expected {expected} '{text}', got {} {all}", report.verified));
                }
            }
            // A file too damaged to read is a refusal.
            Err(err) if !*expected && err.contains(text) => {}
            Err(err) => wrong.push(format!("{name}: {err}")),
        }
    }
    assert!(wrong.is_empty(), "{} of {run} differ:\n{}", wrong.len(), wrong.join("\n"));
    assert!(run >= 40, "only {run} fixtures were found");
}
