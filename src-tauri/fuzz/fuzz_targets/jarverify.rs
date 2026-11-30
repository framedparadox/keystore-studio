//! JAR verification: ZIP structure, manifests and signature blocks from an untrusted archive.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = keystore_studio_lib::jarverify::verify_reader(std::io::Cursor::new(data), None);
});
