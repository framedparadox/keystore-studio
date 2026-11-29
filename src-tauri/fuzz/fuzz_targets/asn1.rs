//! The ASN.1 viewer, which reads any file a user was sent with a parser of its own.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = keystore_studio_lib::asn1::parse(data, 0, false);
    let _ = keystore_studio_lib::asn1::parse(data, 1, true);
});
