//! What a shipped build must not contain.

use std::path::Path;

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The end-to-end bridge evaluates any script from any local process inside the webview. It must
/// stay behind the `e2e` feature, which no default or release build enables.
#[test]
fn the_e2e_bridge_is_not_part_of_ordinary_builds() {
    let manifest = read("Cargo.toml");
    let default = manifest.lines().find(|l| l.starts_with("default = ")).expect("a default feature list");
    assert!(!default.contains("e2e"), "{default}");
    for feature in ["tauri-app = ", "custom-protocol = "] {
        let line = manifest.lines().find(|l| l.starts_with(feature)).unwrap();
        assert!(!line.contains("e2e"), "{line}");
    }
    assert!(read("src/lib.rs").contains("#[cfg(feature = \"e2e\")]\nmod e2e_bridge;"));
    // Nothing outside the gated module opens the bridge or reads its switch.
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|n| n == "e2e_bridge.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap_or_default();
        for marker in ["e2e.port", "KEYSTORE_STUDIO_E2E", "eval_with_callback"] {
            assert!(!source.contains(marker), "{} contains {marker}", path.display());
        }
    }
    // Release builds are made without it.
    for workflow in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows")).unwrap() {
        let text = std::fs::read_to_string(workflow.unwrap().path()).unwrap_or_default();
        assert!(!text.lines().any(|l| l.contains("tauri build") && l.contains("e2e")));
    }
}
