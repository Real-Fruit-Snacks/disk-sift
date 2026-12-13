//! Exercise the actual executable on this small, read-only source directory.
use std::path::Path;
use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_disk-sift-cli"))
}

#[test]
fn scan_keeps_piped_output_plain() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for plain in [false, true] {
        let mut cmd = cli();
        if plain {
            cmd.env("NO_COLOR", "1");
        } else {
            cmd.env_remove("NO_COLOR");
        }
        let out = cmd.arg("scan").arg(&root).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.starts_with("[ok] scanned "));
        assert!(text.contains("[i] largest files"));
        assert!(text.contains("output.rs"));
        assert!(!text.contains('\x1b'));
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn json_is_independent_of_text_formatting() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let out = cli()
        .arg("scan")
        .arg(root)
        .args(["--top", "1", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let scan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(scan["files"].as_u64().unwrap() >= 1);
    assert_eq!(scan["top_files"].as_array().unwrap().len(), 1);
    assert!(out.stderr.is_empty());
}

#[test]
fn usage_and_runtime_errors_have_distinct_exits() {
    let usage = cli().arg("scan").output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/nonexistent-drive-fixture");
    let runtime = cli().arg("scan").arg(missing).output().unwrap();
    assert_eq!(runtime.status.code(), Some(1));
    assert!(runtime.stdout.is_empty());
    assert!(runtime.stderr.starts_with(b"[x] "));
    assert!(!runtime.stderr.contains(&0x1b));
}
