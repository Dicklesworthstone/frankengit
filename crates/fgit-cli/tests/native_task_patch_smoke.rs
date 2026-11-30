#![forbid(unsafe_code)]
#![cfg(unix)]
//! Actual native task work, effect journals, bundle recovery and source review.
//! The campaign invokes the built fg binary; no command or evaluator is mocked.

#[test]
fn native_task_patches_recover_original_candidates_without_reissuing_work() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/e2e/native_task_patch_smoke.py");
    let output = std::process::Command::new("python3")
        .arg(script)
        .arg("--fg")
        .arg(env!("CARGO_BIN_EXE_fg"))
        .output()
        .expect("launch actual native task patch campaign");
    assert!(
        output.status.success(),
        "native task patch campaign failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("NATIVE_TASK_PATCH format=sha1 passed"));
    assert!(report.contains("NATIVE_TASK_PATCH format=sha256 passed"));
}
