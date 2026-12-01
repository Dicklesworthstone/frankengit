#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Real task candidates, native workflow execution, durable custody and recovery.
//! The campaign invokes the built fg binary; no command or runner is mocked.

#[test]
fn retained_task_candidates_run_explicit_checks_and_recover_without_reexecution() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/e2e/native_task_check_smoke.py");
    let output = std::process::Command::new("python3")
        .arg(script)
        .arg("--fg")
        .arg(env!("CARGO_BIN_EXE_fg"))
        .output()
        .expect("launch actual native task candidate check campaign");
    assert!(
        output.status.success(),
        "native task check campaign failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("NATIVE_TASK_CHECK format=sha1 passed"));
    assert!(report.contains("NATIVE_TASK_CHECK format=sha256 passed"));
    assert!(report.contains("NATIVE_TASK_PUBLICATION format=sha1 passed"));
    assert!(report.contains("NATIVE_TASK_PUBLICATION format=sha256 passed"));
}
