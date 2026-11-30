#![forbid(unsafe_code)]
#![cfg(unix)]
//! Actual fresh fg processes, persistent native authority, and native journals.
//! The campaign fails if the built binary lacks any required implementation.

#[test]
fn native_tasks_recover_original_claims_across_processes_and_source_changes() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/e2e/native_task_smoke.py");
    let output = std::process::Command::new("python3")
        .arg(script)
        .arg("--fg")
        .arg(env!("CARGO_BIN_EXE_fg"))
        .output()
        .expect("launch actual native task lifecycle campaign");
    assert!(
        output.status.success(),
        "native task lifecycle failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("NATIVE_TASK_LIFECYCLE format=sha1 passed"));
    assert!(report.contains("NATIVE_TASK_LIFECYCLE format=sha256 passed"));
}
