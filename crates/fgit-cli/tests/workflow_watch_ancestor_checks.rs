#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Real fresh-process watch execution, canonical historical publication and retry.

#[test]
fn ordered_ancestor_checks_publish_both_offline_updates_without_reexecution() {
    run_campaign(false);
}

#[test]
fn ordered_pull_request_checks_replay_source_updates_across_metadata_changes() {
    run_campaign(true);
}

fn run_campaign(pull_request: bool) {
    let campaign = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/e2e/helpers/workflow_watch_ancestor_checks.py");
    let output = std::env::temp_dir().join(format!(
        "fg-watch-ancestor-checks-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("current time after epoch")
            .as_nanos()
    ));
    std::fs::create_dir(&output).expect("create ancestor-check campaign directory");
    let mut command = std::process::Command::new("python3");
    command
        .arg(campaign)
        .arg(env!("CARGO_BIN_EXE_fg"))
        .arg(&output);
    if pull_request {
        command.arg("pull-request");
    }
    let status = command
        .status()
        .expect("start actual native ancestor-check watcher campaign");
    assert!(
        status.success(),
        "ancestor-check watcher campaign failed: {status}; retained outputs: {}",
        output.display()
    );
    std::fs::remove_dir_all(output).expect("remove successful ancestor-check fixture");
}
