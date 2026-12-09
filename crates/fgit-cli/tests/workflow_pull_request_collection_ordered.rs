#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Real HTTP-owned PR discovery, historical execution and original-check recovery.

#[test]
fn ordered_pr_collection_replays_original_trees_and_recovers_checks_in_both_formats() {
    let campaign = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/e2e/helpers/workflow_pull_request_collection.py");
    let output = std::env::temp_dir().join(format!(
        "fg-ordered-pr-collection-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("current time after epoch")
            .as_nanos()
    ));
    std::fs::create_dir(&output).expect("create ordered collection campaign directory");
    let status = std::process::Command::new("python3")
        .arg(campaign)
        .arg(env!("CARGO_BIN_EXE_fg"))
        .arg(&output)
        .arg("--ordered-only")
        .status()
        .expect("start actual native ordered PR collection campaign");
    assert!(
        status.success(),
        "ordered PR collection campaign failed: {status}; retained outputs: {}",
        output.display()
    );
    std::fs::remove_dir_all(output).expect("remove successful ordered collection fixture");
}
