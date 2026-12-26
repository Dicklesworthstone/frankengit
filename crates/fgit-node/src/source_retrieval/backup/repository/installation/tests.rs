use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// The folders of one backup run as the script leaves them before the receipt is written.
struct Run {
    base: PathBuf,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

const PROOF: &str =
    "covered\tcredential_tables\ncovered\thttp_catalog\ncovered\tinstallation_config\n";

impl Run {
    fn new(tag: &str, repositories: usize) -> Self {
        let run = Self {
            base: std::env::temp_dir().join(format!(
                "fg-installation-receipt-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )),
        };
        fs::create_dir_all(run.path("state")).expect("state folder");
        fs::create_dir_all(run.path("backups/runs/one/custody-1")).expect("run folder");
        for number in 1..=repositories {
            let name = |suffix: &str| format!("state/repo-{number:04}.{suffix}");
            run.write(
                &name("spec"),
                &format!(
                    "route=/organisation-{number}/repository-{number}.git\nroot=/srv/{number}\n\
                     tenant={number:032x}\nrepository={number:032x}\nincarnation={number:032x}\n\
                     lfs_root=/srv/lfs/{number}\nlfs_configured=true\nworkflow_artifacts_configured=true\n\
                     archive_rel=repo-{number}.fgsrc\nlfs_rel=repo-{number}.fglf\ncustody_rel=custody-{number}\n\
                     object_format=sha256\nderived_max_archive_bytes=1073741824\n\
                     derived_max_blob_bytes=33554432\nderived_max_objects=100000\n\
                     archive_sha256={0}\narchive_bytes=1000\nhead_generation=12\nobjects=34\n",
                    "ab".repeat(32)
                ),
            );
            let digest = "cd".repeat(32);
            run.write(
                &name("export.json"),
                &format!(
                    "{{\"lfs_companion\":{{\"sha256\":\"{digest}\",\"objects\":2,\"payload_bytes\":99}}}}"
                ),
            );
            run.write(
                &name("custody.json"),
                &format!(
                    "{{\"manifest_sha256\":\"{digest}\",\"payload_count\":3,\"payload_bytes\":77,\
                     \"workflow_artifact_count\":1,\"workflow_artifact_bytes\":5}}"
                ),
            );
        }
        run.write(
            "state/metadata.meta",
            "metadata_archive=/b/installation-metadata.tar.gz\nmetadata_sha256=ef\nmetadata_bytes=10\n\
             files_archive=/b/installation-files.tar.gz\nfiles_sha256=ac\nfiles_bytes=20\n",
        );
        run.write("backups/runs/one/repo-1.fgsrc", "archive");
        run
    }

    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.path(name), text).expect("file");
    }

    fn emit(&self, proof: Option<&str>) -> Result<(), String> {
        let mut arguments = vec!["installation-emit-receipt".to_owned()];
        let mut add = |name: &str, value: String| arguments.extend([name.to_owned(), value]);
        let shown = |name: &str| self.path(name).display().to_string();
        add("--output", shown("backups/latest-receipt.json"));
        add("--previous-receipt", shown("backups/latest-receipt.json"));
        add("--run-id", "one".to_owned());
        add("--created-at", "1800000000".to_owned());
        add("--run-dir", shown("backups/runs/one"));
        add("--repos-dir", shown("state"));
        add("--metadata-file", shown("state/metadata.meta"));
        if let Some(proof) = proof {
            self.write("state/proof.tsv", proof);
            add("--files-proof", shown("state/proof.tsv"));
        }
        run_emit_receipt(&arguments, &mut Vec::new())
    }

    fn receipt(&self) -> (ParsedBackupReceipt, String) {
        let text = fs::read_to_string(self.path("backups/latest-receipt.json")).expect("receipt");
        let parsed = parse_installation_backup_receipt(text.as_bytes()).expect("readable receipt");
        (parsed, text)
    }
}

#[test]
fn the_receipt_covers_only_what_was_found_in_the_copy() {
    let run = Run::new("covers", 1);
    run.emit(Some(PROOF)).expect("a complete backup");
    let (parsed, text) = run.receipt();
    assert_eq!(parsed.completeness, BackupCompleteness::Complete);
    assert!(parsed.omitted.is_empty());
    assert!(text.contains(
        "\"single_repo_backup_exclusions_covered\":[\"credential_tables\",\"http_catalog\",\
         \"installation_config\",\"lfs_custody\",\"forge_custody_releases_and_attachments\",\
         \"workflow_artifacts\"]"
    ));
    assert!(text.contains(
        "\"files_archive\":\"/b/installation-files.tar.gz\",\"files_sha256\":\"ac\",\"files_bytes\":20"
    ));

    // A file that the installation does without does not make a backup incomplete.
    let absent = format!("{PROOF}absent\tsetup_token\t/etc/token does not exist\n");
    run.emit(Some(&absent)).expect("a complete backup");

    for kind in ["omitted", "unmatched"] {
        let missing = format!(
            "covered\thttp_catalog\ncovered\tinstallation_config\n{kind}\tcredential_tables\t/srv/a is gone\n"
        );
        assert!(run.emit(Some(&missing)).is_err(), "{kind}");
        let (parsed, text) = run.receipt();
        assert_eq!(parsed.completeness, BackupCompleteness::Incomplete);
        assert_eq!(parsed.last_complete_created_at_unix, Some(1_800_000_000));
        assert_eq!(parsed.omitted.len(), 1);
        assert_eq!(parsed.omitted[0].item, "credential_tables");
        assert_eq!(parsed.omitted[0].reason, "/srv/a is gone");
        assert!(!text.contains("covered\":[\"credential_tables"));
    }
}

#[test]
fn a_receipt_without_a_proof_is_never_complete() {
    let run = Run::new("no-proof", 1);
    assert!(run.emit(None).is_err());
    let (parsed, text) = run.receipt();
    assert_eq!(parsed.completeness, BackupCompleteness::Incomplete);
    assert_eq!(parsed.omitted[0].item, "installation_files");
    assert!(!text.contains("installation_config"));

    // A result that says nothing, or something unknown, gives no receipt at all.
    let before = fs::read(run.path("backups/latest-receipt.json")).expect("receipt");
    for wrong in [
        "",
        "\n",
        "covered\n",
        "covered\ta\tb\n",
        "omitted\ta\n",
        "fine\ta\tb\n",
    ] {
        let refused = run.emit(Some(wrong)).expect_err("a wrong proof");
        assert!(
            refused.contains("installation-files prove"),
            "{wrong:?}: {refused}"
        );
    }
    assert_eq!(
        fs::read(run.path("backups/latest-receipt.json")).expect("receipt"),
        before
    );
}

#[test]
fn a_receipt_for_the_largest_catalog_is_readable() {
    // 64 repositories are the limit of the catalog, and each may miss something.
    let run = Run::new("largest", 64);
    run.emit(Some(PROOF)).expect("a complete backup");
    let (parsed, text) = run.receipt();
    assert_eq!(parsed.repositories.len(), 64);
    let of_a_request = bounded_json::Limits {
        input: text.len(),
        ..bounded_json::REQUEST_LIMITS
    };
    assert!(bounded_json::parse_with(text.as_bytes(), of_a_request).is_err());
    assert_eq!(parsed.completeness, BackupCompleteness::Complete);

    for number in 1..=64 {
        run.write(
            &format!("state/repo-{number:04}.omitted"),
            "custody_payloads\tunreadable\n",
        );
    }
    assert!(run.emit(Some(PROOF)).is_err());
    let (parsed, _) = run.receipt();
    assert_eq!(parsed.omitted.len(), 64);
    assert_eq!(parsed.last_complete_created_at_unix, Some(1_800_000_000));
}

#[test]
fn a_run_that_cannot_be_written_to_the_disk_gets_no_receipt() {
    let run = Run::new("sync", 1);
    sync_run(&run.path("backups/runs/one")).expect("a finished run");
    fs::rename(run.path("backups/runs/one"), run.path("backups/runs/two")).expect("move");
    let refused = run.emit(Some(PROOF)).expect_err("the run folder is gone");
    assert!(refused.contains("runs/one to the disk"), "{refused}");
    assert!(!run.path("backups/latest-receipt.json").exists());
}
