#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

//! Real-binary test-first reproducer for `frankengit-evidence-bound-to-commit-8d3np`.
//!
//! AC 1 requires the first commit to demonstrate through the real `fg` binary
//! that importing foreign evidence for an old commit lets a newer untested
//! commit both merge (`fg merge apply`) and direct-push (`fg branch update`)
//! onto a protected branch. The follow-up fix commit flips these assertions so
//! the stale evidence is refused while commit-bound evidence succeeds.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_schema::json::{self, Value};
use fgit_types::{GitHashAlgorithm, GitOid};

const TENANT: &str = "51515151515151515151515151515151";
const REPO: &str = "52525252525252525252525252525252";
const ADMIN: &str = "11111111111111111111111111111111";
const SUBMITTER: &str = "33333333333333333333333333333333";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut base = std::env::temp_dir();
        if base
            .ancestors()
            .any(|ancestor| ancestor.join(".git").exists())
        {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(format!("fgit-8d3np-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fg")
}

fn run_fg(args: &[&str]) -> Output {
    Command::new(fg_bin())
        .args(args)
        .output()
        .expect("spawn fg binary")
}

fn run_fg_ok(args: &[&str]) -> Output {
    let out = run_fg(args);
    assert!(
        out.status.success(),
        "fg {:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn parse_last_json(stdout: &[u8], label: &str) -> Value {
    let text = std::str::from_utf8(stdout).expect("stdout utf-8");
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("{label}: expected JSON line in stdout:\n{text}"));
    json::parse(line.as_bytes())
        .unwrap_or_else(|err| panic!("{label}: invalid JSON {err:?}:\n{line}"))
}

fn json_str<'a>(value: &'a Value, key: &str) -> &'a str {
    let Value::Object(entries) = value else {
        panic!("expected JSON object for key {key}");
    };
    let (_, field) = entries
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .unwrap_or_else(|| panic!("missing JSON key {key}"));
    match field {
        Value::String(text) => text.as_str(),
        other => panic!("expected string for {key}, got {other:?}"),
    }
}

fn format_flag(format: GitHashAlgorithm) -> &'static str {
    match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    }
}

fn write_loose_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).expect("test object fits stored deflate block");
    let mut frame = vec![0x78, 0x01, 0x01];
    frame.extend(length.to_le_bytes());
    frame.extend((!length).to_le_bytes());
    frame.extend(&raw);
    let (a, b) = raw.iter().fold((1u32, 0u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    frame.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let dir = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).expect("create loose object dir");
    fs::write(dir.join(&hex[2..]), frame).expect("write loose object");
    id
}

fn write_commit(
    root: &Path,
    format: GitHashAlgorithm,
    blob_bytes: &[u8],
    commit_msg: &str,
    ref_name: &str,
    parent: Option<GitOid>,
) -> GitOid {
    let blob = write_loose_object(root, format, GitObjectKind::Blob, "blob", blob_bytes);
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 README.md\0");
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(root, format, GitObjectKind::Tree, "tree", &tree_body);
    let parent_line = parent.map_or_else(String::new, |p| format!("parent {p}\n"));
    let commit_body = format!(
        "tree {tree}\n{parent_line}author Dev <dev@example.invalid> 1700000000 +0000\ncommitter Dev <dev@example.invalid> 1700000000 +0000\n\n{commit_msg}\n"
    )
    .into_bytes();
    let commit = write_loose_object(root, format, GitObjectKind::Commit, "commit", &commit_body);
    let ref_path = root.join(ref_name);
    if let Some(parent_dir) = ref_path.parent() {
        fs::create_dir_all(parent_dir).expect("create ref dir");
    }
    fs::write(&ref_path, format!("{commit}\n")).expect("write ref");
    commit
}

fn write_bare_config(root: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(root.join("refs/heads")).expect("create refs/heads");
    fs::write(root.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let config = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(root.join("config"), config).expect("write bare config");
}

struct SeededRepo {
    storage: PathBuf,
    secret_path: PathBuf,
    artifact_dir: PathBuf,
    old_pack: PathBuf,
    base_commit: GitOid,
    feature_commit: GitOid,
    key_spec: String,
}

fn setup_repo_with_old_evidence(dir: &TempDir, format: GitHashAlgorithm) -> SeededRepo {
    let fmt = format_flag(format);
    let storage = dir.path().join(format!("node-{fmt}"));
    let loose = dir.path().join(format!("loose-{fmt}"));
    let secret_path = dir.path().join(format!("origin-{fmt}.secret"));
    let artifact_dir = dir.path().join(format!("artifacts-{fmt}"));
    let old_pack = dir.path().join(format!("old-{fmt}.pack"));
    fs::create_dir_all(&storage).expect("create storage dir");
    fs::create_dir_all(&loose).expect("create loose dir");

    write_bare_config(&loose, format);
    let base_commit = write_commit(
        &loose,
        format,
        b"v1 tested\n",
        "old tested commit A",
        "refs/heads/main",
        None,
    );
    let feature_commit = write_commit(
        &loose,
        format,
        b"v2 UNTESTED change\n",
        "newer untested commit B",
        "refs/heads/feature",
        Some(base_commit),
    );

    let storage_s = storage.to_str().expect("utf-8 storage");
    let loose_s = loose.to_str().expect("utf-8 loose");
    let secret_s = secret_path.to_str().expect("utf-8 secret");
    let art_s = artifact_dir.to_str().expect("utf-8 artifacts");
    let old_pack_s = old_pack.to_str().expect("utf-8 pack");

    run_fg_ok(&["init", storage_s, TENANT, REPO, fmt]);
    run_fg_ok(&["import", storage_s, TENANT, REPO, ADMIN, "seed-1", loose_s]);

    let keygen = parse_last_json(
        &run_fg_ok(&[
            "evidence", "keygen", "--out", secret_s, "--scope", "ext-ci", "--epoch", "1",
        ])
        .stdout,
        "evidence keygen",
    );
    let key_spec = json_str(&keygen, "key_spec").to_owned();

    // Export evidence bound only to OLD commit A on refs/heads/main.
    run_fg_ok(&[
        "evidence",
        "export",
        storage_s,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        fmt,
        "--trust-domain",
        "ci.example",
        "--signer",
        "ext-runner",
        "--secret-file",
        secret_s,
        "--key-scope",
        "ext-ci",
        "--key-epoch",
        "1",
        "--claim-id",
        "ci/tests",
        "--claim-scope",
        "branch/main",
        "--claim-rank",
        "proof",
        "--evidence-rank",
        "proof",
        "--replay-completeness",
        "replayable",
        "--source-ref",
        "refs/heads/main",
        "--out",
        old_pack_s,
        "--artifact-dir",
        art_s,
    ]);

    let origin_spec = format!("ci.example|ext-runner|{key_spec}");
    let req_spec = "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|proof|replayable";
    run_fg_ok(&[
        "evidence",
        "policy",
        "set",
        storage_s,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        fmt,
        "--principal",
        ADMIN,
        "--idempotency-key",
        "pol-1",
        "--expected-version",
        "0",
        "--origin",
        &origin_spec,
        "--allow-replay",
        "replayable",
        "--require-foreign-evidence",
        req_spec,
    ]);

    SeededRepo {
        storage,
        secret_path,
        artifact_dir,
        old_pack,
        base_commit,
        feature_commit,
        key_spec,
    }
}

#[test]
fn reproducer_old_commit_evidence_allows_newer_untested_commit_merge() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("merge-repro");
        let seeded = setup_repo_with_old_evidence(&dir, format);
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().expect("utf-8");
        let old_pack_s = seeded.old_pack.to_str().expect("utf-8");
        let art_s = seeded.artifact_dir.to_str().expect("utf-8");
        let base_hex = seeded.base_commit.to_string();
        let feature_hex = seeded.feature_commit.to_string();
        let bundle_path = dir.path().join(format!("merge-{fmt}.bundle"));
        let bundle_s = bundle_path.to_str().expect("utf-8");
        let _ = (&seeded.secret_path, &seeded.key_spec);

        run_fg_ok(&[
            "pr",
            "open",
            storage_s,
            TENANT,
            REPO,
            "1",
            "--trusted-local",
            "--principal",
            ADMIN,
            "--idempotency-key",
            "pr1-open",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feature_hex,
            "--target-ref",
            "refs/heads/main",
            "--expected-target",
            &base_hex,
            "--expected-version",
            "0",
            "--title",
            "Untested change B",
            "--body",
            "Should require evidence for commit B, not old commit A",
        ]);

        let prep = parse_last_json(
            &run_fg_ok(&[
                "merge",
                "prepare",
                storage_s,
                TENANT,
                REPO,
                "refs/heads/main",
                bundle_s,
                "--trusted-local",
                "--object-format",
                fmt,
                "--profile",
                "path-v1",
                "--source-ref",
                "refs/heads/feature",
                "--author",
                "Dev <dev@example.invalid>",
                "--committer",
                "Dev <dev@example.invalid>",
                "--timestamp",
                "1700000000",
                "--message",
                "Merge untested commit B",
            ])
            .stdout,
            "merge prepare",
        );
        let candidate_hex = json_str(&prep, "candidate_commit").to_owned();
        let merge_base_hex = json_str(&prep, "merge_base").to_owned();

        // Before importing any evidence, the merge is refused.
        let before = run_fg(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-before-import",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feature_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ]);
        assert_eq!(before.status.code(), Some(2));
        assert_eq!(
            json_str(&parse_last_json(&before.stdout, "merge before"), "outcome"),
            "refused"
        );

        // Import evidence for OLD commit A.
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-old-commit-a",
            "--bundle",
            old_pack_s,
            "--artifact-dir",
            art_s,
        ]);

        // BUG REPRODUCER (before fix): importing evidence for old commit A
        // erroneously lets the newer untested merge candidate B commit.
        let after = run_fg_ok(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-after-old-import",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feature_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ]);
        assert_eq!(
            json_str(&parse_last_json(&after.stdout, "merge after"), "outcome"),
            "committed"
        );
    }
}

#[test]
fn reproducer_old_commit_evidence_allows_newer_untested_commit_direct_push() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("push-repro");
        let seeded = setup_repo_with_old_evidence(&dir, format);
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().expect("utf-8");
        let old_pack_s = seeded.old_pack.to_str().expect("utf-8");
        let art_s = seeded.artifact_dir.to_str().expect("utf-8");
        let base_hex = seeded.base_commit.to_string();
        let feature_hex = seeded.feature_commit.to_string();
        let _ = (&seeded.secret_path, &seeded.key_spec);

        // Before importing any evidence, direct branch update to untested commit B refuses.
        let before = run_fg(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "direct-before-import",
            "--ref",
            "refs/heads/main",
            "--expected-tip",
            &base_hex,
            "--target",
            &feature_hex,
        ]);
        assert_eq!(before.status.code(), Some(3));
        assert_eq!(
            json_str(&parse_last_json(&before.stdout, "direct before"), "outcome"),
            "refused"
        );

        // Import evidence for OLD commit A.
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-old-commit-a-direct",
            "--bundle",
            old_pack_s,
            "--artifact-dir",
            art_s,
        ]);

        // BUG REPRODUCER (before fix): importing evidence for old commit A
        // erroneously lets a direct branch update advance main to untested commit B.
        let after = run_fg_ok(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "direct-after-old-import",
            "--ref",
            "refs/heads/main",
            "--expected-tip",
            &base_hex,
            "--target",
            &feature_hex,
        ]);
        assert_eq!(
            json_str(&parse_last_json(&after.stdout, "direct after"), "outcome"),
            "committed"
        );
    }
}
