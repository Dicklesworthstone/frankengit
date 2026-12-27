#![forbid(unsafe_code)]

//! End-to-end tests for `fg release-attempt` (`frankengit-0zjt`,
//! `frankengit-fg035-dsr-release-crz`):
//!
//! 1. Real host target compilation through `fgit-runner` obligations
//!    (`BuildInputCapsule` + `run_trusted_command`) with hash-chained
//!    `AttemptJournal` receipt, staged binary + SHA-256 sidecar, and root-last
//!    Ed25519-signed `ReleaseManifest`.
//! 2. Requested unsupported non-host target refuses with exit 3 naming the
//!    missing target and strictly withholds `release-manifest`.
//! 3. Signature verification with the package-release purpose key passes on
//!    clean output and refuses tampered manifest bytes, tampered staged binary
//!    bytes, wrong verifying keys, and dirty source working trees.
//! 4. Identical re-execution reuses verified targets cleanly without corrupting
//!    journal or manifest state.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_cli::release_attempt::{host_target_triple, run_release_attempt};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fg-release-attempt-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

/// Minimal RFC 1950 + RFC 1951 stored-block zlib framing for tiny test loose
/// Git objects (pure safe Rust, zero external crate dependencies).
fn zlib_store(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 32);
    // CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits so 0x7801 % 31 == 0)
    out.push(0x78);
    out.push(0x01);

    let chunks: Vec<&[u8]> = if input.is_empty() {
        vec![&[]]
    } else {
        input.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = u8::from(idx + 1 == chunks.len());
        out.push(is_final); // BFINAL=is_final, BTYPE=00 (stored)
        let len = u16::try_from(chunk.len()).expect("chunk <= 65535");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }

    // Adler-32 checksum (big-endian)
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &byte in input {
        s1 = (s1 + u32::from(byte)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn write_loose_object(repo: &Path, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let oid = git_object_id(GitHashAlgorithm::Sha1, kind, body);
    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);
    let compressed = zlib_store(&framed);
    let hex = oid.to_string();
    let path = repo.join(".git/objects").join(&hex[..2]).join(&hex[2..]);
    fs::create_dir_all(path.parent().expect("loose dir")).expect("create loose dir");
    fs::write(&path, compressed).expect("write loose object");
    oid
}

fn write_tree(repo: &Path, entries: &[(&str, &str, GitOid)]) -> GitOid {
    // Git tree entries are sorted by name (directories compare with trailing '/').
    let mut sorted: Vec<(&str, &str, GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        let ka = if a.0 == "40000" {
            format!("{}/", a.1)
        } else {
            a.1.to_owned()
        };
        let kb = if b.0 == "40000" {
            format!("{}/", b.1)
        } else {
            b.1.to_owned()
        };
        ka.as_bytes().cmp(kb.as_bytes())
    });
    let mut body = Vec::new();
    for (mode, name, oid) in sorted {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(repo, GitObjectKind::Tree, &body)
}

/// Constructs a genuine, clean, self-contained Rust package inside a pure-Rust
/// loose Git object store (zero `git` subprocess) so `fgit-runner` executes a
/// real `cargo build --locked --target <host> --bin tiny-release-bin`.
fn create_clean_cargo_repo(root: &Path) -> GitOid {
    create_cargo_repo(root, "fn main() { println!(\"tiny-release-ok\"); }\n")
}

fn create_cargo_repo(root: &Path, main_rs: &str) -> GitOid {
    fs::create_dir_all(root.join(".git/objects")).expect("git objects");
    fs::write(
        root.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .expect("git config");

    let cargo_toml = concat!(
        "[package]\n",
        "name = \"tiny-release-fixture\"\n",
        "version = \"0.1.0\"\n",
        "edition = \"2021\"\n",
        "\n",
        "[[bin]]\n",
        "name = \"tiny-release-bin\"\n",
        "path = \"src/main.rs\"\n",
        // Its own workspace, wherever the temporary directory lies.
        "\n[workspace]\n",
    );
    let cargo_lock = concat!(
        "# This file is automatically @generated by Cargo.\n",
        "# It is not intended for manual editing.\n",
        "version = 4\n",
        "\n",
        "[[package]]\n",
        "name = \"tiny-release-fixture\"\n",
        "version = \"0.1.0\"\n",
    );

    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::write(root.join("Cargo.toml"), cargo_toml).expect("Cargo.toml");
    fs::write(root.join("Cargo.lock"), cargo_lock).expect("Cargo.lock");
    fs::write(root.join("src/main.rs"), main_rs).expect("src/main.rs");

    let blob_toml = write_loose_object(root, GitObjectKind::Blob, cargo_toml.as_bytes());
    let blob_lock = write_loose_object(root, GitObjectKind::Blob, cargo_lock.as_bytes());
    let blob_main = write_loose_object(root, GitObjectKind::Blob, main_rs.as_bytes());
    let src_tree = write_tree(root, &[("100644", "main.rs", blob_main)]);
    let root_tree = write_tree(
        root,
        &[
            ("100644", "Cargo.lock", blob_lock),
            ("100644", "Cargo.toml", blob_toml),
            ("40000", "src", src_tree),
        ],
    );
    let commit_body = format!(
        "tree {root_tree}\nauthor DSR Test <dsr@example.test> 1700000000 +0000\ncommitter DSR Test <dsr@example.test> 1700000000 +0000\n\ninitial tiny release fixture\n"
    );
    write_loose_object(root, GitObjectKind::Commit, commit_body.as_bytes())
}

fn write_release_key(path: &Path, secret_byte: &str) {
    let body = format!(
        "FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret={}\n",
        secret_byte.repeat(32)
    );
    fs::write(path, body).expect("write key file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600 key");
}

fn args_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn find_single_attempt_dir(attempt_root: &Path) -> PathBuf {
    let attempts_dir = attempt_root.join("attempts");
    let mut dirs = Vec::new();
    for entry in fs::read_dir(&attempts_dir).expect("read attempt_root/attempts") {
        let entry = entry.expect("attempt entry");
        let path = entry.path();
        if path.is_dir() && path.join("journal.bin").is_file() {
            dirs.push(path);
        }
    }
    assert_eq!(
        dirs.len(),
        1,
        "expected exactly one attempt dir in {attempts_dir:?}"
    );
    dirs.remove(0)
}

#[test]
fn host_target_builds_through_fgit_runner_journals_receipt_and_verifies_signed_manifest() {
    let temp = TempDir::new("host-ok");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    let commit = create_clean_cargo_repo(&repo);
    let key_file = temp.path().join("release.key");
    write_release_key(&key_file, "a5");
    let pubkey_file = temp.path().join("release.pub");
    let attempt_root = temp.path().join("attempts");
    let cargo_target = temp.path().join("cargo-target");
    let host = host_target_triple();

    let run_args = args_vec(&[
        "run",
        "--repo-root",
        repo.to_str().expect("utf8 repo"),
        "--attempt-root",
        attempt_root.to_str().expect("utf8 attempts"),
        "--source-commit",
        &commit.to_string(),
        "--key-file",
        key_file.to_str().expect("utf8 key"),
        "--cargo-target-dir",
        cargo_target.to_str().expect("utf8 target"),
        "--bin",
        "tiny-release-bin",
        "--profile",
        "debug",
        "--jobs",
        "1",
        "--pubkey-output",
        pubkey_file.to_str().expect("utf8 pubkey"),
        "--target",
        &host,
    ]);
    let exit = run_release_attempt(&run_args).expect("host release attempt must succeed");
    assert_eq!(exit, 0, "host-only matrix must exit 0");

    let attempt_dir = find_single_attempt_dir(&attempt_root);
    let attempt_hex = attempt_dir
        .file_name()
        .expect("attempt dir name")
        .to_str()
        .expect("utf8 attempt dir");
    let manifest_path = attempt_dir.join("release-manifest");
    assert!(
        manifest_path.is_file(),
        "root-last signed manifest must exist"
    );

    // Verify fgit-runner receipt file exists and references real build artifacts.
    let receipt_path = attempt_root
        .join("runner-receipts")
        .join(attempt_hex)
        .join(format!("{host}.runner-receipt.json"));
    let receipt_text = fs::read_to_string(&receipt_path).expect("runner receipt json");
    assert!(receipt_text.contains("\"type\":\"fgit_runner_release_receipt\""));
    assert!(receipt_text.contains("\"exit_code\":0"));
    assert!(receipt_text.contains("tiny-release-bin"));

    // Verify the staged binary actually runs and produces expected output!
    let staged_bin = attempt_root
        .join("staging")
        .join(attempt_hex)
        .join(&host)
        .join(&host)
        .join("bin/tiny-release-bin");
    let out = Command::new(&staged_bin)
        .output()
        .expect("staged binary must execute");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "tiny-release-ok"
    );

    // Verify signed manifest & staged assets with independent verifying key.
    let verify_args = args_vec(&[
        "verify",
        "--repo-root",
        repo.to_str().expect("utf8 repo"),
        "--attempt-root",
        attempt_root.to_str().expect("utf8 attempts"),
        "--source-commit",
        &commit.to_string(),
        "--pubkey-file",
        pubkey_file.to_str().expect("utf8 pubkey"),
        "--bin",
        "tiny-release-bin",
        "--profile",
        "debug",
        "--target",
        &host,
    ]);
    assert_eq!(
        run_release_attempt(&verify_args).expect("verify must succeed"),
        0
    );

    // Re-running the identical attempt reuses the verified target cleanly.
    assert_eq!(
        run_release_attempt(&run_args).expect("resume reuse must succeed"),
        0
    );

    // Wrong verifying key must refuse.
    let wrong_key = temp.path().join("wrong.key");
    write_release_key(&wrong_key, "5a");
    let wrong_pub = temp.path().join("wrong.pub");
    fs::write(&wrong_pub, format!("{}\n", "00".repeat(32))).expect("wrong pub");
    let bad_key_args = args_vec(&[
        "verify",
        "--repo-root",
        repo.to_str().expect("utf8 repo"),
        "--attempt-root",
        attempt_root.to_str().expect("utf8 attempts"),
        "--source-commit",
        &commit.to_string(),
        "--pubkey-file",
        wrong_pub.to_str().expect("utf8 wrong pub"),
        "--bin",
        "tiny-release-bin",
        "--profile",
        "debug",
        "--target",
        &host,
    ]);
    assert!(
        run_release_attempt(&bad_key_args).is_err(),
        "wrong verifying key must be refused"
    );

    // Tampering a byte in release-manifest must refuse.
    let original_manifest = fs::read(&manifest_path).expect("read manifest");
    let mut tampered = original_manifest.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    fs::write(&manifest_path, &tampered).expect("write tampered manifest");
    assert!(
        run_release_attempt(&verify_args).is_err(),
        "tampered signed manifest must be refused"
    );
    fs::write(&manifest_path, &original_manifest).expect("restore manifest");
    assert_eq!(
        run_release_attempt(&verify_args).expect("restored manifest verifies again"),
        0
    );

    // Tampering the staged binary must refuse asset verification.
    let mut bin_bytes = fs::read(&staged_bin).expect("read staged bin");
    bin_bytes.push(0x00);
    fs::write(&staged_bin, &bin_bytes).expect("tamper staged bin");
    assert!(
        run_release_attempt(&verify_args).is_err(),
        "tampered staged binary must be refused"
    );
}

#[test]
fn a_build_that_fails_says_why_and_where_the_whole_log_is() {
    let temp = TempDir::new("build-fails");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    let commit = create_cargo_repo(&repo, "fn main() { let _: u8 = undefined_name; }\n");
    let key_file = temp.path().join("release.key");
    write_release_key(&key_file, "c6");
    let attempt_root = temp.path().join("attempts");
    let host = host_target_triple();

    let output = Command::new(env!("CARGO_BIN_EXE_fg"))
        .args(["release-attempt", "run", "--repo-root"])
        .arg(&repo)
        .arg("--attempt-root")
        .arg(&attempt_root)
        .args(["--source-commit", &commit.to_string(), "--key-file"])
        .arg(&key_file)
        .arg("--cargo-target-dir")
        .arg(temp.path().join("cargo-target"))
        .args(["--bin", "tiny-release-bin", "--profile", "debug"])
        .args(["--jobs", "1", "--target", &host])
        // A caller who wants colour on the terminal does not want its control codes in the report.
        .env("CARGO_TERM_COLOR", "always")
        .output()
        .expect("fg runs");
    let printed = String::from_utf8(output.stderr).expect("UTF-8 report");
    assert_eq!(output.status.code(), Some(1), "{printed}");

    let log = attempt_root
        .join("runner-receipts")
        .join(
            find_single_attempt_dir(&attempt_root)
                .file_name()
                .expect("attempt directory name"),
        )
        .join(format!("{host}.stderr.log"));
    assert!(
        printed.contains("\"type\":\"release_attempt_failed\""),
        "{printed}"
    );
    assert!(
        printed.contains("cargo build exited 101: error[E0425]"),
        "{printed}"
    );
    assert!(
        printed.contains(&format!("\"build_log_path\":\"{}\"", log.display())),
        "{printed}"
    );
    let whole = fs::read_to_string(&log).expect("the named log exists");
    assert!(whole.contains("undefined_name"), "{whole}");
    assert!(!whole.contains('\u{1b}'), "{whole:?}");
    assert!(
        !find_single_attempt_dir(&attempt_root)
            .join("release-manifest")
            .exists()
    );
}

#[test]
fn unsupported_target_exits_3_and_withholds_signed_manifest() {
    let temp = TempDir::new("unsupported-target");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    let commit = create_clean_cargo_repo(&repo);
    let key_file = temp.path().join("release.key");
    write_release_key(&key_file, "b4");
    let attempt_root = temp.path().join("attempts");
    let cargo_target = temp.path().join("cargo-target");
    let host = host_target_triple();

    let run_args = args_vec(&[
        "run",
        "--repo-root",
        repo.to_str().expect("utf8 repo"),
        "--attempt-root",
        attempt_root.to_str().expect("utf8 attempts"),
        "--source-commit",
        &commit.to_string(),
        "--key-file",
        key_file.to_str().expect("utf8 key"),
        "--cargo-target-dir",
        cargo_target.to_str().expect("utf8 target"),
        "--bin",
        "tiny-release-bin",
        "--profile",
        "debug",
        "--jobs",
        "1",
        "--target",
        &host,
        "--target",
        "aarch64-apple-darwin",
    ]);
    let exit = run_release_attempt(&run_args).expect("unavailable target returns exit 3");
    assert_eq!(exit, 3, "unsupported cross-target must return exit 3");

    let attempt_dir = find_single_attempt_dir(&attempt_root);
    assert!(
        !attempt_dir.join("release-manifest").exists(),
        "root-last release-manifest MUST be withheld when any requested target is unavailable"
    );
}

#[test]
fn dirty_working_tree_refuses_before_building_or_creating_manifest() {
    let temp = TempDir::new("dirty-tree");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    let commit = create_clean_cargo_repo(&repo);
    // Modify working tree file after committing loose objects.
    fs::write(
        repo.join("src/main.rs"),
        "fn main() { println!(\"dirty\"); }\n",
    )
    .expect("dirty file");
    let key_file = temp.path().join("release.key");
    write_release_key(&key_file, "c3");
    let attempt_root = temp.path().join("attempts");
    let cargo_target = temp.path().join("cargo-target");
    let host = host_target_triple();

    let run_args = args_vec(&[
        "run",
        "--repo-root",
        repo.to_str().expect("utf8 repo"),
        "--attempt-root",
        attempt_root.to_str().expect("utf8 attempts"),
        "--source-commit",
        &commit.to_string(),
        "--key-file",
        key_file.to_str().expect("utf8 key"),
        "--cargo-target-dir",
        cargo_target.to_str().expect("utf8 target"),
        "--bin",
        "tiny-release-bin",
        "--target",
        &host,
    ]);
    let err = run_release_attempt(&run_args).expect_err("dirty working tree must refuse");
    assert!(
        err.contains("differs from the named commit"),
        "expected DirtyWorktree refusal, got: {err}"
    );
}
