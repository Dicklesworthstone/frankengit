#![forbid(unsafe_code)]
//! Real-binary CLI end-to-end verification for hardened RaptorQ repair custody
//! (`frankengit-fg077-raptorq-permeation-2zav.1`).
//!
//! Invokes the compiled `fg` binary end-to-end across SHA-1 and SHA-256
//! persisted repositories without invoking external `git`:
//! - `fg repair keygen` (0600 private key custody + overwrite refusal)
//! - `fg repair protect` refusal twins (`--require-distinct-failure-domain`
//!   refuses in-tree / nested paths) and permitted external failure-domain twin
//! - multi-tier `DUR-002` + `DUR-016` protection over small, 64 KiB, 256 KiB,
//!   and 1 MiB blobs with `< 1.5x` amplification (`coding_beats_triple_replica`)
//! - `fg repair rotate-key` (epoch 1 retired, epoch 2 active)
//! - total primary `<storage_root>/objects/` and `<storage_root>/manifests/`
//!   destruction, stale `--expected-head` refusal, dry-run refusal, and full
//!   cross-domain reconstruction under `--apply --drop-source-symbols 2`
//! - post-recovery `fg fsck`, `fg scrub`, and byte-identical `fg bundle export`
//! - `fg repair revoke-key` and `fg repair erase-key` fail-closed enforcement

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fgit_crypto::{GitObjectKind, git_object_id, lowercase_hex, sha256_digest};
use fgit_types::{GitHashAlgorithm, GitOid};

const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const ACTOR: &str = "33333333333333333333333333333333";
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frankengit-raptorq-cli-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("create isolated scratch dir");
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 scratch path")
}

fn fg(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fg"))
        .args(args)
        .output()
        .expect("execute compiled fg binary")
}

fn expect_exit(output: Output, expected: i32, context: &str) -> (String, String) {
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{context}: expected exit {expected}, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    (stdout, stderr)
}

fn last_line(stdout: &str) -> &str {
    stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("non-empty JSON stdout line")
}

fn json_u64(doc: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let rest = doc
        .split_once(&needle)
        .unwrap_or_else(|| panic!("missing JSON key {key} in {doc}"))
        .1;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("invalid integer for {key} in {doc}"))
}

fn json_str<'a>(doc: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let rest = doc
        .split_once(&needle)
        .unwrap_or_else(|| panic!("missing JSON string key {key} in {doc}"))
        .1;
    rest.split('"')
        .next()
        .unwrap_or_else(|| panic!("unterminated JSON string for {key} in {doc}"))
}

fn write_stored_zlib_loose_object(
    git_dir: &Path,
    algorithm: GitHashAlgorithm,
    kind: GitObjectKind,
    body: &[u8],
) -> GitOid {
    let oid = git_object_id(algorithm, kind, body);
    let oid_text = oid.to_string();
    let path = git_dir
        .join("objects")
        .join(&oid_text[..2])
        .join(&oid_text[2..]);
    fs::create_dir_all(path.parent().expect("object shard dir")).expect("create shard dir");

    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);

    // RFC 1950 + RFC 1951 stored deflate blocks (handles arbitrary >64 KiB sizes).
    let mut zlib = Vec::with_capacity(framed.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let chunks: Vec<&[u8]> = if framed.is_empty() {
        vec![&[][..]]
    } else {
        framed.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = u8::from(idx + 1 == chunks.len());
        let len = u16::try_from(chunk.len()).expect("chunk <= 65535");
        zlib.push(is_final);
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    let (mut a, mut b) = (1_u32, 0_u32);
    for &byte in &framed {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    fs::write(path, zlib).expect("write loose object");
    oid
}

fn oid_raw_bytes(oid: GitOid) -> Vec<u8> {
    match oid {
        GitOid::Sha1(id) => id.as_bytes().to_vec(),
        GitOid::Sha256(id) => id.as_bytes().to_vec(),
    }
}

fn build_mixed_git_fixture(git_dir: &Path, algorithm: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("objects")).expect("objects dir");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs dir");
    let config_body = match algorithm {
        GitHashAlgorithm::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), config_body).expect("write config");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");

    let mut entries: Vec<(String, GitOid)> = Vec::new();
    for i in 0..8_usize {
        let payload = format!("cli-hardening-small-blob-{i}\n").repeat(12);
        let oid = write_stored_zlib_loose_object(
            git_dir,
            algorithm,
            GitObjectKind::Blob,
            payload.as_bytes(),
        );
        entries.push((format!("small_{i:02}.txt"), oid));
    }
    for (name, len, mult) in [
        ("med_32k.bin", 32 * 1024_usize, 17_usize),
        ("med_64k.bin", 64 * 1024_usize, 29_usize),
        ("large_256k.bin", 256 * 1024_usize, 43_usize),
        ("large_1m.bin", 1024 * 1024_usize, 71_usize),
    ] {
        let payload: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(mult) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let oid = write_stored_zlib_loose_object(git_dir, algorithm, GitObjectKind::Blob, &payload);
        entries.push((name.to_owned(), oid));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut tree_body = Vec::new();
    for (name, oid) in &entries {
        tree_body.extend_from_slice(format!("100644 {name}\0").as_bytes());
        tree_body.extend_from_slice(&oid_raw_bytes(*oid));
    }
    let tree_oid =
        write_stored_zlib_loose_object(git_dir, algorithm, GitObjectKind::Tree, &tree_body);
    let commit_body = format!(
        "tree {tree_oid}\nauthor Hardening <hardening@example.invalid> 1700000000 +0000\ncommitter Hardening <hardening@example.invalid> 1700000000 +0000\n\nmixed-size RaptorQ CLI hardening fixture\n"
    );
    let commit_oid = write_stored_zlib_loose_object(
        git_dir,
        algorithm,
        GitObjectKind::Commit,
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit_oid}\n")).expect("write main ref");
}

fn wipe_all_files_under(dir: &Path) -> usize {
    let mut removed = 0_usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                fs::remove_file(&path).expect("remove primary file for destructive drill");
                removed += 1;
            }
        }
    }
    removed
}

#[cfg(unix)]
#[test]
fn real_fg_binary_raptorq_hardening_cross_domain_rotation_revocation_sha1_and_sha256() {
    use std::os::unix::fs::MetadataExt;

    for (fmt_str, algorithm) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let scratch = Scratch::new(fmt_str);
        let git_dir = scratch.0.join("source.git");
        let storage = scratch.0.join("primary-node");
        let external_store = scratch.0.join("secondary-failure-domain");
        let key_file = scratch.0.join("operator-raptorq.key");
        let before_bundle = scratch.0.join("before.bundle");
        let after_bundle = scratch.0.join("after.bundle");

        build_mixed_git_fixture(&git_dir, algorithm);
        expect_exit(
            fg(&["init", text(&storage), TENANT, REPOSITORY, fmt_str]),
            0,
            "fg init",
        );
        expect_exit(
            fg(&[
                "import",
                text(&storage),
                TENANT,
                REPOSITORY,
                ACTOR,
                "raptorq-cli-seed",
                text(&git_dir),
            ]),
            0,
            "fg import",
        );

        // 1. Keygen creates private 0600 keyring and refuses overwrite.
        let (keygen_out, _) = expect_exit(
            fg(&["repair", "keygen", text(&key_file)]),
            0,
            "fg repair keygen",
        );
        let keygen_doc = last_line(&keygen_out);
        assert!(keygen_doc.contains("\"schema\":\"frankengit.cli.repair_key.v1\""));
        assert_eq!(json_u64(keygen_doc, "active_epoch"), 1);
        let key_mode = fs::symlink_metadata(&key_file)
            .expect("stat key file")
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600, "keygen must create 0600 private key file");
        expect_exit(
            fg(&["repair", "keygen", text(&key_file)]),
            2,
            "fg repair keygen overwrite refusal",
        );

        // 2. Failure-domain refusal twins: default in-tree and nested store must refuse.
        let (_, in_tree) = expect_exit(
            fg(&[
                "repair",
                "protect",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--require-distinct-failure-domain",
                "--key-file",
                text(&key_file),
            ]),
            2,
            "protect refuses in-tree store under --require-distinct-failure-domain",
        );
        assert!(
            in_tree.contains("explicit external repair_store"),
            "{in_tree}"
        );
        let nested_store = storage.join("nested-raptorq");
        let (_, nested) = expect_exit(
            fg(&[
                "repair",
                "protect",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--repair-store",
                text(&nested_store),
                "--require-distinct-failure-domain",
                "--key-file",
                text(&key_file),
            ]),
            2,
            "protect refuses nested store under --require-distinct-failure-domain",
        );
        assert!(nested.contains("overlaps primary storage_root"), "{nested}");
        assert!(
            !nested_store.exists(),
            "refused nested repair store must not be created on disk"
        );

        // 3. Permitted twin: external failure domain + multi-tier DUR-002/DUR-016 + secret key.
        let t_protect = Instant::now();
        let (prot_out, _) = expect_exit(
            fg(&[
                "repair",
                "protect",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--repair-store",
                text(&external_store),
                "--failure-domain",
                "az-secondary-cli",
                "--require-distinct-failure-domain",
                "--key-file",
                text(&key_file),
                "--profile",
                "multi-tier",
            ]),
            0,
            "fg repair protect external multi-tier",
        );
        let protect_ms = t_protect.elapsed().as_millis();
        let prot_doc = last_line(&prot_out);
        assert!(prot_doc.contains("\"schema\":\"frankengit.cli.repair_protect.v1\""));
        assert!(prot_doc.contains("\"distinct_failure_domain_path\":true"));
        assert_eq!(json_str(prot_doc, "failure_domain"), "az-secondary-cli");
        assert_eq!(json_u64(prot_doc, "key_epoch"), 1);
        assert_eq!(json_u64(prot_doc, "objects_oversized_skipped"), 0);
        assert!(json_u64(prot_doc, "tier1_medium_segments_created") >= 1);
        assert!(json_u64(prot_doc, "tier2_large_segments_created") >= 1);
        let objects_protected = json_u64(prot_doc, "objects_protected");
        let raw_bytes = json_u64(prot_doc, "raw_object_bytes");
        let symbol_bytes = json_u64(prot_doc, "raptorq_symbol_bytes");
        let persisted_bytes = json_u64(prot_doc, "persisted_bundle_bytes");
        let amp_per_mille = json_u64(prot_doc, "coding_amplification_per_mille");
        assert!(
            amp_per_mille < 1_500,
            "{fmt_str}: CLI multi-tier amplification must be < 1.5x, saw {amp_per_mille}/1000"
        );
        assert!(prot_doc.contains("\"coding_beats_triple_replica\":true"));
        let snapshot_token = json_str(prot_doc, "snapshot_token").to_owned();

        // 4. Export baseline bundle before destruction.
        expect_exit(
            fg(&[
                "bundle",
                "export",
                text(&storage),
                TENANT,
                REPOSITORY,
                text(&before_bundle),
                "--trusted-local",
                "--object-format",
                fmt_str,
            ]),
            0,
            "baseline fg bundle export",
        );
        let before_bytes = fs::read(&before_bundle).expect("read baseline bundle");

        // 5. Rotate key (epoch 1 -> Retired, epoch 2 -> Active) BEFORE recovery
        //    to prove historical bundles verify under Retired Epoch 1!
        let (rot_out, _) = expect_exit(
            fg(&["repair", "rotate-key", text(&key_file)]),
            0,
            "fg repair rotate-key",
        );
        let rot_doc = last_line(&rot_out);
        assert_eq!(json_u64(rot_doc, "active_epoch"), 2);
        assert!(rot_doc.contains("{\"epoch\":1,\"lifecycle\":\"retired\"}"));
        assert!(rot_doc.contains("{\"epoch\":2,\"lifecycle\":\"active\"}"));

        // 6. Catastrophic primary fabric loss: wipe ALL objects AND manifests!
        let objs_wiped = wipe_all_files_under(&storage.join("objects"));
        let manifests_wiped = wipe_all_files_under(&storage.join("manifests"));
        assert!(objs_wiped >= 14, "expected >=14 objects wiped");
        assert!(manifests_wiped >= 2, "expected >=2 manifests wiped");

        // Stale --expected-head refuses exit 2 without touching disk.
        let stale_token = format!("alg:1:{}", lowercase_hex(&sha256_digest(b"stale-cli-head")));
        assert_ne!(stale_token, snapshot_token);
        expect_exit(
            fg(&[
                "repair",
                "run",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--apply",
                "--expected-head",
                &stale_token,
                "--repair-store",
                text(&external_store),
                "--key-file",
                text(&key_file),
            ]),
            2,
            "stale --expected-head refusal",
        );

        // Dry-run reports suspect targets (exit 3) and restores 0 objects.
        let (dry_out, _) = expect_exit(
            fg(&[
                "repair",
                "run",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--repair-store",
                text(&external_store),
                "--key-file",
                text(&key_file),
            ]),
            3,
            "dry-run repair after total primary loss",
        );
        let dry_doc = last_line(&dry_out);
        assert_eq!(json_u64(dry_doc, "objects_repaired"), 0);
        assert!(json_u64(dry_doc, "dry_run_repairable_targets") >= 1);

        // 7. Apply full cross-domain reconstruction with 2 source symbols dropped per block!
        let t_repair = Instant::now();
        let (rep_out, _) = expect_exit(
            fg(&[
                "repair",
                "run",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--apply",
                "--expected-head",
                &snapshot_token,
                "--repair-store",
                text(&external_store),
                "--failure-domain",
                "az-secondary-cli",
                "--require-distinct-failure-domain",
                "--key-file",
                text(&key_file),
                "--drop-source-symbols",
                "2",
            ]),
            0,
            "cross-domain --apply repair under retired epoch 1",
        );
        let repair_ms = t_repair.elapsed().as_millis();
        let rep_doc = last_line(&rep_out);
        assert_eq!(json_u64(rep_doc, "objects_repaired"), objects_protected);
        assert_eq!(json_u64(rep_doc, "repairs_refused"), 0);
        assert!(rep_doc.contains("\"key_epochs_verified\":[1]"));
        assert!(rep_doc.contains("\"inventory_complete\":true"));

        // 8. Verify post-recovery fsck, scrub, and byte-identical bundle export!
        expect_exit(
            fg(&[
                "fsck",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
            ]),
            0,
            "post-recovery fg fsck",
        );
        expect_exit(
            fg(&[
                "scrub",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
            ]),
            0,
            "post-recovery fg scrub",
        );
        expect_exit(
            fg(&[
                "bundle",
                "export",
                text(&storage),
                TENANT,
                REPOSITORY,
                text(&after_bundle),
                "--trusted-local",
                "--object-format",
                fmt_str,
            ]),
            0,
            "post-recovery fg bundle export",
        );
        let after_bytes = fs::read(&after_bundle).expect("read post-recovery bundle");
        assert_eq!(
            after_bytes, before_bytes,
            "{fmt_str}: post-recovery bundle must match pre-destruction bundle byte-for-byte"
        );

        // 9. Revoke epoch 1 -> wiping a primary object MUST now refuse repair (exit 3)!
        let (rev_out, _) = expect_exit(
            fg(&["repair", "revoke-key", text(&key_file), "--epoch", "1"]),
            0,
            "fg repair revoke-key --epoch 1",
        );
        assert!(last_line(&rev_out).contains("{\"epoch\":1,\"lifecycle\":\"revoked\"}"));
        let wiped_after_revoke = wipe_all_files_under(&storage.join("objects"));
        assert!(wiped_after_revoke >= 14);
        let (rev_rep_out, _) = expect_exit(
            fg(&[
                "repair",
                "run",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--apply",
                "--repair-store",
                text(&external_store),
                "--key-file",
                text(&key_file),
            ]),
            3,
            "repair must refuse targets signed by revoked epoch 1",
        );
        let rev_rep_doc = last_line(&rev_rep_out);
        assert!(json_u64(rev_rep_doc, "repairs_refused") >= 1);
        assert_eq!(json_u64(rev_rep_doc, "objects_repaired"), 0);

        // 10. Erase epoch 1 -> verifies key material is purged from disk.
        let (erase_out, _) = expect_exit(
            fg(&["repair", "erase-key", text(&key_file), "--epoch", "1"]),
            0,
            "fg repair erase-key --epoch 1",
        );
        assert!(last_line(&erase_out).contains("{\"epoch\":1,\"lifecycle\":\"erased\"}"));
        let key_text = fs::read_to_string(&key_file).expect("read erased key file");
        assert!(
            key_text.contains("epoch 1 erased -"),
            "erased epoch must remove secret material: {key_text}"
        );

        println!(
            "RAPTORQ_HARDENING_CLI_RECEIPT: {{\"format\":\"{fmt_str}\",\"objects_protected\":{objects_protected},\"raw_bytes\":{raw_bytes},\"symbol_bytes\":{symbol_bytes},\"persisted_bytes\":{persisted_bytes},\"amp_per_mille\":{amp_per_mille},\"protect_ms\":{protect_ms},\"repair_ms\":{repair_ms},\"bundle_sha256\":\"{}\",\"bundle_identical\":true,\"revoked_refused\":true,\"erased_purged\":true}}",
            lowercase_hex(&sha256_digest(&after_bytes)),
        );
    }
}

/// One disk, and one spare folder: both protect a repository, name what they
/// leave out, and three folders cover that too.
#[test]
fn protection_needs_no_profile_and_names_the_files_it_leaves_out() {
    for (fmt_str, algorithm) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let scratch = Scratch::new(&format!("default-{fmt_str}"));
        let git_dir = scratch.0.join("source.git");
        let storage = scratch.0.join("node");
        build_mixed_git_fixture(&git_dir, algorithm);
        // Over 4.125 MiB: one set of repair data has no segment for it.
        let big = vec![0x5a_u8; 5 * 1024 * 1024];
        let big_id = write_stored_zlib_loose_object(&git_dir, algorithm, GitObjectKind::Blob, &big);
        let mut tree = b"100644 big.bin\0".to_vec();
        tree.extend_from_slice(&oid_raw_bytes(big_id));
        let tree = write_stored_zlib_loose_object(&git_dir, algorithm, GitObjectKind::Tree, &tree);
        let commit = format!(
            "tree {tree}\nauthor A <a@example.invalid> 1700000000 +0000\ncommitter A <a@example.invalid> 1700000000 +0000\n\nbig\n"
        );
        let commit = write_stored_zlib_loose_object(
            &git_dir,
            algorithm,
            GitObjectKind::Commit,
            commit.as_bytes(),
        );
        fs::write(git_dir.join("refs/heads/big"), format!("{commit}\n")).expect("ref big");
        expect_exit(
            fg(&["init", text(&storage), TENANT, REPOSITORY, fmt_str]),
            0,
            "fg init",
        );
        expect_exit(
            fg(&[
                "import",
                text(&storage),
                TENANT,
                REPOSITORY,
                ACTOR,
                "default-protection",
                text(&git_dir),
            ]),
            0,
            "fg import",
        );
        let protect = |more: &[&str], exit: i32| {
            let mut words = vec![
                "repair",
                "protect",
                text(&storage),
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                fmt_str,
            ];
            words.extend_from_slice(more);
            expect_exit(fg(&words), exit, &format!("{fmt_str}: protect {more:?}"))
        };
        let missing = format!("\"not_protected\":[{{\"oid\":\"{big_id}\",\"bytes\":5242880}}]");
        let spare = scratch.0.join("spare");
        for more in [vec![], vec!["--repair-store", text(&spare)]] {
            let (out, notes) = protect(&more, 5);
            let doc = last_line(&out);
            assert!(doc.contains(&missing), "{doc}");
            assert!(doc.contains("\"protection_complete\":false"), "{doc}");
            assert!(json_u64(doc, "objects_protected") > 5, "{doc}");
            assert!(notes.contains(&big_id.to_string()), "{notes}");
            let mut accepted = more.clone();
            accepted.push("--allow-oversized-skip");
            protect(&accepted, 0);
        }
        let folders: Vec<PathBuf> = (0..3).map(|i| scratch.0.join(format!("d{i}"))).collect();
        let mut three = vec!["--allow-logical-domain-test-only"];
        for folder in &folders {
            three.extend(["--domain-store", text(folder)]);
        }
        let (out, notes) = protect(&three, 0);
        let doc = last_line(&out);
        assert!(doc.contains("\"protection_complete\":true"), "{doc}");
        assert!(doc.contains("\"not_protected\":[]"), "{doc}");
        assert_eq!(json_u64(doc, "stripe_k"), 2);
        assert_eq!(json_u64(doc, "stripe_m"), 1);
        assert!(
            notes.contains("any 1 of the folders may be lost"),
            "{notes}"
        );
    }
}
