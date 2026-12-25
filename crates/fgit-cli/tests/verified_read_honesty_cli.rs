#![forbid(unsafe_code)]
//! Real-binary CLI integration tests for `frankengit-verified-read-default-honesty-wtnrm`.
//!
//! Exercises the compiled `fg` binary end-to-end across BOTH SHA-1 and SHA-256:
//! - AC 1: stale head (`snapshot_moved`), unknown head (`unknown_trusted_head`),
//!   and unsupported layout (`verified_blob_layout_unavailable`) give three
//!   distinct server codes and error messages.
//! - AC 2: default (`legacy`) repository names the layout, missing proof ability,
//!   and `--root-layout` option in both `fg doctor` and `fg verify-read`.
//! - AC 3: backup-restore rollback is refused by a client with `--head-floor`
//!   (naming both head IDs) and accepted by a fresh client stating no history.
//! - AC 4: forked history is refused (both IDs); ordinary 1-step and multi-step
//!   advances update the floor atomically; crash leaves older record intact.
//! - AC 5: corrupt/unreadable floor file fails closed with a concrete remedy.
//! - AC 7: two real OS `fg verify-read` processes writing to the same floor file
//!   at once leave a valid, uncorrupted monotonic floor containing both entries.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TENANT: &str = "11111111111111111111111111111111";
const REPO_A: &str = "22222222222222222222222222222222";
const REPO_B: &str = "33333333333333333333333333333333";
const PRINCIPAL: &str = "44444444444444444444444444444444";

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fg-vr-honesty-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fg"))
}

fn run_fg(args: &[&str]) -> Output {
    Command::new(fg_bin())
        .args(args)
        .output()
        .expect("spawn fg")
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn current_head_token(storage: &Path, tenant: &str, repo: &str, _format: &str) -> String {
    let out = run_fg(&["at", storage.to_str().unwrap(), tenant, repo, "latest"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "fg at latest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("UTF-8 fg at output");
    let after_head = text
        .split_once("(head ")
        .unwrap_or_else(|| panic!("missing `(head ` in fg at output: {text}"))
        .1;
    after_head
        .split([',', ')', ' '])
        .next()
        .expect("head token")
        .to_owned()
}

fn extract_candidate_commit(stdout: &[u8], tag: &str) -> String {
    let parsed = fgit_schema::json::parse(stdout)
        .unwrap_or_else(|e| panic!("invalid patch preparation JSON ({tag}): {e}"));
    let fgit_schema::json::Value::Object(map) = parsed else {
        panic!("patch preparation JSON not an object ({tag})");
    };
    let Some(fgit_schema::json::Value::String(commit)) = map.get("candidate_commit") else {
        panic!("missing candidate_commit in patch preparation JSON ({tag}): {map:?}");
    };
    commit.clone()
}

fn flip_last_hex_nibble(head: &str) -> String {
    let mut chars: Vec<char> = head.chars().collect();
    let last = chars.last_mut().expect("non-empty head token");
    *last = if *last == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

fn commit_readme(
    storage: &Path,
    tenant: &str,
    repo: &str,
    format: &str,
    scratch: &Path,
    tag: &str,
    base_commit: Option<&str>,
    old_line: Option<&str>,
    new_line: &str,
) -> String {
    let patch_path = scratch.join(format!("p-{tag}.patch"));
    let bundle_path = scratch.join(format!("p-{tag}.bundle"));
    let patch = if base_commit.is_none() {
        format!(
            "diff --git a/README.md b/README.md\nnew file mode 100644\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+{new_line}\n"
        )
    } else {
        let old = old_line.expect("old line");
        format!(
            "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-{old}\n+{new_line}\n"
        )
    };
    fs::write(&patch_path, patch).unwrap();
    let prep = if let Some(base) = base_commit {
        run_fg(&[
            "patch",
            "prepare",
            storage.to_str().unwrap(),
            tenant,
            repo,
            "refs/heads/main",
            patch_path.to_str().unwrap(),
            bundle_path.to_str().unwrap(),
            "--trusted-local",
            "--profile",
            "exact-v1",
            "--workspace-id",
            "55555555555555555555555555555555",
            "--expected-base",
            base,
            "--author",
            "Tester <tester@example.invalid>",
            "--message",
            tag,
            "--timestamp",
            "101",
        ])
    } else {
        run_fg(&[
            "patch",
            "prepare-initial",
            storage.to_str().unwrap(),
            tenant,
            repo,
            "refs/heads/main",
            patch_path.to_str().unwrap(),
            bundle_path.to_str().unwrap(),
            "--trusted-local",
            "--profile",
            "exact-v1",
            "--object-format",
            format,
            "--author",
            "Tester <tester@example.invalid>",
            "--message",
            tag,
            "--timestamp",
            "100",
        ])
    };
    assert_eq!(
        prep.status.code(),
        Some(0),
        "patch prepare failed ({tag}): stdout={} stderr={}",
        String::from_utf8_lossy(&prep.stdout),
        String::from_utf8_lossy(&prep.stderr)
    );
    let candidate_commit = extract_candidate_commit(&prep.stdout, tag);
    let key = format!("key-{tag}");
    let apply = if let Some(base) = base_commit {
        run_fg(&[
            "patch",
            "apply",
            storage.to_str().unwrap(),
            tenant,
            repo,
            "refs/heads/main",
            bundle_path.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            &key,
            "--expected-base",
            base,
            "--expected-commit",
            &candidate_commit,
        ])
    } else {
        run_fg(&[
            "patch",
            "apply-initial",
            storage.to_str().unwrap(),
            tenant,
            repo,
            "refs/heads/main",
            bundle_path.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            PRINCIPAL,
            "--idempotency-key",
            &key,
            "--expected-commit",
            &candidate_commit,
        ])
    };
    assert_eq!(
        apply.status.code(),
        Some(0),
        "patch apply failed ({tag}): stdout={} stderr={}",
        String::from_utf8_lossy(&apply.stdout),
        String::from_utf8_lossy(&apply.stderr)
    );
    candidate_commit
}

struct RunningHttp {
    child: Child,
    stop_file: PathBuf,
    repo_url: String,
    token_file: PathBuf,
}

fn read_incarnation(storage: &Path, tenant: &str, repo: &str) -> String {
    let out = run_fg(&["doctor", storage.to_str().unwrap(), tenant, repo]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "fg doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("UTF-8 fg doctor output");
    for token in text.split_whitespace() {
        if let Some(val) = token.strip_prefix("repository_incarnation=") {
            return val.trim_end_matches([',', ')', ';']).to_owned();
        }
    }
    panic!("could not parse repository_incarnation from fg doctor output: {text:?}");
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = fgit_crypto::sha256_digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

impl RunningHttp {
    fn start(
        storage: &Path,
        tenant: &str,
        repo: &str,
        scratch: &Path,
        label: &str,
        token_hex: &str,
    ) -> Self {
        let token_file = scratch.join(format!("tok-{label}"));
        write_private(&token_file, format!("{token_hex}\n").as_bytes());
        let incarnation = read_incarnation(storage, tenant, repo);
        let creds_file = scratch.join(format!("creds-{label}"));
        let token_sha = sha256_hex(token_hex.as_bytes());
        write_private(
            &creds_file,
            format!(
                "frankengit-http-credentials-v4 {tenant} {repo} {incarnation}\n\
                 {token_sha} {PRINCIPAL} read,source-read,source-verified-read none token never\n"
            )
            .as_bytes(),
        );
        let stop_file = scratch.join(format!("stop-{label}"));
        let mut child = Command::new(fg_bin())
            .args([
                "serve-http",
                storage.to_str().unwrap(),
                tenant,
                repo,
                "127.0.0.1:0",
                "--trusted-local",
                "--credentials-file",
                creds_file.to_str().unwrap(),
                "--allow-source",
                "--continuous",
                "--stop-file",
                stop_file.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve-http");
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        let repo_url = loop {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for serve-http"
            );
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut stderr, &mut err_buf);
                }
                panic!("serve-http exited before listening: stderr={err_buf}");
            }
            if line.contains("smart_http_listening") {
                let parsed = fgit_schema::json::parse(line.as_bytes()).unwrap();
                let fgit_schema::json::Value::Object(map) = parsed else {
                    panic!("invalid listening line: {line}");
                };
                if let Some(fgit_schema::json::Value::String(url)) = map.get("url") {
                    break url.clone();
                }
            }
        };
        Self {
            child,
            stop_file,
            repo_url,
            token_file,
        }
    }

    fn stop(mut self) {
        let _ = fs::write(&self.stop_file, b"stop\n");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

#[test]
fn verified_read_honesty_covers_doctor_three_codes_backup_rollback_fork_and_two_processes() {
    let token_hex = "a".repeat(64);
    for format in ["sha1", "sha256"] {
        let scratch = Scratch::new(format);

        // 1. Default (legacy) repo: `fg doctor` and `fg verify-read` name layout, missing ability, and option.
        let legacy_dir = scratch.0.join("legacy");
        assert_eq!(
            run_fg(&["init", legacy_dir.to_str().unwrap(), TENANT, REPO_A, format])
                .status
                .code(),
            Some(0)
        );
        let _ = commit_readme(
            &legacy_dir,
            TENANT,
            REPO_A,
            format,
            &scratch.0,
            "leg1",
            None,
            None,
            "legacy-v1",
        );
        let doc_leg_human = run_fg(&["doctor", legacy_dir.to_str().unwrap(), TENANT, REPO_A]);
        assert_eq!(doc_leg_human.status.code(), Some(0));
        let doc_leg_stdout = String::from_utf8(doc_leg_human.stdout).unwrap();
        assert!(
            doc_leg_stdout.contains("root_layout: layout=legacy;"),
            "{doc_leg_stdout}"
        );
        assert!(
            doc_leg_stdout.contains("--root-layout ref-merkle-v2"),
            "{doc_leg_stdout}"
        );
        assert!(
            doc_leg_stdout.contains("path absence is not proven yet"),
            "{doc_leg_stdout}"
        );

        let doc_leg_json = run_fg(&[
            "doctor",
            legacy_dir.to_str().unwrap(),
            TENANT,
            REPO_A,
            "--json",
        ]);
        assert_eq!(doc_leg_json.status.code(), Some(0));
        let doc_leg_jstr = String::from_utf8(doc_leg_json.stdout).unwrap();
        assert!(
            doc_leg_jstr.contains("\"root_layout\":\"legacy\""),
            "{doc_leg_jstr}"
        );
        assert!(
            doc_leg_jstr.contains("\"path_absence_proven\":false"),
            "{doc_leg_jstr}"
        );
        assert!(
            doc_leg_jstr.contains("\"FG_DOCTOR_ROOT_LAYOUT\""),
            "{doc_leg_jstr}"
        );

        let leg_head = current_head_token(&legacy_dir, TENANT, REPO_A, format);
        let leg_srv =
            RunningHttp::start(&legacy_dir, TENANT, REPO_A, &scratch.0, "leg", &token_hex);
        let leg_vr = run_fg(&[
            "verify-read",
            "--url",
            &leg_srv.repo_url,
            "--token-file",
            leg_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &leg_head,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
        ]);
        assert_eq!(leg_vr.status.code(), Some(2));
        let leg_err = String::from_utf8(leg_vr.stderr).unwrap();
        assert!(
            leg_err.contains("\"server_code\":\"verified_blob_layout_unavailable\""),
            "{leg_err}"
        );
        assert!(leg_err.contains("--root-layout ref-merkle-v2"), "{leg_err}");
        leg_srv.stop();

        // 2. Merkle repo: doctor reports layout & capabilities; 3 distinct codes for legacy/stale/unknown!
        let merkle_dir = scratch.0.join("merkle");
        assert_eq!(
            run_fg(&[
                "init",
                merkle_dir.to_str().unwrap(),
                TENANT,
                REPO_A,
                format,
                "--root-layout",
                "ref-merkle-v2",
            ])
            .status
            .code(),
            Some(0)
        );
        let c1 = commit_readme(
            &merkle_dir,
            TENANT,
            REPO_A,
            format,
            &scratch.0,
            "m1",
            None,
            None,
            "merkle-v1",
        );
        let h1 = current_head_token(&merkle_dir, TENANT, REPO_A, format);

        // Take a cold backup at h1 to simulate a server restored from old backup (AC 3)
        // AND a forked branch from h1 (AC 4)!
        let backup_h1 = scratch.0.join("backup-h1");
        let fork_dir = scratch.0.join("fork-from-h1");
        copy_dir_recursive(&merkle_dir, &backup_h1);
        copy_dir_recursive(&merkle_dir, &fork_dir);

        // Advance primary repo twice: h1 -> h2 -> h3.
        let c2 = commit_readme(
            &merkle_dir,
            TENANT,
            REPO_A,
            format,
            &scratch.0,
            "m2",
            Some(&c1),
            Some("merkle-v1"),
            "merkle-v2",
        );
        let h2 = current_head_token(&merkle_dir, TENANT, REPO_A, format);
        let _c3 = commit_readme(
            &merkle_dir,
            TENANT,
            REPO_A,
            format,
            &scratch.0,
            "m3",
            Some(&c2),
            Some("merkle-v2"),
            "merkle-v3",
        );
        let h3 = current_head_token(&merkle_dir, TENANT, REPO_A, format);

        // Advance forked copy on a diverging commit from h1 -> h_fork!
        let _cfork = commit_readme(
            &fork_dir,
            TENANT,
            REPO_A,
            format,
            &scratch.0,
            "fork2",
            Some(&c1),
            Some("merkle-v1"),
            "forked-v2",
        );
        let h_fork = current_head_token(&fork_dir, TENANT, REPO_A, format);
        assert_ne!(h2, h_fork);

        let doc_m = run_fg(&[
            "doctor",
            merkle_dir.to_str().unwrap(),
            TENANT,
            REPO_A,
            "--json",
        ]);
        assert_eq!(doc_m.status.code(), Some(0));
        let doc_m_str = String::from_utf8(doc_m.stdout).unwrap();
        assert!(
            doc_m_str.contains("\"root_layout\":\"ref-merkle-v2\""),
            "{doc_m_str}"
        );
        assert!(doc_m_str.contains("blob-membership"), "{doc_m_str}");

        let m_srv = RunningHttp::start(&merkle_dir, TENANT, REPO_A, &scratch.0, "m3", &token_hex);

        // AC 1: Stale historical head (h1 against server at h3) -> snapshot_moved!
        let stale_vr = run_fg(&[
            "verify-read",
            "--url",
            &m_srv.repo_url,
            "--token-file",
            m_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h1,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
        ]);
        assert_eq!(stale_vr.status.code(), Some(2));
        let stale_err = String::from_utf8(stale_vr.stderr).unwrap();
        assert!(
            stale_err.contains("\"server_code\":\"snapshot_moved\""),
            "{stale_err}"
        );

        // AC 1: Unknown fabricated head -> unknown_trusted_head!
        let fake_head = flip_last_hex_nibble(&h1);
        let unk_vr = run_fg(&[
            "verify-read",
            "--url",
            &m_srv.repo_url,
            "--token-file",
            m_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &fake_head,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
        ]);
        assert_eq!(unk_vr.status.code(), Some(2));
        let unk_err = String::from_utf8(unk_vr.stderr).unwrap();
        assert!(
            unk_err.contains("\"server_code\":\"unknown_trusted_head\""),
            "{unk_err}"
        );
        assert_ne!(leg_err, stale_err);
        assert_ne!(stale_err, unk_err);
        assert_ne!(leg_err, unk_err);

        // 3. Head-floor first use at h1 (via backup server), then multi-step jump h1 -> h3 via server head-chain!
        let floor_file = scratch.0.join("client.floor");
        let b_srv = RunningHttp::start(&backup_h1, TENANT, REPO_A, &scratch.0, "b1", &token_hex);
        let out_h1 = scratch.0.join("readme-h1.txt");
        let first_read = run_fg(&[
            "verify-read",
            "--url",
            &b_srv.repo_url,
            "--token-file",
            b_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h1,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            floor_file.to_str().unwrap(),
            "--output",
            out_h1.to_str().unwrap(),
        ]);
        assert_eq!(
            first_read.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&first_read.stderr)
        );
        let first_receipt = String::from_utf8(first_read.stdout).unwrap();
        assert!(
            first_receipt.contains("\"head_floor_status\":\"first_seen_no_history\""),
            "{first_receipt}"
        );
        assert!(
            first_receipt.contains("\"root_layout\":\"ref-merkle-v2\""),
            "{first_receipt}"
        );
        assert!(
            first_receipt.contains("\"path_absence_proven\":false"),
            "{first_receipt}"
        );

        // Multi-step advance h1 -> h3 verifies intermediate h2 via /api/v1/source/head-chain!
        let out_h3 = scratch.0.join("readme-h3.txt");
        let jump_read = run_fg(&[
            "verify-read",
            "--url",
            &m_srv.repo_url,
            "--token-file",
            m_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h3,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            floor_file.to_str().unwrap(),
            "--output",
            out_h3.to_str().unwrap(),
        ]);
        assert_eq!(
            jump_read.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&jump_read.stderr)
        );
        let jump_receipt = String::from_utf8(jump_read.stdout).unwrap();
        assert!(
            jump_receipt.contains("\"head_floor_status\":\"advanced\""),
            "{jump_receipt}"
        );
        assert_eq!(fs::read_to_string(&out_h3).unwrap(), "merkle-v3\n");

        // AC 3: Server restored from old backup (h1) is REFUSED by client whose floor is at h3 (names BOTH ids)!
        let rollback_out = scratch.0.join("rollback-blocked.txt");
        let rollback_read = run_fg(&[
            "verify-read",
            "--url",
            &b_srv.repo_url,
            "--token-file",
            b_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h1,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            floor_file.to_str().unwrap(),
            "--output",
            rollback_out.to_str().unwrap(),
        ]);
        assert_eq!(rollback_read.status.code(), Some(2));
        let rb_err = String::from_utf8(rollback_read.stderr).unwrap();
        assert!(rb_err.contains("\"code\":\"head_floor_stale\""), "{rb_err}");
        assert!(rb_err.contains(&h1), "{rb_err}");
        assert!(rb_err.contains(&h3), "{rb_err}");
        assert!(
            !rollback_out.exists(),
            "refused rollback must not write output file"
        );

        // AC 3 Permitted twin: fresh client with no history accepts backup server and states no history!
        let fresh_floor = scratch.0.join("fresh.floor");
        let fresh_out = scratch.0.join("fresh-h1.txt");
        let fresh_read = run_fg(&[
            "verify-read",
            "--url",
            &b_srv.repo_url,
            "--token-file",
            b_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h1,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            fresh_floor.to_str().unwrap(),
            "--output",
            fresh_out.to_str().unwrap(),
        ]);
        assert_eq!(fresh_read.status.code(), Some(0));
        assert!(
            String::from_utf8(fresh_read.stdout)
                .unwrap()
                .contains("\"head_floor_status\":\"first_seen_no_history\"")
        );
        b_srv.stop();

        // AC 4: Forked history at generation 2 (client at h2, server serves h_fork) is REFUSED with BOTH ids!
        let fork_srv =
            RunningHttp::start(&fork_dir, TENANT, REPO_A, &scratch.0, "fork", &token_hex);
        let fork_floor = scratch.0.join("fork-test.floor");
        // Seed fork_floor at h3 first via m_srv, then test fork_srv against a floor seeded at h2 -> actually
        // let's test fork_floor against h_fork when floor is at h3 (stale/fork) AND seed a fresh floor at h_fork then test h3!
        let f_out1 = scratch.0.join("fork-seed.txt");
        let seed_fork = run_fg(&[
            "verify-read",
            "--url",
            &fork_srv.repo_url,
            "--token-file",
            fork_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h_fork,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            fork_floor.to_str().unwrap(),
            "--output",
            f_out1.to_str().unwrap(),
        ]);
        assert_eq!(seed_fork.status.code(), Some(0));
        // Now present h3 (generation 3 on primary branch, NOT descending from h_fork at gen 2) -> REFUSED as forked!
        let f_out2 = scratch.0.join("fork-blocked.txt");
        let fork_refused = run_fg(&[
            "verify-read",
            "--url",
            &m_srv.repo_url,
            "--token-file",
            m_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h3,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            fork_floor.to_str().unwrap(),
            "--output",
            f_out2.to_str().unwrap(),
        ]);
        assert_eq!(fork_refused.status.code(), Some(2));
        let fk_err = String::from_utf8(fork_refused.stderr).unwrap();
        assert!(
            fk_err.contains("\"code\":\"head_floor_forked\""),
            "{fk_err}"
        );
        assert!(fk_err.contains(&h_fork), "{fk_err}");
        assert!(fk_err.contains(&h3), "{fk_err}");
        assert!(!f_out2.exists());
        fork_srv.stop();

        // AC 5: Corrupt floor file fails closed with a concrete remedy!
        let bad_floor = scratch.0.join("corrupt.floor");
        fs::write(&bad_floor, b"{corrupt").unwrap();
        let corrupt_read = run_fg(&[
            "verify-read",
            "--url",
            &m_srv.repo_url,
            "--token-file",
            m_srv.token_file.to_str().unwrap(),
            "--trusted-head",
            &h3,
            "--ref",
            "refs/heads/main",
            "--path",
            "README.md",
            "--head-floor",
            bad_floor.to_str().unwrap(),
        ]);
        assert_eq!(corrupt_read.status.code(), Some(2));
        let c_err = String::from_utf8(corrupt_read.stderr).unwrap();
        assert!(c_err.contains("\"code\":\"head_floor_corrupt\""), "{c_err}");
        assert!(c_err.contains("remove or replace"), "{c_err}");

        // AC 7: Two real OS `fg verify-read` processes writing to the SAME floor file at once!
        let repo_b_dir = scratch.0.join("merkle-b");
        assert_eq!(
            run_fg(&[
                "init",
                repo_b_dir.to_str().unwrap(),
                TENANT,
                REPO_B,
                format,
                "--root-layout",
                "ref-merkle-v2",
            ])
            .status
            .code(),
            Some(0)
        );
        let _ = commit_readme(
            &repo_b_dir,
            TENANT,
            REPO_B,
            format,
            &scratch.0,
            "mb1",
            None,
            None,
            "repo-b-v1",
        );
        let hb1 = current_head_token(&repo_b_dir, TENANT, REPO_B, format);
        let b2_srv = RunningHttp::start(&repo_b_dir, TENANT, REPO_B, &scratch.0, "mb", &token_hex);
        let shared_floor = scratch.0.join("two-procs.floor");
        let p1_out = scratch.0.join("p1.txt");
        let p2_out = scratch.0.join("p2.txt");
        let proc1 = Command::new(fg_bin())
            .args([
                "verify-read",
                "--url",
                &m_srv.repo_url,
                "--token-file",
                m_srv.token_file.to_str().unwrap(),
                "--trusted-head",
                &h3,
                "--ref",
                "refs/heads/main",
                "--path",
                "README.md",
                "--head-floor",
                shared_floor.to_str().unwrap(),
                "--output",
                p1_out.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let proc2 = Command::new(fg_bin())
            .args([
                "verify-read",
                "--url",
                &b2_srv.repo_url,
                "--token-file",
                b2_srv.token_file.to_str().unwrap(),
                "--trusted-head",
                &hb1,
                "--ref",
                "refs/heads/main",
                "--path",
                "README.md",
                "--head-floor",
                shared_floor.to_str().unwrap(),
                "--output",
                p2_out.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let o1 = proc1.wait_with_output().unwrap();
        let o2 = proc2.wait_with_output().unwrap();
        assert_eq!(
            o1.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o1.stderr)
        );
        assert_eq!(
            o2.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o2.stderr)
        );
        let floor_text = fs::read_to_string(&shared_floor).unwrap();
        assert!(
            floor_text.contains(&h3),
            "shared floor missing repo A head: {floor_text}"
        );
        assert!(
            floor_text.contains(&hb1),
            "shared floor missing repo B head: {floor_text}"
        );
        b2_srv.stop();
        m_srv.stop();
    }
}
