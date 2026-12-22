#![forbid(unsafe_code)]

//! Real-binary CLI + live-server integration tests for canonical hidden-ref
//! visibility policies (`fg hidden-refs show|set`,
//! `frankengit-hidden-refs-no-command-3g7ns`):
//!
//! - AC 1: After `fg hidden-refs set`, stock Git over HTTP and `git://` across
//!   protocols 0, 1, and 2 in SHA-1 and SHA-256 no longer sees hidden refs in
//!   `ls-remote`, `clone`, or `clone --mirror`; the twin repository without
//!   the policy shows them.
//! - AC 2: Pushing to a hidden ref (existing OR nonexistent) is refused without
//!   revealing whether the ref exists; pushing to a visible ref succeeds.
//! - AC 3: No output or error text of a restricted session names a hidden ref
//!   or its object ID unless the client itself sent it.
//! - AC 4: Hidden refs and branch protection (`fg protection set`) can be
//!   installed in EITHER order and both still apply afterwards and after restart.
//! - AC 5: Same idempotency key repeats the first answer; same key with other
//!   rules is refused; wrong `--expected-epoch` is refused.
//! - AC 6: `fg hidden-refs show` names the principal who set/cleared the policy,
//!   and `--clear` makes every ref visible again.
//! - Deliverable 4: Running servers apply `set` and `--clear` to the next
//!   session with NO restart.

#[cfg(target_os = "linux")]
mod linux_hidden_refs_cli {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use fgit_schema::json::{self, Value};
    use fgit_types::GitHashAlgorithm as Format;

    const TENANT: &str = "11111111111111111111111111111111";
    const REPO_PRIMARY: &str = "22222222222222222222222222222222";
    const REPO_TWIN: &str = "22222222222222222222222222222233";
    const ADMIN: &str = "33333333333333333333333333333333";
    const REVIEWER: &str = "44444444444444444444444444444444";
    const NON_ADMIN: &str = "55555555555555555555555555555555";
    const TOKEN_HEX: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-hidden-refs-cli-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            }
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

    struct HttpServerGuard {
        child: Child,
        stop_file: PathBuf,
    }

    impl Drop for HttpServerGuard {
        fn drop(&mut self) {
            let _ = fs::write(&self.stop_file, b"stop\n");
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    struct DaemonGuard {
        child: Child,
    }

    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn fg_bin() -> &'static str {
        env!("CARGO_BIN_EXE_fg")
    }

    fn run_fg(args: &[&str]) -> Output {
        Command::new(fg_bin())
            .args(args)
            .output()
            .expect("run fg binary")
    }

    fn parse_json(bytes: &[u8]) -> json::Object {
        let parsed = json::parse(bytes).unwrap_or_else(|err| {
            panic!("invalid JSON ({err}): {}", String::from_utf8_lossy(bytes))
        });
        let Value::Object(map) = parsed else {
            panic!("expected JSON object: {}", String::from_utf8_lossy(bytes));
        };
        map
    }

    fn run_fg_json(args: &[&str], expected_code: i32) -> json::Object {
        let out = run_fg(args);
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "fg {:?} exited {:?} (expected {expected_code})\nstdout={}\nstderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        parse_json(&out.stdout)
    }

    fn run_git(cwd: &Path, args: &[&str]) -> Output {
        Command::new("git")
            .current_dir(cwd)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "HiddenTest")
            .env("GIT_AUTHOR_EMAIL", "hidden@example.invalid")
            .env("GIT_COMMITTER_NAME", "HiddenTest")
            .env("GIT_COMMITTER_EMAIL", "hidden@example.invalid")
            .args(args)
            .output()
            .expect("run git")
    }

    fn run_git_ok(cwd: &Path, args: &[&str]) -> String {
        let out = run_git(cwd, args);
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf8 git stdout")
    }

    struct SeedInfo {
        main_oid: String,
        secret_oid: String,
        public_oid: String,
        seed_git_dir: PathBuf,
    }

    fn build_seed_git_repo(scratch: &TempDir, format: Format) -> SeedInfo {
        let work = scratch.path().join("seed-work");
        fs::create_dir_all(&work).expect("create seed work");
        let fmt_flag = format!("--object-format={}", format.as_str());
        run_git_ok(&work, &["init", &fmt_flag, "-b", "main"]);

        // Visible commit on refs/heads/main
        fs::write(work.join("README.md"), b"visible main content\n").expect("write readme");
        run_git_ok(&work, &["add", "README.md"]);
        run_git_ok(&work, &["commit", "-m", "initial visible commit"]);
        let main_oid = run_git_ok(&work, &["rev-parse", "HEAD"]).trim().to_owned();

        // Unhidden commit under refs/private/public
        run_git_ok(&work, &["checkout", "-b", "tmp-public"]);
        fs::write(work.join("public.txt"), b"explicitly unhidden content\n").expect("write pub");
        run_git_ok(&work, &["add", "public.txt"]);
        run_git_ok(&work, &["commit", "-m", "unhidden public commit"]);
        let public_oid = run_git_ok(&work, &["rev-parse", "HEAD"]).trim().to_owned();
        run_git_ok(&work, &["update-ref", "refs/private/public", &public_oid]);

        // Hidden-only commit under refs/private/secret (unique blob/OID not reachable from main!)
        run_git_ok(&work, &["checkout", "main"]);
        run_git_ok(&work, &["checkout", "-b", "tmp-secret"]);
        fs::write(
            work.join("secret.txt"),
            b"TOP-SECRET-HIDDEN-ONLY-PAYLOAD-3G7NS\n",
        )
        .expect("write secret");
        run_git_ok(&work, &["add", "secret.txt"]);
        run_git_ok(&work, &["commit", "-m", "hidden secret commit"]);
        let secret_oid = run_git_ok(&work, &["rev-parse", "HEAD"]).trim().to_owned();
        run_git_ok(&work, &["update-ref", "refs/private/secret", &secret_oid]);

        // Clean temporary branch names so only main, refs/private/public, refs/private/secret exist.
        run_git_ok(&work, &["checkout", "main"]);
        run_git_ok(&work, &["branch", "-D", "tmp-public", "tmp-secret"]);

        assert_ne!(main_oid, secret_oid);
        assert_ne!(public_oid, secret_oid);

        SeedInfo {
            main_oid,
            secret_oid,
            public_oid,
            seed_git_dir: work.join(".git"),
        }
    }

    fn init_and_import_repo(storage: &Path, repo_id: &str, format: Format, seed: &Path) {
        let init_out = run_fg(&[
            "init",
            storage.to_str().unwrap(),
            TENANT,
            repo_id,
            format.as_str(),
        ]);
        assert!(
            init_out.status.success(),
            "fg init failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );
        let imp_out = run_fg(&[
            "import",
            storage.to_str().unwrap(),
            TENANT,
            repo_id,
            ADMIN,
            &format!("seed-{repo_id}-{}", format.as_str()),
            seed.to_str().unwrap(),
        ]);
        assert!(
            imp_out.status.success(),
            "fg import failed: stdout={} stderr={}",
            String::from_utf8_lossy(&imp_out.stdout),
            String::from_utf8_lossy(&imp_out.stderr)
        );
    }

    fn spawn_http_server(
        storage: &Path,
        repo_id: &str,
        format: Format,
        token_file: &Path,
        stop_file: PathBuf,
    ) -> (HttpServerGuard, String) {
        let mut child = Command::new(fg_bin())
            .args([
                "serve-http",
                storage.to_str().unwrap(),
                TENANT,
                repo_id,
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                token_file.to_str().unwrap(),
                "--principal",
                ADMIN,
                "--allow-receive",
                "--continuous",
                "--stop-file",
                stop_file.to_str().unwrap(),
                "--object-format",
                format.as_str(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fg serve-http");
        let stdout = child.stdout.take().expect("capture serve-http stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("read serve-http ready JSON");
        let ready = parse_json(line.trim().as_bytes());
        let url = ready
            .get("url")
            .and_then(Value::text)
            .expect("url in ready JSON")
            .to_owned();
        (HttpServerGuard { child, stop_file }, url)
    }

    fn auth_url(base_url: &str) -> String {
        base_url.replacen("http://", &format!("http://x-token:{TOKEN_HEX}@"), 1)
    }

    fn run_ac4_ac5_ac6_for_format(format: Format) {
        let scratch = TempDir::new(&format!("cli-{}", format.as_str()));
        let seed = build_seed_git_repo(&scratch, format);
        let fmt = format.as_str();

        // =====================================================================
        // Order A: hidden-refs FIRST -> branch protection SECOND -> clear
        // =====================================================================
        let node_a = scratch.path().join("node-order-a");
        let node_a_s = node_a.to_str().unwrap();
        init_and_import_repo(&node_a, REPO_PRIMARY, format, &seed.seed_git_dir);

        // Fresh repo: show reports unconfigured at epoch 1 with updated_by = null.
        let show0 = run_fg_json(
            &[
                "hidden-refs",
                "show",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(show0.get("configured"), Some(&Value::Bool(false)));
        assert_eq!(show0.get("policy_epoch").and_then(Value::unsigned), Some(1));
        assert_eq!(show0.get("updated_by"), Some(&Value::Null));

        // Install hidden-ref rules at epoch 1.
        let set1 = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "hr-set-1",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
                "--rule",
                "!refs/private/public",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(set1.get("committed"), Some(&Value::Bool(true)));
        assert_eq!(
            set1.get("committed_policy_epoch").and_then(Value::unsigned),
            Some(2)
        );
        let tx1 = set1.get("tx_id").and_then(Value::text).unwrap().to_owned();
        let seq1 = set1
            .get("decision_sequence")
            .and_then(Value::unsigned)
            .unwrap();

        // AC 6: `show` reports rules, policy_epoch=2, and acting principal ADMIN.
        let show1 = run_fg_json(
            &[
                "hidden-refs",
                "show",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(show1.get("configured"), Some(&Value::Bool(true)));
        assert_eq!(show1.get("policy_epoch").and_then(Value::unsigned), Some(2));
        assert_eq!(show1.get("updated_by").and_then(Value::text), Some(ADMIN));
        let Some(Value::Array(rules1)) = show1.get("rules") else {
            panic!("expected rules array");
        };
        assert_eq!(rules1.len(), 2);

        // AC 5a: Replay identical idempotency key + identical rules -> exact same decision!
        let replay1 = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "hr-set-1",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
                "--rule",
                "!refs/private/public",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(
            replay1.get("tx_id").and_then(Value::text),
            Some(tx1.as_str())
        );
        assert_eq!(
            replay1.get("decision_sequence").and_then(Value::unsigned),
            Some(seq1)
        );

        // AC 5b: Same idempotency key with DIFFERENT rules -> refused!
        let conflict = run_fg(&[
            "hidden-refs",
            "set",
            node_a_s,
            TENANT,
            REPO_PRIMARY,
            "--trusted-local",
            "--principal",
            ADMIN,
            "--idempotency-key",
            "hr-set-1",
            "--expected-epoch",
            "1",
            "--rule",
            "refs/other",
            "--object-format",
            fmt,
        ]);
        assert!(
            !conflict.status.success(),
            "reusing idempotency key with different rules must be refused"
        );

        // AC 5c: Wrong `--expected-epoch` (1 instead of 2) -> refused (exit 3, EvidenceStale)!
        let wrong_epoch = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "hr-wrong-epoch",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/internal",
                "--object-format",
                fmt,
            ],
            3,
        );
        assert_eq!(wrong_epoch.get("committed"), Some(&Value::Bool(false)));
        assert_eq!(
            wrong_epoch.get("refusal_code").and_then(Value::text),
            Some("EvidenceStale")
        );

        // AC 4 (Order A): Install branch protection AFTER hidden refs (at epoch 2 -> 3).
        let prot_a = run_fg_json(
            &[
                "protection",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "prot-after-hr",
                "--expected-version",
                "0",
                "--expected-epoch",
                "2",
                "--admin",
                ADMIN,
                "--require-reviewer",
                &format!("refs/heads/main:{REVIEWER}"),
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(prot_a.get("committed"), Some(&Value::Bool(true)));

        // Hidden-ref policy AND principal MUST STILL be intact at epoch 3!
        let show_after_prot = run_fg_json(
            &[
                "hidden-refs",
                "show",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(show_after_prot.get("configured"), Some(&Value::Bool(true)));
        assert_eq!(
            show_after_prot
                .get("policy_epoch")
                .and_then(Value::unsigned),
            Some(3)
        );
        assert_eq!(
            show_after_prot.get("updated_by").and_then(Value::text),
            Some(ADMIN)
        );

        // Non-admin attempting `--clear` while branch protection is active -> refused!
        let non_admin = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                NON_ADMIN,
                "--idempotency-key",
                "hr-nonadmin-clear",
                "--expected-epoch",
                "3",
                "--clear",
                "--object-format",
                fmt,
            ],
            3,
        );
        assert_eq!(
            non_admin.get("refusal_code").and_then(Value::text),
            Some("ProtectedRefTransitionDenied")
        );

        // AC 6: Admin calls `--clear` at epoch 3 -> epoch 4; hidden refs cleared, branch protection intact!
        let cleared = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "hr-admin-clear",
                "--expected-epoch",
                "3",
                "--clear",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(cleared.get("committed"), Some(&Value::Bool(true)));
        assert_eq!(cleared.get("cleared"), Some(&Value::Bool(true)));

        let show_cleared = run_fg_json(
            &[
                "hidden-refs",
                "show",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(show_cleared.get("configured"), Some(&Value::Bool(false)));
        assert_eq!(
            show_cleared.get("policy_epoch").and_then(Value::unsigned),
            Some(4)
        );
        assert_eq!(
            show_cleared.get("updated_by").and_then(Value::text),
            Some(ADMIN)
        );

        let prot_show_a = run_fg_json(
            &[
                "protection",
                "show",
                node_a_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(
            prot_show_a.get("policy_epoch").and_then(Value::unsigned),
            Some(4)
        );
        assert!(
            prot_show_a
                .get("policy")
                .is_some_and(|v| !matches!(v, Value::Null)),
            "branch protection must survive hidden-refs --clear"
        );

        // =====================================================================
        // Order B: branch protection FIRST -> hidden-refs SECOND
        // =====================================================================
        let node_b = scratch.path().join("node-order-b");
        let node_b_s = node_b.to_str().unwrap();
        init_and_import_repo(&node_b, REPO_PRIMARY, format, &seed.seed_git_dir);

        let prot_b = run_fg_json(
            &[
                "protection",
                "set",
                node_b_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "prot-first",
                "--expected-version",
                "0",
                "--expected-epoch",
                "1",
                "--admin",
                ADMIN,
                "--require-reviewer",
                &format!("refs/heads/main:{REVIEWER}"),
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(prot_b.get("committed"), Some(&Value::Bool(true)));

        // Non-admin refused.
        let denied_b = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_b_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                NON_ADMIN,
                "--idempotency-key",
                "hr-after-prot-nonadmin",
                "--expected-epoch",
                "2",
                "--rule",
                "refs/private",
                "--object-format",
                fmt,
            ],
            3,
        );
        assert_eq!(
            denied_b.get("refusal_code").and_then(Value::text),
            Some("ProtectedRefTransitionDenied")
        );

        // Admin succeeds at epoch 2 -> 3, keeping branch protection intact!
        let set_b = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_b_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "hr-after-prot-admin",
                "--expected-epoch",
                "2",
                "--rule",
                "refs/private",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(set_b.get("committed"), Some(&Value::Bool(true)));

        let show_b = run_fg_json(
            &[
                "hidden-refs",
                "show",
                node_b_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(show_b.get("configured"), Some(&Value::Bool(true)));
        assert_eq!(show_b.get("updated_by").and_then(Value::text), Some(ADMIN));

        let prot_show_b = run_fg_json(
            &[
                "protection",
                "show",
                node_b_s,
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert!(
            prot_show_b
                .get("policy")
                .is_some_and(|v| !matches!(v, Value::Null)),
            "branch protection must survive hidden-refs set installed after it"
        );
    }

    fn run_ac1_ac2_ac3_live_transports_for_format(format: Format) {
        let scratch = TempDir::new(&format!("live-{}", format.as_str()));
        let seed = build_seed_git_repo(&scratch, format);
        let fmt = format.as_str();

        let node_hidden = scratch.path().join("node-hidden");
        let node_twin = scratch.path().join("node-twin");
        init_and_import_repo(&node_hidden, REPO_PRIMARY, format, &seed.seed_git_dir);
        init_and_import_repo(&node_twin, REPO_TWIN, format, &seed.seed_git_dir);

        let token_file = scratch.path().join("token.txt");
        fs::write(&token_file, format!("{TOKEN_HEX}\n")).expect("write token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        // Spawn live twin HTTP server (NO hidden-ref policy) and live primary HTTP server.
        let (_twin_guard, twin_url) = spawn_http_server(
            &node_twin,
            REPO_TWIN,
            format,
            &token_file,
            scratch.path().join("stop-twin"),
        );
        let (_primary_guard, primary_url) = spawn_http_server(
            &node_hidden,
            REPO_PRIMARY,
            format,
            &token_file,
            scratch.path().join("stop-primary"),
        );
        let twin_auth = auth_url(&twin_url);
        let primary_auth = auth_url(&primary_url);

        // Twin without policy MUST show refs/private/secret.
        let twin_ls = run_git_ok(scratch.path(), &["ls-remote", &twin_auth]);
        assert!(
            twin_ls.contains("refs/private/secret") && twin_ls.contains(&seed.secret_oid),
            "twin repo without policy must expose refs/private/secret: {twin_ls}"
        );

        // Primary BEFORE `fg hidden-refs set` shows refs/private/secret.
        let before_ls = run_git_ok(scratch.path(), &["ls-remote", &primary_auth]);
        assert!(before_ls.contains("refs/private/secret"));

        // Install hidden-ref policy while `serve-http` is STILL RUNNING (no restart!).
        let set_res = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_hidden.to_str().unwrap(),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "live-hide",
                "--expected-epoch",
                "1",
                "--rule",
                "refs/private",
                "--rule",
                "!refs/private/public",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(set_res.get("committed"), Some(&Value::Bool(true)));

        // AC 1 & AC 3: Stock Git ls-remote across protocols 0, 1, 2 omits refs/private/secret and its OID!
        for proto in ["0", "1", "2"] {
            let ls = run_git_ok(
                scratch.path(),
                &[
                    "-c",
                    &format!("protocol.version={proto}"),
                    "ls-remote",
                    &primary_auth,
                ],
            );
            assert!(
                ls.contains("refs/heads/main") && ls.contains(&seed.main_oid),
                "proto {proto}: main must remain visible: {ls}"
            );
            assert!(
                ls.contains("refs/private/public") && ls.contains(&seed.public_oid),
                "proto {proto}: !refs/private/public must remain visible: {ls}"
            );
            assert!(
                !ls.contains("refs/private/secret") && !ls.contains(&seed.secret_oid),
                "proto {proto}: hidden ref or OID leaked in ls-remote: {ls}"
            );
        }

        // AC 1: Stock `git clone` and `git clone --mirror` omit hidden ref & OID!
        let clone_dir = scratch.path().join("cloned");
        let clone_out = run_git(
            scratch.path(),
            &["clone", &primary_auth, clone_dir.to_str().unwrap()],
        );
        assert!(
            clone_out.status.success(),
            "clone failed: {}",
            String::from_utf8_lossy(&clone_out.stderr)
        );
        let clone_refs = run_git_ok(&clone_dir, &["for-each-ref"]);
        assert!(
            !clone_refs.contains("refs/private/secret") && !clone_refs.contains(&seed.secret_oid),
            "clone leaked hidden ref: {clone_refs}"
        );
        let mirror_dir = scratch.path().join("mirror.git");
        run_git_ok(
            scratch.path(),
            &[
                "clone",
                "--mirror",
                &primary_auth,
                mirror_dir.to_str().unwrap(),
            ],
        );
        let mirror_refs = run_git_ok(&mirror_dir, &["for-each-ref"]);
        assert!(
            !mirror_refs.contains("refs/private/secret") && !mirror_refs.contains(&seed.secret_oid),
            "mirror clone leaked hidden ref: {mirror_refs}"
        );
        assert!(mirror_refs.contains("refs/private/public"));

        // AC 2 & AC 3: Pushing to hidden existing ref vs hidden nonexistent ref BOTH refuse
        // without disclosing the hidden OID or whether the ref exists; visible push succeeds!
        let push_existing = run_git(&clone_dir, &["push", "origin", "HEAD:refs/private/secret"]);
        assert!(
            !push_existing.status.success(),
            "push to hidden existing ref must fail"
        );
        let push_existing_err = String::from_utf8_lossy(&push_existing.stderr).into_owned();
        assert!(
            !push_existing_err.contains(&seed.secret_oid),
            "push refusal leaked hidden OID: {push_existing_err}"
        );

        let push_absent = run_git(
            &clone_dir,
            &["push", "origin", "HEAD:refs/private/never-existed"],
        );
        assert!(
            !push_absent.status.success(),
            "push to hidden absent ref must fail"
        );
        let push_absent_err = String::from_utf8_lossy(&push_absent.stderr).into_owned();
        assert!(
            !push_absent_err.contains(&seed.secret_oid),
            "push refusal leaked hidden OID: {push_absent_err}"
        );
        // Refusal reason must NOT reveal existence (both must hit HiddenRefUnauthorized,
        // never "already exists" or "non-fast-forward").
        for forbidden in ["already exists", "non-fast-forward", "fetch first"] {
            assert!(
                !push_existing_err.to_lowercase().contains(forbidden)
                    && !push_absent_err.to_lowercase().contains(forbidden),
                "push refusal disclosed existence oracle ({forbidden}): existing={push_existing_err} absent={push_absent_err}"
            );
        }

        // Permitted twin: push to visible branch succeeds!
        run_git_ok(
            &clone_dir,
            &["push", "origin", "HEAD:refs/heads/visible-push"],
        );

        // AC 1 over `git://` daemon (`fg serve`) across protocol v0, v1, v2!
        let listener = TcpListener::bind("127.0.0.1:0").expect("reserve daemon port");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);
        let daemon_child = Command::new(fg_bin())
            .args([
                "serve",
                node_hidden.to_str().unwrap(),
                TENANT,
                REPO_PRIMARY,
                &addr.to_string(),
                "--object-format",
                fmt,
                "--max-sessions",
                "6",
                "--max-in-flight",
                "2",
                "--session-timeout-secs",
                "30",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fg serve");
        let _daemon_guard = DaemonGuard {
            child: daemon_child,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let git_url = format!("git://{addr}/{REPO_PRIMARY}.git");
        for proto in ["0", "1", "2"] {
            let ls = run_git_ok(
                scratch.path(),
                &[
                    "-c",
                    &format!("protocol.version={proto}"),
                    "ls-remote",
                    &git_url,
                ],
            );
            assert!(
                ls.contains("refs/heads/main"),
                "git:// proto {proto} missing main: {ls}"
            );
            assert!(
                ls.contains("refs/private/public"),
                "git:// proto {proto} missing unhidden ref: {ls}"
            );
            assert!(
                !ls.contains("refs/private/secret") && !ls.contains(&seed.secret_oid),
                "git:// proto {proto} leaked hidden ref or OID: {ls}"
            );
        }

        // AC 6 & Deliverable 4: `--clear` while `serve-http` is STILL RUNNING immediately
        // restores visibility on the next session without restart!
        let clear_res = run_fg_json(
            &[
                "hidden-refs",
                "set",
                node_hidden.to_str().unwrap(),
                TENANT,
                REPO_PRIMARY,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "live-clear",
                "--expected-epoch",
                "2",
                "--clear",
                "--object-format",
                fmt,
            ],
            0,
        );
        assert_eq!(clear_res.get("committed"), Some(&Value::Bool(true)));

        let after_clear_ls = run_git_ok(scratch.path(), &["ls-remote", &primary_auth]);
        assert!(
            after_clear_ls.contains("refs/private/secret")
                && after_clear_ls.contains(&seed.secret_oid),
            "after --clear, live server must show refs/private/secret without restart: {after_clear_ls}"
        );
    }

    #[test]
    fn ac4_ac5_ac6_hidden_refs_cli_and_branch_protection_coexistence_sha1_and_sha256() {
        run_ac4_ac5_ac6_for_format(Format::Sha1);
        run_ac4_ac5_ac6_for_format(Format::Sha256);
    }

    #[test]
    fn ac1_ac2_ac3_live_http_and_git_daemon_hidden_refs_without_restart_sha1_and_sha256() {
        run_ac1_ac2_ac3_live_transports_for_format(Format::Sha1);
        run_ac1_ac2_ac3_live_transports_for_format(Format::Sha256);
    }
}
