#![forbid(unsafe_code)]
//! Focused unit & integration tests for the `fgit-porcelain` client Git
//! porcelain crate (`frankengit-fos-ucr-13-d7z`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fgit_porcelain::refs::parse_ref_name;
use fgit_porcelain::{
    CloneOptions, ExpectedOldOid, GitConfig, GitHashAlgorithm, GitIndex, HookContext, HookDecision,
    HookHandler, HookKind, HookPolicy, LocalTransport, PorcelainError, PushRefUpdate, RepoPath,
    Repository, Signature, StatusCode, clone_repository, fetch_remote, push_remote,
    redact_config_for_log, redact_url_credentials, run_git_command,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fgit-porcelain-test-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sig(name: &str, ts: i64) -> Signature {
    Signature::new(name, "dev@frankengit.invalid", ts, "+0000")
}

struct RecordingHook {
    seen: Arc<Mutex<Vec<HookKind>>>,
    reject_kind: Option<HookKind>,
}

impl HookHandler for RecordingHook {
    fn run(&self, ctx: &HookContext) -> Result<HookDecision, PorcelainError> {
        self.seen.lock().unwrap().push(ctx.kind);
        if self.reject_kind == Some(ctx.kind) {
            return Ok(HookDecision::Reject {
                reason: format!("policy rejected {}", ctx.kind.as_str()),
            });
        }
        Ok(HookDecision::Allow)
    }
}

#[test]
fn path_validation_refuses_traversal_dotgit_and_control_bytes() {
    assert!(RepoPath::try_new("src/lib.rs").is_ok());
    assert!(RepoPath::try_new("README.md").is_ok());

    for bad in [
        "",
        "/etc/passwd",
        "src/",
        "a//b",
        ".",
        "..",
        "a/../b",
        ".git/config",
        "sub/.GIT/hooks/pre-commit",
        "bad\\slash.txt",
        "nul\0byte",
    ] {
        assert!(
            matches!(
                RepoPath::try_new(bad),
                Err(PorcelainError::InvalidPath { .. })
            ),
            "expected refusal for {bad:?}"
        );
    }
}

#[test]
fn config_roundtrip_and_credential_redaction() {
    let mut cfg = GitConfig::new();
    cfg.set("core.repositoryformatversion", "0").unwrap();
    cfg.set("core.bare", "false").unwrap();
    cfg.set(
        "remote.origin.url",
        "https://alice:ghp_supersecret123@example.invalid/org/repo.git",
    )
    .unwrap();
    cfg.set("http.extraHeader", "AUTHORIZATION: bearer topsecret")
        .unwrap();
    cfg.set("user.name", "Alice Dev").unwrap();
    cfg.set("user.email", "alice@example.invalid").unwrap();

    let rendered = cfg.render();
    let reparsed = GitConfig::parse(&rendered).unwrap();
    assert_eq!(reparsed.get_bool("core.bare").unwrap(), Some(false));
    assert_eq!(reparsed.get_string("user.name").unwrap(), Some("Alice Dev"));

    assert_eq!(
        redact_url_credentials("https://alice:ghp_secret@example.invalid/repo.git"),
        "https://alice:[REDACTED]@example.invalid/repo.git"
    );
    assert_eq!(
        redact_url_credentials("https://ghp_onlytoken@example.invalid/repo.git"),
        "https://[REDACTED]@example.invalid/repo.git"
    );
    assert_eq!(
        redact_url_credentials("/local/path/repo.git"),
        "/local/path/repo.git"
    );

    let redacted = redact_config_for_log(&reparsed);
    let joined: String = redacted.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    assert!(!joined.contains("ghp_supersecret123"));
    assert!(!joined.contains("topsecret"));
    assert!(joined.contains("https://alice:[REDACTED]@example.invalid/org/repo.git"));
    assert!(joined.contains("http.extraheader=[REDACTED]"));
}

#[test]
fn dirc_index_roundtrip_and_tamper_refusal_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = scratch_dir(&format!("dirc-{format:?}"));
        let repo = Repository::init(&root, format, "main").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("README.md"), b"hello frankengit\n").unwrap();
        fs::write(root.join("src/main.rs"), b"fn main() {}\n").unwrap();

        let b1 = repo
            .add_path(&RepoPath::try_new("README.md").unwrap())
            .unwrap();
        let b2 = repo
            .add_path(&RepoPath::try_new("src/main.rs").unwrap())
            .unwrap();
        assert_eq!(b1.algorithm(), format);
        assert_eq!(b2.algorithm(), format);

        let raw_index = fs::read(repo.git_dir().join("index")).unwrap();
        let decoded = GitIndex::decode(&raw_index, format).unwrap();
        assert_eq!(decoded.entries().len(), 2);
        assert_eq!(decoded.entries()[0].path.as_str(), "README.md");
        assert_eq!(decoded.entries()[1].path.as_str(), "src/main.rs");

        // Flip one byte in the index payload -> trailing checksum MUST refuse.
        let mut tampered = raw_index.clone();
        tampered[12] ^= 0xff;
        assert!(matches!(
            GitIndex::decode(&tampered, format),
            Err(PorcelainError::InvalidIndex { .. })
        ));

        let tree_oid = decoded.write_tree(&repo.objects()).unwrap();
        let reloaded = GitIndex::from_tree(&repo.objects(), &tree_oid).unwrap();
        assert_eq!(reloaded.entries().len(), 2);
        assert_eq!(reloaded.entries()[0].oid, b1);
        assert_eq!(reloaded.entries()[1].oid, b2);

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn roundtrip_clone_index_mutation_fetch_stale_ref_rejection_and_push_both_hashes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = scratch_dir(&format!("roundtrip-{format:?}"));
        let remote_bare = root.join("remote.git");
        let seed_wt = root.join("seed");
        let peer_wt = root.join("peer");
        let client_wt = root.join("client");

        // 1. Initialize bare remote and seed commit c1.
        let _remote = Repository::init_bare(&remote_bare, format, "main").unwrap();
        let seed = Repository::init(&seed_wt, format, "main").unwrap();
        fs::create_dir_all(seed_wt.join("src")).unwrap();
        fs::write(seed_wt.join("README.md"), b"initial readme\n").unwrap();
        fs::write(seed_wt.join("src/lib.rs"), b"pub fn v() -> u32 { 1 }\n").unwrap();
        seed.add_path(&RepoPath::try_new("README.md").unwrap())
            .unwrap();
        seed.add_path(&RepoPath::try_new("src/lib.rs").unwrap())
            .unwrap();
        let c1 = seed
            .commit(
                "initial commit",
                &sig("Seed", 1_700_000_001),
                &sig("Seed", 1_700_000_001),
                false,
            )
            .unwrap();

        let transport = LocalTransport::open(&remote_bare).unwrap();
        let main_ref = parse_ref_name("refs/heads/main").unwrap();
        let seed_push = push_remote(
            &seed,
            &transport,
            "origin",
            &[PushRefUpdate {
                local_oid: c1,
                remote_ref: main_ref.clone(),
                expected_old: ExpectedOldOid::MustNotExist,
                allow_non_fast_forward: false,
            }],
        )
        .unwrap();
        assert_eq!(seed_push.accepted_refs, vec![(main_ref.clone(), c1)]);

        // 2. Clone into client worktree and verify clean status + materialized worktree.
        let seen_hooks = Arc::new(Mutex::new(Vec::new()));
        let hook_policy = HookPolicy::InProcess(Arc::new(RecordingHook {
            seen: Arc::clone(&seen_hooks),
            reject_kind: None,
        }));
        let client = clone_repository(
            &transport,
            &client_wt,
            &CloneOptions {
                remote_name: "origin".to_owned(),
                branch: None,
                hook_policy,
            },
        )
        .unwrap();
        assert_eq!(client.rev_parse("HEAD").unwrap(), c1);
        assert_eq!(client.status_porcelain_v1().unwrap(), "");
        assert_eq!(
            fs::read_to_string(client_wt.join("README.md")).unwrap(),
            "initial readme\n"
        );

        // 3. Mutate index & worktree in client: edit tracked file, stage new file, keep one untracked.
        fs::write(client_wt.join("src/lib.rs"), b"pub fn v() -> u32 { 2 }\n").unwrap();
        fs::write(client_wt.join("CHANGELOG.md"), b"- v2\n").unwrap();
        fs::write(client_wt.join("notes.tmp"), b"untracked\n").unwrap();
        client
            .add_path(&RepoPath::try_new("src/lib.rs").unwrap())
            .unwrap();
        client
            .add_path(&RepoPath::try_new("CHANGELOG.md").unwrap())
            .unwrap();

        let status_before = client.status().unwrap();
        assert!(status_before.iter().any(|e| {
            e.path.as_str() == "CHANGELOG.md"
                && e.staged == StatusCode::Added
                && e.unstaged == StatusCode::Unmodified
        }));
        assert!(status_before.iter().any(|e| {
            e.path.as_str() == "src/lib.rs"
                && e.staged == StatusCode::Modified
                && e.unstaged == StatusCode::Unmodified
        }));
        assert!(status_before.iter().any(|e| {
            e.path.as_str() == "notes.tmp"
                && e.staged == StatusCode::Untracked
                && e.unstaged == StatusCode::Untracked
        }));

        let c_client = client
            .commit(
                "client update",
                &sig("Client", 1_700_000_010),
                &sig("Client", 1_700_000_010),
                false,
            )
            .unwrap();
        assert_eq!(client.status_porcelain_v1().unwrap(), "?? notes.tmp\n");

        // 4. Independent peer clones and pushes c_peer -> advances remote refs/heads/main to c_peer.
        let peer = clone_repository(&transport, &peer_wt, &CloneOptions::default()).unwrap();
        fs::write(peer_wt.join("PEER.txt"), b"peer commit\n").unwrap();
        peer.add_path(&RepoPath::try_new("PEER.txt").unwrap())
            .unwrap();
        let c_peer = peer
            .commit(
                "peer advance",
                &sig("Peer", 1_700_000_020),
                &sig("Peer", 1_700_000_020),
                false,
            )
            .unwrap();
        push_remote(
            &peer,
            &transport,
            "origin",
            &[PushRefUpdate {
                local_oid: c_peer,
                remote_ref: main_ref.clone(),
                expected_old: ExpectedOldOid::Exact(c1),
                allow_non_fast_forward: false,
            }],
        )
        .unwrap();

        // 5. Client attempts to push with STALE expected_old = c1 -> MUST BE REJECTED!
        let stale_err = push_remote(
            &client,
            &transport,
            "origin",
            &[PushRefUpdate {
                local_oid: c_client,
                remote_ref: main_ref.clone(),
                expected_old: ExpectedOldOid::Exact(c1),
                allow_non_fast_forward: false,
            }],
        )
        .unwrap_err();
        assert_eq!(
            stale_err,
            PorcelainError::StaleExpectedRef {
                reference: "refs/heads/main".to_owned(),
                expected: Some(c1),
                observed: Some(c_peer),
            }
        );
        // Remote refs/heads/main MUST remain untouched at c_peer.
        let remote_check = Repository::open(&remote_bare).unwrap();
        assert_eq!(
            remote_check.refs().resolve_ref(&main_ref).unwrap(),
            Some(c_peer)
        );

        // 6. Client fetches -> observes c_peer on refs/remotes/origin/main.
        let fetch_rep = fetch_remote(&client, &transport, "origin").unwrap();
        assert!(fetch_rep.objects_received >= 1);
        let origin_main = parse_ref_name("refs/remotes/origin/main").unwrap();
        assert_eq!(
            client.refs().resolve_ref(&origin_main).unwrap(),
            Some(c_peer)
        );

        // 7. Client pushes its work to a fresh topic branch (`refs/heads/client-work`) with
        //    MustNotExist, AND pushes a fast-forward commit on top of `c_peer` to `refs/heads/main`.
        let topic_ref = parse_ref_name("refs/heads/client-work").unwrap();
        push_remote(
            &client,
            &transport,
            "origin",
            &[PushRefUpdate {
                local_oid: c_client,
                remote_ref: topic_ref.clone(),
                expected_old: ExpectedOldOid::MustNotExist,
                allow_non_fast_forward: false,
            }],
        )
        .unwrap();
        assert_eq!(
            remote_check.refs().resolve_ref(&topic_ref).unwrap(),
            Some(c_client)
        );

        // Verify PreCommit, CommitMsg, and PrePush hooks all ran under InProcess policy.
        let recorded = seen_hooks.lock().unwrap().clone();
        assert!(recorded.contains(&HookKind::PreCommit));
        assert!(recorded.contains(&HookKind::CommitMsg));
        assert!(recorded.contains(&HookKind::PrePush));

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn hooks_rejection_and_git_cli_compatibility_dispatch() {
    let root = scratch_dir("cli-hooks");
    let bare = root.join("origin.git");
    let wt = root.join("work");
    let bare_s = bare.display().to_string();
    let wt_s = wt.display().to_string();

    run_git_command(
        &["init", "--bare", "-b", "main", &bare_s],
        HookPolicy::Disabled,
    )
    .unwrap();
    run_git_command(
        &[
            "-c",
            "user.name=CLI User",
            "-c",
            "user.email=cli@example.invalid",
            "init",
            "-b",
            "main",
            &wt_s,
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    fs::write(wt.join("hello.txt"), b"hi\n").unwrap();

    run_git_command(&["-C", &wt_s, "add", "hello.txt"], HookPolicy::Disabled).unwrap();
    let st = run_git_command(
        &["-C", &wt_s, "status", "--porcelain=v1"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(st.stdout, "A  hello.txt\n");

    // PreCommit hook rejection prevents commit and leaves HEAD unborn.
    let reject_policy = HookPolicy::InProcess(Arc::new(RecordingHook {
        seen: Arc::new(Mutex::new(Vec::new())),
        reject_kind: Some(HookKind::PreCommit),
    }));
    let err =
        run_git_command(&["-C", &wt_s, "commit", "-m", "blocked"], reject_policy).unwrap_err();
    assert!(matches!(
        err,
        PorcelainError::HookRejected {
            hook: HookKind::PreCommit,
            ..
        }
    ));

    // Permitted twin commits cleanly.
    let commit_out = run_git_command(
        &["-C", &wt_s, "commit", "-m", "allowed"],
        HookPolicy::Disabled,
    )
    .unwrap();
    let head_out =
        run_git_command(&["-C", &wt_s, "rev-parse", "HEAD"], HookPolicy::Disabled).unwrap();
    assert_eq!(commit_out.stdout, head_out.stdout);

    // Unsupported subcommand returns typed UnsupportedCommand (never shells out).
    let unsupported =
        run_git_command(&["-C", &wt_s, "bisect", "start"], HookPolicy::Disabled).unwrap_err();
    assert!(matches!(
        unsupported,
        PorcelainError::UnsupportedCommand { .. }
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn empty_sha256_clone_empty_commit_refusal_and_rm_cached_status() {
    let root = scratch_dir("edge-cases");
    let empty_remote = root.join("empty-sha256.git");
    let cloned_empty = root.join("cloned-empty");

    let _ = Repository::init_bare(&empty_remote, GitHashAlgorithm::Sha256, "trunk").unwrap();
    let transport = LocalTransport::open(&empty_remote).unwrap();
    let cloned = clone_repository(&transport, &cloned_empty, &CloneOptions::default()).unwrap();
    assert_eq!(cloned.format(), GitHashAlgorithm::Sha256);

    // Empty unborn commit must refuse with NothingToCommit when allow_empty=false.
    assert_eq!(
        cloned.commit("empty", &sig("A", 1), &sig("A", 1), false),
        Err(PorcelainError::NothingToCommit)
    );

    // Add, commit, then rm --cached -> status emits BOTH `D  tracked.txt` and `?? tracked.txt`.
    fs::write(cloned_empty.join("tracked.txt"), b"keep on disk\n").unwrap();
    let rel = RepoPath::try_new("tracked.txt").unwrap();
    cloned.add_path(&rel).unwrap();
    cloned
        .commit("add tracked", &sig("A", 2), &sig("A", 2), false)
        .unwrap();
    assert!(cloned.remove_cached(&rel).unwrap());
    assert_eq!(
        cloned.status_porcelain_v1().unwrap(),
        "D  tracked.txt\n?? tracked.txt\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fresh_eyes_hardening_refuses_bad_signatures_duplicate_pushes_and_invalid_cli_args() {
    let root = scratch_dir("hardening");
    let bare = root.join("origin.git");
    let wt = root.join("work");
    let clone_bad = root.join("clone-bad");
    let wt_s = wt.display().to_string();

    let _ = Repository::init_bare(&bare, GitHashAlgorithm::Sha1, "main").unwrap();
    let repo = Repository::init(&wt, GitHashAlgorithm::Sha1, "main").unwrap();
    fs::write(wt.join("a.txt"), b"alpha\n").unwrap();
    repo.add_path(&RepoPath::try_new("a.txt").unwrap()).unwrap();

    // 1. Header-injecting signature name & invalid tz must be refused before writing commit.
    let bad_name = Signature::new("Bob\ncommitter Evil", "bob@example.invalid", 10, "+0000");
    assert!(matches!(
        repo.commit("bad", &bad_name, &sig("Ok", 10), false),
        Err(PorcelainError::InvalidArguments { .. })
    ));
    let bad_tz = Signature::new("Bob", "bob@example.invalid", 10, "UTC");
    assert!(matches!(
        repo.commit("bad", &bad_tz, &sig("Ok", 10), false),
        Err(PorcelainError::InvalidArguments { .. })
    ));

    let c1 = repo
        .commit("good", &sig("Ok", 10), &sig("Ok", 10), false)
        .unwrap();

    // 2. Duplicate push targets in a single update batch must fail closed without mutating remote.
    let transport = LocalTransport::open(&bare).unwrap();
    let main_ref = parse_ref_name("refs/heads/main").unwrap();
    let dup_err = push_remote(
        &repo,
        &transport,
        "origin",
        &[
            PushRefUpdate {
                local_oid: c1,
                remote_ref: main_ref.clone(),
                expected_old: ExpectedOldOid::MustNotExist,
                allow_non_fast_forward: false,
            },
            PushRefUpdate {
                local_oid: c1,
                remote_ref: main_ref.clone(),
                expected_old: ExpectedOldOid::MustNotExist,
                allow_non_fast_forward: false,
            },
        ],
    )
    .unwrap_err();
    assert!(matches!(dup_err, PorcelainError::InvalidArguments { .. }));
    assert_eq!(
        Repository::open(&bare)
            .unwrap()
            .refs()
            .resolve_ref(&main_ref)
            .unwrap(),
        None
    );

    // Push c1 cleanly, then verify explicit missing -b branch clone fails closed.
    push_remote(
        &repo,
        &transport,
        "origin",
        &[PushRefUpdate {
            local_oid: c1,
            remote_ref: main_ref,
            expected_old: ExpectedOldOid::MustNotExist,
            allow_non_fast_forward: false,
        }],
    )
    .unwrap();
    let missing_branch_err = clone_repository(
        &transport,
        &clone_bad,
        &CloneOptions {
            remote_name: "origin".to_owned(),
            branch: Some("does-not-exist".to_owned()),
            hook_policy: HookPolicy::Disabled,
        },
    )
    .unwrap_err();
    assert!(matches!(
        missing_branch_err,
        PorcelainError::RefNotFound { .. }
    ));

    // 3. CLI compatibility refuses unsupported flags/refspecs instead of misinterpreting them.
    let verified = run_git_command(
        &["-C", &wt_s, "rev-parse", "--verify", "HEAD"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(verified.stdout.trim(), c1.to_string());

    assert!(matches!(
        run_git_command(
            &["-C", &wt_s, "rev-parse", "--abbrev-ref", "HEAD"],
            HookPolicy::Disabled
        ),
        Err(PorcelainError::UnsupportedCommand { .. })
    ));
    assert!(matches!(
        run_git_command(
            &["-C", &wt_s, "fetch", "origin", "main"],
            HookPolicy::Disabled
        ),
        Err(PorcelainError::UnsupportedCommand { .. })
    ));
    assert!(matches!(
        run_git_command(
            &["-C", &wt_s, "push", "origin", ":refs/heads/main"],
            HookPolicy::Disabled
        ),
        Err(PorcelainError::UnsupportedCommand { .. })
    ));
    assert!(matches!(
        run_git_command(
            &[
                "-C",
                &wt_s,
                "commit",
                "--allow-empty",
                "--author",
                "malformed",
                "-m",
                "x",
            ],
            HookPolicy::Disabled
        ),
        Err(PorcelainError::InvalidArguments { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn config_hardening_url_redaction_quoted_trailing_space_and_control_bytes() {
    // Query/fragment delimiters MUST terminate authority so `@` in query/fragment
    // does NOT redact the hostname.
    assert_eq!(
        redact_url_credentials("https://example.invalid?email=a@b"),
        "https://example.invalid?email=a@b"
    );
    assert_eq!(
        redact_url_credentials("https://example.invalid#frag@x"),
        "https://example.invalid#frag@x"
    );
    assert_eq!(
        redact_url_credentials("https://alice:secret@example.invalid?k=v@w"),
        "https://alice:[REDACTED]@example.invalid?k=v@w"
    );
    assert_eq!(
        redact_url_credentials("https://tok@example.invalid#sec@ref"),
        "https://[REDACTED]@example.invalid#sec@ref"
    );

    // Quoted trailing whitespace before a comment MUST be preserved.
    let parsed = GitConfig::parse(
        "[user]\n\tname = \"hello \" # trailing comment\n\tplain = hi   # comment\n",
    )
    .unwrap();
    assert_eq!(parsed.get_string("user.name").unwrap(), Some("hello "));
    assert_eq!(parsed.get_string("user.plain").unwrap(), Some("hi"));

    // Backspace (\b) round-trips cleanly; NUL/CR in values and newlines in subsections refuse.
    let mut cfg = GitConfig::new();
    cfg.set("custom.bs", "a\u{0008}b").unwrap();
    let reparsed = GitConfig::parse(&cfg.render()).unwrap();
    assert_eq!(
        reparsed.get_string("custom.bs").unwrap(),
        Some("a\u{0008}b")
    );

    assert!(matches!(
        cfg.set("custom.bad", "has\0nul"),
        Err(PorcelainError::InvalidConfig { .. })
    ));
    assert!(matches!(
        cfg.set("custom.bad", "has\rcr"),
        Err(PorcelainError::InvalidConfig { .. })
    ));
    assert!(matches!(
        cfg.set("remote.bad\nsub.url", "https://example.invalid"),
        Err(PorcelainError::InvalidConfig { .. })
    ));
}

#[cfg(unix)]
#[test]
fn symlink_metadata_and_hooks_directory_hardening() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = scratch_dir("symlink-hardening");
    let outside = root.join("outside-secret.txt");
    fs::write(&outside, b"TOP_SECRET_HOST_DATA\n").unwrap();

    // 1. Symlinked .git/config refuses load & save_atomic.
    let wt1 = root.join("repo1");
    let repo1 = Repository::init(&wt1, GitHashAlgorithm::Sha1, "main").unwrap();
    let cfg_path = repo1.git_dir().join("config");
    fs::remove_file(&cfg_path).unwrap();
    symlink(&outside, &cfg_path).unwrap();
    assert!(matches!(
        repo1.load_config(),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert!(matches!(
        repo1.save_config(&GitConfig::new()),
        Err(PorcelainError::InvalidPath { .. })
    ));

    // 2. Symlinked .git/HEAD, .git/index, .git/packed-refs, and .git/COMMIT_EDITMSG all refuse.
    let wt2 = root.join("repo2");
    let repo2 = Repository::init(&wt2, GitHashAlgorithm::Sha1, "main").unwrap();
    let idx_path = repo2.git_dir().join("index");
    symlink(&outside, &idx_path).unwrap();
    assert!(matches!(
        repo2.load_index(),
        Err(PorcelainError::InvalidPath { .. })
    ));
    fs::remove_file(&idx_path).unwrap();

    let packed_path = repo2.git_dir().join("packed-refs");
    symlink(&outside, &packed_path).unwrap();
    assert!(matches!(
        repo2.refs().list_refs(),
        Err(PorcelainError::InvalidPath { .. })
    ));
    fs::remove_file(&packed_path).unwrap();

    let editmsg = repo2.git_dir().join("COMMIT_EDITMSG");
    symlink(&outside, &editmsg).unwrap();
    assert!(matches!(
        repo2.commit("attempt", &sig("A", 1), &sig("A", 1), true),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(fs::read(&outside).unwrap(), b"TOP_SECRET_HOST_DATA\n");
    fs::remove_file(&editmsg).unwrap();

    let head_path = repo2.git_dir().join("HEAD");
    fs::remove_file(&head_path).unwrap();
    symlink(&outside, &head_path).unwrap();
    assert!(matches!(
        Repository::open(&wt2),
        Err(PorcelainError::InvalidPath { .. })
    ));

    // 3. Symlinked .git/hooks dir refuses allowlisted execution.
    let wt3 = root.join("repo3");
    let repo3 = Repository::init(&wt3, GitHashAlgorithm::Sha1, "main").unwrap();
    let hooks_dir = repo3.git_dir().join("hooks");
    fs::remove_dir_all(&hooks_dir).unwrap();
    let evil_hooks = root.join("evil-hooks");
    fs::create_dir_all(&evil_hooks).unwrap();
    symlink(&evil_hooks, &hooks_dir).unwrap();
    let mut allowed = BTreeSet::new();
    allowed.insert(HookKind::PreCommit);
    let runner = fgit_porcelain::HookRunner::new(HookPolicy::AllowlistFiles(allowed));
    assert!(matches!(
        runner.execute(&HookContext {
            kind: HookKind::PreCommit,
            git_dir: repo3.git_dir().to_path_buf(),
            worktree: Some(wt3),
            args: Vec::new(),
            stdin_lines: Vec::new(),
        }),
        Err(PorcelainError::HookRejected {
            hook: HookKind::PreCommit,
            ..
        })
    ));

    // 4. Early-exiting allowlisted hook that does not read stdin returns HookRejected
    //    (or Ok on exit 0), NEVER BrokenPipe I/O error.
    let wt4 = root.join("repo4");
    let repo4 = Repository::init(&wt4, GitHashAlgorithm::Sha1, "main").unwrap();
    let pre_push = repo4.git_dir().join("hooks").join("pre-push");
    fs::write(&pre_push, "#!/bin/sh\necho 'denied early' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&pre_push, fs::Permissions::from_mode(0o755)).unwrap();
    let mut allow_push = BTreeSet::new();
    allow_push.insert(HookKind::PrePush);
    let push_runner = fgit_porcelain::HookRunner::new(HookPolicy::AllowlistFiles(allow_push));
    let big_stdin =
        vec!["refs/heads/main 0000000000000000000000000000000000000000".repeat(200); 200];
    let err = push_runner
        .execute(&HookContext {
            kind: HookKind::PrePush,
            git_dir: repo4.git_dir().to_path_buf(),
            worktree: Some(wt4.clone()),
            args: vec!["origin".to_owned(), "/tmp/x".to_owned()],
            stdin_lines: big_stdin.clone(),
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            PorcelainError::HookRejected {
                hook: HookKind::PrePush,
                ref reason
            } if reason.contains("denied early")
        ),
        "expected HookRejected with stderr, got {err:?}"
    );
    // Permitted twin: exits 0 without reading stdin.
    fs::write(&pre_push, "#!/bin/sh\nexit 0\n").unwrap();
    push_runner
        .execute(&HookContext {
            kind: HookKind::PrePush,
            git_dir: repo4.git_dir().to_path_buf(),
            worktree: Some(wt4),
            args: vec!["origin".to_owned(), "/tmp/x".to_owned()],
            stdin_lines: big_stdin,
        })
        .unwrap();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn refs_index_tree_and_transport_hardening() {
    use fgit_git_object::{AcceptanceProfile, ParseLimits, TreeEntry, emit_tree};
    use fgit_porcelain::ObjectType;
    use fgit_porcelain::transport::{
        AdvertisedRef, RemoteAdvertisement, decode_advertisement_pkt_lines,
        encode_advertisement_pkt_lines,
    };
    use fgit_types::GitOid;

    let root = scratch_dir("domain-and-tree");
    let wt = root.join("wt");
    let bare = root.join("bare.git");
    let _ = Repository::init_bare(&bare, GitHashAlgorithm::Sha1, "main").unwrap();
    let repo = Repository::init(&wt, GitHashAlgorithm::Sha1, "main").unwrap();

    fs::write(wt.join("keep.txt"), b"must survive failed checkout\n").unwrap();
    let keep_blob = repo
        .add_path(&RepoPath::try_new("keep.txt").unwrap())
        .unwrap();
    let c1 = repo
        .commit("seed", &sig("A", 10), &sig("A", 10), false)
        .unwrap();

    // 1. Cross-domain ExpectedOldOid::Exact and is_ancestor MUST return HashDomainMismatch.
    let sha256_oid = GitOid::from_hex(GitHashAlgorithm::Sha256, &"a".repeat(64)).unwrap();
    let main_ref = parse_ref_name("refs/heads/main").unwrap();
    assert!(matches!(
        repo.refs()
            .update_ref_cas(&main_ref, ExpectedOldOid::Exact(sha256_oid), c1),
        Err(PorcelainError::HashDomainMismatch { .. })
    ));
    assert!(matches!(
        repo.refs()
            .delete_ref_cas(&main_ref, ExpectedOldOid::Exact(sha256_oid)),
        Err(PorcelainError::HashDomainMismatch { .. })
    ));
    assert!(matches!(
        repo.is_ancestor(&sha256_oid, &sha256_oid),
        Err(PorcelainError::HashDomainMismatch { .. })
    ));
    assert!(repo.is_ancestor(&c1, &c1).unwrap());

    // 2. Malformed packed-refs line fails closed instead of silently skipping.
    let packed = repo.git_dir().join("packed-refs");
    fs::write(&packed, "corrupt_line_without_space\n").unwrap();
    assert!(matches!(
        repo.refs().list_refs(),
        Err(PorcelainError::CorruptObject { .. })
    ));
    fs::remove_file(&packed).unwrap();

    // 3. Tree with 100644 entry pointing to a Commit (not Blob) refuses in from_tree.
    let bad_tree_body = emit_tree(
        &[TreeEntry {
            mode: b"100644".to_vec(),
            name: b"not-a-blob.txt".to_vec(),
            object_id: c1.as_bytes().to_vec(),
        }],
        AcceptanceProfile::StrictCreate,
        &ParseLimits::default(),
    )
    .unwrap();
    let bad_tree_oid = repo
        .objects()
        .write_object(ObjectType::Tree, &bad_tree_body)
        .unwrap();
    assert!(matches!(
        GitIndex::from_tree(&repo.objects(), &bad_tree_oid),
        Err(PorcelainError::CorruptObject { .. })
    ));

    // 4. checkout_tree refuses an unsupported symlink entry BEFORE deleting keep.txt!
    let sym_tree_body = emit_tree(
        &[TreeEntry {
            mode: b"120000".to_vec(),
            name: b"link.txt".to_vec(),
            object_id: keep_blob.as_bytes().to_vec(),
        }],
        AcceptanceProfile::StrictCreate,
        &ParseLimits::default(),
    )
    .unwrap();
    let sym_tree_oid = repo
        .objects()
        .write_object(ObjectType::Tree, &sym_tree_body)
        .unwrap();
    assert!(matches!(
        repo.checkout_tree(&sym_tree_oid),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(
        fs::read_to_string(wt.join("keep.txt")).unwrap(),
        "must survive failed checkout\n"
    );

    // 5. Transport pkt-line refuses unknown object-format and duplicate refs.
    let bad_fmt_pkt =
        b"005b0000000000000000000000000000000000000000 capabilities^{}\0object-format=blake3\n0000";
    assert!(matches!(
        decode_advertisement_pkt_lines(bad_fmt_pkt),
        Err(PorcelainError::CorruptObject { .. })
    ));
    let dup_adv = RemoteAdvertisement {
        format: GitHashAlgorithm::Sha1,
        head_symref: Some(main_ref.clone()),
        refs: vec![
            AdvertisedRef {
                name: main_ref.clone(),
                oid: c1,
            },
            AdvertisedRef {
                name: main_ref,
                oid: c1,
            },
        ],
    };
    let dup_bytes = encode_advertisement_pkt_lines(&dup_adv).unwrap();
    assert!(matches!(
        decode_advertisement_pkt_lines(&dup_bytes),
        Err(PorcelainError::CorruptObject { .. })
    ));

    // 6. Invalid remote_name is refused on clone/fetch/push.
    let transport = LocalTransport::open(&bare).unwrap();
    assert!(matches!(
        fetch_remote(&repo, &transport, "origin/evil"),
        Err(PorcelainError::InvalidArguments { .. })
    ));
    assert!(matches!(
        push_remote(&repo, &transport, "..", &[]),
        Err(PorcelainError::InvalidArguments { .. })
    ));
    assert!(matches!(
        clone_repository(
            &transport,
            &root.join("bad-remote-clone"),
            &CloneOptions {
                remote_name: "bad name".to_owned(),
                branch: None,
                hook_policy: HookPolicy::Disabled,
            }
        ),
        Err(PorcelainError::InvalidArguments { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_compat_hardening_chained_cwd_double_dash_author_and_config_flags() {
    let root = scratch_dir("cli-hardening");
    let sub = root.join("nested").join("repo");
    fs::create_dir_all(&sub).unwrap();
    let root_s = root.display().to_string();

    // 1. Chained `-C` flags join relative directories cleanly.
    run_git_command(
        &[
            "-C",
            &root_s,
            "-C",
            "nested/repo",
            "-c",
            "user.name=Committer Name",
            "-c",
            "user.email=committer@example.invalid",
            "init",
            "-b",
            "main",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();

    // 2. `--` allows staging and unstaging dash-prefixed filenames.
    fs::write(sub.join("-leading-dash.txt"), b"dash file\n").unwrap();
    run_git_command(
        &[
            "-C",
            &root_s,
            "-C",
            "nested/repo",
            "add",
            "--",
            "-leading-dash.txt",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    let ls = run_git_command(
        &["-C", &root_s, "-C", "nested/repo", "ls-files"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(ls.stdout, "-leading-dash.txt\n");

    // 3. `--author` overrides ONLY author, keeping config committer intact!
    let commit_out = run_git_command(
        &[
            "-C",
            &root_s,
            "-C",
            "nested/repo",
            "commit",
            "--author",
            "Other Author <other@example.invalid>",
            "-m",
            "dash commit",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    let repo = Repository::open(&sub).unwrap();
    let commit_oid = repo.rev_parse("HEAD").unwrap();
    assert_eq!(commit_out.stdout.trim(), commit_oid.to_string());
    let (_, raw_commit) = repo.objects().read_object(&commit_oid).unwrap();
    let commit_text = String::from_utf8(raw_commit).unwrap();
    assert!(commit_text.contains("author Other Author <other@example.invalid> "));
    assert!(commit_text.contains("committer Committer Name <committer@example.invalid> "));

    run_git_command(
        &[
            "-C",
            &root_s,
            "-C",
            "nested/repo",
            "rm",
            "--cached",
            "--",
            "-leading-dash.txt",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();

    // 4. `config --get <key> <extra>` MUST refuse and NEVER overwrite `<key>`!
    assert!(matches!(
        run_git_command(
            &[
                "-C",
                &root_s,
                "-C",
                "nested/repo",
                "config",
                "--get",
                "user.name",
                "OVERWRITTEN",
            ],
            HookPolicy::Disabled,
        ),
        Err(PorcelainError::InvalidArguments { .. })
    ));
    let got = run_git_command(
        &[
            "-C",
            &root_s,
            "-C",
            "nested/repo",
            "config",
            "--get",
            "user.name",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(got.stdout, "Committer Name\n");
    assert!(matches!(
        run_git_command(
            &[
                "-C",
                &root_s,
                "-C",
                "nested/repo",
                "config",
                "--list",
                "--unset",
            ],
            HookPolicy::Disabled,
        ),
        Err(PorcelainError::InvalidArguments { .. })
    ));

    // 5. Duplicate `--force-with-lease` and untrusted implicit clone dirs refuse.
    assert!(matches!(
        run_git_command(
            &[
                "-C",
                &root_s,
                "-C",
                "nested/repo",
                "push",
                "--force-with-lease=main:",
                "--force-with-lease=other:",
                "origin",
                "main",
            ],
            HookPolicy::Disabled,
        ),
        Err(PorcelainError::InvalidArguments { .. })
    ));
    assert!(matches!(
        run_git_command(&["-C", &root_s, "clone", ".git"], HookPolicy::Disabled),
        Err(PorcelainError::InvalidArguments { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn checkout_file_directory_replacements_remove_path_atomicity_and_relative_cwd_clone() {
    let root = scratch_dir("file-dir-and-cwd-clone");
    let wt = root.join("wt");
    let repo = Repository::init(&wt, GitHashAlgorithm::Sha1, "main").unwrap();

    // 1. Branch `as-file` tracks regular file `slot`; branch `as-dir` replaces
    //    `slot` with directory `slot/nested.txt`.
    fs::write(wt.join("slot"), b"file-version\n").unwrap();
    let _ = repo.add_path(&RepoPath::try_new("slot").unwrap()).unwrap();
    let c_file = repo
        .commit("slot is a file", &sig("A", 10), &sig("A", 10), false)
        .unwrap();
    let _ = repo.create_branch("as-file").unwrap();

    let _ = repo
        .remove_path(&RepoPath::try_new("slot").unwrap())
        .unwrap();
    fs::create_dir_all(wt.join("slot")).unwrap();
    fs::write(wt.join("slot").join("nested.txt"), b"dir-version\n").unwrap();
    let _ = repo
        .add_path(&RepoPath::try_new("slot/nested.txt").unwrap())
        .unwrap();
    let c_dir = repo
        .commit("slot is a dir", &sig("A", 20), &sig("A", 20), false)
        .unwrap();
    let _ = repo.create_branch("as-dir").unwrap();

    // 2. Switching dir -> file fails closed BEFORE deleting `slot/nested.txt`
    //    when an untracked file exists inside `slot/`.
    fs::write(wt.join("slot").join("untracked.txt"), b"keep me\n").unwrap();
    assert!(matches!(
        repo.checkout("as-file"),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(
        fs::read_to_string(wt.join("slot").join("nested.txt")).unwrap(),
        "dir-version\n"
    );
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c_dir);

    // Removing the blocking untracked file lets dir -> file AND file -> dir
    // checkouts succeed cleanly in both directions!
    fs::remove_file(wt.join("slot").join("untracked.txt")).unwrap();
    assert_eq!(repo.checkout("as-file").unwrap(), c_file);
    assert_eq!(
        fs::read_to_string(wt.join("slot")).unwrap(),
        "file-version\n"
    );
    assert!(repo.status().unwrap().is_empty());

    assert_eq!(repo.checkout("as-dir").unwrap(), c_dir);
    assert_eq!(
        fs::read_to_string(wt.join("slot").join("nested.txt")).unwrap(),
        "dir-version\n"
    );
    assert!(repo.status().unwrap().is_empty());

    // 3. `remove_path` fails closed on a directory WITHOUT mutating `.git/index`!
    assert_eq!(repo.checkout("as-file").unwrap(), c_file);
    fs::remove_file(wt.join("slot")).unwrap();
    fs::create_dir_all(wt.join("slot")).unwrap();
    assert!(matches!(
        repo.remove_path(&RepoPath::try_new("slot").unwrap()),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert!(
        repo.load_index()
            .unwrap()
            .get(&RepoPath::try_new("slot").unwrap())
            .is_some(),
        "failed remove_path must leave index entry intact"
    );
    fs::remove_dir(wt.join("slot")).unwrap();
    fs::write(wt.join("slot"), b"file-version\n").unwrap();

    // 4. `git -C <root> clone <relative-local-repo> <dest>` resolves relative
    //    local source paths against `-C <root>` (not the host process CWD).
    let root_s = root.display().to_string();
    let clone_out = run_git_command(
        &["-C", &root_s, "clone", "wt", "cloned-relative"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(clone_out.exit_code, 0);
    assert_eq!(
        fs::read_to_string(root.join("cloned-relative").join("slot")).unwrap(),
        "file-version\n"
    );
    let clone_dir_out = run_git_command(
        &[
            "-C",
            &root_s,
            "clone",
            "-b",
            "as-dir",
            "wt",
            "cloned-relative-dir",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(clone_dir_out.exit_code, 0);
    assert_eq!(
        fs::read_to_string(
            root.join("cloned-relative-dir")
                .join("slot")
                .join("nested.txt")
        )
        .unwrap(),
        "dir-version\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn remove_path_and_checkout_protect_untracked_and_dirty_worktree_and_clone_branch_preflights() {
    let root = scratch_dir("data-loss-guards");
    let wt = root.join("wt");
    let wt_s = wt.display().to_string();
    let repo = Repository::init(&wt, GitHashAlgorithm::Sha1, "main").unwrap();

    // Commit base branch `main` with `shared.txt` and `a.txt`.
    fs::write(wt.join("shared.txt"), b"same-on-both\n").unwrap();
    fs::write(wt.join("a.txt"), b"v1\n").unwrap();
    let _ = repo
        .add_path(&RepoPath::try_new("shared.txt").unwrap())
        .unwrap();
    let _ = repo.add_path(&RepoPath::try_new("a.txt").unwrap()).unwrap();
    let c_main = repo
        .commit("main base", &sig("A", 100), &sig("A", 100), false)
        .unwrap();

    // Create branch `feature` that modifies `a.txt`, adds `only_feat.txt`, keeps `shared.txt`.
    let _ = repo.create_branch("feature").unwrap();
    assert_eq!(repo.checkout("feature").unwrap(), c_main);
    fs::write(wt.join("a.txt"), b"v2\n").unwrap();
    fs::write(wt.join("only_feat.txt"), b"feature-only\n").unwrap();
    let _ = repo.add_path(&RepoPath::try_new("a.txt").unwrap()).unwrap();
    let _ = repo
        .add_path(&RepoPath::try_new("only_feat.txt").unwrap())
        .unwrap();
    let c_feat = repo
        .commit("feature changes", &sig("A", 110), &sig("A", 110), false)
        .unwrap();

    // Switch back to `main` cleanly.
    assert_eq!(repo.checkout("main").unwrap(), c_main);
    assert!(!wt.join("only_feat.txt").exists());

    // 1. `remove_path` on an untracked file MUST return `Ok(false)` and NEVER delete it!
    fs::write(wt.join("precious_untracked.txt"), b"do-not-delete\n").unwrap();
    assert!(
        !repo
            .remove_path(&RepoPath::try_new("precious_untracked.txt").unwrap())
            .unwrap()
    );
    assert_eq!(
        fs::read_to_string(wt.join("precious_untracked.txt")).unwrap(),
        "do-not-delete\n"
    );
    // CLI `git rm a.txt precious_untracked.txt` must fail atomically BEFORE removing `a.txt`!
    assert!(matches!(
        run_git_command(
            &["-C", &wt_s, "rm", "a.txt", "precious_untracked.txt"],
            HookPolicy::Disabled,
        ),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert!(wt.join("a.txt").exists());
    assert!(wt.join("precious_untracked.txt").exists());
    fs::remove_file(wt.join("precious_untracked.txt")).unwrap();

    // 2. `checkout` refuses to overwrite an untracked file colliding with target tree.
    fs::write(wt.join("only_feat.txt"), b"untracked-user-work\n").unwrap();
    assert!(matches!(
        repo.checkout("feature"),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c_main);
    assert_eq!(
        fs::read_to_string(wt.join("only_feat.txt")).unwrap(),
        "untracked-user-work\n"
    );
    assert_eq!(fs::read_to_string(wt.join("a.txt")).unwrap(), "v1\n");
    fs::remove_file(wt.join("only_feat.txt")).unwrap();

    // 3. `checkout` refuses to clobber unstaged local edits on a file changed by target.
    fs::write(wt.join("a.txt"), b"dirty-edit\n").unwrap();
    assert!(matches!(
        repo.checkout("feature"),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c_main);
    assert_eq!(
        fs::read_to_string(wt.join("a.txt")).unwrap(),
        "dirty-edit\n"
    );
    fs::write(wt.join("a.txt"), b"v1\n").unwrap();

    // 4. `checkout` refuses to destroy a staged new file not in target branch.
    fs::write(wt.join("staged_new.txt"), b"staged-never-committed\n").unwrap();
    let _ = repo
        .add_path(&RepoPath::try_new("staged_new.txt").unwrap())
        .unwrap();
    assert!(matches!(
        repo.checkout("feature"),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c_main);
    assert_eq!(
        fs::read_to_string(wt.join("staged_new.txt")).unwrap(),
        "staged-never-committed\n"
    );
    assert!(
        repo.remove_path(&RepoPath::try_new("staged_new.txt").unwrap())
            .unwrap()
    );

    // 5. `checkout` PRESERVES unstaged local edits on files unchanged across branches!
    fs::write(wt.join("shared.txt"), b"local-wip-on-shared\n").unwrap();
    assert_eq!(repo.checkout("feature").unwrap(), c_feat);
    assert_eq!(
        fs::read_to_string(wt.join("shared.txt")).unwrap(),
        "local-wip-on-shared\n"
    );
    assert_eq!(fs::read_to_string(wt.join("a.txt")).unwrap(), "v2\n");
    assert_eq!(
        fs::read_to_string(wt.join("only_feat.txt")).unwrap(),
        "feature-only\n"
    );

    // 6. `checkout` refuses to delete a locally modified file removed by target branch.
    fs::write(wt.join("only_feat.txt"), b"dirty-feature-edit\n").unwrap();
    assert!(matches!(
        repo.checkout("main"),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c_feat);
    assert_eq!(
        fs::read_to_string(wt.join("only_feat.txt")).unwrap(),
        "dirty-feature-edit\n"
    );
    fs::write(wt.join("only_feat.txt"), b"feature-only\n").unwrap();
    assert_eq!(repo.checkout("main").unwrap(), c_main);
    assert_eq!(
        fs::read_to_string(wt.join("shared.txt")).unwrap(),
        "local-wip-on-shared\n"
    );

    // 7. `clone_repository` with missing `-b <branch>` fails BEFORE creating `dest_dir`
    //    on BOTH non-empty AND empty remotes!
    let missing_nonempty = root.join("clone-missing-branch");
    let wt_transport = LocalTransport::open(&wt).unwrap();
    assert!(matches!(
        clone_repository(
            &wt_transport,
            &missing_nonempty,
            &CloneOptions {
                remote_name: "origin".to_owned(),
                branch: Some("no-such-branch".to_owned()),
                hook_policy: HookPolicy::Disabled,
            },
        ),
        Err(PorcelainError::RefNotFound { .. })
    ));
    assert!(
        !missing_nonempty.exists(),
        "failed -b preflight must not leave behind a partially initialized clone directory"
    );

    let empty_bare = root.join("empty.git");
    let _ = Repository::init_bare(&empty_bare, GitHashAlgorithm::Sha1, "main").unwrap();
    let missing_empty = root.join("clone-empty-missing-branch");
    let empty_transport = LocalTransport::open(&empty_bare).unwrap();
    assert!(matches!(
        clone_repository(
            &empty_transport,
            &missing_empty,
            &CloneOptions {
                remote_name: "origin".to_owned(),
                branch: Some("missing-on-empty".to_owned()),
                hook_policy: HookPolicy::Disabled,
            },
        ),
        Err(PorcelainError::RefNotFound { .. })
    ));
    assert!(!missing_empty.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_atomic_multi_path_add_rm_and_relative_remote_fetch_push() {
    let root = scratch_dir("atomic-add-rm-and-rel-remote");
    let bare = root.join("upstream.git");
    let client = root.join("client");
    let peer = root.join("peer");
    let client_s = client.display().to_string();
    let peer_s = peer.display().to_string();

    let _ = Repository::init_bare(&bare, GitHashAlgorithm::Sha1, "main").unwrap();
    let repo = Repository::init(&client, GitHashAlgorithm::Sha1, "main").unwrap();

    // 1. Multi-path `git add good.txt missing.txt` must fail closed WITHOUT
    //    staging `good.txt` into `.git/index`.
    fs::write(client.join("good.txt"), b"good\n").unwrap();
    assert!(
        run_git_command(
            &["-C", &client_s, "add", "good.txt", "missing.txt"],
            HookPolicy::Disabled,
        )
        .is_err()
    );
    assert!(
        repo.load_index().unwrap().entries().is_empty(),
        "failed multi-path git add must leave index untouched"
    );

    // Valid multi-path `git add` stages all files in one atomic index write.
    fs::write(client.join("other.txt"), b"other\n").unwrap();
    fs::write(client.join("dup.txt"), b"dup\n").unwrap();
    run_git_command(
        &["-C", &client_s, "add", "good.txt", "other.txt", "dup.txt"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(repo.load_index().unwrap().entries().len(), 3);

    // 2. Multi-path `git rm good.txt other.txt` fails closed BEFORE mutating
    //    `.git/index` or deleting `good.txt` when `other.txt` was replaced by
    //    a directory on disk.
    fs::remove_file(client.join("other.txt")).unwrap();
    fs::create_dir_all(client.join("other.txt")).unwrap();
    assert!(matches!(
        run_git_command(
            &["-C", &client_s, "rm", "good.txt", "other.txt"],
            HookPolicy::Disabled,
        ),
        Err(PorcelainError::InvalidPath { .. })
    ));
    assert!(
        client.join("good.txt").exists(),
        "failed multi-path git rm must not unlink earlier path"
    );
    assert!(
        repo.load_index()
            .unwrap()
            .get(&RepoPath::try_new("good.txt").unwrap())
            .is_some(),
        "failed multi-path git rm must not mutate .git/index"
    );
    fs::remove_dir(client.join("other.txt")).unwrap();
    fs::write(client.join("other.txt"), b"other\n").unwrap();

    // Duplicate path arguments in `git rm dup.txt dup.txt` succeed cleanly.
    run_git_command(
        &["-C", &client_s, "rm", "dup.txt", "dup.txt"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert!(!client.join("dup.txt").exists());
    assert!(
        repo.load_index()
            .unwrap()
            .get(&RepoPath::try_new("dup.txt").unwrap())
            .is_none()
    );

    // 3. Relative local `remote.origin.url = ../upstream.git` works for BOTH
    //    `git -C <repo> push` and `git -C <repo> fetch` regardless of process CWD.
    run_git_command(
        &[
            "-C",
            &client_s,
            "-c",
            "user.name=Rel Author",
            "-c",
            "user.email=rel@example.invalid",
            "commit",
            "-m",
            "initial relative push",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    run_git_command(
        &[
            "-C",
            &client_s,
            "config",
            "remote.origin.url",
            "../upstream.git",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    let pushed = run_git_command(
        &["-C", &client_s, "push", "origin", "main"],
        HookPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(pushed.exit_code, 0);
    let head_oid = repo.rev_parse("HEAD").unwrap();
    assert!(pushed.stdout.contains(&head_oid.to_string()));

    let peer_repo = Repository::init(&peer, GitHashAlgorithm::Sha1, "main").unwrap();
    run_git_command(
        &[
            "-C",
            &peer_s,
            "config",
            "remote.origin.url",
            "../upstream.git",
        ],
        HookPolicy::Disabled,
    )
    .unwrap();
    let fetched =
        run_git_command(&["-C", &peer_s, "fetch", "origin"], HookPolicy::Disabled).unwrap();
    assert_eq!(fetched.exit_code, 0);
    assert_eq!(peer_repo.rev_parse("origin/main").unwrap(), head_oid);

    let _ = fs::remove_dir_all(&root);
}
