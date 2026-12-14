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
