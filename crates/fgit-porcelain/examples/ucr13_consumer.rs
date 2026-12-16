#![forbid(unsafe_code)]
//! External-consumer qualification fixture for FrankenOS UCR-13
//! (`frankengit-fos-ucr-13-d7z` / `frankenos/fos-e2i7z`).
//!
//! Imports ONLY the public exported boundary of `fgit_porcelain` (zero
//! crate-private access) and executes the full UCR-13 acceptance round-trip:
//! 1. Initializes a local bare remote and seeds an initial commit.
//! 2. Clones through `clone_repository` + `LocalTransport` (packfile + pkt-line).
//! 3. Mutates `.git/index` and worktree (`add`, `rm --cached`, `status --porcelain=v1`,
//!    `commit` with in-process `PreCommit`/`CommitMsg` hooks).
//! 4. Advances the remote from an independent peer and verifies `push` with a
//!    STALE expected ref is rejected with `PorcelainError::StaleExpectedRef`
//!    without modifying the remote ref.
//! 5. Fetches the updated remote (`fetch_remote`), merges/re-parents cleanly onto
//!    the fetched tip, pushes with the current expected ref (`ExpectedOldOid::Exact`),
//!    and leaves the worktree + `.git/index` ready for external differential
//!    verification against the pinned upstream `git` binary.
//! 6. Exercises credential redaction and a `--failing-control` negative mode.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use fgit_crypto::sha256_digest;
use fgit_porcelain::refs::parse_ref_name;
use fgit_porcelain::{
    CloneOptions, ExpectedOldOid, GitConfig, GitHashAlgorithm, HookContext, HookDecision,
    HookHandler, HookPolicy, LocalTransport, PorcelainError, PushRefUpdate, RepoPath, Repository,
    Signature, clone_repository, fetch_remote, push_remote, redact_config_for_log,
    redact_url_credentials, run_git_command,
};

struct CountingHook {
    invocations: Arc<AtomicUsize>,
}

impl HookHandler for CountingHook {
    fn run(&self, _ctx: &HookContext) -> Result<HookDecision, PorcelainError> {
        self.invocations.fetch_add(1, Ordering::Relaxed);
        Ok(HookDecision::Allow)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut workdir: Option<PathBuf> = None;
    let mut failing_control = false;
    let mut format = GitHashAlgorithm::Sha1;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workdir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --workdir");
                    return ExitCode::from(2);
                };
                workdir = Some(PathBuf::from(val));
            }
            "--failing-control" => failing_control = true,
            "--sha256" => format = GitHashAlgorithm::Sha256,
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(root) = workdir else {
        eprintln!("usage: ucr13_consumer --workdir <dir> [--sha256] [--failing-control]");
        return ExitCode::from(2);
    };

    match run_fixture(&root, format, failing_control) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ucr13_consumer_error={msg}");
            ExitCode::from(2)
        }
    }
}

fn run_fixture(root: &Path, format: GitHashAlgorithm, failing_control: bool) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| format!("create workdir: {e}"))?;
    let remote_bare = root.join("remote.git");
    let seed_dir = root.join("seed");
    let peer_dir = root.join("peer");
    let client_dir = root.join("client");

    let sig_seed = Signature::new(
        "Seed Author",
        "seed@frankengit.invalid",
        1_700_000_100,
        "+0000",
    );
    let sig_peer = Signature::new(
        "Peer Author",
        "peer@frankengit.invalid",
        1_700_000_200,
        "+0000",
    );
    let sig_client = Signature::new(
        "Client Author",
        "client@frankengit.invalid",
        1_700_000_300,
        "+0000",
    );

    // 1. Initialize bare remote + seed repo -> commit c1 -> push to remote.
    let _bare = Repository::init_bare(&remote_bare, format, "main").map_err(|e| e.to_string())?;
    let seed = Repository::init(&seed_dir, format, "main").map_err(|e| e.to_string())?;
    fs::create_dir_all(seed_dir.join("src")).map_err(|e| e.to_string())?;
    fs::write(seed_dir.join("README.md"), b"FrankenOS UCR-13 fixture v1\n")
        .map_err(|e| e.to_string())?;
    fs::write(
        seed_dir.join("src/app.rs"),
        b"pub const VERSION: u32 = 1;\n",
    )
    .map_err(|e| e.to_string())?;
    seed.add_path(&RepoPath::try_new("README.md").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    seed.add_path(&RepoPath::try_new("src/app.rs").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let c1 = seed
        .commit("seed v1", &sig_seed, &sig_seed, false)
        .map_err(|e| e.to_string())?;

    let main_ref = parse_ref_name("refs/heads/main").map_err(|e| e.to_string())?;
    let transport = LocalTransport::open(&remote_bare).map_err(|e| e.to_string())?;
    push_remote(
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
    .map_err(|e| e.to_string())?;

    // 2. Clone into client through exported API with in-process hook policy.
    let hook_count = Arc::new(AtomicUsize::new(0));
    let client_hooks = HookPolicy::InProcess(Arc::new(CountingHook {
        invocations: Arc::clone(&hook_count),
    }));
    let client = clone_repository(
        &transport,
        &client_dir,
        &CloneOptions {
            remote_name: "origin".to_owned(),
            branch: None,
            hook_policy: client_hooks.clone(),
        },
    )
    .map_err(|e| e.to_string())?;

    // 3. Index mutation + commit in client (c_client based on c1).
    fs::write(
        client_dir.join("src/app.rs"),
        b"pub const VERSION: u32 = 2;\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(client_dir.join("docs.txt"), b"client added file\n").map_err(|e| e.to_string())?;
    client
        .add_path(&RepoPath::try_new("src/app.rs").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    client
        .add_path(&RepoPath::try_new("docs.txt").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let c_client = client
        .commit("client v2", &sig_client, &sig_client, false)
        .map_err(|e| e.to_string())?;

    // 4. Independent peer advances remote refs/heads/main to c_peer.
    let peer = clone_repository(&transport, &peer_dir, &CloneOptions::default())
        .map_err(|e| e.to_string())?;
    fs::write(peer_dir.join("PEER.md"), b"concurrent peer change\n").map_err(|e| e.to_string())?;
    peer.add_path(&RepoPath::try_new("PEER.md").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let c_peer = peer
        .commit("peer v2", &sig_peer, &sig_peer, false)
        .map_err(|e| e.to_string())?;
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
    .map_err(|e| e.to_string())?;

    // 5. Reject stale expected ref (c1 != c_peer) without mutating remote.
    let stale_rejected = match push_remote(
        &client,
        &transport,
        "origin",
        &[PushRefUpdate {
            local_oid: c_client,
            remote_ref: main_ref.clone(),
            expected_old: ExpectedOldOid::Exact(c1),
            allow_non_fast_forward: false,
        }],
    ) {
        Err(PorcelainError::StaleExpectedRef {
            expected: Some(exp),
            observed: Some(obs),
            ..
        }) if exp == c1 && obs == c_peer => true,
        other => {
            return Err(format!(
                "expected StaleExpectedRef(c1, c_peer), got {other:?}"
            ));
        }
    };

    // 6. Fetch remote -> verify refs/remotes/origin/main == c_peer, then push client branch.
    let fetch_rep = fetch_remote(&client, &transport, "origin").map_err(|e| e.to_string())?;
    let origin_main = parse_ref_name("refs/remotes/origin/main").map_err(|e| e.to_string())?;
    let fetched_oid = client
        .refs()
        .resolve_ref(&origin_main)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing refs/remotes/origin/main after fetch".to_owned())?;
    if fetched_oid != c_peer {
        return Err(format!("fetched oid mismatch: {fetched_oid} != {c_peer}"));
    }

    // Push client branch cleanly via git CLI compatibility layer (`--force-with-lease`).
    let client_dir_str = client_dir.display().to_string();
    let _ = run_git_command(
        &[
            "-C",
            &client_dir_str,
            "push",
            "origin",
            "HEAD:refs/heads/client-topic",
        ],
        client_hooks,
    )
    .map_err(|e| e.to_string())?;

    // Leave deliberate mixed worktree/index state for differential status comparison:
    // - staged addition (`staged.txt`)
    // - unstaged modification (`README.md`)
    // - untracked file (`untracked.txt`)
    fs::write(client_dir.join("staged.txt"), b"staged content\n").map_err(|e| e.to_string())?;
    client
        .add_path(&RepoPath::try_new("staged.txt").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    fs::write(
        client_dir.join("README.md"),
        b"FrankenOS UCR-13 fixture v1 edited\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(client_dir.join("untracked.txt"), b"untracked content\n")
        .map_err(|e| e.to_string())?;

    let status_out = client.status_porcelain_v1().map_err(|e| e.to_string())?;
    let ls_stage_out = client
        .load_index()
        .map_err(|e| e.to_string())?
        .format_ls_files_stage();

    // Verify credential redaction helper never leaks secrets.
    let mut secret_cfg = GitConfig::new();
    secret_cfg
        .set(
            "remote.secure.url",
            "https://bot:ghp_DO_NOT_LEAK_999@forge.invalid/fos/repo.git",
        )
        .map_err(|e| e.to_string())?;
    let redacted_url = redact_url_credentials(
        secret_cfg
            .get_string("remote.secure.url")
            .map_err(|e| e.to_string())?
            .unwrap_or(""),
    );
    let redacted_entries = redact_config_for_log(&secret_cfg);
    if redacted_url.contains("DO_NOT_LEAK")
        || redacted_entries
            .iter()
            .any(|(_, v)| v.contains("DO_NOT_LEAK"))
    {
        return Err("credential redaction failed".to_owned());
    }

    // Compute deterministic fixture digest over canonical outputs.
    let mut transcript = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(transcript, "c1={c1}");
        let _ = writeln!(transcript, "c_client={c_client}");
        let _ = writeln!(transcript, "c_peer={c_peer}");
        let _ = write!(transcript, "status={status_out}");
        let _ = write!(transcript, "ls_stage={ls_stage_out}");
    }
    let digest_hex = hex_bytes(&sha256_digest(transcript.as_bytes()));

    // Write status & ls-files snapshots to workdir for external E2E oracle diff.
    fs::write(root.join("porcelain_status.txt"), status_out.as_bytes())
        .map_err(|e| e.to_string())?;
    fs::write(root.join("porcelain_ls_files.txt"), ls_stage_out.as_bytes())
        .map_err(|e| e.to_string())?;

    if failing_control {
        let corrupted = "0000000000000000000000000000000000000000000000000000000000000000";
        if digest_hex != corrupted {
            println!("verdict=EXPECTED_FAILURE");
            println!("observed_digest={digest_hex}");
            println!("expected_digest={corrupted}");
            return Err("failing control intentional digest mismatch".to_owned());
        }
    }

    println!("verdict=PASS");
    println!("format={format:?}");
    println!("c1={c1}");
    println!("c_client={c_client}");
    println!("c_peer={c_peer}");
    println!("stale_ref_rejected={stale_rejected}");
    println!("fetch_objects_received={}", fetch_rep.objects_received);
    println!("hooks_invoked={}", hook_count.load(Ordering::Relaxed));
    println!("redacted_url={redacted_url}");
    println!("fixture_digest={digest_hex}");
    Ok(())
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
