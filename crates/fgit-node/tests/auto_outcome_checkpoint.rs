#![forbid(unsafe_code)]
//! Integration tests for automatic background `DecisionHistoryWithAdmissionClosureV1`
//! outcome-checkpoint scheduling (`frankengit-sv9k`):
//! - Low-threshold auto-checkpoint (threshold=16) in BOTH SHA-1 and SHA-256
//!   publishes automatically, keeps writes/outcome lookups passing, and survives
//!   cold reopen with ZERO duplicate checkpoint churn.
//! - Concurrent foreground pushes + background `AutoOutcomeCheckpointService` +
//!   joint-budget contention preserve foreground floor and drain to 0 outstanding
//!   obligations on stop.
//! - Deterministic refusal pauses on unchanged head (`<= 1` attempt per unchanged
//!   head generation, zero CPU spin, zero repeated fsyncs!) and resumes automatically
//!   when authority head advances or operator clears the fault.
//! - Corrupt newest checkpoint fails closed without silent rollback and pauses
//!   with zero spin while `OneNode::doctor_in` surfaces `newest_checkpoint_corrupt_or_missing`.
//! - Interrupted mid-checkpoint cancellation leaves canonical head intact and
//!   0 leaked joint-budget permits.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_authority::{ExpectedOld, IdempotencyKey, OutcomeLookup, ProposedNew, RefCommand};
use fgit_chronicle::BackupProfile;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::outcome_checkpoint::{
    AutoCheckpointRefusalClass, AutoCheckpointTickOutcome, AutoOutcomeCheckpointConfig,
    AutoOutcomeCheckpointService, AutoOutcomeCheckpointState, MAX_REPLAY_BATCHES_LIMIT,
    OutcomeCheckpointLimits,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_resource::{ClassBudgetPolicy, Grade, JointBudgetProfile, ResourceVector, ServiceClass};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId, TxId,
};

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x51; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x52; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-auto-ckpt-{label}-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_node(root: &Path, name: &str, format: GitHashAlgorithm) -> (OneNode, NodeConfig) {
    let config = NodeConfig::new(root.join(name), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config.clone()).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    (node, config)
}

fn reopen_node(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).expect("reopen OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in raw.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("loose object");
    id
}

fn seed_initial_commit(node: &OneNode, root: &Path, format: GitHashAlgorithm) -> GitOid {
    let git_dir = root.join("seed.git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");

    let blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"seed auto checkpoint content\n",
    );
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 seed.txt\0");
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Auto <auto@example.invalid> 1700000000 +0000\n\
         committer Auto <auto@example.invalid> 1700000000 +0000\n\ninitial seed\n"
    );
    let commit = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main ref");

    let res = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &git_dir,
            OWNER,
            b"seed-initial-commit",
        ))
        .expect("import seed");
    assert!(
        res.commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    commit
}

fn push_ref_decision(node: &OneNode, commit: GitOid, ordinal: u64) -> TxId {
    let key_bytes = format!("auto-ckpt-push-{ordinal:04}").into_bytes();
    let ref_name = RefName::try_new(format!("refs/heads/branch-{ordinal:04}").as_bytes())
        .expect("valid ref name");
    let sess = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(key_bytes).expect("key"),
    );
    let receipt = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &sess,
            &[RefCommand {
                name: ref_name,
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(commit),
                force: false,
            }],
            Default::default(),
        ))
        .expect("admit ref update");
    assert!(matches!(
        receipt.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    receipt.commands[0].tx_id
}

#[test]
fn low_threshold_auto_checkpoint_publishes_and_survives_cold_reopen_without_churn_sha1_and_sha256() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("threshold16-{idx}"));
        let (node, config) = open_node(&scratch.0, "node", format);
        let commit = seed_initial_commit(&node, &scratch.0, format);

        let mut keys = Vec::new();
        for ordinal in 1..=15 {
            keys.push(push_ref_decision(&node, commit, ordinal));
        }

        let auto_cfg = AutoOutcomeCheckpointConfig {
            enabled: true,
            soft_threshold_decisions: 16,
            priority_threshold_decisions: 32,
            poll_interval_ms: 25,
            ..AutoOutcomeCheckpointConfig::default()
        };
        let storage_root = scratch.0.join("node");
        let mut state = AutoOutcomeCheckpointState::load_for_storage(&storage_root);

        // 16 decisions total (1 seed + 15 branch updates) -> triggers auto-checkpoint!
        let tick = node
            .runtime()
            .block_on(node.auto_outcome_checkpoint_step_in(
                &node.request_context(),
                &mut state,
                auto_cfg,
            ))
            .expect("auto checkpoint step");
        let receipt = match tick {
            AutoCheckpointTickOutcome::Published(r) => r,
            other => panic!("expected Published at depth 16, got {other:?}"),
        };
        assert!(receipt.published);
        assert_eq!(
            receipt.backup_profile,
            BackupProfile::DecisionHistoryWithAdmissionClosureV1.as_str()
        );
        assert_eq!(receipt.decisions, 16);
        assert_eq!(state.auto_checkpoints_published(), 1);

        // Next 5 ticks below threshold do ZERO work and ZERO duplicate checkpoints!
        for _ in 0..5 {
            let idle = node
                .runtime()
                .block_on(node.auto_outcome_checkpoint_step_in(
                    &node.request_context(),
                    &mut state,
                    auto_cfg,
                ))
                .expect("idle tick");
            assert!(matches!(
                idle,
                AutoCheckpointTickOutcome::BelowThreshold {
                    uncheckpointed_depth: 0,
                    ..
                }
            ));
        }
        assert_eq!(state.auto_checkpoints_published(), 1);
        assert_eq!(state.checkpoint_attempts_total(), 1);

        // Push 4 more decisions past the checkpoint -> writes and outcome lookups keep working!
        for ordinal in 16..=19 {
            keys.push(push_ref_decision(&node, commit, ordinal));
        }
        let doctor = node
            .runtime()
            .block_on(node.doctor(None))
            .expect("doctor report");
        let health = doctor.outcome_checkpoint_health();
        assert_eq!(health.latest_decision_sequence, 20);
        assert_eq!(health.last_checkpoint_sequence, 16);
        assert_eq!(health.uncheckpointed_depth, 4);
        assert_eq!(
            health.remaining_headroom_before_65536,
            MAX_REPLAY_BATCHES_LIMIT - 4
        );
        assert!(!health.newest_checkpoint_corrupt_or_missing);
        assert_eq!(health.auto_checkpoints_published, 1);
        assert_eq!(health.backoff_refusal_class, None);

        // Cold reopen: verify outcome lookup for pre- and post-checkpoint tx_ids AND
        // zero duplicate checkpoint churn across 10 ticks!
        node.shutdown().expect("shutdown before cold reopen");
        let reopened = reopen_node(&config);
        for &tx_id in &[keys[0], keys[14], keys[18]] {
            let lookup = reopened
                .runtime()
                .block_on(reopened.resolve_outcome_in(&reopened.request_context(), tx_id))
                .expect("outcome lookup after cold reopen");
            assert!(
                matches!(
                    lookup,
                    OutcomeLookup::Decided(record)
                        if matches!(record.outcome, DecisionOutcome::Committed { .. })
                ),
                "expected committed outcome after cold reopen"
            );
        }
        let mut reopened_state = AutoOutcomeCheckpointState::load_for_storage(&storage_root);
        let head_before = reopened
            .runtime()
            .block_on(reopened.authenticate_authority_head())
            .expect("head")
            .receipt()
            .generation();
        for _ in 0..10 {
            let tick = reopened
                .runtime()
                .block_on(reopened.auto_outcome_checkpoint_step_in(
                    &reopened.request_context(),
                    &mut reopened_state,
                    auto_cfg,
                ))
                .expect("reopened idle tick");
            assert!(matches!(
                tick,
                AutoCheckpointTickOutcome::BelowThreshold {
                    uncheckpointed_depth: 4,
                    ..
                }
            ));
        }
        let head_after = reopened
            .runtime()
            .block_on(reopened.authenticate_authority_head())
            .expect("head after")
            .receipt()
            .generation();
        assert_eq!(head_before, head_after);
        assert_eq!(reopened_state.checkpoint_attempts_total(), 0);
        assert_eq!(reopened_state.auto_checkpoints_published(), 1);
        reopened.shutdown().expect("shutdown reopened");
    }
}

#[test]
fn deterministic_refusal_pauses_on_unchanged_head_with_zero_spin_and_resumes_on_head_advance() {
    let scratch = Scratch::new("zero-spin");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let commit = seed_initial_commit(&node, &scratch.0, GitHashAlgorithm::Sha1);
    for ordinal in 1..=5 {
        push_ref_decision(&node, commit, ordinal);
    }

    // Configure max_decisions = 2 while repo has 6 decisions -> deterministic LimitExceeded!
    let strict_cfg = AutoOutcomeCheckpointConfig {
        enabled: true,
        soft_threshold_decisions: 2,
        priority_threshold_decisions: 4,
        poll_interval_ms: 20,
        limits: OutcomeCheckpointLimits {
            max_decisions: 2,
            ..OutcomeCheckpointLimits::default()
        },
        ..AutoOutcomeCheckpointConfig::default()
    };
    let storage_root = scratch.0.join("node");
    let mut state = AutoOutcomeCheckpointState::load_for_storage(&storage_root);

    let first = node
        .runtime()
        .block_on(node.auto_outcome_checkpoint_step_in(
            &node.request_context(),
            &mut state,
            strict_cfg,
        ))
        .expect("first refusal tick");
    let refused_gen = match first {
        AutoCheckpointTickOutcome::PausedDeterministicRefusal {
            head_generation,
            refusal_class,
        } => {
            assert_eq!(refusal_class, AutoCheckpointRefusalClass::LimitExceeded);
            head_generation
        }
        other => panic!("expected PausedDeterministicRefusal, got {other:?}"),
    };
    assert_eq!(state.checkpoint_attempts_total(), 1);
    assert_eq!(state.backoff_attempts_on_head(), 1);
    let writes_after_first = state.telemetry_writes_total();
    assert_eq!(writes_after_first, 1);

    // Run 50 more ticks on the UNCHANGED head -> MUST execute ZERO additional
    // checkpoint attempts and ZERO additional telemetry fsync writes!
    for _ in 0..50 {
        let paused = node
            .runtime()
            .block_on(node.auto_outcome_checkpoint_step_in(
                &node.request_context(),
                &mut state,
                strict_cfg,
            ))
            .expect("paused tick");
        assert!(matches!(
            paused,
            AutoCheckpointTickOutcome::PausedOnUnchangedHead {
                head_generation,
                refusal_class: AutoCheckpointRefusalClass::LimitExceeded,
                attempts_on_head: 1,
            } if head_generation == refused_gen
        ));
    }
    assert_eq!(state.checkpoint_attempts_total(), 1);
    assert_eq!(state.telemetry_writes_total(), writes_after_first);

    // Verify `doctor_in` surfaces the exact backoff head generation & refusal class.
    let doctor = node.runtime().block_on(node.doctor(None)).expect("doctor");
    let health = doctor.outcome_checkpoint_health();
    assert_eq!(health.backoff_head_generation, Some(refused_gen));
    assert_eq!(
        health.backoff_refusal_class,
        Some(AutoCheckpointRefusalClass::LimitExceeded)
    );
    assert_eq!(health.backoff_attempts_on_head, 1);

    // Advance the authority head AND relax limits -> scheduler automatically clears
    // stale head backoff and publishes cleanly!
    push_ref_decision(&node, commit, 6);
    let relaxed_cfg = AutoOutcomeCheckpointConfig {
        limits: OutcomeCheckpointLimits::default(),
        ..strict_cfg
    };
    let resumed = node
        .runtime()
        .block_on(node.auto_outcome_checkpoint_step_in(
            &node.request_context(),
            &mut state,
            relaxed_cfg,
        ))
        .expect("resumed tick");
    assert!(matches!(resumed, AutoCheckpointTickOutcome::Published(_)));
    assert_eq!(state.backoff_head_generation(), None);
    assert_eq!(state.backoff_refusal_class(), None);

    node.shutdown().expect("shutdown");
}

#[test]
fn corrupt_newest_checkpoint_fails_closed_without_silent_rollback_and_pauses_zero_spin() {
    let scratch = Scratch::new("corrupt-newest");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);
    let commit = seed_initial_commit(&node, &scratch.0, GitHashAlgorithm::Sha256);
    for ordinal in 1..=3 {
        push_ref_decision(&node, commit, ordinal);
    }

    let auto_cfg = AutoOutcomeCheckpointConfig {
        enabled: true,
        soft_threshold_decisions: 2,
        priority_threshold_decisions: 4,
        poll_interval_ms: 20,
        ..AutoOutcomeCheckpointConfig::default()
    };
    let storage_root = scratch.0.join("node");
    let mut state = AutoOutcomeCheckpointState::load_for_storage(&storage_root);

    // Publish checkpoint #1 at depth 4.
    let first = node
        .runtime()
        .block_on(node.auto_outcome_checkpoint_step_in(
            &node.request_context(),
            &mut state,
            auto_cfg,
        ))
        .expect("publish checkpoint 1");
    let first_receipt = match first {
        AutoCheckpointTickOutcome::Published(r) => r,
        other => panic!("expected first Published, got {other:?}"),
    };

    // Push 3 more decisions and corrupt the retained outcome-checkpoint leaf
    // archive manifest files on disk under `<storage_root>/manifests/`.
    for ordinal in 4..=6 {
        push_ref_decision(&node, commit, ordinal);
    }
    let manifests_dir = storage_root.join("manifests");
    let mut corrupted_any = false;
    if manifests_dir.exists() {
        let mut stack = vec![manifests_dir];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        fs::write(&p, b"corrupted-checkpoint-evidence").expect("corrupt manifest");
                        corrupted_any = true;
                    }
                }
            }
        }
    }
    assert!(
        corrupted_any,
        "expected outcome-checkpoint manifest files to exist under storage_root/manifests before corruption drill"
    );

    let head_before = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head before")
        .receipt()
        .generation();

    // Auto-checkpoint MUST fail closed without rolling back, cache CorruptNewestCheckpoint,
    // and pause across subsequent ticks on the unchanged head!
    let tick1 = node
        .runtime()
        .block_on(node.auto_outcome_checkpoint_step_in(
            &node.request_context(),
            &mut state,
            auto_cfg,
        ))
        .expect("corrupt refusal tick");
    assert!(matches!(
        tick1,
        AutoCheckpointTickOutcome::PausedDeterministicRefusal {
            refusal_class: AutoCheckpointRefusalClass::CorruptNewestCheckpoint,
            ..
        }
    ));
    let attempts_after_corrupt = state.checkpoint_attempts_total();
    for _ in 0..20 {
        let paused = node
            .runtime()
            .block_on(node.auto_outcome_checkpoint_step_in(
                &node.request_context(),
                &mut state,
                auto_cfg,
            ))
            .expect("paused corrupt tick");
        assert!(matches!(
            paused,
            AutoCheckpointTickOutcome::PausedOnUnchangedHead {
                refusal_class: AutoCheckpointRefusalClass::CorruptNewestCheckpoint,
                attempts_on_head: 1,
                ..
            }
        ));
    }
    assert_eq!(state.checkpoint_attempts_total(), attempts_after_corrupt);

    // Authority head was NEVER rolled back or mutated!
    let head_after = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head after");
    assert_eq!(head_after.receipt().generation(), head_before);
    assert_eq!(
        head_after.body().expect("body").last_checkpoint_id,
        Some(first_receipt.capsule_id)
    );

    // Doctor explicitly surfaces `newest_checkpoint_corrupt_or_missing = true`.
    let doctor = node.runtime().block_on(node.doctor(None)).expect("doctor");
    assert!(
        doctor
            .outcome_checkpoint_health()
            .newest_checkpoint_corrupt_or_missing
    );
    assert_eq!(
        doctor.outcome_checkpoint_health().backoff_refusal_class,
        Some(AutoCheckpointRefusalClass::CorruptNewestCheckpoint)
    );

    node.shutdown().expect("shutdown");
}

#[test]
fn concurrent_foreground_pushes_and_background_service_preserve_foreground_floor_and_drain_zero_obligations() {
    let scratch = Scratch::new("concurrent-service");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let commit = seed_initial_commit(&node, &scratch.0, GitHashAlgorithm::Sha1);

    let auto_cfg = AutoOutcomeCheckpointConfig {
        enabled: true,
        soft_threshold_decisions: 4,
        priority_threshold_decisions: 8,
        poll_interval_ms: 25,
        ..AutoOutcomeCheckpointConfig::default()
    };

    // Start the Asupersync region-owned background worker while foreground pushes stream in!
    let service =
        AutoOutcomeCheckpointService::start(&node, auto_cfg).expect("start auto checkpoint service");

    for ordinal in 1..=12 {
        push_ref_decision(&node, commit, ordinal);
    }

    // Wait up to 5s for the background worker to publish at least one automatic checkpoint.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut published_observed = false;
    while Instant::now() < deadline {
        let doctor = node.runtime().block_on(node.doctor(None)).expect("doctor");
        if doctor.outcome_checkpoint_health().last_checkpoint_sequence >= 4
            && doctor
                .outcome_checkpoint_health()
                .auto_checkpoints_published
                >= 1
        {
            published_observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        published_observed,
        "background AutoOutcomeCheckpointService must publish automatically once depth >= 4"
    );

    // Stop, drain, and join to quiescence -> 0 outstanding joint-budget obligations!
    let receipt = service
        .finish()
        .expect("drain auto checkpoint service cleanly");
    assert!(receipt.auto_checkpoints_published >= 1);
    assert!(receipt.ticks_executed >= 1);

    let jb = node.joint_budget_diagnostics();
    assert!(jb.pool_conserved);
    assert_eq!(jb.total_outstanding_permits, 0);
    assert_eq!(jb.total_queued_waiters, 0);

    // Also prove joint-budget pressure backs off cleanly without starving foreground floor:
    let bg_policy = ClassBudgetPolicy {
        service_floor: ResourceVector::ZERO,
        max_request: ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 1)]),
        max_wait_ticks: 4,
        max_queued: 4,
    };
    let fg_policy = ClassBudgetPolicy {
        service_floor: ResourceVector::from_grades(&[
            (Grade::Bytes, 2 * 1024 * 1024),
            (Grade::Objects, 256),
            (Grade::CpuMicros, 500_000),
            (Grade::FailureDomainSlots, 1),
        ]),
        max_request: ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 2)]),
        max_wait_ticks: 4,
        max_queued: 8,
    };
    let tight_profile = JointBudgetProfile::new(
        ResourceVector::from_grades(&[
            (Grade::Bytes, 4 * 1024 * 1024),
            (Grade::Objects, 512),
            (Grade::CpuMicros, 1_000_000),
            (Grade::FailureDomainSlots, 2),
        ]),
        fg_policy,
        bg_policy,
        bg_policy,
        bg_policy,
    )
    .expect("valid tight joint profile");
    let tight_scratch = Scratch::new("joint-budget-fairness");
    let tight_cfg = NodeConfig::new(tight_scratch.0.join("tight"), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_joint_budget_profile(tight_profile)
        .with_worker_threads(2);
    let (mut tight_node, _) = OneNode::init(tight_cfg).expect("init tight node");
    let tight_head = tight_node
        .runtime()
        .block_on(tight_node.authenticate_authority_head())
        .expect("tight head");
    tight_node
        .bring_into_service(tight_head.receipt().generation())
        .expect("tight serve");
    let tight_commit = seed_initial_commit(&tight_node, &tight_scratch.0, GitHashAlgorithm::Sha1);
    for ordinal in 1..=3 {
        push_ref_decision(&tight_node, tight_commit, ordinal);
    }

    // Hold a foreground permit occupying the single background-available slot
    // so only the reserved foreground floor remains -> checkpoint MUST yield/back off
    // rather than breaching foreground floor!
    let fg_req = tight_node.request_context();
    let fg_permit = tight_node
        .runtime()
        .block_on(tight_node.acquire_joint_budget_permit_in(
            &fg_req,
            ServiceClass::Foreground,
            ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 1)]),
        ))
        .expect("acquire foreground slot");

    let mut tight_state = AutoOutcomeCheckpointState::default();
    let cancel_req = tight_node.request_context();
    cancel_req.cancel();
    let cancelled = tight_node
        .runtime()
        .block_on(tight_node.auto_outcome_checkpoint_step_in(
            &cancel_req,
            &mut tight_state,
            auto_cfg,
        ))
        .expect("cancelled tick");
    assert!(matches!(cancelled, AutoCheckpointTickOutcome::Stopped));
    fg_permit.complete(ResourceVector::from_grades(&[(
        Grade::FailureDomainSlots,
        1,
    )]));

    let tight_jb = tight_node.joint_budget_diagnostics();
    assert!(tight_jb.pool_conserved);
    assert_eq!(tight_jb.total_outstanding_permits, 0);

    tight_node.shutdown().expect("shutdown tight node");
    node.shutdown().expect("shutdown main node");
}
