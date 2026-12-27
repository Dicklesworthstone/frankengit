#![forbid(unsafe_code)]
//! Real-repository end-to-end tests for joint foreground/repair/checkpoint/outbox
//! budget control on `OneNode` (Plan A4, O2, O5; `frankengit-6cyf`).
//!
//! Exercises real `OneNode` repositories in both SHA-1 and SHA-256 native Git
//! hash domains with:
//! - real foreground ref commits (`admit_branch_updates_durable_in`),
//! - real RaptorQ-protected missing loose placements (`protect_raptorq_microsegments_in`
//!   + physical deletion + `scrub_and_repair_in`),
//! - real outcome and full-closure checkpoints (`checkpoint_outcomes_in` and
//!   `checkpoint_repository_in`),
//! - real durable forge outbox deliveries (`admit_native_merge_durable_in` +
//!   `deliver_forge_outbox_in` to a real synced filesystem destination).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_admission::merge::native::NativeMergeIntent;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::settlement::{DeliveryRequest, OutboxDestination};
use fgit_admission::{
    AdmissionLimits, PermittedObjectClosure, QuarantineValidator, ValidatedClosure,
    permitted_object_closure_root, validate_receive,
};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::aggregate::{ExpectedVersion, PullRequestNumber};
use fgit_forge::event::NativeMerge;
use fgit_node::outcome_checkpoint::{
    OutcomeCheckpointLimits, OutcomeCheckpointRefusal, RepositoryCheckpointLimits,
};
use fgit_node::storage_maintenance::{
    NodeRepairOptions, RaptorProtectOptions, StorageMaintenanceRefusal,
};
use fgit_node::{
    ClassBudgetPolicy, Grade, JointBudgetLedgerRecovery, JointBudgetProfile, JointBudgetRefusal,
    LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal, NodeWorkspaceRefusal, OneNode,
    ServiceClass,
};
use fgit_resource::settlement::{DeliveryVerdict, ProbeVerdict};
use fgit_resource::{DownstreamIdempotency, ObligationState, ReconcilePolicy, ResourceVector};
use fgit_types::{
    AsciiSlug, DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName,
    RefusalCode, RepositoryId, TenantId,
};
use fgit_wire::receive::{QuarantineReceipt, ReceiveCommand, ReceiveRequest};
use fgit_wire::{AnyGitOid, GitObjectFormat};
use fsqlite_types::cx::Cx;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x71; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x72; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x73; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-joint-debt-{label}-{}-{}",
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

fn feasible_joint_profile() -> JointBudgetProfile {
    // Tight 4-slot pool (1 protected slot per class, zero unallocated burst slots)
    // so concurrent foreground + repair + checkpoint + outbox workers genuinely
    // contend and queue while every class keeps its declared floor without starvation.
    let total = ResourceVector::from_grades(&[
        (Grade::Bytes, 48 * 1024 * 1024),
        (Grade::Objects, 2_048),
        (Grade::CpuMicros, 320_000_000),
        (Grade::FailureDomainSlots, 4),
    ]);
    let floor = ResourceVector::from_grades(&[
        (Grade::Bytes, 12 * 1024 * 1024),
        (Grade::Objects, 512),
        (Grade::CpuMicros, 80_000_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let policy = ClassBudgetPolicy {
        service_floor: floor,
        max_request: floor,
        max_wait_ticks: 40,
        max_queued: 16,
    };
    JointBudgetProfile::new(total, policy, policy, policy, policy)
        .expect("feasible joint profile must validate")
}

fn tight_overload_profile() -> JointBudgetProfile {
    let total = ResourceVector::from_grades(&[
        (Grade::Bytes, 48 * 1024 * 1024),
        (Grade::Objects, 2_048),
        (Grade::CpuMicros, 320_000_000),
        (Grade::FailureDomainSlots, 4),
    ]);
    let floor = ResourceVector::from_grades(&[
        (Grade::Bytes, 12 * 1024 * 1024),
        (Grade::Objects, 512),
        (Grade::CpuMicros, 80_000_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let policy = ClassBudgetPolicy {
        service_floor: floor,
        max_request: floor,
        max_wait_ticks: 2,
        max_queued: 4,
    };
    JointBudgetProfile::new(total, policy, policy, policy, policy)
        .expect("tight overload profile must validate")
}

fn node_config(
    root: &Path,
    name: &str,
    format: GitHashAlgorithm,
    profile: &JointBudgetProfile,
) -> NodeConfig {
    NodeConfig::new(root.join(name), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2)
        .with_joint_budget_profile(*profile)
}

fn open_fresh_node(
    root: &Path,
    name: &str,
    format: GitHashAlgorithm,
    profile: &JointBudgetProfile,
) -> (OneNode, NodeConfig) {
    let config = node_config(root, name, format, profile);
    let (mut node, _) = OneNode::init(config.clone()).expect("init OneNode");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring node into service");
    (node, config)
}

fn reopen_node(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).expect("reopen OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("authenticate reopened head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring reopened node into service");
    node
}

fn session(key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(OWNER, IdempotencyKey::new(key.to_vec()).unwrap())
}

fn main_ref() -> RefName {
    RefName::try_new(b"refs/heads/main").unwrap()
}

fn topic_ref() -> RefName {
    RefName::try_new(b"refs/heads/topic").unwrap()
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

fn encode_tree(mut entries: Vec<(&'static str, String, GitOid)>) -> Vec<u8> {
    entries.sort_by(|l, r| l.1.as_bytes().cmp(r.1.as_bytes()));
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    body
}

fn encode_commit(tree: GitOid, parents: &[GitOid], message: &str, ts: u64) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Joint Test <joint@example.invalid> {ts} +0000\n\
         committer Joint Test <joint@example.invalid> {ts} +0000\n\n{message}\n"
        ),
    );
    body.into_bytes()
}

struct SeededRepo {
    base: GitOid,
    target: GitOid,
    topic: GitOid,
    merge_commit: GitOid,
    missing_blob: GitOid,
    missing_blob_bytes: Vec<u8>,
    outbox_key: AsciiSlug,
}

fn seed_full_repository(
    node: &OneNode,
    scratch_root: &Path,
    label: &str,
    format: GitHashAlgorithm,
) -> SeededRepo {
    let source = scratch_root.join(format!("source-{label}"));
    fs::create_dir_all(source.join("refs/heads")).expect("refs dir");
    fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
    let configuration = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(source.join("config"), configuration).expect("config");

    let missing_blob_bytes = b"raptorq-protected-joint-debt-payload\n".repeat(32);
    let common = write_loose_object(
        &source,
        format,
        GitObjectKind::Blob,
        "blob",
        &missing_blob_bytes,
    );
    let ours = write_loose_object(&source, format, GitObjectKind::Blob, "blob", b"ours\n");
    let theirs = write_loose_object(&source, format, GitObjectKind::Blob, "blob", b"theirs\n");
    let base_tree = write_loose_object(
        &source,
        format,
        GitObjectKind::Tree,
        "tree",
        &encode_tree(vec![("100644", "common.txt".to_owned(), common)]),
    );
    let target_tree = write_loose_object(
        &source,
        format,
        GitObjectKind::Tree,
        "tree",
        &encode_tree(vec![
            ("100644", "common.txt".to_owned(), common),
            ("100644", "ours.txt".to_owned(), ours),
        ]),
    );
    let source_tree = write_loose_object(
        &source,
        format,
        GitObjectKind::Tree,
        "tree",
        &encode_tree(vec![
            ("100644", "common.txt".to_owned(), common),
            ("100644", "theirs.txt".to_owned(), theirs),
        ]),
    );
    let base = write_loose_object(
        &source,
        format,
        GitObjectKind::Commit,
        "commit",
        &encode_commit(base_tree, &[], "base", 10),
    );
    let target = write_loose_object(
        &source,
        format,
        GitObjectKind::Commit,
        "commit",
        &encode_commit(target_tree, &[base], "target", 20),
    );
    let topic = write_loose_object(
        &source,
        format,
        GitObjectKind::Commit,
        "commit",
        &encode_commit(source_tree, &[base], "topic", 30),
    );
    fs::write(source.join("refs/heads/main"), format!("{target}\n")).expect("main ref");
    fs::write(source.join("refs/heads/topic"), format!("{topic}\n")).expect("topic ref");

    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &source,
            OWNER,
            format!("seed-import-{label}").as_bytes(),
        ))
        .expect("import seeded repo");
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    // Protect all admitted objects with RaptorQ DUR-016 before planting erasure.
    let protected = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("raptorq protect");
    assert!(protected.objects_protected >= 6);
    assert!(protected.microsegments_created >= 1);

    // Stage and publish a real native merge to produce a durable canonical outbox item.
    let merged_tree = node
        .put_git_object(
            GitObjectKind::Tree,
            encode_tree(vec![
                ("100644", "common.txt".to_owned(), common),
                ("100644", "ours.txt".to_owned(), ours),
                ("100644", "theirs.txt".to_owned(), theirs),
            ]),
        )
        .expect("put merged tree")
        .identity();
    let merge_body = encode_commit(merged_tree, &[target, topic], "joint merge", 40);
    let merge_commit = node
        .put_git_object(GitObjectKind::Commit, merge_body)
        .expect("put merge commit")
        .identity();
    let merge_intent = NativeMergeIntent::new(
        PullRequestNumber::try_new(1).unwrap(),
        ExpectedVersion::NewStream,
        NativeMerge {
            source_ref: topic_ref(),
            source_tip: topic,
            base_tip: base,
            target_ref: main_ref(),
            target_tip_before: target,
            merge_commit,
        },
    )
    .expect("merge intent");
    let merged = node
        .runtime()
        .block_on(node.admit_native_merge_durable_in(
            &node.request_context(),
            &session(format!("seed-merge-{label}").as_bytes()),
            &merge_intent,
            AdmissionLimits::default(),
            MergeObjectLimits::default(),
        ))
        .expect("admit native merge");
    assert!(matches!(merged.outcome, DecisionOutcome::Committed { .. }));

    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("materialize outbox");
    assert_eq!(materialized.snapshot().outbox.len(), 1);
    let outbox_key = materialized
        .snapshot()
        .outbox
        .keys()
        .next()
        .expect("outbox key")
        .label();

    // Plant real physical erasure on disk for the protected common blob.
    let blob_path = node.local_object_file_path(common);
    fs::remove_file(&blob_path).expect("delete protected blob placement to create repair debt");
    assert!(
        node.read_git_object(common).is_err(),
        "erased placement must be unreadable before repair"
    );

    SeededRepo {
        base,
        target,
        topic,
        merge_commit,
        missing_blob: common,
        missing_blob_bytes,
        outbox_key,
    }
}

/// Real filesystem outbox destination with durable atomic hard-link receipt.
struct DiskDestination {
    root: PathBuf,
    probes: usize,
    sends: usize,
}

impl DiskDestination {
    const fn new(root: PathBuf) -> Self {
        Self {
            root,
            probes: 0,
            sends: 0,
        }
    }

    fn request_bytes(&self, request: &DeliveryRequest<'_>) -> Result<Vec<u8>, RefusalCode> {
        if request.destination != self.destination() {
            return Err(RefusalCode::PublicationPolicyRefused);
        }
        if fgit_admission::evidence::evidence_root(request.events)? != request.payload_root {
            return Err(RefusalCode::EvidenceInvalid);
        }
        fgit_codec::encode_body(request.events).map_err(|_| RefusalCode::CanonicalFramingInvalid)
    }

    fn probe_receipt(&self, key: AsciiSlug, expected: &[u8]) -> Result<ProbeVerdict, RefusalCode> {
        match fs::read(self.root.join(key.to_string())) {
            Ok(bytes) if bytes == expected => Ok(ProbeVerdict::Delivered),
            Ok(_) => Err(RefusalCode::EvidenceInvalid),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(ProbeVerdict::NotDelivered)
            }
            Err(_) => Err(RefusalCode::EvidenceMissing),
        }
    }

    fn publish_receipt(
        &self,
        key: AsciiSlug,
        expected: &[u8],
    ) -> Result<DeliveryVerdict, RefusalCode> {
        fs::create_dir_all(&self.root).map_err(|_| RefusalCode::EvidenceMissing)?;
        let staged = self.root.join(format!(
            ".pending-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&staged)
            .map_err(|_| RefusalCode::EvidenceMissing)?;
        file.write_all(expected)
            .map_err(|_| RefusalCode::EvidenceMissing)?;
        file.sync_all().map_err(|_| RefusalCode::EvidenceMissing)?;
        drop(file);
        let final_path = self.root.join(key.to_string());
        let verdict = match fs::hard_link(&staged, &final_path) {
            Ok(()) => Ok(DeliveryVerdict::Accepted),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = fs::read(&final_path).map_err(|_| RefusalCode::EvidenceMissing)?;
                if existing == expected {
                    Ok(DeliveryVerdict::DuplicateSuppressed)
                } else {
                    Err(RefusalCode::EvidenceInvalid)
                }
            }
            Err(_) => Err(RefusalCode::EvidenceMissing),
        };
        let _ = fs::remove_file(&staged);
        let _ = fs::File::open(&self.root).and_then(|dir| dir.sync_all());
        verdict
    }
}

impl OutboxDestination<Cx> for DiskDestination {
    fn destination(&self) -> AsciiSlug {
        AsciiSlug::from_static("forge-projection")
    }

    fn idempotency(&self) -> DownstreamIdempotency {
        DownstreamIdempotency::Strong
    }

    fn probe<'a>(
        &'a mut self,
        _cx: &'a Cx,
        request: &'a DeliveryRequest<'_>,
    ) -> impl std::future::Future<Output = Result<(ProbeVerdict, Vec<u8>), RefusalCode>> + 'a {
        std::future::poll_fn(move |_| {
            self.probes += 1;
            let result = (|| {
                let bytes = self.request_bytes(request)?;
                let verdict = self.probe_receipt(request.key, &bytes)?;
                let evidence = if verdict == ProbeVerdict::Delivered {
                    b"joint-debt-disk-destination: committed".to_vec()
                } else {
                    Vec::new()
                };
                Ok((verdict, evidence))
            })();
            std::task::Poll::Ready(result)
        })
    }

    fn deliver<'a>(
        &'a mut self,
        _cx: &'a Cx,
        request: &'a DeliveryRequest<'_>,
        _attempt: u32,
    ) -> impl std::future::Future<Output = Result<(DeliveryVerdict, Vec<u8>), RefusalCode>> + 'a
    {
        std::future::poll_fn(move |_| {
            self.sends += 1;
            let result = (|| {
                let bytes = self.request_bytes(request)?;
                let verdict = self.publish_receipt(request.key, &bytes)?;
                Ok((verdict, b"joint-debt-disk-destination: committed".to_vec()))
            })();
            std::task::Poll::Ready(result)
        })
    }
}

fn p99_micros(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let rank = (n.saturating_mul(99).saturating_add(99) / 100).saturating_sub(1);
    sorted[rank.min(n - 1)]
}

fn append_receipt_line(line: &str) {
    println!("\nJOINT_DEBT_RECEIPT_NDJSON: {line}");
    if let Ok(path) = std::env::var("FGIT_JOINT_DEBT_RECEIPT_PATH")
        && !path.is_empty()
    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("open FGIT_JOINT_DEBT_RECEIPT_PATH");
        writeln!(file, "{line}").expect("write NDJSON receipt line");
    }
}

fn admit_fg_branch(node: &OneNode, name: &str, commit: GitOid, key: &str) -> u32 {
    let ref_name = RefName::try_new(name.as_bytes()).expect("ref name");
    for attempt in 0..16_u32 {
        let attempt_key = if attempt == 0 {
            key.to_owned()
        } else {
            format!("{key}-r{attempt}")
        };
        let res = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &session(attempt_key.as_bytes()),
                &[RefCommand {
                    name: ref_name.clone(),
                    expected_old: ExpectedOld::Absent,
                    proposed_new: ProposedNew::Update(commit),
                    force: false,
                }],
                AdmissionLimits::default(),
            ))
            .expect("foreground branch update must not be refused by joint budget");
        match &res.commands[0].terminal.outcome {
            DecisionOutcome::Committed { .. } => return attempt,
            DecisionOutcome::Refused {
                code:
                    RefusalCode::BasisCapsuleNotReusable
                    | RefusalCode::AuthorityReceiptStale
                    | RefusalCode::EvidenceStale
                    | RefusalCode::WitnessRefinementInsufficient,
                ..
            } => {
                std::thread::sleep(Duration::from_millis(2));
            }
            other => {
                panic!("foreground branch {name} received unexpected terminal outcome: {other:?}");
            }
        }
    }
    unreachable!("loop returns or panics")
}

#[test]
fn joint_budget_feasible_load_vs_single_controller_control_sha1_and_sha256() {
    let profile = feasible_joint_profile();
    let fg_ops: usize = 6;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let domain = format.as_str();
        let scratch = Scratch::new(domain);

        // --- Single-controller controls (baseline measurements per class) ---
        // Control 1: Foreground-only
        let (fg_ctrl_node, _) = open_fresh_node(&scratch.0, "ctrl-fg", format, &profile);
        let fg_seed = seed_full_repository(&fg_ctrl_node, &scratch.0, "ctrl-fg", format);
        let mut ctrl_fg_latencies = Vec::with_capacity(fg_ops);
        for i in 0..fg_ops {
            let t0 = Instant::now();
            admit_fg_branch(
                &fg_ctrl_node,
                &format!("refs/heads/ctrl-fg-{i}"),
                fg_seed.merge_commit,
                &format!("ctrl-fg-key-{i}"),
            );
            ctrl_fg_latencies.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        let ctrl_fg_snap = fg_ctrl_node.joint_budget_diagnostics();
        assert!(ctrl_fg_snap.pool_conserved);
        assert_eq!(
            ctrl_fg_snap.class(ServiceClass::Foreground).total_completed,
            u64::try_from(fg_ops).unwrap()
        );
        fg_ctrl_node
            .shutdown()
            .expect("fg control node shutdown quiescent");

        // Control 2: Repair-only
        let (rep_ctrl_node, _) = open_fresh_node(&scratch.0, "ctrl-repair", format, &profile);
        let rep_seed = seed_full_repository(&rep_ctrl_node, &scratch.0, "ctrl-repair", format);
        let t0 = Instant::now();
        let ctrl_rep = rep_ctrl_node
            .runtime()
            .block_on(rep_ctrl_node.scrub_and_repair_in(
                &rep_ctrl_node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("control repair");
        let ctrl_rep_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert!(ctrl_rep.objects_repaired >= 1);
        assert_eq!(
            rep_ctrl_node
                .read_git_object(rep_seed.missing_blob)
                .expect("repaired blob readable")
                .payload(),
            rep_seed.missing_blob_bytes.as_slice()
        );
        rep_ctrl_node
            .shutdown()
            .expect("repair control shutdown quiescent");

        // Control 3: Checkpoint-only
        let (ckpt_ctrl_node, _) = open_fresh_node(&scratch.0, "ctrl-ckpt", format, &profile);
        let _ckpt_seed = seed_full_repository(&ckpt_ctrl_node, &scratch.0, "ctrl-ckpt", format);
        let t0 = Instant::now();
        let ctrl_ckpt = ckpt_ctrl_node
            .runtime()
            .block_on(ckpt_ctrl_node.checkpoint_outcomes_in(
                &ckpt_ctrl_node.request_context(),
                OutcomeCheckpointLimits::default(),
            ))
            .expect("control checkpoint");
        let ctrl_ckpt_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert!(ctrl_ckpt.published);
        ckpt_ctrl_node
            .shutdown()
            .expect("checkpoint control shutdown quiescent");

        // Control 4: Outbox-only
        let (out_ctrl_node, _) = open_fresh_node(&scratch.0, "ctrl-outbox", format, &profile);
        let out_seed = seed_full_repository(&out_ctrl_node, &scratch.0, "ctrl-outbox", format);
        let mut ctrl_dest = DiskDestination::new(scratch.0.join("dest-ctrl"));
        let t0 = Instant::now();
        let ctrl_out = out_ctrl_node
            .runtime()
            .block_on(out_ctrl_node.deliver_forge_outbox_in(
                &out_ctrl_node.outbox_delivery_context(),
                &session(b"ctrl-outbox-worker"),
                out_seed.outbox_key,
                &mut ctrl_dest,
                ReconcilePolicy::new(NonZeroU32::new(4).unwrap()),
                AdmissionLimits::default(),
            ))
            .expect("control outbox deliver");
        let ctrl_out_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert_eq!(ctrl_out.state(), ObligationState::Acknowledged);
        assert_eq!((ctrl_dest.probes, ctrl_dest.sends), (1, 1));
        out_ctrl_node
            .shutdown()
            .expect("outbox control shutdown quiescent");

        // --- Joint concurrent mixed load across ALL 4 controllers (5 concurrent workers
        // competing for 4 conserved slots so queueing genuinely occurs!) ---
        let (joint_node, joint_cfg) = open_fresh_node(&scratch.0, "joint-mixed", format, &profile);
        let seed = seed_full_repository(&joint_node, &scratch.0, "joint-mixed", format);
        let dest_root = scratch.0.join("dest-joint");
        let start_barrier = std::sync::Barrier::new(5);

        let ((fg_latencies, fg_retries), repair_res, ckpt_res, outbox_res) =
            std::thread::scope(|scope| {
                let node_ref = &joint_node;
                let barrier_ref = &start_barrier;
                let merge_commit = seed.merge_commit;
                let outbox_key = seed.outbox_key;
                let half = fg_ops / 2;

                // Thread 1a & 1b: Two concurrent foreground writers competing for
                // the single Foreground slot alongside all 3 background classes!
                let fg_handle_a = scope.spawn(move || {
                    barrier_ref.wait();
                    let mut lats = Vec::with_capacity(half);
                    let mut retries = 0_u32;
                    for i in 0..half {
                        let t0 = Instant::now();
                        let r = admit_fg_branch(
                            node_ref,
                            &format!("refs/heads/joint-fg-{i}"),
                            merge_commit,
                            &format!("joint-fg-key-{i}"),
                        );
                        retries = retries.saturating_add(r);
                        lats.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
                    }
                    (lats, retries)
                });
                let fg_handle_b = scope.spawn(move || {
                    barrier_ref.wait();
                    let mut lats = Vec::with_capacity(fg_ops - half);
                    let mut retries = 0_u32;
                    for i in half..fg_ops {
                        let t0 = Instant::now();
                        let r = admit_fg_branch(
                            node_ref,
                            &format!("refs/heads/joint-fg-{i}"),
                            merge_commit,
                            &format!("joint-fg-key-{i}"),
                        );
                        retries = retries.saturating_add(r);
                        lats.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
                    }
                    (lats, retries)
                });

                // Thread 2: RaptorQ repair (retrying ONLY on StaleAuthorityBasis or
                // concurrent publication-custody WouldBlock — NEVER on JointBudgetRefusal!)
                let rep_handle = scope.spawn(move || {
                    barrier_ref.wait();
                    let mut retries = 0_u32;
                    let mut latencies = Vec::new();
                    for _ in 0..64 {
                        let t0 = Instant::now();
                        match node_ref.runtime().block_on(node_ref.scrub_and_repair_in(
                            &node_ref.request_context(),
                            NodeRepairOptions {
                                apply: true,
                                ..NodeRepairOptions::default()
                            },
                        )) {
                            Ok(report)
                                if !report.repair_refusals.is_empty()
                                    && report.repair_refusals.iter().all(|r| {
                                        matches!(
                                            r,
                                            fgit_raptorq::RaptorRefusal::PlacementPublicationRefused
                                                | fgit_raptorq::RaptorRefusal::AuthorityHeadMoved
                                        )
                                    }) =>
                            {
                                // Concurrent foreground/checkpoint held `object_gc_lease` or moved
                                // the head mid-walk, so repair refused placement without racing;
                                // retry cleanly until the repair pass settles without fence contention.
                                retries = retries.saturating_add(1);
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Ok(report) => {
                                latencies.push(
                                    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX),
                                );
                                return (report, retries, latencies);
                            }
                            Err(StorageMaintenanceRefusal::StaleAuthorityBasis { .. }) => {
                                retries = retries.saturating_add(1);
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(StorageMaintenanceRefusal::Node(err))
                                if err.to_string().contains("would block") =>
                            {
                                retries = retries.saturating_add(1);
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(other) => {
                                panic!("feasible joint load must not refuse repair: {other}")
                            }
                        }
                    }
                    panic!("repair did not converge within bounded CAS retries");
                });

                // Thread 3: Outcome checkpoint (retrying ONLY on authority head move /
                // publication-custody contention — NEVER on JointBudgetRefusal!)
                let ckpt_handle = scope.spawn(move || {
                    barrier_ref.wait();
                    let mut retries = 0_u32;
                    let mut latencies = Vec::new();
                    for _ in 0..64 {
                        let t0 = Instant::now();
                        match node_ref.runtime().block_on(node_ref.checkpoint_outcomes_in(
                            &node_ref.request_context(),
                            OutcomeCheckpointLimits::default(),
                        )) {
                            Ok(receipt) => {
                                latencies.push(
                                    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX),
                                );
                                return (receipt, retries, latencies);
                            }
                            Err(
                                OutcomeCheckpointRefusal::HeadMoved
                                | OutcomeCheckpointRefusal::Capsule(_)
                                | OutcomeCheckpointRefusal::Activation(_)
                                | OutcomeCheckpointRefusal::PublicationCustodyUnavailable(_)
                                | OutcomeCheckpointRefusal::Outcomes(
                                    fgit_authority::OutcomeFailure::CumulativeIndexStale { .. },
                                ),
                            ) => {
                                retries = retries.saturating_add(1);
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(other) => {
                                panic!("feasible joint load must not refuse checkpoint: {other}")
                            }
                        }
                    }
                    panic!("checkpoint did not converge within bounded CAS retries");
                });

                // Thread 4: Durable forge outbox delivery
                let out_handle = scope.spawn(move || {
                    barrier_ref.wait();
                    let mut dest = DiskDestination::new(dest_root);
                    let t0 = Instant::now();
                    let state = node_ref
                        .runtime()
                        .block_on(node_ref.deliver_forge_outbox_in(
                            &node_ref.outbox_delivery_context(),
                            &session(b"joint-outbox-worker"),
                            outbox_key,
                            &mut dest,
                            ReconcilePolicy::new(NonZeroU32::new(4).unwrap()),
                            AdmissionLimits::default(),
                        ))
                        .expect("feasible joint load must deliver canonical outbox");
                    let elapsed = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                    (state, dest.probes, dest.sends, elapsed)
                });

                let (mut lats_a, ret_a) = fg_handle_a.join().expect("fg thread a");
                let (lats_b, ret_b) = fg_handle_b.join().expect("fg thread b");
                lats_a.extend(lats_b);
                (
                    (lats_a, ret_a.saturating_add(ret_b)),
                    rep_handle.join().expect("repair thread"),
                    ckpt_handle.join().expect("checkpoint thread"),
                    out_handle.join().expect("outbox thread"),
                )
            });

        let (repair_report, repair_retries, repair_lats) = repair_res;
        let (ckpt_receipt, ckpt_retries, ckpt_lats) = ckpt_res;
        let (outbox_state, outbox_probes, outbox_sends, outbox_us) = outbox_res;

        // Verify ALL 4 real outcomes on canonical state and disk!
        // Note: if an earlier repair attempt published the restored placement
        // right before a concurrent foreground head advance triggered
        // `StaleAuthorityBasis` at the final head check, the follow-up pass
        // observes the restored placement as Verified (`objects_repaired == 0`
        // with `repair_retries >= 1`). The authoritative ground truth is that
        // the blob was absent before the scope and is now verified on disk.
        assert!(
            repair_report.targets_loaded >= 1 && repair_report.health.checked_targets >= 1,
            "repair pass must verify protected targets under joint load"
        );
        assert!(
            repair_report.objects_repaired >= 1 || repair_retries >= 1,
            "missing placement must be repaired under joint load (objects_repaired={}, retries={})",
            repair_report.objects_repaired,
            repair_retries
        );
        assert_eq!(
            joint_node
                .read_git_object(seed.missing_blob)
                .expect("repaired blob readable under joint load")
                .payload(),
            seed.missing_blob_bytes.as_slice()
        );
        assert!(
            ckpt_receipt.decisions >= 1,
            "checkpoint must cover real committed decisions"
        );
        assert_eq!(outbox_state.state(), ObligationState::Acknowledged);
        assert_eq!((outbox_probes, outbox_sends), (1, 1));

        // Now also publish a full-closure repository checkpoint once repair restored the blob!
        let repo_ckpt = joint_node
            .runtime()
            .block_on(joint_node.checkpoint_repository_in(
                &joint_node.request_context(),
                RepositoryCheckpointLimits::default(),
            ))
            .expect("full-closure repository checkpoint after repair");
        assert!(repo_ckpt.published);
        assert!(repo_ckpt.objects >= 6);

        // Validate O2 diagnostics match actual completed work and zero starvation/leaks!
        let doctor = joint_node
            .runtime()
            .block_on(joint_node.doctor(Some(seed.missing_blob)))
            .expect("doctor after joint load");
        let jb = doctor.joint_budget();
        assert!(jb.pool_conserved, "pool conservation must hold");
        assert_eq!(jb.total_outstanding_permits, 0, "no stranded grants");
        assert_eq!(jb.total_queued_waiters, 0, "no stranded waiters");
        assert_eq!(jb.total_unsettled_drops(), 0, "zero unsettled drops");
        assert_eq!(
            jb.class(ServiceClass::Foreground).total_completed,
            u64::try_from(fg_ops).unwrap() + u64::from(fg_retries),
            "foreground completed count must match committed + CAS-retried branch admissions"
        );
        assert!(jb.class(ServiceClass::Repair).total_completed >= 1);
        assert!(jb.class(ServiceClass::Checkpoint).total_completed >= 2);
        assert_eq!(jb.class(ServiceClass::Outbox).total_completed, 1);
        for class in ServiceClass::ALL {
            assert_eq!(
                jb.class(class).total_refused,
                0,
                "zero budget refusals under declared feasible load for {class:?}"
            );
        }

        let control_fg_p99_us = p99_micros(&ctrl_fg_latencies);
        let joint_fg_p99_us = p99_micros(&fg_latencies);
        let peak_wait_ticks = jb.max_observed_wait_ticks();
        let feasible_outbox_false_acks = u64::from(
            outbox_state.state() != ObligationState::Acknowledged
                || outbox_probes != 1
                || outbox_sends != 1,
        );
        assert_eq!(feasible_outbox_false_acks, 0);
        assert!(
            peak_wait_ticks >= 1,
            "{domain}: feasible joint load must exercise real slot queueing (peak_wait_ticks={peak_wait_ticks})"
        );
        // One worker of each background class and one slot set aside for it: nothing to wait for.
        // The two foreground writers share one slot, so each waits for a whole write of the other.
        // How long that takes depends on the disk; the latency envelope below bounds it. That they
        // take turns is proven with a controlled clock in
        // `two_writers_on_one_slot_take_turns_however_long_each_holds_it`.
        for class in ServiceClass::BACKGROUND {
            assert_eq!(
                jb.class(class).max_observed_wait_ticks,
                0,
                "{domain}: {class} waited although its own slot was free"
            );
        }
        assert!(
            joint_fg_p99_us <= control_fg_p99_us.saturating_mul(25).max(1_500_000),
            "{domain}: foreground p99 under joint load ({joint_fg_p99_us} us) exceeded bounded envelope vs control ({control_fg_p99_us} us)"
        );

        append_receipt_line(&format!(
            concat!(
                "{{\"schema\":\"frankengit.joint-debt-receipt.v1\",\"phase\":\"feasible_vs_control\",",
                "\"hash_domain\":\"{}\",",
                "\"control_fg_p99_us\":{},\"joint_fg_p99_us\":{},\"fg_cas_retries\":{},",
                "\"control_repair_us\":{},\"joint_repair_p99_us\":{},\"repair_cas_retries\":{},",
                "\"control_ckpt_us\":{},\"joint_ckpt_p99_us\":{},\"ckpt_cas_retries\":{},",
                "\"control_outbox_us\":{},\"joint_outbox_us\":{},",
                "\"fg_completed\":{},\"repair_completed\":{},\"ckpt_completed\":{},\"outbox_completed\":{},",
                "\"oldest_wait_ticks\":{},\"peak_wait_ticks\":{},\"refused_total\":{},\"pool_conserved\":{},\"unsettled_drops\":{},\"outbox_false_acks\":{}}}"
            ),
            domain,
            control_fg_p99_us,
            joint_fg_p99_us,
            fg_retries,
            ctrl_rep_us,
            p99_micros(&repair_lats),
            repair_retries,
            ctrl_ckpt_us,
            p99_micros(&ckpt_lats),
            ckpt_retries,
            ctrl_out_us,
            outbox_us,
            jb.class(ServiceClass::Foreground).total_completed,
            jb.class(ServiceClass::Repair).total_completed,
            jb.class(ServiceClass::Checkpoint).total_completed,
            jb.class(ServiceClass::Outbox).total_completed,
            jb.max_oldest_waiter_age_ticks(),
            peak_wait_ticks,
            ServiceClass::ALL
                .into_iter()
                .map(|c| jb.class(c).total_refused)
                .sum::<u64>(),
            jb.pool_conserved,
            jb.total_unsettled_drops(),
            feasible_outbox_false_acks,
        ));

        // Verify clean shutdown and cold-restart persistence of all 4 controllers' work.
        joint_node
            .shutdown()
            .expect("joint node shutdown quiescent");
        let reopened = reopen_node(&joint_cfg);
        assert_eq!(
            reopened
                .read_git_object(seed.missing_blob)
                .expect("repaired blob survives cold restart")
                .payload(),
            seed.missing_blob_bytes.as_slice()
        );
        let reopened_mat = reopened
            .runtime()
            .block_on(reopened.materialize_admission_in(&reopened.request_context()))
            .expect("materialize reopened");
        assert!(
            reopened_mat.snapshot().outbox.is_empty(),
            "acknowledged outbox item remains retired after cold restart"
        );
        for i in 0..fg_ops {
            let ref_name = RefName::try_new(format!("refs/heads/joint-fg-{i}").as_bytes()).unwrap();
            assert_eq!(
                reopened_mat.snapshot().refs.get(&ref_name),
                Some(&seed.merge_commit),
                "foreground ref {i} survives cold restart"
            );
        }
        reopened.shutdown().expect("reopened shutdown quiescent");
    }
}

#[test]
fn joint_budget_overload_recovery_interrupt_and_cold_restart() {
    let profile = tight_overload_profile();
    let one_slot = ResourceVector::from_grades(&[
        (Grade::Bytes, 1024 * 1024),
        (Grade::Objects, 1),
        (Grade::CpuMicros, 1_000_000),
        (Grade::FailureDomainSlots, 1),
    ]);

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let domain = format.as_str();
        let scratch = Scratch::new(&format!("overload-{domain}"));
        let (node, cfg) = open_fresh_node(&scratch.0, "overload-node", format, &profile);
        let seed = seed_full_repository(&node, &scratch.0, "overload", format);
        let mut dest = DiskDestination::new(scratch.0.join("dest-overload"));

        // --- Phase A: Saturate ALL 3 background classes; prove Foreground floor STILL succeeds ---
        let hold_repair = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .expect("hold repair slot");
        let hold_ckpt = node
            .try_acquire_joint_permit(ServiceClass::Checkpoint, one_slot)
            .expect("hold checkpoint slot");
        let hold_outbox = node
            .try_acquire_joint_permit(ServiceClass::Outbox, one_slot)
            .expect("hold outbox slot");
        assert_eq!(node.joint_budget_diagnostics().total_outstanding_permits, 3);

        // Foreground MUST STILL succeed immediately under 100% background saturation!
        admit_fg_branch(
            &node,
            "refs/heads/fg-under-bg-overload",
            seed.merge_commit,
            "fg-under-bg-overload-key",
        );

        // Overloaded Repair MUST refuse cleanly BEFORE touching missing object.
        let rep_err = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect_err("saturated repair must refuse");
        assert!(
            matches!(
                rep_err,
                StorageMaintenanceRefusal::JointBudget(
                    JointBudgetRefusal::CapacityExhausted {
                        class: ServiceClass::Repair,
                        ..
                    } | JointBudgetRefusal::FloorProtected {
                        class: ServiceClass::Repair,
                        ..
                    }
                )
            ),
            "unexpected repair overload refusal: {rep_err:?}"
        );
        assert!(
            node.read_git_object(seed.missing_blob).is_err(),
            "refused repair must not touch missing object"
        );

        // Overloaded Checkpoint MUST refuse cleanly with typed JointBudget refusal.
        let ckpt_err = node
            .runtime()
            .block_on(node.checkpoint_outcomes_in(
                &node.request_context(),
                OutcomeCheckpointLimits::default(),
            ))
            .expect_err("saturated checkpoint must refuse");
        assert!(
            matches!(
                ckpt_err,
                OutcomeCheckpointRefusal::JointBudget(
                    JointBudgetRefusal::CapacityExhausted {
                        class: ServiceClass::Checkpoint,
                        ..
                    } | JointBudgetRefusal::FloorProtected {
                        class: ServiceClass::Checkpoint,
                        ..
                    }
                )
            ),
            "unexpected checkpoint overload refusal: {ckpt_err:?}"
        );

        // Overloaded Outbox MUST refuse BEFORE touching destination -> ZERO false ack, retained canonical item!
        let out_err = node
            .runtime()
            .block_on(node.deliver_forge_outbox_in(
                &node.outbox_delivery_context(),
                &session(b"overload-outbox-worker"),
                seed.outbox_key,
                &mut dest,
                ReconcilePolicy::new(NonZeroU32::new(4).unwrap()),
                AdmissionLimits::default(),
            ))
            .expect_err("saturated outbox must refuse");
        assert!(
            matches!(
                out_err,
                NodeReceiveTransportRefusal::JointBudget(
                    JointBudgetRefusal::CapacityExhausted {
                        class: ServiceClass::Outbox,
                        ..
                    } | JointBudgetRefusal::FloorProtected {
                        class: ServiceClass::Outbox,
                        ..
                    }
                )
            ),
            "unexpected outbox overload refusal: {out_err:?}"
        );
        assert_eq!(
            (dest.probes, dest.sends),
            (0, 0),
            "refused outbox must never touch downstream destination"
        );
        let retained_mat = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("materialize retained outbox");
        let overload_outbox_false_acks = u64::try_from(dest.probes + dest.sends)
            .unwrap_or(u64::MAX)
            + u64::from(retained_mat.snapshot().outbox.len() != 1);
        assert_eq!(overload_outbox_false_acks, 0);

        // Also cross foreground capacity -> bounded typed refusal without corrupting refs!
        let hold_fg = node
            .try_acquire_joint_permit(ServiceClass::Foreground, one_slot)
            .expect("hold foreground slot");
        let fg_err = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &session(b"fg-overload-refused-key"),
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/fg-overloaded").unwrap(),
                    expected_old: ExpectedOld::Absent,
                    proposed_new: ProposedNew::Update(seed.merge_commit),
                    force: false,
                }],
                AdmissionLimits::default(),
            ))
            .expect_err("saturated foreground must refuse");
        assert!(
            matches!(
                fg_err,
                NodeWorkspaceRefusal::WorkspacePublication(ref inner)
                    if matches!(
                        inner.as_ref(),
                        NodeReceiveTransportRefusal::JointBudget(
                            JointBudgetRefusal::CapacityExhausted {
                                class: ServiceClass::Foreground,
                                ..
                            } | JointBudgetRefusal::FloorProtected {
                                class: ServiceClass::Foreground,
                                ..
                            }
                        )
                    )
            ),
            "unexpected foreground overload refusal: {fg_err:?}"
        );
        hold_fg.complete(one_slot);

        // --- Phase B: Interrupt/cancel a queued waiter mid-overload and verify clean drain ---
        let cancel_req = node.outbox_delivery_context();
        let cancel_err = std::thread::scope(|scope| {
            let node_ref = &node;
            let req_ref = &cancel_req;
            let key = seed.outbox_key;
            let dest_root = scratch.0.join("dest-cancel");
            let handle = scope.spawn(move || {
                let mut cancel_dest = DiskDestination::new(dest_root);
                let res = node_ref
                    .runtime()
                    .block_on(node_ref.deliver_forge_outbox_in(
                        req_ref,
                        &session(b"cancelled-outbox-worker"),
                        key,
                        &mut cancel_dest,
                        ReconcilePolicy::new(NonZeroU32::new(4).unwrap()),
                        AdmissionLimits::default(),
                    ));
                (res, cancel_dest.probes, cancel_dest.sends)
            });

            // Wait briefly for the worker to enter the joint budget queue, then cancel!
            for _ in 0..100 {
                if node.joint_budget_diagnostics().total_queued_waiters >= 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            cancel_req.cancel();
            handle.join().expect("cancelled thread join")
        });
        assert!(
            matches!(
                cancel_err.0,
                Err(NodeReceiveTransportRefusal::JointBudget(
                    JointBudgetRefusal::Cancelled {
                        class: ServiceClass::Outbox,
                    }
                ))
            ),
            "cancelled queued outbox must return typed Cancelled refusal, got: {:?}",
            cancel_err.0
        );
        let cancel_outbox_false_acks =
            u64::try_from(cancel_err.1 + cancel_err.2).unwrap_or(u64::MAX);
        assert_eq!(cancel_outbox_false_acks, 0);
        assert_eq!(node.joint_budget_diagnostics().total_queued_waiters, 0);
        assert_eq!(node.joint_budget_diagnostics().total_outstanding_permits, 3);

        // --- Phase C: Release saturation and verify complete recovery across all controllers ---
        hold_repair.complete(one_slot);
        hold_ckpt.complete(one_slot);
        hold_outbox.complete(one_slot);
        assert_eq!(node.joint_budget_diagnostics().total_outstanding_permits, 0);

        let recovered_repair = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("repair recovers after overload");
        assert!(recovered_repair.objects_repaired >= 1);
        assert_eq!(
            node.read_git_object(seed.missing_blob)
                .expect("recovered blob readable")
                .payload(),
            seed.missing_blob_bytes.as_slice()
        );

        let recovered_ckpt = node
            .runtime()
            .block_on(node.checkpoint_repository_in(
                &node.request_context(),
                RepositoryCheckpointLimits::default(),
            ))
            .expect("checkpoint recovers after overload");
        assert!(recovered_ckpt.published);

        let recovered_outbox = node
            .runtime()
            .block_on(node.deliver_forge_outbox_in(
                &node.outbox_delivery_context(),
                &session(b"recovered-outbox-worker"),
                seed.outbox_key,
                &mut dest,
                ReconcilePolicy::new(NonZeroU32::new(4).unwrap()),
                AdmissionLimits::default(),
            ))
            .expect("retained outbox delivers cleanly after overload");
        assert_eq!(recovered_outbox.state(), ObligationState::Acknowledged);
        assert_eq!((dest.probes, dest.sends), (1, 1));

        let doctor = node
            .runtime()
            .block_on(node.doctor(Some(seed.missing_blob)))
            .expect("doctor after recovery");
        let jb = doctor.joint_budget();
        assert!(jb.pool_conserved);
        assert_eq!(jb.total_outstanding_permits, 0);
        assert_eq!(jb.total_queued_waiters, 0);
        assert_eq!(jb.total_unsettled_drops(), 0);
        let total_refused: u64 = ServiceClass::ALL
            .into_iter()
            .map(|c| jb.class(c).total_refused)
            .sum();
        assert!(
            total_refused >= 4,
            "overload must have recorded bounded refusals across classes, saw {total_refused}"
        );
        let outbox_cancelled = jb.class(ServiceClass::Outbox).total_cancelled_waiters
            + jb.class(ServiceClass::Outbox).total_cancelled_in_flight;
        assert!(
            outbox_cancelled >= 1,
            "interrupt must have recorded outbox waiter cancellation"
        );

        let measured_outbox_false_acks = overload_outbox_false_acks
            .saturating_add(cancel_outbox_false_acks)
            .saturating_add(u64::from(
                recovered_outbox.state() != ObligationState::Acknowledged
                    || dest.probes != 1
                    || dest.sends != 1,
            ));
        assert_eq!(measured_outbox_false_acks, 0);

        append_receipt_line(&format!(
            concat!(
                "{{\"schema\":\"frankengit.joint-debt-receipt.v1\",\"phase\":\"overload_recover_interrupt_restart\",",
                "\"hash_domain\":\"{}\",\"fg_completed\":{},\"repair_completed\":{},\"ckpt_completed\":{},\"outbox_completed\":{},",
                "\"refused_total\":{},\"outbox_cancelled\":{},\"outbox_sends_after_recovery\":{},",
                "\"pool_conserved\":{},\"unsettled_drops\":{},\"outbox_false_acks\":{}}}"
            ),
            domain,
            jb.class(ServiceClass::Foreground).total_completed,
            jb.class(ServiceClass::Repair).total_completed,
            jb.class(ServiceClass::Checkpoint).total_completed,
            jb.class(ServiceClass::Outbox).total_completed,
            total_refused,
            outbox_cancelled,
            dest.sends,
            jb.pool_conserved,
            jb.total_unsettled_drops(),
            measured_outbox_false_acks,
        ));

        // --- Phase D: Cold restart ---
        node.shutdown()
            .expect("overload node shutdown must observe quiescent joint budget");
        let reopened = reopen_node(&cfg);
        let mat_after_restart = reopened
            .runtime()
            .block_on(reopened.materialize_admission_in(&reopened.request_context()))
            .expect("materialize after cold restart");
        let fg_ref = RefName::try_new(b"refs/heads/fg-under-bg-overload").unwrap();
        let refused_ref = RefName::try_new(b"refs/heads/fg-overloaded").unwrap();
        assert_eq!(
            mat_after_restart.snapshot().refs.get(&fg_ref),
            Some(&seed.merge_commit),
            "foreground commit under background overload survives cold restart"
        );
        assert!(
            !mat_after_restart.snapshot().refs.contains_key(&refused_ref),
            "refused foreground ref must never appear after cold restart"
        );
        assert!(
            mat_after_restart.snapshot().outbox.is_empty(),
            "recovered outbox item stays retired after cold restart"
        );
        assert_eq!(
            reopened
                .read_git_object(seed.missing_blob)
                .expect("repaired blob survives cold restart")
                .payload(),
            seed.missing_blob_bytes.as_slice()
        );
        let post_restart_doctor = reopened
            .runtime()
            .block_on(reopened.doctor(Some(seed.missing_blob)))
            .expect("doctor after cold restart");
        assert!(post_restart_doctor.joint_budget().pool_conserved);
        assert_eq!(
            post_restart_doctor.joint_budget().total_outstanding_permits,
            0
        );
        let _ = (seed.base, seed.target, seed.topic);
        reopened
            .shutdown()
            .expect("post-restart node shutdown quiescent");
    }
}

#[test]
fn cross_process_shared_ledger_enforces_conservation_across_nodes_and_reclaims_dead_pid() {
    let profile = tight_overload_profile();
    let scratch = Scratch::new("cross-node-ledger");
    let (node_a, cfg) = open_fresh_node(
        &scratch.0,
        "shared-repo",
        GitHashAlgorithm::Sha256,
        &profile,
    );
    node_a
        .persist_joint_budget_profile()
        .expect("persist shared tight profile");

    // Second independent OneNode handle opened with default profile adopts the
    // shared tight 4-slot pool persisted under <storage_root>/maintenance/joint-budget.v1!
    let default_cfg = NodeConfig::new(scratch.0.join("shared-repo"), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha256)
        .with_worker_threads(2);
    let node_b = OneNode::open_existing(default_cfg).expect("open peer node B");
    assert_eq!(
        node_b
            .joint_budget_profile()
            .total_capacity()
            .get(Grade::FailureDomainSlots),
        4,
        "peer handle opening with default profile must inherit persisted shared 4-slot pool"
    );

    let one_slot = ResourceVector::from_grades(&[
        (Grade::Bytes, 12 * 1024 * 1024),
        (Grade::Objects, 512),
        (Grade::CpuMicros, 80_000_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let hold_a = node_a
        .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
        .expect("node A acquires Repair floor");

    // Live observer (simulating `fg doctor --joint-budget`) sees node A's active permit!
    let doc_live = node_b
        .runtime()
        .block_on(node_b.doctor(None))
        .expect("live doctor");
    assert!(doc_live.joint_budget().pool_conserved);
    assert_eq!(doc_live.joint_budget().total_outstanding_permits, 1);
    assert_eq!(
        doc_live
            .joint_budget()
            .class(ServiceClass::Repair)
            .active_permits,
        1
    );

    // Peer node B competing for the same Repair slot MUST be refused while node A holds it!
    let refused = node_b
        .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
        .expect_err("peer node B must contend on shared Repair slot");
    assert!(matches!(
        refused,
        JointBudgetRefusal::CapacityExhausted {
            class: ServiceClass::Repair,
            ..
        } | JointBudgetRefusal::FloorProtected {
            class: ServiceClass::Repair,
            ..
        }
    ));

    // Meanwhile Foreground floor on peer node B stays protected and admissible!
    let fg_b = node_b
        .try_acquire_joint_permit(ServiceClass::Foreground, one_slot)
        .expect("foreground floor remains protected while repair slot is saturated");
    fg_b.complete(one_slot);

    hold_a.complete(one_slot);
    let rep_b = node_b
        .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
        .expect("peer node B acquires Repair slot once node A releases");
    rep_b.complete(one_slot);

    node_b.shutdown().expect("shutdown node B");
    node_a.shutdown().expect("shutdown node A");

    // Simulate a SIGKILL'd process leaving a stale lease line in joint-budget.v1
    // (nonexistent PID 999_999_999 on Linux) and verify immediate reclamation!
    #[cfg(target_os = "linux")]
    {
        let ledger_path = scratch
            .0
            .join("shared-repo")
            .join("maintenance")
            .join("joint-budget.v1");
        let mut raw = fs::read_to_string(&ledger_path).expect("read shared ledger");
        raw.push_str(
            "lease 9999 999999999 12345 checkpoint 1 1 9999999999999 12582912,512,80000000,0,0,0,0,0,0,1\n",
        );
        fs::write(&ledger_path, raw).expect("inject dead-PID lease");

        let node_c = reopen_node(&cfg);
        let doc_reclaimed = node_c
            .runtime()
            .block_on(node_c.doctor(None))
            .expect("doctor reclaims dead PID lease");
        let jb = doc_reclaimed.joint_budget();
        assert!(jb.pool_conserved);
        assert_eq!(
            jb.total_outstanding_permits, 0,
            "dead PID lease must be reclaimed immediately"
        );
        assert_eq!(jb.class(ServiceClass::Checkpoint).unsettled_drops, 1);
        assert!(jb.class(ServiceClass::Repair).total_completed >= 2);
        assert!(jb.class(ServiceClass::Repair).total_refused >= 1);
        assert!(jb.class(ServiceClass::Foreground).total_completed >= 1);
        node_c.shutdown().expect("shutdown node C");
    }
}

struct DeleteOnlyValidator;

impl QuarantineValidator for DeleteOnlyValidator {
    fn validate(
        &self,
        _request: &ReceiveRequest,
        _pack: Option<&fgit_pack::QuarantinedPack>,
        _receipt: &QuarantineReceipt,
        _deadline: &mut impl fgit_pack::Deadline,
    ) -> Result<ValidatedClosure, RefusalCode> {
        Ok(ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::default())
                .expect("empty permitted closure root"),
            objects: BTreeSet::new(),
        })
    }
}

fn validated_sha1_delete(old: GitOid, ref_name: &[u8]) -> fgit_admission::ValidatedReceive {
    let request = ReceiveRequest {
        commands: vec![ReceiveCommand {
            old: AnyGitOid::from_hex(GitObjectFormat::Sha1, &old.to_string()).expect("old oid"),
            new: AnyGitOid::from_hex(
                GitObjectFormat::Sha1,
                "0000000000000000000000000000000000000000",
            )
            .expect("zero oid"),
            ref_name: ref_name.to_vec(),
        }],
        capabilities: Vec::new(),
        push_options: Vec::new(),
        certificate: None,
    };
    let receipt = QuarantineReceipt {
        object_format: GitObjectFormat::Sha1,
        object_count: 0,
        pack_bytes: 0,
        delete_only: true,
    };
    let mut deadline = || true;
    validate_receive(
        &request,
        None,
        &receipt,
        &DeleteOnlyValidator,
        &mut deadline,
    )
    .expect("delete-only validated receive")
}

/// Regression test proving all four `frankengit-6cyf` narrow rework fixes:
/// - A: A live Linux lease whose wall-clock `expires_unix_ms` is past 300 s is
///   NEVER reclaimed mid-run while its owning process is alive.
/// - B: An undecodable/empty ledger fails closed (`JointBudgetRefusal::Closed`)
///   for live receives, and `repair_corrupt_joint_budget_ledger()` quarantines
///   the corrupt file and rebuilds a fresh fsync'd ledger so live receives
///   immediately resume (while being a safe no-op on healthy ledgers).
/// - C: A lease recorded from a foreign PID namespace is NOT dropped as dead.
/// - D: Foreground receive admission (`admit_loopback_receive_durable_in`,
///   `lib.rs:12012`) computes its cost against the shared ledger's persisted
///   profile rather than `self.service_config.joint_budget_profile`.
#[test]
fn rework_live_lease_past_ttl_corrupt_recovery_and_ledger_profile_receive() {
    let scratch = Scratch::new("rework-abcd");
    let repo_dir = scratch.0.join("repo");

    // Persist a tight custom profile whose foreground `max_request` is strictly
    // smaller than the default profile's foreground cost (256 B / 100 us vs
    // 4096 B / 5000 us). If `admit_loopback_receive_durable_in` used
    // `self.service_config.joint_budget_profile` (default), it would compute
    // 4096 B > 256 B and fail with `RequestExceedsMax`!
    let tiny_floor = ResourceVector::from_grades(&[
        (Grade::Bytes, 256),
        (Grade::Objects, 1),
        (Grade::CpuMicros, 100),
        (Grade::FailureDomainSlots, 1),
    ]);
    let tiny_total = ResourceVector::from_grades(&[
        (Grade::Bytes, 1024),
        (Grade::Objects, 4),
        (Grade::CpuMicros, 400),
        (Grade::FailureDomainSlots, 4),
    ]);
    let policy = ClassBudgetPolicy {
        service_floor: tiny_floor,
        max_request: tiny_floor,
        max_wait_ticks: 4,
        max_queued: 4,
    };
    let tight_profile =
        JointBudgetProfile::new(tiny_total, policy, policy, policy, policy).expect("tight profile");

    let cfg_tight = NodeConfig::new(repo_dir.clone(), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_worker_threads(2)
        .with_joint_budget_profile(tight_profile);
    let (mut node_tight, _) = OneNode::init(cfg_tight).expect("init repo");
    node_tight
        .bring_into_service_at_current_head()
        .expect("bring into service");
    let seeded = seed_full_repository(&node_tight, &scratch.0, "abcd", GitHashAlgorithm::Sha1);
    node_tight
        .persist_joint_budget_profile()
        .expect("persist tight profile into shared ledger");

    // Open a separate default-config handle (simulating `fg serve-http`).
    let cfg_default = NodeConfig::new(repo_dir.clone(), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_worker_threads(2);
    let mut node_default = OneNode::open_existing(cfg_default).expect("open default handle");
    node_default
        .bring_into_service_at_current_head()
        .expect("bring default handle into service");

    // --- Item D: Real foreground receive via `admit_loopback_receive_durable_in`
    //     on default-config handle MUST use ledger's tight persisted profile and succeed! ---
    let recv_req = node_default.request_context();
    let recv_out = node_default
        .runtime()
        .block_on(node_default.admit_loopback_receive_durable_in(
            &recv_req,
            &session(b"rework-item-d-delete-topic"),
            &validated_sha1_delete(seeded.topic, b"refs/heads/topic"),
            AdmissionLimits::default(),
        ))
        .expect("foreground receive on default handle must honor persisted tight ledger profile");
    assert_eq!(recv_out.commands.len(), 1);
    assert!(matches!(
        recv_out.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // --- Item A: Live Linux lease whose TTL expired years ago MUST NOT be reclaimed! ---
    let ledger_path = repo_dir.join("maintenance").join("joint-budget.v1");
    let repair_hold = node_tight
        .try_acquire_joint_permit(ServiceClass::Repair, tiny_floor)
        .expect("acquire Repair permit");

    #[cfg(target_os = "linux")]
    {
        // Rewrite the active lease's `expires_unix_ms` field (column 7) to `1`
        // (far past the 300 s TTL) while THIS process is still alive.
        let original = fs::read_to_string(&ledger_path).expect("read ledger");
        let mut rewritten = String::new();
        let mut saw_lease = false;
        for line in original.lines() {
            if line.starts_with("lease ") {
                let mut parts: Vec<&str> = line.split_whitespace().collect();
                assert!(parts.len() == 10, "expected 10-field lease line: {line}");
                parts[7] = "1";
                rewritten.push_str(&parts.join(" "));
                rewritten.push('\n');
                saw_lease = true;
            } else {
                rewritten.push_str(line);
                rewritten.push('\n');
            }
        }
        assert!(saw_lease, "expected active Repair lease in ledger");
        fs::write(&ledger_path, rewritten).expect("write expired-TTL live lease");

        // Peer node inspecting & attempting to steal the Repair slot MUST STILL
        // observe the live lease active (NOT reclaimed at 300 s!).
        let doc = node_default
            .runtime()
            .block_on(node_default.doctor(None))
            .expect("doctor after TTL expiry on live process");
        assert!(doc.joint_budget().pool_conserved);
        assert_eq!(
            doc.joint_budget().total_outstanding_permits,
            1,
            "live Linux lease must NOT expire past 300 s TTL"
        );
        let contend = node_default
            .try_acquire_joint_permit(ServiceClass::Repair, tiny_floor)
            .expect_err("live lease past 300 s must still block competing Repair permit");
        assert!(matches!(
            contend,
            JointBudgetRefusal::CapacityExhausted {
                class: ServiceClass::Repair,
                ..
            } | JointBudgetRefusal::FloorProtected {
                class: ServiceClass::Repair,
                ..
            }
        ));
    }

    // Calling repair on a HEALTHY ledger with an active permit is a safe no-op
    // that preserves the active lease!
    let healthy = node_default
        .repair_corrupt_joint_budget_ledger()
        .expect("repair on healthy ledger");
    assert!(matches!(healthy, JointBudgetLedgerRecovery::Healthy { .. }));
    assert_eq!(healthy.snapshot().total_outstanding_permits, 1);

    repair_hold.complete(tiny_floor);

    // --- Item B: Empty/corrupt ledger refuses live pushes fail-closed, then
    //     `repair_corrupt_joint_budget_ledger` quarantines + rebuilds it so live pushes resume! ---
    fs::write(&ledger_path, b"").expect("truncate ledger to 0 bytes");
    let corrupt_err = node_default
        .runtime()
        .block_on(node_default.admit_branch_updates_durable_in(
            &node_default.request_context(),
            &session(b"rework-item-b-corrupt-refused"),
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/rework-corrupt-blocked").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(seeded.target),
                force: false,
            }],
            AdmissionLimits::default(),
        ))
        .expect_err("corrupt/empty ledger must refuse live push fail-closed");
    assert!(matches!(
        corrupt_err,
        NodeWorkspaceRefusal::WorkspacePublication(ref inner)
            if matches!(
                inner.as_ref(),
                NodeReceiveTransportRefusal::JointBudget(JointBudgetRefusal::Closed)
            )
    ));

    let rebuilt = node_default
        .repair_corrupt_joint_budget_ledger()
        .expect("repair corrupt ledger");
    match rebuilt {
        JointBudgetLedgerRecovery::QuarantinedAndRebuilt {
            quarantine_path,
            snapshot,
        } => {
            assert!(
                quarantine_path.is_file(),
                "corrupt ledger bytes must be preserved in quarantine file"
            );
            assert!(snapshot.pool_conserved);
            assert!(!snapshot.closed);
        }
        other => panic!("expected QuarantinedAndRebuilt, got {other:?}"),
    }

    // Live foreground push immediately succeeds after recovery!
    let resumed = node_default
        .runtime()
        .block_on(node_default.admit_branch_updates_durable_in(
            &node_default.request_context(),
            &session(b"rework-item-b-resumed"),
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/rework-after-recovery").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(seeded.target),
                force: false,
            }],
            AdmissionLimits::default(),
        ))
        .expect("live push must succeed immediately after corrupt ledger recovery");
    assert_eq!(resumed.commands.len(), 1);
    assert!(matches!(
        resumed.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    node_default.shutdown().expect("shutdown default handle");
    node_tight.shutdown().expect("shutdown tight handle");
}

#[test]
fn joint_budget_async_futures_stay_bounded_for_default_2mib_stack() {
    // Unboxed debug async futures across all four joint-budget controllers can
    // accumulate inside a single caller frame and overflow Rust's default 2 MiB
    // test/worker stack. Pinning the heavy inner futures keeps each entrypoint
    // small without raising thread stack sizes.
    const MAX_DEBUG_FUTURE_BYTES: usize = 8 * 1024;

    let scratch = Scratch::new("future-sizes");
    let (node, _) = open_fresh_node(
        &scratch.0,
        "future-sizes",
        GitHashAlgorithm::Sha1,
        &feasible_joint_profile(),
    );
    let req = node.request_context();
    let outbox_req = node.outbox_delivery_context();
    let sess = session(b"future-size-check");
    let commands = [RefCommand {
        name: main_ref(),
        expected_old: ExpectedOld::Absent,
        proposed_new: ProposedNew::Delete,
        force: false,
    }];
    let mut dest = DiskDestination::new(scratch.0.join("dest-sizes"));
    let outbox_key = AsciiSlug::from_static("size-check-outbox");
    let policy = ReconcilePolicy::new(NonZeroU32::new(4).unwrap());

    let sizes = [
        (
            "admit_branch_updates_durable_in",
            std::mem::size_of_val(&node.admit_branch_updates_durable_in(
                &req,
                &sess,
                &commands,
                AdmissionLimits::default(),
            )),
        ),
        (
            "protect_raptorq_microsegments_in",
            std::mem::size_of_val(
                &node.protect_raptorq_microsegments_in(&req, RaptorProtectOptions::default()),
            ),
        ),
        (
            "scrub_and_repair_in",
            std::mem::size_of_val(&node.scrub_and_repair_in(&req, NodeRepairOptions::default())),
        ),
        (
            "checkpoint_outcomes_in",
            std::mem::size_of_val(
                &node.checkpoint_outcomes_in(&req, OutcomeCheckpointLimits::default()),
            ),
        ),
        (
            "checkpoint_repository_in",
            std::mem::size_of_val(
                &node.checkpoint_repository_in(&req, RepositoryCheckpointLimits::default()),
            ),
        ),
        (
            "deliver_forge_outbox_in",
            std::mem::size_of_val(&node.deliver_forge_outbox_in(
                &outbox_req,
                &sess,
                outbox_key,
                &mut dest,
                policy,
                AdmissionLimits::default(),
            )),
        ),
        (
            "materialize_admission_in",
            std::mem::size_of_val(&node.materialize_admission_in(&req)),
        ),
        ("doctor", std::mem::size_of_val(&node.doctor(None))),
    ];

    for (name, bytes) in sizes {
        println!("JOINT_FUTURE_SIZE: {name}={bytes}");
        assert!(
            bytes <= MAX_DEBUG_FUTURE_BYTES,
            "OneNode::{name} future is {bytes} bytes (> {MAX_DEBUG_FUTURE_BYTES} byte debug-stack guard)"
        );
    }

    node.shutdown()
        .expect("future-size node shutdown quiescent");
}
