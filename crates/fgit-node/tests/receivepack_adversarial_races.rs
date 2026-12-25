#![forbid(unsafe_code)]

//! Production-backend (`OneNode` + `FsqliteAuthorityStore`) seeded non-delete
//! concurrent receive-pack race and disconnect probes in BOTH SHA-1 and SHA-256
//! (`frankengit-fg019c-receivepack-adversarial-sht`, acceptance lines 2 and 3).
//!
//! Unlike the in-memory delete-only unit tests in `fgit-admission`, every test
//! here constructs genuine Git `PACK v2` payloads containing real `commit`,
//! `tree`, and `blob` objects, validates them through `OneNode`'s production
//! quarantine validator, publishes against real `FsqliteAuthorityStore` CAS,
//! and checks both client-visible `report-status` payloads and cold reopen.
//!
//! Pass `FG_RACE_SEED=<u64>` to replay one specific schedule seed; otherwise the
//! deterministic four-seed matrix runs in both SHA-1 and SHA-256.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use fgit_admission::{AdmissionLimits, AdmissionResult};
use fgit_authority::{IdempotencyKey, OutcomeLookup};
use fgit_crypto::{GitObjectFormat, GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_git_object::ParseLimits;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RefusalCode, RepositoryId,
    TenantId,
};
use fgit_wire::receive::{ReceiveCommandStatus, ReceiveContext, ReceiveLimits, SignedPushProfile};
use fgit_wire::{Capabilities, Packet, WireLimits, encode_packets};

const TENANT_ID: TenantId = TenantId::from_bytes([0x19; 16]);
const REPOSITORY_ID: RepositoryId = RepositoryId::from_bytes([0x0c; 16]);
const DEFAULT_SEEDS: [u64; 4] = [0x19c0_0001, 0x19c0_0002, 0x19c0_0003, 0x19c0_0004];

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fg019c-races-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn race_seeds() -> Vec<u64> {
    if let Ok(raw) = std::env::var("FG_RACE_SEED")
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        return vec![parsed];
    }
    DEFAULT_SEEDS.to_vec()
}

const fn wire_format(algorithm: GitHashAlgorithm) -> GitObjectFormat {
    match algorithm {
        GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
        GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
    }
}

fn zero_oid(algorithm: GitHashAlgorithm) -> String {
    "00".repeat(wire_format(algorithm).digest_len())
}

const fn command_caps(algorithm: GitHashAlgorithm) -> &'static str {
    match algorithm {
        GitHashAlgorithm::Sha1 => "report-status atomic",
        GitHashAlgorithm::Sha256 => "report-status atomic object-format=sha256",
    }
}

fn receive_context(algorithm: GitHashAlgorithm) -> ReceiveContext {
    let limits = ReceiveLimits::default();
    ReceiveContext::new(
        wire_format(algorithm),
        Capabilities::parse_v1(
            format!(
                "report-status atomic delete-refs object-format={}",
                algorithm.as_str()
            )
            .as_bytes(),
            &limits.wire,
        )
        .expect("fixed capabilities parse"),
        limits,
        SignedPushProfile::Refuse,
    )
    .expect("fixed receive context constructs")
}

fn pack_object_header(kind: u8, declared_size: usize) -> Vec<u8> {
    let mut remaining = declared_size;
    let mut first = (kind << 4) | u8::try_from(remaining & 0x0f).expect("masked size");
    remaining >>= 4;
    if remaining == 0 {
        return vec![first];
    }
    first |= 0x80;
    let mut header = vec![first];
    while remaining != 0 {
        let mut next = u8::try_from(remaining & 0x7f).expect("masked size");
        remaining >>= 7;
        if remaining != 0 {
            next |= 0x80;
        }
        header.push(next);
    }
    header
}

fn zlib_stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).expect("small bounded fixture");
    let mut output = vec![0x78, 0x01, 0x01];
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(&(!length).to_le_bytes());
    output.extend_from_slice(bytes);
    let (adler_a, adler_b) = bytes.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next_a = (a + u32::from(*byte)) % 65_521;
        (next_a, (b + next_a) % 65_521)
    });
    output.extend_from_slice(&((adler_b << 16) | adler_a).to_be_bytes());
    output
}

fn build_pack(algorithm: GitHashAlgorithm, objects: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let count = u32::try_from(objects.len()).expect("small bounded object count");
    let mut pack = b"PACK\0\0\0\x02".to_vec();
    pack.extend_from_slice(&count.to_be_bytes());
    for (kind, body) in objects {
        pack.extend_from_slice(&pack_object_header(*kind, body.len()));
        pack.extend_from_slice(&zlib_stored(body));
    }
    match algorithm {
        GitHashAlgorithm::Sha1 => pack.extend_from_slice(&sha1_digest(&pack)),
        GitHashAlgorithm::Sha256 => pack.extend_from_slice(&sha256_digest(&pack)),
    }
    pack
}

struct CommitPackFixture {
    commit_oid: GitOid,
    tree_oid: GitOid,
    blob_oid: GitOid,
    pack: Vec<u8>,
}

fn make_commit_pack(
    algorithm: GitHashAlgorithm,
    parent: Option<GitOid>,
    blob_body: &[u8],
    message: &str,
) -> CommitPackFixture {
    let blob_oid = git_object_id(algorithm, GitObjectKind::Blob, blob_body);
    let mut tree_body = b"100644 payload.txt\0".to_vec();
    tree_body.extend_from_slice(blob_oid.as_bytes());
    let tree_oid = git_object_id(algorithm, GitObjectKind::Tree, &tree_body);
    let mut commit_body = format!("tree {tree_oid}\n").into_bytes();
    if let Some(p) = parent {
        commit_body.extend_from_slice(format!("parent {p}\n").as_bytes());
    }
    commit_body.extend_from_slice(
        format!(
            "author Race Runner <race@example.invalid> 1700000000 +0000\n\
             committer Race Runner <race@example.invalid> 1700000000 +0000\n\n{message}\n"
        )
        .as_bytes(),
    );
    let commit_oid = git_object_id(algorithm, GitObjectKind::Commit, &commit_body);
    // Pack object types: 1 = commit, 2 = tree, 3 = blob.
    let pack = build_pack(
        algorithm,
        &[(3, blob_body.to_vec()), (2, tree_body), (1, commit_body)],
    );
    CommitPackFixture {
        commit_oid,
        tree_oid,
        blob_oid,
        pack,
    }
}

fn encode_receive_payload(
    algorithm: GitHashAlgorithm,
    old_hex: &str,
    new_oid: GitOid,
    ref_name: &str,
    pack: &[u8],
) -> Vec<u8> {
    let caps = command_caps(algorithm);
    let cmd = format!("{old_hex} {new_oid} {ref_name}\0{caps}");
    let packets = [Packet::Data(cmd.into_bytes()), Packet::Flush];
    let mut input =
        encode_packets(&packets, &WireLimits::default()).expect("encode command packets");
    input.extend_from_slice(pack);
    input
}

fn push_commit_pack(
    node: &OneNode,
    algorithm: GitHashAlgorithm,
    principal: PrincipalId,
    idempotency_key: &[u8],
    old_hex: &str,
    new_oid: GitOid,
    ref_name: &str,
    pack: &[u8],
) -> AdmissionResult {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("materialize current head");
    let input = encode_receive_payload(algorithm, old_hex, new_oid, ref_name, pack);
    let mut live = || true;
    node.runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &node.request_context(),
            &LoopbackReceiveSession::authenticated(
                principal,
                IdempotencyKey::new(idempotency_key.to_vec()).expect("idempotency key"),
            ),
            &materialized,
            receive_context(algorithm),
            &input,
            ParseLimits {
                tree_reference_bytes: wire_format(algorithm).digest_len(),
                ..ParseLimits::default()
            },
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("non-delete pack reaches durable admission")
}

fn assert_typed_race_loser(loser: &AdmissionResult, label: &str) {
    match loser.commands[0].terminal.outcome {
        DecisionOutcome::Refused {
            code: RefusalCode::ExpectedOldRefMismatch,
            ..
        } => {
            assert_eq!(
                loser.command_statuses(),
                vec![ReceiveCommandStatus::Rejected {
                    message: b"stale info".to_vec(),
                }],
                "{label}: ExpectedOldRefMismatch loser must report `stale info` on wire"
            );
        }
        DecisionOutcome::Refused {
            code: RefusalCode::AuthorityReceiptStale,
            ..
        } => {
            assert_eq!(
                loser.command_statuses(),
                vec![ReceiveCommandStatus::Rejected {
                    message: b"admission refused".to_vec(),
                }],
                "{label}: AuthorityReceiptStale basis-bound loser must report `admission refused` on wire"
            );
        }
        ref other => panic!(
            "{label}: expected typed ExpectedOldRefMismatch or AuthorityReceiptStale refusal, got {other:?} (wire={:?})",
            loser.command_statuses()
        ),
    }
}

fn init_serving_node(
    scratch: &ScratchDir,
    name: &str,
    algorithm: GitHashAlgorithm,
) -> (Arc<OneNode>, NodeConfig) {
    let cfg = NodeConfig::new(scratch.0.join(name), TENANT_ID, REPOSITORY_ID)
        .with_object_format(algorithm)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(cfg.clone()).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("genesis head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring node into service");
    (Arc::new(node), cfg)
}

#[test]
fn seeded_concurrent_non_delete_update_races_yield_one_winner_and_typed_loser_in_both_formats() {
    let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");
    let seeds = race_seeds();

    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for &seed in &seeds {
            let scratch = ScratchDir::new(&format!("update-{}-{seed:x}", algorithm.as_str()));
            let (node, cfg) = init_serving_node(&scratch, "node", algorithm);

            // Seed initial refs/heads/main with a genuine 3-object commit pack.
            let base = make_commit_pack(algorithm, None, b"base payload\n", "base commit");
            let seed_res = push_commit_pack(
                &node,
                algorithm,
                PrincipalId::from_bytes([0x10; 16]),
                format!("fg019c-base-{}-{seed:x}", algorithm.as_str()).as_bytes(),
                &zero_oid(algorithm),
                base.commit_oid,
                "refs/heads/main",
                &base.pack,
            );
            assert!(matches!(
                seed_res.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));

            // Prepare two competing non-delete commit updates from base_commit!
            let fix_a = make_commit_pack(
                algorithm,
                Some(base.commit_oid),
                format!("branch-a payload seed={seed:x}\n").as_bytes(),
                "concurrent update A",
            );
            let fix_b = make_commit_pack(
                algorithm,
                Some(base.commit_oid),
                format!("branch-b payload seed={seed:x}\n").as_bytes(),
                "concurrent update B",
            );
            let old_hex = base.commit_oid.to_string();
            let barrier = Arc::new(Barrier::new(2));

            let skew_a_us = (seed & 0x3f).saturating_mul(25);
            let skew_b_us = ((seed >> 6) & 0x3f).saturating_mul(25);

            let node_a = Arc::clone(&node);
            let bar_a = Arc::clone(&barrier);
            let old_a = old_hex.clone();
            let oid_a = fix_a.commit_oid;
            let pack_a = fix_a.pack.clone();
            let handle_a = thread::spawn(move || {
                bar_a.wait();
                if skew_a_us > 0 {
                    thread::sleep(Duration::from_micros(skew_a_us));
                }
                push_commit_pack(
                    &node_a,
                    algorithm,
                    PrincipalId::from_bytes([0x21; 16]),
                    format!("fg019c-race-a-{}-{seed:x}", algorithm.as_str()).as_bytes(),
                    &old_a,
                    oid_a,
                    "refs/heads/main",
                    &pack_a,
                )
            });

            let node_b = Arc::clone(&node);
            let bar_b = Arc::clone(&barrier);
            let oid_b = fix_b.commit_oid;
            let pack_b = fix_b.pack.clone();
            let handle_b = thread::spawn(move || {
                bar_b.wait();
                if skew_b_us > 0 {
                    thread::sleep(Duration::from_micros(skew_b_us));
                }
                push_commit_pack(
                    &node_b,
                    algorithm,
                    PrincipalId::from_bytes([0x22; 16]),
                    format!("fg019c-race-b-{}-{seed:x}", algorithm.as_str()).as_bytes(),
                    &old_hex,
                    oid_b,
                    "refs/heads/main",
                    &pack_b,
                )
            });

            let res_a = handle_a.join().expect("thread A joined cleanly");
            let res_b = handle_b.join().expect("thread B joined cleanly");

            let a_won = matches!(
                res_a.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            );
            let b_won = matches!(
                res_b.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            );
            assert_ne!(
                a_won,
                b_won,
                "seed={seed:#x} ({}): expected exactly 1 winner and 1 loser, got A={:?} B={:?}",
                algorithm.as_str(),
                res_a.commands[0].terminal.outcome,
                res_b.commands[0].terminal.outcome
            );

            let (winner, winner_fix, loser, loser_fix) = if a_won {
                (&res_a, &fix_a, &res_b, &fix_b)
            } else {
                (&res_b, &fix_b, &res_a, &fix_a)
            };

            assert_eq!(
                winner.command_statuses(),
                vec![ReceiveCommandStatus::Ok],
                "seed={seed:#x}: winner must report Accepted on wire"
            );
            assert_typed_race_loser(loser, &format!("seed={seed:#x} ({})", algorithm.as_str()));

            // Both transactions resolve unambiguously (zero stuck intermediates).
            for tx_id in [winner.session.tx_ids[0], loser.session.tx_ids[0]] {
                let resolved = node
                    .runtime()
                    .block_on(node.resolve_outcome_in(&node.request_context(), tx_id))
                    .expect("resolve outcome");
                assert!(
                    matches!(resolved, OutcomeLookup::Decided(_)),
                    "seed={seed:#x}: tx {tx_id:?} must resolve to Decided"
                );
            }

            let owned = Arc::try_unwrap(node).expect("only one Arc remains");
            owned.shutdown().expect("shutdown node");

            // Cold reopen confirms canonical ref and admitted object closure match the exact winner.
            let reopened = OneNode::open_existing(cfg).expect("reopen node");
            let materialized = reopened
                .runtime()
                .block_on(reopened.materialize_admission_in(&reopened.request_context()))
                .expect("materialize reopened head");
            assert_eq!(
                materialized.snapshot().refs.get(&main_ref).copied(),
                Some(winner_fix.commit_oid),
                "seed={seed:#x}: canonical refs/heads/main must equal exact winner commit"
            );
            let admitted_objects = materialized.selected_closure().closure().objects();
            assert!(admitted_objects.contains(&winner_fix.commit_oid));
            assert!(admitted_objects.contains(&winner_fix.tree_oid));
            assert!(admitted_objects.contains(&winner_fix.blob_oid));
            assert!(!admitted_objects.contains(&loser_fix.commit_oid));
            assert!(!admitted_objects.contains(&loser_fix.tree_oid));
            assert!(!admitted_objects.contains(&loser_fix.blob_oid));
            reopened.shutdown().expect("shutdown reopened node");
        }
    }
}

#[test]
fn seeded_three_way_non_delete_branch_creation_race_yields_one_winner_and_two_losers() {
    let target_ref = RefName::try_new(b"refs/heads/race-target").expect("target ref");
    let seeds = race_seeds();

    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for &seed in &seeds {
            let scratch = ScratchDir::new(&format!("create3-{}-{seed:x}", algorithm.as_str()));
            let (node, cfg) = init_serving_node(&scratch, "node", algorithm);
            let zero = zero_oid(algorithm);
            let barrier = Arc::new(Barrier::new(3));

            let fixtures: Vec<CommitPackFixture> = (0_u8..3)
                .map(|idx| {
                    make_commit_pack(
                        algorithm,
                        None,
                        format!("three-way create idx={idx} seed={seed:x}\n").as_bytes(),
                        &format!("create contender {idx}"),
                    )
                })
                .collect();

            let mut handles = Vec::with_capacity(3);
            for (idx, fix) in fixtures.iter().enumerate() {
                let node_c = Arc::clone(&node);
                let bar_c = Arc::clone(&barrier);
                let zero_c = zero.clone();
                let oid_c = fix.commit_oid;
                let pack_c = fix.pack.clone();
                let skew_us = ((seed >> (idx * 4)) & 0x1f).saturating_mul(20);
                let principal_byte = u8::try_from(0x30 + idx).expect("principal byte");
                handles.push(thread::spawn(move || {
                    bar_c.wait();
                    if skew_us > 0 {
                        thread::sleep(Duration::from_micros(skew_us));
                    }
                    push_commit_pack(
                        &node_c,
                        algorithm,
                        PrincipalId::from_bytes([principal_byte; 16]),
                        format!("fg019c-3way-{idx}-{}-{seed:x}", algorithm.as_str()).as_bytes(),
                        &zero_c,
                        oid_c,
                        "refs/heads/race-target",
                        &pack_c,
                    )
                }));
            }

            let results: Vec<AdmissionResult> = handles
                .into_iter()
                .map(|h| h.join().expect("contender joined"))
                .collect();

            let mut winners = Vec::new();
            let mut losers = 0_usize;
            for (idx, res) in results.iter().enumerate() {
                if matches!(
                    res.commands[0].terminal.outcome,
                    DecisionOutcome::Committed { .. }
                ) {
                    assert_eq!(res.command_statuses(), vec![ReceiveCommandStatus::Ok]);
                    winners.push(fixtures[idx].commit_oid);
                } else {
                    assert_typed_race_loser(
                        res,
                        &format!("seed={seed:#x} ({}) contender={idx}", algorithm.as_str()),
                    );
                    losers += 1;
                }
            }
            assert_eq!(
                winners.len(),
                1,
                "seed={seed:#x} ({}): exactly 1 contender must win creation race",
                algorithm.as_str()
            );
            assert_eq!(losers, 2);

            let owned = Arc::try_unwrap(node).expect("only one Arc remains");
            owned.shutdown().expect("shutdown node");

            let reopened = OneNode::open_existing(cfg).expect("reopen node");
            let materialized = reopened
                .runtime()
                .block_on(reopened.materialize_admission_in(&reopened.request_context()))
                .expect("materialize reopened head");
            assert_eq!(
                materialized.snapshot().refs.get(&target_ref).copied(),
                Some(winners[0])
            );
            reopened.shutdown().expect("shutdown reopened node");
        }
    }
}

#[test]
fn non_delete_pack_disconnect_cancellation_leaves_resolvable_state_and_clean_retry() {
    let target_ref = RefName::try_new(b"refs/heads/disconnect-retry").expect("target ref");

    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDir::new(&format!("disconnect-{}", algorithm.as_str()));
        let (node, cfg) = init_serving_node(&scratch, "node", algorithm);
        let fix = make_commit_pack(
            algorithm,
            None,
            b"disconnect-retry non-delete payload\n",
            "disconnect retry commit",
        );
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("materialize genesis");
        let input = encode_receive_payload(
            algorithm,
            &zero_oid(algorithm),
            fix.commit_oid,
            "refs/heads/disconnect-retry",
            &fix.pack,
        );
        let idem_key = format!("fg019c-disconnect-retry-{}", algorithm.as_str()).into_bytes();

        // 1. Disconnected / pre-cancelled non-delete receive refuses without publishing.
        let cancelled_req = node.request_context();
        cancelled_req.cancel();
        let mut dead = || false;
        let cancelled_res = node
            .runtime()
            .block_on(node.receive_loopback_pack_durable_in(
                &cancelled_req,
                &LoopbackReceiveSession::authenticated(
                    PrincipalId::from_bytes([0x55; 16]),
                    IdempotencyKey::new(idem_key.clone()).expect("key"),
                ),
                &materialized,
                receive_context(algorithm),
                &input,
                ParseLimits {
                    tree_reference_bytes: wire_format(algorithm).digest_len(),
                    ..ParseLimits::default()
                },
                AdmissionLimits::default(),
                &mut dead,
            ));
        assert!(
            cancelled_res.is_err(),
            "cancelled non-delete receive must refuse cleanly"
        );
        let after_cancel = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("head remains readable after cancelled receive");
        assert!(
            !after_cancel.snapshot().refs.contains_key(&target_ref),
            "cancelled non-delete receive must not publish ref"
        );

        // 2. Retrying the exact same idempotency key and payload with a live context commits cleanly.
        let retry_res = push_commit_pack(
            &node,
            algorithm,
            PrincipalId::from_bytes([0x55; 16]),
            &idem_key,
            &zero_oid(algorithm),
            fix.commit_oid,
            "refs/heads/disconnect-retry",
            &fix.pack,
        );
        assert!(matches!(
            retry_res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(retry_res.command_statuses(), vec![ReceiveCommandStatus::Ok]);

        let owned = Arc::try_unwrap(node).expect("only one Arc remains");
        owned.shutdown().expect("shutdown node");

        let reopened = OneNode::open_existing(cfg).expect("reopen node");
        let reopened_state = reopened
            .runtime()
            .block_on(reopened.materialize_admission_in(&reopened.request_context()))
            .expect("materialize reopened");
        assert_eq!(
            reopened_state.snapshot().refs.get(&target_ref).copied(),
            Some(fix.commit_oid)
        );
        reopened.shutdown().expect("shutdown reopened node");
    }
}
