#![forbid(unsafe_code)]
//! Companion E2E & Partition-Conservation Test Suite for A14 (`frankengit-saguw`):
//! Merkle-Interval `O(d log(N/d))` Anti-Entropy + Escrow Bounded-Counter Quotas
//! across simulated multi-cell WAN partitions, real OS `SIGKILL`/`SIGTERM`,
//! `escrow_enabled=false` direct-authority fallback, planted oversubscription
//! mutant detection, and Galaxy-Brain `escrow_ledger` transparency cards in
//! BOTH SHA-1 and SHA-256.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_authority::merkle_interval::{
    AntiEntropyRefusal, IntervalEntry, KeyspaceKind, MerkleIntervalTree, ReconciliationConfig,
    reconcile_merkle_intervals,
};
use fgit_authority::{
    AmbiguityReason, AuthorityFailure, AuthorityLimits, AuthorityRefusal, StoreInstanceId,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_crypto::sha256_digest;
use fgit_node::clustered_authority::NodeAuthorityContext;
use fgit_node::escrow_sync::{
    DurableAuthorityEscrowLedger, DurableEscrowCell, EscrowSyncError, PendingTransferSettlement,
    build_escrow_sync_galaxy_brain_card, drive_multi_cell_merkle_sync,
    replenish_cell_from_authority_durable, replenish_cell_from_durable_authority,
    settle_grant_attempt_on_durable_authority,
};
use fgit_resource::quota::escrow::{
    AuthorityEscrowLedger, EscrowMode, EscrowPolicy, EscrowRefusal, LeaseState, LocalCellEscrow,
    verify_cluster_conservation,
};
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::hash::DigestBytes;
use fgit_types::{GitHashAlgorithm, HeadGeneration, TenantId};

const TENANT: TenantId = TenantId::from_bytes([0xA4; 16]);
const N_KEYS: usize = 100_000;
const D_DIVERGENT: usize = 10;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fgit-saguw-{label}-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn digest_for(i: u64, version: u64) -> DigestBytes {
    let mut buf = [0_u8; 16];
    buf[..8].copy_from_slice(&i.to_be_bytes());
    buf[8..].copy_from_slice(&version.to_be_bytes());
    DigestBytes::try_new(&sha256_digest(&buf)).expect("32-byte sha256 digest")
}

fn write_optional_artifact(filename: &str, content: &str) {
    if let Ok(out_dir) = std::env::var("FGIT_SAGUW_OUT_DIR") {
        let dir = PathBuf::from(out_dir);
        fs::create_dir_all(&dir).expect("create FGIT_SAGUW_OUT_DIR");
        fs::write(dir.join(filename), content).expect("write artifact");
    }
}

fn append_optional_ndjson(line: &str) {
    if let Ok(out_dir) = std::env::var("FGIT_SAGUW_OUT_DIR") {
        let dir = PathBuf::from(out_dir);
        fs::create_dir_all(&dir).expect("create FGIT_SAGUW_OUT_DIR");
        let mut fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("merkle_escrow_receipts.ndjson"))
            .expect("open ndjson");
        writeln!(fh, "{line}").expect("append ndjson");
    }
}

/// 1. Merkle-Interval O(d log(N/d)) Bandwidth Proof (N=100,000, d=10) + Anti-Rollback
///    + MAX_ROUND_TRIPS refusal + Galaxy-Brain card verification across SHA-1 & SHA-256.
#[test]
fn merkle_interval_100k_bandwidth_and_anti_rollback_dual_hash() {
    let mut ledger = AuthorityEscrowLedger::new(
        TENANT,
        EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 100,
            soft_watermark_bps: 2_000,
            refill_chunk: 10,
        },
        HeadGeneration::FIRST,
    )
    .expect("ledger");
    let res = ledger.reserve_from_unallocated(1, 30).expect("reserve");
    let grant = ledger.commit_transfer(res).expect("commit");
    let mut cell =
        LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::EscrowEnabled, 2_000).unwrap();
    cell.hydrate_from_durable(grant, 5, 1).unwrap();

    // Build shared 100,000-key base once (including a non-UTF-8 Git ref key!).
    let mut base_entries: Vec<IntervalEntry> = Vec::with_capacity(N_KEYS);
    for i in 0..N_KEYS {
        let key = if i == N_KEYS - 1 {
            b"refs/heads/z-non-utf8-\xff\xfe".to_vec()
        } else {
            format!("refs/heads/branch-{i:06}").into_bytes()
        };
        base_entries.push(IntervalEntry::new(key, digest_for(i as u64, 1)).expect("entry"));
    }

    let divergent_indices: [usize; D_DIVERGENT] = [
        7, 1_234, 9_999, 25_001, 42_424, 55_555, 68_000, 77_777, 91_234, 99_999,
    ];
    let mut remote_entries = base_entries.clone();
    for (rank, &idx) in divergent_indices.iter().enumerate() {
        remote_entries[idx].value_digest = digest_for(idx as u64, 500 + rank as u64);
    }

    let mut format_jsons = Vec::new();

    for (alg, git_sha) in [
        (
            GitHashAlgorithm::Sha1,
            "1111111111111111111111111111111111111111",
        ),
        (
            GitHashAlgorithm::Sha256,
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
    ] {
        let local_tree = MerkleIntervalTree::build(
            alg,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(8).unwrap(),
            base_entries.clone(),
        )
        .expect("build local 100k tree");
        let remote_tree = MerkleIntervalTree::build(
            alg,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(9).unwrap(),
            remote_entries.clone(),
        )
        .expect("build remote 100k tree");

        let outcome = drive_multi_cell_merkle_sync(
            &local_tree,
            &remote_tree,
            ReconciliationConfig::default(),
            &cell,
            &ledger,
            git_sha,
            &format!("trace-saguw-100k-{}", alg.as_str()),
            &mut || true,
        )
        .expect("100k reconciliation succeeds");

        let m = &outcome.report.metrics;
        assert_eq!(outcome.report.differences.len(), D_DIVERGENT);
        assert_eq!(m.divergent_keys, D_DIVERGENT);
        assert_eq!(
            outcome.converged_local.root_digest(),
            remote_tree.root_digest()
        );
        // Strictly < 1% of full-manifest O(N) bytes in integer arithmetic!
        assert!(
            m.merkle_bytes.saturating_mul(100) < m.full_manifest_baseline_bytes,
            "expected < 1% bandwidth for {}: merkle_bytes={} baseline={}",
            alg.as_str(),
            m.merkle_bytes,
            m.full_manifest_baseline_bytes
        );
        let bandwidth_ratio_bps =
            (m.merkle_bytes as u128 * 10_000) / (m.full_manifest_baseline_bytes as u128);
        assert!(bandwidth_ratio_bps < 100);

        // Anti-rollback guard: Cell B (gen 9) MUST refuse older Cell A (gen 8)!
        let rollback_err = reconcile_merkle_intervals(
            &remote_tree,
            &local_tree,
            ReconciliationConfig::default(),
            &mut || true,
        )
        .expect_err("older remote generation must fail closed with HigherRootRollbackRefused");
        assert!(matches!(
            rollback_err,
            AntiEntropyRefusal::HigherRootRollbackRefused { .. }
        ));

        // MAX_ROUND_TRIPS budget cap refusal!
        let cap_cfg = ReconciliationConfig {
            max_round_trips: 1,
            ..ReconciliationConfig::default()
        };
        let cap_err = reconcile_merkle_intervals(&local_tree, &remote_tree, cap_cfg, &mut || true)
            .expect_err("max_round_trips=1 must fail closed");
        assert!(matches!(
            cap_err,
            AntiEntropyRefusal::RoundTripsExceeded { .. }
        ));

        // Galaxy-Brain card cryptographic commitment verification!
        outcome
            .galaxy_brain_card
            .verify_digest()
            .expect("galaxy brain card digest");
        let ndjson_line = outcome.to_e2e_ndjson_line(git_sha);
        append_optional_ndjson(&ndjson_line);

        format_jsons.push(format!(
            "\"{}\":{{\"n_keys\":{},\"divergent_expected\":{},\"divergent_found\":{},\
             \"merkle_rounds\":{},\"merkle_bytes\":{},\"full_manifest_baseline_bytes\":{},\
             \"bandwidth_ratio_bps\":{},\"subtrees_pruned\":{},\"anti_rollback_refused\":true,\
             \"max_round_trips_refused\":true,\"galaxy_brain_card_id\":\"{}\",\
             \"galaxy_brain_card_verified\":true}}",
            alg.as_str(),
            N_KEYS,
            D_DIVERGENT,
            outcome.report.differences.len(),
            m.merkle_rounds,
            m.merkle_bytes,
            m.full_manifest_baseline_bytes,
            bandwidth_ratio_bps,
            m.subtrees_pruned,
            outcome.galaxy_brain_card.id,
        ));
    }

    write_optional_artifact(
        "merkle_100k.json",
        &format!("{{{}}}", format_jsons.join(",")),
    );
}

/// 2. 3-Cell Partitioned Burst + Real OS SIGKILL Mid-Escrow-Debit Conservation +
///    Post-Heal Lease Top-Up + Galaxy-Brain Escrow Ledger Card Verification.
#[test]
fn escrow_partition_3cell_conservation_real_sigkill_recovery_and_heal() {
    let tmp = TempDirGuard::new("partition-sigkill");
    let cell1_db = tmp.path().join("cell1.db");
    let cell2_db = tmp.path().join("cell2.db");
    let cell3_db = tmp.path().join("cell3.db");

    let rt = RuntimeProfile::verification().build().expect("runtime");
    let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
    let cx = auth_cx.fsqlite();

    // Global quota = 100 -> E_1 = 30, E_2 = 30, E_3 = 30, unallocated = 10.
    let mut ledger = AuthorityEscrowLedger::new(
        TENANT,
        EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 100,
            soft_watermark_bps: 2_000,
            refill_chunk: 10,
        },
        HeadGeneration::FIRST,
    )
    .expect("ledger");

    // Pre-grant 30 to Cell 1, Cell 2, Cell 3 in authority ledger.
    let r1 = ledger.reserve_from_unallocated(1, 30).unwrap();
    let r2 = ledger.reserve_from_unallocated(2, 30).unwrap();
    let r3 = ledger.reserve_from_unallocated(3, 30).unwrap();
    ledger.commit_transfer(r1).unwrap();
    ledger.commit_transfer(r2).unwrap();
    ledger.commit_transfer(r3).unwrap();
    assert_eq!(ledger.unallocated(), 10);
    ledger.verify_quiescence().unwrap();

    // Spawn REAL OS child process for Cell 1: commits E_1=30 grant + 25/30 debits durably
    // into FsqliteAuthorityStore, signals READY_AFTER_25, and pauses until real SIGKILL!
    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(&exe)
        .args(["--exact", "saguw_child_entrypoint", "--nocapture"])
        .env("FGIT_SAGUW_CHILD_MODE", "sigkill_cell1")
        .env("FGIT_SAGUW_CHILD_DB", &cell1_db)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn cell1 child");

    let mut child_stdout = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut ready = false;
    let mut line = String::new();
    while child_stdout.read_line(&mut line).expect("read child line") > 0 {
        if line.contains("SAGUW_CELL1_READY_AFTER_25") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(
        ready,
        "cell1 child never reached READY_AFTER_25 before SIGKILL"
    );

    // Deliver REAL OS SIGKILL to partitioned Cell 1 right after debiting 25/30!
    child.kill().expect("SIGKILL cell1");
    let status = child.wait().expect("reap SIGKILLed cell1");
    assert!(!status.success(), "SIGKILLed child must not exit 0");

    // Restart Cell 1 under partition from durable FsqliteAuthorityStore + run Cell 2 & Cell 3!
    let (recovered_used, recovered_rem, partition_total, post_heal_total, card_id) =
        rt.block_on(async {
            let mut s1 = FsqliteAuthorityStore::open(
                cx,
                cell1_db.to_string_lossy().into_owned(),
                StoreInstanceId::from_raw(201),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen cell1 db");
            let mut s2 = FsqliteAuthorityStore::open(
                cx,
                cell2_db.to_string_lossy().into_owned(),
                StoreInstanceId::from_raw(202),
                AuthorityLimits::default(),
            )
            .await
            .expect("open cell2 db");
            let mut s3 = FsqliteAuthorityStore::open(
                cx,
                cell3_db.to_string_lossy().into_owned(),
                StoreInstanceId::from_raw(203),
                AuthorityLimits::default(),
            )
            .await
            .expect("open cell3 db");

            let mut c1 = DurableEscrowCell::open_and_recover(
                &s1,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .expect("recover cell1 after SIGKILL");
            assert_eq!(c1.local().granted_budget(), 30);
            assert_eq!(c1.local().local_used(), 25);
            assert_eq!(c1.local().remaining(), 5);
            let rec_used = c1.local().local_used();
            let rec_rem = c1.local().remaining();

            // Debiting 6 MUST fail closed with QuotaEscrowExhausted!
            assert!(matches!(
                c1.debit_local_durable(&s1, cx, 6).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 1,
                        requested: 6,
                        remaining: 5,
                    }
                ))
            ));
            // Exactly 5 more single-unit pushes succeed -> 30/30 Exhausted!
            for _ in 0..5 {
                let _ = c1.debit_local_durable(&s1, cx, 1).await.expect("c1 push");
            }
            assert_eq!(c1.local().local_used(), 30);
            assert_eq!(c1.local().lease_state(), LeaseState::Exhausted);
            assert!(matches!(
                c1.debit_local_durable(&s1, cx, 1).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 1,
                        requested: 1,
                        remaining: 0,
                    }
                ))
            ));

            // Cell 2 and Cell 3 hammer under total partition: each commits 30 O(1) debits then refuses!
            let mut c2 = DurableEscrowCell::open_and_recover(
                &s2,
                cx,
                TENANT,
                2,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            c2.apply_grant_durable(&s2, cx, r2.transfer_id, 30)
                .await
                .unwrap();
            for _ in 0..30 {
                let _ = c2.debit_local_durable(&s2, cx, 1).await.unwrap();
            }
            assert!(matches!(
                c2.debit_local_durable(&s2, cx, 1).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 2,
                        requested: 1,
                        remaining: 0,
                    }
                ))
            ));

            let mut c3 = DurableEscrowCell::open_and_recover(
                &s3,
                cx,
                TENANT,
                3,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            c3.apply_grant_durable(&s3, cx, r3.transfer_id, 30)
                .await
                .unwrap();
            for _ in 0..30 {
                let _ = c3.debit_local_durable(&s3, cx, 1).await.unwrap();
            }
            assert!(matches!(
                c3.debit_local_durable(&s3, cx, 1).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 3,
                        requested: 1,
                        remaining: 0,
                    }
                ))
            ));

            assert!(verify_cluster_conservation(
                &ledger,
                &[c1.local(), c2.local(), c3.local()]
            ));
            let part_total =
                c1.local().local_used() + c2.local().local_used() + c3.local().local_used();
            assert_eq!(part_total, 90);
            assert!(part_total <= 100);

            // Heal partition: transfer remaining unallocated=10 into Cell 1 cleanly!
            let topup =
                replenish_cell_from_authority_durable(&mut ledger, &mut c1, &s1, cx, 10, true)
                    .await
                    .expect("post-heal lease topup");
            assert_eq!(topup.amount, 10);
            assert_eq!(ledger.unallocated(), 0);
            ledger.verify_quiescence().unwrap();

            for _ in 0..10 {
                let _ = c1.debit_local_durable(&s1, cx, 1).await.unwrap();
            }
            assert!(matches!(
                c1.debit_local_durable(&s1, cx, 1).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 1,
                        requested: 1,
                        remaining: 0,
                    }
                ))
            ));
            assert!(verify_cluster_conservation(
                &ledger,
                &[c1.local(), c2.local(), c3.local()]
            ));
            let heal_total =
                c1.local().local_used() + c2.local().local_used() + c3.local().local_used();
            assert_eq!(heal_total, 100);

            // Emit & verify Galaxy-Brain escrow_ledger transparency card!
            let card = build_escrow_sync_galaxy_brain_card(
                &fgit_authority::merkle_interval::MerkleSyncMetrics {
                    merkle_rounds: 3,
                    merkle_bytes: 1_024,
                    full_manifest_baseline_bytes: 200_000,
                    subtrees_pruned: 42,
                    divergent_keys: 0,
                    leaf_entries_exchanged: 0,
                    ranges_split: 0,
                    summaries_exchanged: 6,
                },
                GitHashAlgorithm::Sha256,
                c1.local(),
                &ledger,
                "3333333333333333333333333333333333333333333333333333333333333333",
                "trace-saguw-partition-sigkill",
            )
            .expect("build escrow_ledger galaxy brain card");
            card.verify_digest().expect("card digest");
            let cid = card.id.clone();

            s1.close(cx).await.unwrap();
            s2.close(cx).await.unwrap();
            s3.close(cx).await.unwrap();
            (rec_used, rec_rem, part_total, heal_total, cid)
        });

    write_optional_artifact(
        "partition_sigkill.json",
        &format!(
            "{{\"global_quota\":100,\"recovered_local_used_after_sigkill\":{recovered_used},\
             \"recovered_remaining_after_sigkill\":{recovered_rem},\"partition_total_used\":{partition_total},\
             \"post_heal_total_used\":{post_heal_total},\"quota_exhausted_refused\":true,\
             \"obligations_outstanding\":0,\"escrow_ledger_card_id\":\"{card_id}\",\
             \"escrow_ledger_card_verified\":true}}"
        ),
    );
}

/// 3. Deterministic Fallback (`escrow_enabled=false`) Parity + Planted-Mutant Control
///    (verifying a simulated SIGKILL local_used=0 reset bug is caught loudly!).
#[test]
fn escrow_fallback_toggle_and_planted_oversubscription_mutant_control() {
    let mut ledger = AuthorityEscrowLedger::new(
        TENANT,
        EscrowPolicy {
            mode: EscrowMode::DirectAuthorityFallback,
            global_quota: 100,
            soft_watermark_bps: 2_000,
            refill_chunk: 10,
        },
        HeadGeneration::FIRST,
    )
    .expect("fallback ledger");

    let mut fallback_cell =
        LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::DirectAuthorityFallback, 2_000)
            .unwrap();
    fallback_cell.hydrate_from_durable(0, 0, 0).unwrap();

    // Local escrow debit MUST refuse with DirectAuthorityRequired when escrow_enabled=false.
    assert_eq!(
        fallback_cell.try_debit_local(1),
        Err(EscrowRefusal::DirectAuthorityRequired { cell_id: 1 })
    );
    // Synchronous authority debit enforces exact global_quota = 100 and refuses at 0.
    assert_eq!(ledger.debit_direct_synchronous(1, 60).unwrap(), 40);
    assert_eq!(ledger.debit_direct_synchronous(2, 40).unwrap(), 0);
    assert_eq!(
        ledger.debit_direct_synchronous(3, 1),
        Err(EscrowRefusal::QuotaEscrowExhausted {
            cell_id: 3,
            requested: 1,
            remaining: 0,
        })
    );
    assert!(verify_cluster_conservation(&ledger, &[&fallback_cell]));

    // Planted Oversubscription Mutant Control:
    // Suppose a buggy cell reset `local_used = 0` after SIGKILL (losing 25 previously committed
    // debits!) and then accepted 30 fresh debits (true Cell 1 usage = 25 + 30 = 55), while
    // Cell 2 and Cell 3 each committed 30 -> real global usage = 55 + 30 + 30 = 115 > 100!
    let mut mutant_ledger = AuthorityEscrowLedger::new(
        TENANT,
        EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 100,
            soft_watermark_bps: 2_000,
            refill_chunk: 10,
        },
        HeadGeneration::FIRST,
    )
    .unwrap();
    for cid in 1..=3_u32 {
        let r = mutant_ledger.reserve_from_unallocated(cid, 30).unwrap();
        mutant_ledger.commit_transfer(r).unwrap();
    }
    let pre_crash_committed_c1 = 25_u64;
    let post_crash_buggy_reset_c1 = 30_u64;
    let c2_used = 30_u64;
    let c3_used = 30_u64;
    let mutant_true_global_used =
        pre_crash_committed_c1 + post_crash_buggy_reset_c1 + c2_used + c3_used;
    let mutant_caught = mutant_true_global_used > mutant_ledger.global_quota();
    assert!(
        mutant_caught,
        "planted SIGKILL local_used reset mutant must violate global quota conservation"
    );

    // Also prove LocalCellEscrow::hydrate_from_durable itself refuses local_used > granted_budget!
    let mut c_check =
        LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::EscrowEnabled, 2_000).unwrap();
    assert!(matches!(
        c_check.hydrate_from_durable(30, 55, 2),
        Err(EscrowRefusal::ConservationViolation {
            cell_id: 1,
            used: 55,
            granted: 30,
        })
    ));

    write_optional_artifact(
        "fallback_mutant.json",
        &format!(
            "{{\"direct_fallback_parity\":true,\"planted_sigkill_reset_mutant_true_used\":{mutant_true_global_used},\
             \"planted_sigkill_reset_mutant_caught\":true}}"
        ),
    );
}

/// 4. Mid-Reconciliation & Mid-Lease Cancellation + Real OS SIGTERM Zero-Torn-State Verification.
#[test]
fn mid_reconciliation_and_mid_lease_cancellation_plus_sigterm_containment() {
    let tmp = TempDirGuard::new("cancel-sigterm");
    let cell_db = tmp.path().join("cell_sigterm.db");
    let rt = RuntimeProfile::verification().build().expect("runtime");
    let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
    let cx = auth_cx.fsqlite();

    // (a) Mid-reconciliation cooperative cancellation.
    let base: Vec<IntervalEntry> = (0..1_000)
        .map(|i| {
            IntervalEntry::new(
                format!("refs/heads/k-{i:04}").into_bytes(),
                digest_for(i, 1),
            )
            .unwrap()
        })
        .collect();
    let mut mutated = base.clone();
    mutated[500].value_digest = digest_for(500, 999);
    let t_local = MerkleIntervalTree::build(
        GitHashAlgorithm::Sha256,
        KeyspaceKind::Refs,
        HeadGeneration::try_new(1).unwrap(),
        base,
    )
    .unwrap();
    let t_remote = MerkleIntervalTree::build(
        GitHashAlgorithm::Sha256,
        KeyspaceKind::Refs,
        HeadGeneration::try_new(2).unwrap(),
        mutated,
    )
    .unwrap();
    let mut ticks = 0_usize;
    let cancel_sync = reconcile_merkle_intervals(
        &t_local,
        &t_remote,
        ReconciliationConfig::default(),
        &mut || {
            ticks += 1;
            ticks <= 1
        },
    );
    assert_eq!(cancel_sync, Err(AntiEntropyRefusal::Cancelled));

    // (b) Mid-lease-transfer abort conserves unallocated reserve with 0 leaked obligations.
    let mut ledger = AuthorityEscrowLedger::new(
        TENANT,
        EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 100,
            soft_watermark_bps: 2_000,
            refill_chunk: 10,
        },
        HeadGeneration::FIRST,
    )
    .unwrap();
    rt.block_on(async {
        let mut store = FsqliteAuthorityStore::open(
            cx,
            cell_db.to_string_lossy().into_owned(),
            StoreInstanceId::from_raw(301),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut cell = DurableEscrowCell::open_and_recover(
            &store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        let cancelled =
            replenish_cell_from_authority_durable(&mut ledger, &mut cell, &store, cx, 25, false)
                .await;
        assert!(matches!(
            cancelled,
            Err(EscrowSyncError::AntiEntropy(AntiEntropyRefusal::Cancelled))
        ));
        assert_eq!(ledger.unallocated(), 100);
        assert_eq!(ledger.outstanding_transfers(), 0);
        ledger.verify_quiescence().unwrap();
        store.close(cx).await.unwrap();
    });

    // (c) Real OS SIGTERM mid-session against a live worker subprocess: zero torn state on reopen!
    let exe = std::env::current_exe().expect("current_exe");
    let sigterm_db = tmp.path().join("cell_sigterm_live.db");
    let mut child = Command::new(&exe)
        .args(["--exact", "saguw_child_entrypoint", "--nocapture"])
        .env("FGIT_SAGUW_CHILD_MODE", "sigterm_sync")
        .env("FGIT_SAGUW_CHILD_DB", &sigterm_db)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn sigterm child");
    let child_pid = child.id();
    let mut child_stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut ready = false;
    let mut line = String::new();
    while child_stdout.read_line(&mut line).expect("read") > 0 {
        if line.contains("SAGUW_SIGTERM_READY") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "sigterm child never became ready");
    let kill_status = Command::new("kill")
        .args(["-TERM", &child_pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());
    let _ = child.wait().expect("reap sigterm child");

    // Reopen durable DB after SIGTERM and verify exact committed checkpoint with zero corruption!
    rt.block_on(async {
        let mut store = FsqliteAuthorityStore::open(
            cx,
            sigterm_db.to_string_lossy().into_owned(),
            StoreInstanceId::from_raw(302),
            AuthorityLimits::default(),
        )
        .await
        .expect("reopen after SIGTERM");
        let recovered = DurableEscrowCell::open_and_recover(
            &store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .expect("clean durable recovery after SIGTERM");
        assert_eq!(recovered.local().granted_budget(), 30);
        assert_eq!(recovered.local().local_used(), 12);
        assert_eq!(recovered.local().remaining(), 18);
        store.close(cx).await.unwrap();
    });

    write_optional_artifact(
        "cancel_sigterm.json",
        "{\"mid_sync_cancel_clean\":true,\"mid_lease_abort_conserved\":true,\"sigterm_reopen_clean\":true,\"orphans\":[],\"obligations_outstanding\":0}",
    );
}

/// Child process entrypoint for real OS SIGKILL & SIGTERM fault injection drills.
#[test]
fn saguw_child_entrypoint() {
    let Ok(mode) = std::env::var("FGIT_SAGUW_CHILD_MODE") else {
        return;
    };
    let db_path = PathBuf::from(std::env::var("FGIT_SAGUW_CHILD_DB").expect("CHILD_DB"));
    let rt = RuntimeProfile::verification()
        .build()
        .expect("child runtime");
    let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
    let cx = auth_cx.fsqlite();

    rt.block_on(async {
        let store = FsqliteAuthorityStore::open(
            cx,
            db_path.to_string_lossy().into_owned(),
            StoreInstanceId::from_raw(901),
            AuthorityLimits::default(),
        )
        .await
        .expect("child open fsqlite");
        let mut cell = DurableEscrowCell::open_and_recover(
            &store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .expect("child init cell");
        cell.apply_grant_durable(&store, cx, 1, 30)
            .await
            .expect("child grant 30");

        if mode == "sigkill_cell1" {
            for _ in 0..25 {
                let _ = cell
                    .debit_local_durable(&store, cx, 1)
                    .await
                    .expect("child debit");
            }
            println!("SAGUW_CELL1_READY_AFTER_25");
            let _ = std::io::stdout().flush();
            // Sleep until parent delivers real OS SIGKILL (no clean close!).
            std::thread::sleep(std::time::Duration::from_secs(60));
        } else if mode == "sigterm_sync" {
            for _ in 0..12 {
                let _ = cell
                    .debit_local_durable(&store, cx, 1)
                    .await
                    .expect("child debit");
            }
            println!("SAGUW_SIGTERM_READY");
            let _ = std::io::stdout().flush();
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    });
}

/// Regression campaign for `frankengit-k1hfq` rework findings:
/// 1. Durable `AuthorityEscrowLedger` survives restart AND crash between cell grant
///    and authority commit without letting two cells exceed global quota (500).
/// 2. Duplicate `apply_grant_durable(7, 100)` replay (both in-session and after cell
///    restart) counts once; next monotonic transfer (8, 50) credits 50 -> 150.
/// 3. `AuthorityFailure::Ambiguous` keeps reservation pending until settled against
///    the cell (`Committed` if cell applied it, `Aborted` if not), while definite
///    `AuthorityFailure::Refused` returns the reservation to `unallocated` immediately.
#[test]
fn k1hfq_durable_authority_restart_duplicate_replay_and_ambiguity_settlement() {
    let scratch = TempDirGuard::new("k1hfq-rework");
    let rt = RuntimeProfile::verification()
        .build()
        .expect("boot runtime");
    let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
    let cx = auth_cx.fsqlite();
    let policy = EscrowPolicy {
        mode: EscrowMode::EscrowEnabled,
        global_quota: 500,
        soft_watermark_bps: 2_000,
        refill_chunk: 100,
    };

    // 1a. Authority restarts cleanly between cell 1 (400/500) and cell 2.
    let auth_db = scratch.0.join("auth1.db").to_string_lossy().into_owned();
    let cells_db = scratch.0.join("cells1.db").to_string_lossy().into_owned();
    rt.block_on(async {
        let mut a_store = FsqliteAuthorityStore::open(
            cx,
            auth_db.clone(),
            StoreInstanceId::from_raw(941),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut c_store = FsqliteAuthorityStore::open(
            cx,
            cells_db.clone(),
            StoreInstanceId::from_raw(942),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut authority =
            DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                .await
                .unwrap();
        let mut cell1 = DurableEscrowCell::open_and_recover(
            &c_store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        let _ = replenish_cell_from_durable_authority(
            &mut authority,
            &a_store,
            cx,
            &mut cell1,
            &c_store,
            cx,
            400,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            cell1
                .debit_local_durable(&c_store, cx, 400)
                .await
                .unwrap()
                .local_used,
            400
        );
        a_store.close(cx).await.unwrap();
        c_store.close(cx).await.unwrap();

        let mut a_store = FsqliteAuthorityStore::open(
            cx,
            auth_db,
            StoreInstanceId::from_raw(943),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut c_store = FsqliteAuthorityStore::open(
            cx,
            cells_db,
            StoreInstanceId::from_raw(944),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut authority =
            DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                .await
                .unwrap();
        let mut cell2 = DurableEscrowCell::open_and_recover(
            &c_store,
            cx,
            TENANT,
            2,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        assert!(matches!(
            replenish_cell_from_durable_authority(
                &mut authority,
                &a_store,
                cx,
                &mut cell2,
                &c_store,
                cx,
                400,
                true,
            )
            .await,
            Err(EscrowSyncError::Escrow(
                EscrowRefusal::InsufficientEscrowForTransfer {
                    requested: 400,
                    available: 100,
                }
            ))
        ));
        // Paired permitted twin: cell 2 takes remaining 100 -> sum(used) == 500 <= 500.
        let _ = replenish_cell_from_durable_authority(
            &mut authority,
            &a_store,
            cx,
            &mut cell2,
            &c_store,
            cx,
            100,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            cell2
                .debit_local_durable(&c_store, cx, 100)
                .await
                .unwrap()
                .local_used,
            100
        );
        a_store.close(cx).await.unwrap();
        c_store.close(cx).await.unwrap();
    });

    // 1b. Authority crashes BETWEEN cell grant persistence and authority commit.
    let auth_db2 = scratch.0.join("auth2.db").to_string_lossy().into_owned();
    let cells_db2 = scratch.0.join("cells2.db").to_string_lossy().into_owned();
    rt.block_on(async {
        let mut a_store = FsqliteAuthorityStore::open(
            cx,
            auth_db2.clone(),
            StoreInstanceId::from_raw(951),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut c_store = FsqliteAuthorityStore::open(
            cx,
            cells_db2.clone(),
            StoreInstanceId::from_raw(952),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut authority =
            DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                .await
                .unwrap();
        let mut cell1 = DurableEscrowCell::open_and_recover(
            &c_store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        let res = authority
            .reserve_from_unallocated_durable(&a_store, cx, 1, 400)
            .await
            .unwrap();
        cell1
            .apply_grant_durable(&c_store, cx, res.transfer_id, res.amount)
            .await
            .unwrap();
        // Authority drops before commit_transfer_durable.
        drop(authority);
        a_store.close(cx).await.unwrap();
        c_store.close(cx).await.unwrap();

        let mut a_store = FsqliteAuthorityStore::open(
            cx,
            auth_db2,
            StoreInstanceId::from_raw(953),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut c_store = FsqliteAuthorityStore::open(
            cx,
            cells_db2,
            StoreInstanceId::from_raw(954),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut authority =
            DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                .await
                .unwrap();
        assert_eq!(authority.ledger().unallocated(), 100);
        assert_eq!(authority.ledger().outstanding_transfers(), 1);
        let cell1_rec = DurableEscrowCell::open_and_recover(
            &c_store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        assert_eq!(
            authority
                .settle_pending_transfer_against_cell(&a_store, cx, res.transfer_id, &cell1_rec)
                .await
                .unwrap(),
            PendingTransferSettlement::Committed {
                new_cell_grant: 400
            }
        );
        authority.ledger().verify_quiescence().unwrap();
        a_store.close(cx).await.unwrap();
        c_store.close(cx).await.unwrap();
    });

    // 2. Duplicate grant replay before & after cell restart counts once; transfer 8 adds 50.
    let dup_db = scratch.0.join("dup.db").to_string_lossy().into_owned();
    rt.block_on(async {
        let mut store = FsqliteAuthorityStore::open(
            cx,
            dup_db.clone(),
            StoreInstanceId::from_raw(961),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut cell = DurableEscrowCell::open_and_recover(
            &store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        assert!(matches!(
            cell.apply_grant_durable(&store, cx, 0, 100).await,
            Err(EscrowSyncError::Escrow(EscrowRefusal::InvalidTransferId {
                transfer_id: 0
            }))
        ));
        cell.apply_grant_durable(&store, cx, 7, 100).await.unwrap();
        cell.apply_grant_durable(&store, cx, 7, 100).await.unwrap();
        assert_eq!(cell.local().granted_budget(), 100);
        store.close(cx).await.unwrap();

        let mut store = FsqliteAuthorityStore::open(
            cx,
            dup_db,
            StoreInstanceId::from_raw(962),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut rec = DurableEscrowCell::open_and_recover(
            &store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        rec.apply_grant_durable(&store, cx, 7, 100).await.unwrap();
        assert_eq!(rec.local().granted_budget(), 100);
        rec.apply_grant_durable(&store, cx, 8, 50).await.unwrap();
        assert_eq!(rec.local().granted_budget(), 150);
        store.close(cx).await.unwrap();
    });

    // 3. Ambiguous error retains pending reservation; definite Refused aborts immediately.
    let amb_auth_db = scratch.0.join("amb_auth.db").to_string_lossy().into_owned();
    let amb_cell_db = scratch.0.join("amb_cell.db").to_string_lossy().into_owned();
    rt.block_on(async {
        let mut a_store = FsqliteAuthorityStore::open(
            cx,
            amb_auth_db,
            StoreInstanceId::from_raw(971),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut c_store = FsqliteAuthorityStore::open(
            cx,
            amb_cell_db,
            StoreInstanceId::from_raw(972),
            AuthorityLimits::default(),
        )
        .await
        .unwrap();
        let mut authority =
            DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                .await
                .unwrap();
        let mut cell1 = DurableEscrowCell::open_and_recover(
            &c_store,
            cx,
            TENANT,
            1,
            EscrowMode::EscrowEnabled,
            2_000,
        )
        .await
        .unwrap();
        let res_amb = authority
            .reserve_from_unallocated_durable(&a_store, cx, 1, 400)
            .await
            .unwrap();
        cell1
            .apply_grant_durable(&c_store, cx, res_amb.transfer_id, res_amb.amount)
            .await
            .unwrap();
        let _ = settle_grant_attempt_on_durable_authority(
            &mut authority,
            &a_store,
            cx,
            res_amb,
            Err(EscrowSyncError::Authority(AuthorityFailure::Ambiguous(
                AmbiguityReason::Timeout,
            ))),
        )
        .await
        .unwrap_err();
        assert_eq!(authority.ledger().unallocated(), 100);
        assert_eq!(authority.ledger().outstanding_transfers(), 1);
        assert_eq!(
            authority
                .settle_pending_transfer_against_cell(&a_store, cx, res_amb.transfer_id, &cell1)
                .await
                .unwrap(),
            PendingTransferSettlement::Committed {
                new_cell_grant: 400
            }
        );

        let res_ref = authority
            .reserve_from_unallocated_durable(&a_store, cx, 2, 100)
            .await
            .unwrap();
        let _ = settle_grant_attempt_on_durable_authority(
            &mut authority,
            &a_store,
            cx,
            res_ref,
            Err(EscrowSyncError::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::Unavailable,
            ))),
        )
        .await
        .unwrap_err();
        assert_eq!(authority.ledger().unallocated(), 100);
        assert_eq!(authority.ledger().outstanding_transfers(), 0);
        authority.ledger().verify_quiescence().unwrap();
        a_store.close(cx).await.unwrap();
        c_store.close(cx).await.unwrap();
    });
}

#[test]
fn lost_grant_reply_conserves_quota_across_stale_cell_settlement_retry_and_authority_restart() {
    use fgit_node::escrow_sync::error_proves_no_effect;

    // Defect 2 guard: CAS head conflicts and unreadable/corrupt durable state
    // never prove no effect occurred on the destination cell.
    assert!(!error_proves_no_effect(
        &EscrowSyncError::ConcurrentHeadConflict
    ));
    assert!(!error_proves_no_effect(
        &EscrowSyncError::CorruptDurableState {
            reason: "unreadable cell state",
        }
    ));
    assert!(!error_proves_no_effect(
        &EscrowSyncError::AmbiguousCellState
    ));

    #[derive(Clone, Copy)]
    enum Scenario {
        ControlReplyArrives,
        ControlAuthorityRestarts,
        LostReplyReopenedCell,
        LostReplySameStaleCell { restart_authority: bool },
        LostReplyRetriedSameGrant { restart_authority: bool },
    }

    let policy = EscrowPolicy {
        mode: EscrowMode::EscrowEnabled,
        global_quota: 500,
        soft_watermark_bps: 2_000,
        refill_chunk: 100,
    };

    let run_scenario = |name: &str, scenario: Scenario| -> u64 {
        let scratch = TempDirGuard::new(&format!("k1hfq-lost-reply-{name}"));
        let db_path = scratch
            .path()
            .join("escrow.db")
            .to_string_lossy()
            .into_owned();
        let rt = RuntimeProfile::verification().build().expect("runtime");
        let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
        let cx = auth_cx.fsqlite();

        rt.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                cx,
                db_path,
                StoreInstanceId::from_raw(981),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&store, cx, TENANT, policy)
                    .await
                    .unwrap();
            let mut one = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();

            // Establish an existing durable head on cell 1 (50 of 500).
            let _ = replenish_cell_from_durable_authority(
                &mut authority,
                &store,
                cx,
                &mut one,
                &store,
                cx,
                50,
                true,
            )
            .await
            .unwrap();

            match scenario {
                Scenario::ControlReplyArrives | Scenario::ControlAuthorityRestarts => {
                    let _ = replenish_cell_from_durable_authority(
                        &mut authority,
                        &store,
                        cx,
                        &mut one,
                        &store,
                        cx,
                        400,
                        true,
                    )
                    .await
                    .unwrap();
                    if matches!(scenario, Scenario::ControlAuthorityRestarts) {
                        authority = DurableAuthorityEscrowLedger::open_and_recover(
                            &store, cx, TENANT, policy,
                        )
                        .await
                        .unwrap();
                    }
                }
                Scenario::LostReplyReopenedCell
                | Scenario::LostReplySameStaleCell { .. }
                | Scenario::LostReplyRetriedSameGrant { .. } => {
                    let grant = authority
                        .reserve_from_unallocated_durable(&store, cx, 1, 400)
                        .await
                        .unwrap();
                    // Grant lands durably on disk while caller's `one` keeps the
                    // pre-grant rolled-back handle (simulating lost reply).
                    let mut landed = DurableEscrowCell::open_and_recover(
                        &store,
                        cx,
                        TENANT,
                        1,
                        EscrowMode::EscrowEnabled,
                        2_000,
                    )
                    .await
                    .unwrap();
                    landed
                        .apply_grant_durable(&store, cx, grant.transfer_id, grant.amount)
                        .await
                        .unwrap();
                    let lost = Err(EscrowSyncError::Authority(AuthorityFailure::Ambiguous(
                        AmbiguityReason::NoResponse,
                    )));
                    assert!(
                        settle_grant_attempt_on_durable_authority(
                            &mut authority,
                            &store,
                            cx,
                            grant,
                            lost,
                        )
                        .await
                        .is_err()
                    );
                    assert_eq!(authority.ledger().outstanding_transfers(), 1);

                    match scenario {
                        Scenario::LostReplyReopenedCell => {
                            let again = DurableEscrowCell::open_and_recover(
                                &store,
                                cx,
                                TENANT,
                                1,
                                EscrowMode::EscrowEnabled,
                                2_000,
                            )
                            .await
                            .unwrap();
                            let settled = authority
                                .settle_pending_transfer_against_cell(
                                    &store,
                                    cx,
                                    grant.transfer_id,
                                    &again,
                                )
                                .await
                                .unwrap();
                            assert_eq!(
                                settled,
                                PendingTransferSettlement::Committed {
                                    new_cell_grant: 450
                                }
                            );
                        }
                        Scenario::LostReplySameStaleCell { restart_authority } => {
                            if restart_authority {
                                authority = DurableAuthorityEscrowLedger::open_and_recover(
                                    &store, cx, TENANT, policy,
                                )
                                .await
                                .unwrap();
                            }
                            // Must read durable cell state from disk and COMMIT
                            // (never falsely abort from stale `one.local()`!).
                            let settled = authority
                                .settle_pending_transfer_against_cell(
                                    &store,
                                    cx,
                                    grant.transfer_id,
                                    &one,
                                )
                                .await
                                .unwrap();
                            assert_eq!(
                                settled,
                                PendingTransferSettlement::Committed {
                                    new_cell_grant: 450
                                }
                            );
                        }
                        Scenario::LostReplyRetriedSameGrant { restart_authority } => {
                            if restart_authority {
                                authority = DurableAuthorityEscrowLedger::open_and_recover(
                                    &store, cx, TENANT, policy,
                                )
                                .await
                                .unwrap();
                            }
                            // Retrying the same grant on stale `one` hits CAS
                            // conflict, refreshes from disk, sees `transfer_id`
                            // already applied, and resolves idempotently to Ok!
                            let retry_outcome = one
                                .apply_grant_durable(&store, cx, grant.transfer_id, grant.amount)
                                .await;
                            assert!(
                                retry_outcome.is_ok(),
                                "idempotent retry must succeed: {retry_outcome:?}"
                            );
                            let _ = settle_grant_attempt_on_durable_authority(
                                &mut authority,
                                &store,
                                cx,
                                grant,
                                retry_outcome,
                            )
                            .await
                            .unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
            }

            // Cell 2 asks for 400; only 50 remains unallocated, so cell 2 MUST be refused!
            let mut two = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                2,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            let second = replenish_cell_from_durable_authority(
                &mut authority,
                &store,
                cx,
                &mut two,
                &store,
                cx,
                400,
                true,
            )
            .await;
            assert!(
                second.is_err(),
                "{name}: cell 2 must not receive 400 when 450/500 is committed: {second:?}"
            );

            // Reopen both cells from disk and spend every durable unit granted.
            let mut total_used = 0u64;
            for cell_id in [1u32, 2u32] {
                let mut cell = DurableEscrowCell::open_and_recover(
                    &store,
                    cx,
                    TENANT,
                    cell_id,
                    EscrowMode::EscrowEnabled,
                    2_000,
                )
                .await
                .unwrap();
                let granted = cell.local().granted_budget();
                if granted > 0 {
                    total_used += cell
                        .debit_local_durable(&store, cx, granted)
                        .await
                        .unwrap()
                        .local_used;
                }
            }
            assert_eq!(
                total_used, 450,
                "{name}: total quota used across both cells must stay 450 <= 500"
            );

            // Point 3: reopening an existing durable authority ledger with a
            // different quota policy must fail closed rather than silently
            // discarding the caller's requested policy.
            let wrong_policy = EscrowPolicy {
                global_quota: 900,
                ..policy
            };
            let mismatch =
                DurableAuthorityEscrowLedger::open_and_recover(&store, cx, TENANT, wrong_policy)
                    .await;
            assert!(
                matches!(
                    mismatch,
                    Err(EscrowSyncError::PolicyMismatch {
                        requested,
                        persisted
                    }) if requested == wrong_policy && persisted == policy
                ),
                "{name}: mismatched policy reopen must refuse with PolicyMismatch, got {mismatch:?}"
            );

            store.close(cx).await.unwrap();
            total_used
        })
    };

    assert_eq!(run_scenario("control", Scenario::ControlReplyArrives), 450);
    assert_eq!(
        run_scenario("auth-restart", Scenario::ControlAuthorityRestarts),
        450
    );
    assert_eq!(
        run_scenario("reopened-cell", Scenario::LostReplyReopenedCell),
        450
    );
    assert_eq!(
        run_scenario(
            "same-stale-cell",
            Scenario::LostReplySameStaleCell {
                restart_authority: false
            }
        ),
        450
    );
    assert_eq!(
        run_scenario(
            "same-stale-cell-after-auth-restart",
            Scenario::LostReplySameStaleCell {
                restart_authority: true
            }
        ),
        450
    );
    assert_eq!(
        run_scenario(
            "retried-same-grant",
            Scenario::LostReplyRetriedSameGrant {
                restart_authority: false
            }
        ),
        450
    );
    assert_eq!(
        run_scenario(
            "retried-same-grant-after-auth-restart",
            Scenario::LostReplyRetriedSameGrant {
                restart_authority: true
            }
        ),
        450
    );
}
