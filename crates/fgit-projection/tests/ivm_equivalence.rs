//! Algebraic equivalence, edge-case parity, O(|changed subtrees|) proof,
//! compiled A11 expected-loss fallback, and crash-idempotency tests for the
//! Unified Watermarked Z-Set IVM engine (`frankengit-fqxs`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::CardKind;
use fgit_projection::identity::ProjectionPosition;
use fgit_projection::ivm::{
    BlobClassification, ForgeDeltaBatch, ForgeRowKey, ForgeRowValue, ForgeViewDomain,
    FullRebuildTarget, IvmError, IvmExecutionMode, IvmFallbackReason, IvmModeDecisionInput,
    IvmProjectionStore, RawTreeEntry, TreeDiffPolicy, TreeEntryMode, TreeReader, ZSetDelta,
    ZSetState, canonical_raw_path_hex, classify_blob_bytes, decide_ivm_mode, diff_git_trees,
    full_build_git_tree, tree_state_reconciliation_digest,
};
use fgit_types::{GitHashAlgorithm, GitOid};

/// Deterministic in-memory Git tree & blob store supporting BOTH SHA-1 and SHA-256,
/// tracking exact `read_tree` calls to verify `O(|changed subtrees|)` skipping!
struct MemoryTreeStore {
    format: GitHashAlgorithm,
    trees: BTreeMap<GitOid, Vec<RawTreeEntry>>,
    blobs: BTreeMap<GitOid, Vec<u8>>,
    /// Synthetic oversized blobs whose declared byte length exceeds 32 MiB without
    /// needing to allocate 33 MiB of RAM in unit tests.
    oversized_lengths: BTreeMap<GitOid, usize>,
    tree_reads: AtomicU64,
    symlink_derefs: AtomicU64,
}

impl MemoryTreeStore {
    const fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            trees: BTreeMap::new(),
            blobs: BTreeMap::new(),
            oversized_lengths: BTreeMap::new(),
            tree_reads: AtomicU64::new(0),
            symlink_derefs: AtomicU64::new(0),
        }
    }

    fn make_oid(&self, domain: &[u8], payload: &[u8]) -> GitOid {
        let mut buf = Vec::with_capacity(domain.len() + payload.len() + 1);
        buf.extend_from_slice(domain);
        buf.push(0);
        buf.extend_from_slice(payload);
        let h = sha256_digest(&buf);
        match self.format {
            GitHashAlgorithm::Sha1 => {
                let mut hex = String::with_capacity(40);
                for b in &h[..20] {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                }
                GitOid::from_hex(GitHashAlgorithm::Sha1, &hex).expect("valid sha1")
            }
            GitHashAlgorithm::Sha256 => {
                let mut hex = String::with_capacity(64);
                for b in &h {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                }
                GitOid::from_hex(GitHashAlgorithm::Sha256, &hex).expect("valid sha256")
            }
        }
    }

    fn put_blob(&mut self, bytes: &[u8]) -> GitOid {
        let oid = self.make_oid(b"blob", bytes);
        self.blobs.insert(oid, bytes.to_vec());
        oid
    }

    fn put_oversized_blob(&mut self, tag: &[u8], declared_len: usize) -> GitOid {
        let oid = self.make_oid(b"oversized-blob", tag);
        self.oversized_lengths.insert(oid, declared_len);
        oid
    }

    fn put_tree(&mut self, mut entries: Vec<RawTreeEntry>) -> GitOid {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut payload = Vec::new();
        for e in &entries {
            payload.extend_from_slice(&(e.name.len() as u64).to_be_bytes());
            payload.extend_from_slice(&e.name);
            let mode_tag = format!("{:?}", e.mode);
            payload.extend_from_slice(mode_tag.as_bytes());
            payload.extend_from_slice(e.oid.as_bytes());
        }
        let oid = self.make_oid(b"tree", &payload);
        self.trees.insert(oid, entries);
        oid
    }

    fn reset_counters(&self) {
        self.tree_reads.store(0, Ordering::SeqCst);
        self.symlink_derefs.store(0, Ordering::SeqCst);
    }

    fn read_count(&self) -> u64 {
        self.tree_reads.load(Ordering::SeqCst)
    }
}

impl TreeReader for MemoryTreeStore {
    fn read_tree(&self, tree_oid: GitOid) -> Result<Vec<RawTreeEntry>, IvmError> {
        self.tree_reads.fetch_add(1, Ordering::SeqCst);
        self.trees
            .get(&tree_oid)
            .cloned()
            .ok_or_else(|| IvmError::Source(format!("missing tree {tree_oid}")))
    }

    fn classify_blob(
        &self,
        blob_oid: GitOid,
        policy: &TreeDiffPolicy,
    ) -> Result<BlobClassification, IvmError> {
        if let Some(&len) = self.oversized_lengths.get(&blob_oid) {
            return Ok(BlobClassification::Oversized { byte_len: len });
        }
        let bytes = self
            .blobs
            .get(&blob_oid)
            .ok_or_else(|| IvmError::Source(format!("missing blob {blob_oid}")))?;
        Ok(classify_blob_bytes(
            bytes,
            policy.max_file_bytes,
            policy.skip_binary,
        ))
    }
}

fn verify_tree_delta_equivalence_for_format(format: GitHashAlgorithm) {
    let mut store = MemoryTreeStore::new(format);
    let policy = TreeDiffPolicy::default();

    let b_alpha = store.put_blob(b"pub fn alpha() -> u64 { 1 }\n");
    let b_beta_v1 = store.put_blob(b"pub fn beta() -> u64 { 2 }\n");
    let b_beta_v2 = store.put_blob(b"pub fn beta() -> u64 { 200 }\n");
    let b_gamma = store.put_blob(b"pub fn gamma() -> u64 { 3 }\n");
    let b_binary = store.put_blob(b"\x7fELF\x00\x01\x02binary-payload");
    let b_oversized = store.put_oversized_blob(b"giant-33mib", 33 * 1024 * 1024);
    let b_raw_non_utf8 = store.put_blob(b"raw non-utf8 path source content\n");
    let b_symlink_target = store.put_blob(b"/etc/passwd");
    let b_gitlink = store.make_oid(b"commit", b"submodule-commit-1");

    // Tree t0: contains regular files, executable, subdir, symlink (120000),
    // gitlink (160000), binary blob, >32 MiB oversized blob, and raw non-UTF-8 path!
    let unchanged_sub = store.put_tree(vec![RawTreeEntry {
        name: b"stable.rs".to_vec(),
        mode: TreeEntryMode::RegularFile,
        oid: b_alpha,
    }]);
    let src_t0 = store.put_tree(vec![
        RawTreeEntry {
            name: b"beta.rs".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_beta_v1,
        },
        RawTreeEntry {
            name: b"to_delete.rs".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_gamma,
        },
        RawTreeEntry {
            name: b"raw_\xff\xfe_name.rs".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_raw_non_utf8,
        },
        RawTreeEntry {
            name: b"swap_me".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_alpha,
        },
    ]);
    let root_t0 = store.put_tree(vec![
        RawTreeEntry {
            name: b"unchanged".to_vec(),
            mode: TreeEntryMode::Directory,
            oid: unchanged_sub,
        },
        RawTreeEntry {
            name: b"src".to_vec(),
            mode: TreeEntryMode::Directory,
            oid: src_t0,
        },
        RawTreeEntry {
            name: b"link.rs".to_vec(),
            mode: TreeEntryMode::Symlink,
            oid: b_symlink_target,
        },
        RawTreeEntry {
            name: b"vendor_submod".to_vec(),
            mode: TreeEntryMode::Gitlink,
            oid: b_gitlink,
        },
        RawTreeEntry {
            name: b"artifact.bin".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_binary,
        },
        RawTreeEntry {
            name: b"huge_33mib.dat".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_oversized,
        },
    ]);

    // Tree t1: modify beta.rs (also toggle executable bit), delete to_delete.rs,
    // rename raw non-UTF-8 file, swap swap_me from file -> directory, add new file!
    let swap_dir = store.put_tree(vec![RawTreeEntry {
        name: b"inside_swapped.rs".to_vec(),
        mode: TreeEntryMode::RegularFile,
        oid: b_gamma,
    }]);
    let src_t1 = store.put_tree(vec![
        RawTreeEntry {
            name: b"beta.rs".to_vec(),
            mode: TreeEntryMode::ExecutableFile,
            oid: b_beta_v2,
        },
        RawTreeEntry {
            name: b"renamed_\xff\xfe_name.rs".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_raw_non_utf8,
        },
        RawTreeEntry {
            name: b"swap_me".to_vec(),
            mode: TreeEntryMode::Directory,
            oid: swap_dir,
        },
        RawTreeEntry {
            name: b"added.rs".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_alpha,
        },
        RawTreeEntry {
            name: b"new_huge.dat".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_oversized,
        },
        RawTreeEntry {
            name: b"new_link".to_vec(),
            mode: TreeEntryMode::Symlink,
            oid: b_symlink_target,
        },
        RawTreeEntry {
            name: b"new_gitlink".to_vec(),
            mode: TreeEntryMode::Gitlink,
            oid: b_gitlink,
        },
    ]);
    let root_t1 = store.put_tree(vec![
        RawTreeEntry {
            name: b"unchanged".to_vec(),
            mode: TreeEntryMode::Directory,
            oid: unchanged_sub,
        },
        RawTreeEntry {
            name: b"src".to_vec(),
            mode: TreeEntryMode::Directory,
            oid: src_t1,
        },
        RawTreeEntry {
            name: b"link.rs".to_vec(),
            mode: TreeEntryMode::Symlink,
            oid: b_symlink_target,
        },
        RawTreeEntry {
            name: b"vendor_submod".to_vec(),
            mode: TreeEntryMode::Gitlink,
            oid: b_gitlink,
        },
        RawTreeEntry {
            name: b"artifact.bin".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_binary,
        },
        RawTreeEntry {
            name: b"huge_33mib.dat".to_vec(),
            mode: TreeEntryMode::RegularFile,
            oid: b_oversized,
        },
    ]);

    let mut never_cancel = || false;
    let full_t0 =
        full_build_git_tree(root_t0, &store, &policy, &mut never_cancel).expect("full_build t0");
    let full_t1 =
        full_build_git_tree(root_t1, &store, &policy, &mut never_cancel).expect("full_build t1");

    assert_eq!(full_t0.skipped_symlinks, 1);
    assert_eq!(full_t0.skipped_gitlinks, 1);
    assert_eq!(full_t0.skipped_binary, 1);
    assert_eq!(full_t0.skipped_oversized, 1);

    store.reset_counters();
    let delta_outcome = diff_git_trees(Some(root_t0), root_t1, &store, &policy, &mut never_cancel)
        .expect("diff_git_trees t0->t1");
    assert_eq!(delta_outcome.subtrees_skipped_unchanged, 1);
    assert_eq!(delta_outcome.skipped_oversized, 1);
    assert_eq!(delta_outcome.skipped_symlinks, 1);
    assert_eq!(delta_outcome.skipped_gitlinks, 1);
    assert_eq!(store.symlink_derefs.load(Ordering::SeqCst), 0);

    // Algebraic equivalence: apply_delta(full_build(t0), diff(t0, t1)) == full_build(t1)!
    let mut incremental = full_t0.state.clone();
    incremental
        .apply_delta(&delta_outcome.delta)
        .expect("apply tree delta cleanly");
    assert_eq!(incremental, full_t1.state);
    assert_eq!(
        tree_state_reconciliation_digest(&incremental),
        full_t1.reconciliation_digest
    );

    // Raw non-UTF-8 path preserved bit-exact without lossy UTF-8 replacement.
    let raw_expected = b"src/renamed_\xff\xfe_name.rs".to_vec();
    assert!(incremental.iter().any(|((p, _), _)| p == &raw_expected));
    assert_eq!(
        canonical_raw_path_hex(&raw_expected),
        "7372632f72656e616d65645ffffe5f6e616d652e7273"
    );

    // Reverse delta (simulating revert/branch switch) must return bit-exact t0!
    let reverse_delta = diff_git_trees(Some(root_t1), root_t0, &store, &policy, &mut never_cancel)
        .expect("reverse diff t1->t0");
    incremental
        .apply_delta(&reverse_delta.delta)
        .expect("apply reverse delta");
    assert_eq!(incremental, full_t0.state);
    assert_eq!(
        tree_state_reconciliation_digest(&incremental),
        full_t0.reconciliation_digest
    );
}

#[test]
fn git_tree_delta_algebraic_equivalence_sha1_and_sha256() {
    verify_tree_delta_equivalence_for_format(GitHashAlgorithm::Sha1);
    verify_tree_delta_equivalence_for_format(GitHashAlgorithm::Sha256);
}

#[test]
fn multi_thousand_file_one_commit_push_skips_unchanged_subtrees_o_changed() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut store = MemoryTreeStore::new(format);
        let policy = TreeDiffPolicy::default();

        // 64 directories x 64 files = 4,096 regular files across 64 distinct subtrees.
        let mut dir_entries_t0 = Vec::with_capacity(64);
        let mut dir_entries_t1 = Vec::with_capacity(64);
        for d in 0..64u32 {
            let mut files = Vec::with_capacity(64);
            for f in 0..64u32 {
                let content = format!("// dir {d} file {f}\npub const V: u64 = {d}_{f};\n");
                let oid = store.put_blob(content.as_bytes());
                files.push(RawTreeEntry {
                    name: format!("file_{f:03}.rs").into_bytes(),
                    mode: TreeEntryMode::RegularFile,
                    oid,
                });
            }
            let dir_oid_t0 = store.put_tree(files.clone());
            dir_entries_t0.push(RawTreeEntry {
                name: format!("pkg_{d:03}").into_bytes(),
                mode: TreeEntryMode::Directory,
                oid: dir_oid_t0,
            });
            if d == 17 {
                // Modify ONLY 1 single file out of 4,096!
                let new_blob = store
                    .put_blob(b"// changed single file in pkg_017\npub const V: u64 = 999999;\n");
                files[42].oid = new_blob;
                let dir_oid_t1 = store.put_tree(files);
                dir_entries_t1.push(RawTreeEntry {
                    name: format!("pkg_{d:03}").into_bytes(),
                    mode: TreeEntryMode::Directory,
                    oid: dir_oid_t1,
                });
            } else {
                dir_entries_t1.push(RawTreeEntry {
                    name: format!("pkg_{d:03}").into_bytes(),
                    mode: TreeEntryMode::Directory,
                    oid: dir_oid_t0,
                });
            }
        }
        let root_t0 = store.put_tree(dir_entries_t0);
        let root_t1 = store.put_tree(dir_entries_t1);

        let mut never_cancel = || false;
        let full_t0 =
            full_build_git_tree(root_t0, &store, &policy, &mut never_cancel).expect("full t0");
        let full_t1 =
            full_build_git_tree(root_t1, &store, &policy, &mut never_cancel).expect("full t1");
        assert_eq!(full_t0.state.len(), 4096);
        assert_eq!(full_t1.state.len(), 4096);

        store.reset_counters();
        let diff = diff_git_trees(Some(root_t0), root_t1, &store, &policy, &mut never_cancel)
            .expect("delta diff");

        // O(|changed subtrees|): 63 unchanged subtrees skipped in O(1), only root pair + pkg_017 pair read (4 trees total vs 65 in full build)!
        assert_eq!(diff.subtrees_skipped_unchanged, 63);
        assert_eq!(store.read_count(), 4);
        assert_eq!(diff.changed_files, 1);
        assert_eq!(diff.delta.len(), 2); // -1 old blob + 1 new blob

        let mut incremental = full_t0.state;
        incremental
            .apply_delta(&diff.delta)
            .expect("apply 1-file delta");
        assert_eq!(
            tree_state_reconciliation_digest(&incremental),
            full_t1.reconciliation_digest
        );
    }
}

#[test]
fn tree_diff_refuses_cross_hash_domain_and_respects_cancellation_and_budget() {
    let mut s1 = MemoryTreeStore::new(GitHashAlgorithm::Sha1);
    let mut s2 = MemoryTreeStore::new(GitHashAlgorithm::Sha256);
    let b1 = s1.put_blob(b"a");
    let b2 = s2.put_blob(b"a");
    let t1 = s1.put_tree(vec![RawTreeEntry {
        name: b"a.rs".to_vec(),
        mode: TreeEntryMode::RegularFile,
        oid: b1,
    }]);
    let t2 = s2.put_tree(vec![RawTreeEntry {
        name: b"a.rs".to_vec(),
        mode: TreeEntryMode::RegularFile,
        oid: b2,
    }]);

    let policy = TreeDiffPolicy::default();
    let mut never = || false;
    let err = diff_git_trees(Some(t1), t2, &s1, &policy, &mut never)
        .expect_err("SHA-1 vs SHA-256 must refuse");
    assert!(matches!(err, IvmError::HashDomainMismatch { .. }));

    // Cooperative cancellation stops cleanly without panicking.
    let mut immediate_cancel = || true;
    let cancelled = diff_git_trees(None, t1, &s1, &policy, &mut immediate_cancel)
        .expect_err("cancelled traversal must refuse");
    assert!(matches!(cancelled, IvmError::Cancelled));

    // Delta tuple ceiling triggers fail-closed BudgetExceeded.
    let tight_policy = TreeDiffPolicy {
        max_delta_tuples: 0,
        ..TreeDiffPolicy::default()
    };
    let budget_err = diff_git_trees(None, t1, &s1, &tight_policy, &mut never)
        .expect_err("over-budget delta must refuse");
    assert!(matches!(budget_err, IvmError::BudgetExceeded { .. }));
}

#[test]
fn compiled_a11_ivm_loss_matrix_decisions_and_galaxy_brain_cards_are_exact() {
    for (format, git_sha) in [("sha1", "a".repeat(40)), ("sha256", "b".repeat(64))] {
        // 1. Small valid delta (1 changed / 4096 total) -> incremental_delta + verified PosteriorCore card!
        let small = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: 1,
            total_items: 4096,
            delta_tuples: 2,
            max_delta_tuples: 65_536,
            is_strict_ancestor: true,
            watermark_intact: true,
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: format.to_owned(),
            git_sha: git_sha.clone(),
            claim_id: "CLAIM-IVM-001".to_owned(),
            evidence_id: "ev-ivm-small".to_owned(),
            trace_id: "trace-ivm-small".to_owned(),
        })
        .expect("small valid decision");
        assert_eq!(small.mode, IvmExecutionMode::IncrementalDelta);
        assert_eq!(small.fallback_reason, None);
        assert_eq!(small.card.card_kind, CardKind::PosteriorCore);
        small.card.verify_digest().expect("card digest valid");
        let canonical_json = small.card.to_canonical_json();
        assert!(canonical_json.contains(&small.card.card_sha256));
        assert!(canonical_json.contains("\"incremental_delta\""));
        assert!(small.card.render_unicode_box().contains("╭"));

        // 2. Large churn (>= 25% changed) -> full_rebuild via compiled IVM_MAINTENANCE_MATRIX!
        let large = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: 1500,
            total_items: 4096,
            delta_tuples: 3000,
            max_delta_tuples: 65_536,
            is_strict_ancestor: true,
            watermark_intact: true,
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: format.to_owned(),
            git_sha: git_sha.clone(),
            claim_id: "CLAIM-IVM-002".to_owned(),
            evidence_id: "ev-ivm-large".to_owned(),
            trace_id: "trace-ivm-large".to_owned(),
        })
        .expect("large churn decision");
        assert_eq!(large.mode, IvmExecutionMode::FullRebuild);
        assert_eq!(
            large.fallback_reason,
            Some(IvmFallbackReason::ExpectedLossPrefersFullRebuild)
        );
        assert_eq!(large.outcome.action_name, "full_rebuild");

        // 3. Force-push / non-ancestor jump -> fail-closed full_rebuild_fallback!
        let force_push = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: 1,
            total_items: 4096,
            delta_tuples: 2,
            max_delta_tuples: 65_536,
            is_strict_ancestor: false,
            watermark_intact: true,
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: format.to_owned(),
            git_sha: git_sha.clone(),
            claim_id: "CLAIM-IVM-003".to_owned(),
            evidence_id: "ev-ivm-force-push".to_owned(),
            trace_id: "trace-ivm-force-push".to_owned(),
        })
        .expect("force-push decision");
        assert_eq!(force_push.mode, IvmExecutionMode::FullRebuildFallback);
        assert_eq!(
            force_push.fallback_reason,
            Some(IvmFallbackReason::NonAncestorOrForcePush)
        );
        assert_eq!(force_push.outcome.action_name, "full_rebuild");

        // 4. Retraction underflow -> fail-closed full_rebuild_fallback!
        let underflow = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: 1,
            total_items: 4096,
            delta_tuples: 2,
            max_delta_tuples: 65_536,
            is_strict_ancestor: true,
            watermark_intact: true,
            retraction_underflow_detected: true,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: format.to_owned(),
            git_sha: git_sha.clone(),
            claim_id: "CLAIM-IVM-004".to_owned(),
            evidence_id: "ev-ivm-underflow".to_owned(),
            trace_id: "trace-ivm-underflow".to_owned(),
        })
        .expect("underflow decision");
        assert_eq!(underflow.mode, IvmExecutionMode::FullRebuildFallback);
        assert_eq!(
            underflow.fallback_reason,
            Some(IvmFallbackReason::RetractionUnderflow)
        );
    }
}

fn sample_row(
    domain: ForgeViewDomain,
    entity_id: &str,
    scope_key: &str,
    state_tag: &str,
    version: u64,
    visibility_principal: &str,
) -> (ForgeRowKey, ForgeRowValue) {
    let payload_digest = format!("{:064x}", version * 1009 + entity_id.len() as u64);
    (
        ForgeRowKey {
            domain,
            entity_id: entity_id.to_owned(),
            scope_key: scope_key.to_owned(),
        },
        ForgeRowValue {
            payload_digest,
            state_tag: state_tag.to_owned(),
            version,
            visibility_principal: visibility_principal.to_owned(),
            summary: format!("{entity_id}:{state_tag}:v{version}"),
        },
    )
}

#[test]
fn forge_sqlmodel_ivm_incremental_deltas_idempotency_underflow_fallback_and_auth_filter() {
    let runtime_node = fgit_runtime::boot::RuntimeProfile::deterministic()
        .build()
        .expect("runtime profile");
    let rt = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync current_thread");

    let cx = runtime_node.request_cx(fgit_runtime::meter::BudgetClass::Request);
    rt.block_on(async {
        let mut store = IvmProjectionStore::open_memory("head-0001").expect("open memory store");
        store.install_schema(&cx).await.expect("install schema");

        let mut canonical = ZSetState::<ForgeRowKey, ForgeRowValue>::new();

        // Batch 1: insert rows across ALL FIVE forge projection domains!
        let (k_issue, v_issue_v1) = sample_row(
            ForgeViewDomain::Issues,
            "issue:1",
            "*",
            "open",
            1,
            "principal-alice",
        );
        let (k_pr, v_pr_v1) = sample_row(
            ForgeViewDomain::PullRequests,
            "pr:10",
            "*",
            "open",
            1,
            "principal-alice",
        );
        let (k_rev, v_rev_v1) = sample_row(
            ForgeViewDomain::Reviews,
            "pr:10:rev:1",
            "*",
            "commented",
            1,
            "principal-bob",
        );
        let (k_notif_a, v_notif_a) = sample_row(
            ForgeViewDomain::Notifications,
            "issue:1",
            "principal-alice",
            "unread",
            1,
            "principal-alice",
        );
        let (k_notif_b, v_notif_b) = sample_row(
            ForgeViewDomain::Notifications,
            "issue:1",
            "principal-bob",
            "unread",
            1,
            "principal-bob",
        );
        let (k_g007, v_g007) = sample_row(
            ForgeViewDomain::Graph007Coordination,
            "lease:run-1",
            "principal-alice",
            "active",
            1,
            "principal-alice",
        );

        let mut d1 = ZSetDelta::new();
        for (k, v) in [
            (&k_issue, &v_issue_v1),
            (&k_pr, &v_pr_v1),
            (&k_rev, &v_rev_v1),
            (&k_notif_a, &v_notif_a),
            (&k_notif_b, &v_notif_b),
            (&k_g007, &v_g007),
        ] {
            d1.insert(k.clone(), v.clone()).expect("insert d1");
        }
        canonical.apply_delta(&d1).expect("canonical d1");

        let b1 = ForgeDeltaBatch {
            seq: ProjectionPosition::new(1),
            source_incarnation: "inc-1".to_owned(),
            authority_head: "head-0001".to_owned(),
            authority_head_generation: 1,
            delta: d1,
        };
        let r1 = store
            .apply_forge_delta_batch(&cx, &b1)
            .await
            .expect("apply b1");
        assert!(r1.applied);
        assert!(!r1.idempotent_replay);
        assert_eq!(r1.watermark_before, 0);
        assert_eq!(r1.watermark_after, 1);

        // Idempotent crash-replay of exact batch 1 is a clean no-op!
        let r1_replay = store
            .apply_forge_delta_batch(&cx, &b1)
            .await
            .expect("replay b1");
        assert!(!r1_replay.applied);
        assert!(r1_replay.idempotent_replay);
        assert_eq!(r1_replay.watermark_after, 1);

        // Conflicting digest at seq 1 MUST refuse fail-closed!
        let mut evil_d1 = ZSetDelta::new();
        evil_d1
            .insert(k_issue.clone(), v_pr_v1.clone())
            .expect("evil delta");
        let conflict_err = store
            .apply_forge_delta_batch(
                &cx,
                &ForgeDeltaBatch {
                    seq: ProjectionPosition::new(1),
                    source_incarnation: "inc-1".to_owned(),
                    authority_head: "head-0001".to_owned(),
                    authority_head_generation: 1,
                    delta: evil_d1,
                },
            )
            .await
            .expect_err("conflicting digest at seq 1 must fail closed");
        assert!(matches!(conflict_err, IvmError::DigestConflict { .. }));

        // Batch 2: update issue:1 -> closed (-1 v1, +1 v2) and retract bob's notification!
        let (_, v_issue_v2) = sample_row(
            ForgeViewDomain::Issues,
            "issue:1",
            "*",
            "closed",
            2,
            "principal-alice",
        );
        let mut d2 = ZSetDelta::new();
        d2.retract(k_issue.clone(), v_issue_v1.clone())
            .expect("retract v1");
        d2.insert(k_issue.clone(), v_issue_v2.clone())
            .expect("insert v2");
        d2.retract(k_notif_b.clone(), v_notif_b.clone())
            .expect("retract bob notif");
        canonical.apply_delta(&d2).expect("canonical d2");

        let b2 = ForgeDeltaBatch {
            seq: ProjectionPosition::new(2),
            source_incarnation: "inc-1".to_owned(),
            authority_head: "head-0002".to_owned(),
            authority_head_generation: 2,
            delta: d2,
        };
        let r2 = store
            .apply_forge_delta_batch(&cx, &b2)
            .await
            .expect("apply b2");
        assert!(r2.applied);
        assert_eq!(r2.watermark_before, 1);
        assert_eq!(r2.watermark_after, 2);

        // Exact reconciliation against canonical ZSetState full recompute!
        let rec = store
            .reconcile_against_canonical(&cx, &canonical)
            .await
            .expect("reconcile");
        assert!(rec.matched);
        assert_eq!(rec.stored_digest, rec.canonical_digest);
        assert_eq!(rec.stored_rows, 5);
        assert_eq!(rec.watermark_position, 2);
        assert_eq!(rec.authority_head, "head-0002");

        // Authorization-enforced query: Bob cannot see Alice's GRAPH-007 lease!
        let alice_g007 = store
            .query_domain_authorized(
                &cx,
                "head-0002",
                ForgeViewDomain::Graph007Coordination,
                32,
                |_k, v| v.visibility_principal == "principal-alice",
            )
            .await
            .expect("alice query");
        assert_eq!(alice_g007.len(), 1);
        let bob_g007 = store
            .query_domain_authorized(
                &cx,
                "head-0002",
                ForgeViewDomain::Graph007Coordination,
                32,
                |_k, v| v.visibility_principal == "principal-bob",
            )
            .await
            .expect("bob query");
        assert!(bob_g007.is_empty());

        // Stale/wrong authority head query MUST refuse via Watermark::admit_read!
        let head_err = store
            .query_domain_authorized(&cx, "head-wrong", ForgeViewDomain::Issues, 32, |_k, _v| {
                true
            })
            .await
            .expect_err("wrong head must refuse");
        assert!(matches!(head_err, IvmError::Watermark(_)));

        // Out-of-order retraction underflow rolls back cleanly leaving seq 2 untouched!
        let mut bad_d3 = ZSetDelta::new();
        bad_d3
            .retract(k_notif_b.clone(), v_notif_b.clone())
            .expect("double retract");
        let underflow_err = store
            .apply_forge_delta_batch(
                &cx,
                &ForgeDeltaBatch {
                    seq: ProjectionPosition::new(3),
                    source_incarnation: "inc-1".to_owned(),
                    authority_head: "head-0003".to_owned(),
                    authority_head_generation: 3,
                    delta: bad_d3,
                },
            )
            .await
            .expect_err("retraction underflow must rollback fail-closed");
        assert!(matches!(
            underflow_err,
            IvmError::RetractionUnderflow { .. }
        ));
        let wm_after_rollback = store
            .load_watermark(&cx)
            .await
            .expect("load wm")
            .expect("wm present");
        assert_eq!(
            wm_after_rollback.last_position,
            Some(ProjectionPosition::new(2))
        );

        // Fail-closed full_rebuild_from_canonical recovers cleanly to head-0003!
        let rebuild = store
            .full_rebuild_from_canonical(
                &cx,
                &FullRebuildTarget {
                    source_incarnation: "inc-1",
                    authority_head: "head-0003",
                    authority_head_generation: 3,
                    target_position: ProjectionPosition::new(3),
                    mode: IvmExecutionMode::FullRebuildFallback,
                },
                &canonical,
            )
            .await
            .expect("full rebuild fallback");
        assert_eq!(rebuild.watermark_before, 2);
        assert_eq!(rebuild.watermark_after, 3);
        let rec_after = store
            .reconcile_against_canonical(&cx, &canonical)
            .await
            .expect("reconcile after fallback");
        assert!(rec_after.matched);
        assert_eq!(rec_after.authority_head, "head-0003");
        assert_eq!(rec_after.watermark_position, 3);

        store.close(&cx).await.expect("explicit async close");
    });
}
