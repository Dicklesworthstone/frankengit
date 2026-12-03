#![forbid(unsafe_code)]
//! End-to-end node differential parity, wire/wall/CPU benchmark, cancellation,
//! and adversarial refusal suites for ATP-Git transfer (frankengit-root-doctrine-x2mv.4.22).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use fgit_admission::AdmissionLimits;
use fgit_atp_git::cache::{CacheLookup, CacheRefusal};
use fgit_atp_git::{TransferActorPhase, TransferPlanKind};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::atp_transfer::wire::{
    AtpWireError, WireTransferPackage, decode_transfer_package, encode_transfer_package,
};
use fgit_node::atp_transfer::{
    AtpAdaptiveInput, AtpExportQuery, AtpImportOutcome, AtpImportQuery, AtpInventoryMode,
    AtpTransferRefusal, default_atp_transfer_limits,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode, StreamIncrementalBundleImportQuery};
use fgit_statistics::{FallbackTrigger, PolicyGate};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RefusalCode, RepositoryId,
    TenantId,
};
use fgit_wire::visibility::RefVisibility;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x31; 16]);
const OTHER_TENANT: TenantId = TenantId::from_bytes([0x99; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x32; 16]);
const OTHER_REPO: RepositoryId = RepositoryId::from_bytes([0x88; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-atp-transfer-{label}-{}-{}",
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

fn open_fresh_node(root: &Path, name: &str, format: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(root.join(name), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("authenticate head");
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
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("create loose object dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|left, right| {
        let mut l = left.1.as_bytes().to_vec();
        if left.0 == "40000" {
            l.push(b'/');
        }
        let mut r = right.1.as_bytes().to_vec();
        if right.0 == "40000" {
            r.push(b'/');
        }
        l.cmp(&r)
    });
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parents: &[GitOid],
    message: &str,
    timestamp: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(&format!(
        "author Fixture <fixture@example.invalid> {timestamp} +0000\n\
         committer Fixture <fixture@example.invalid> {timestamp} +0000\n\n{message}\n"
    ));
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn write_tag(git_dir: &Path, format: GitHashAlgorithm, target: GitOid, tag_name: &str) -> GitOid {
    let body = format!(
        "object {target}\ntype commit\ntag {tag_name}\n\
         tagger Fixture <fixture@example.invalid> 50 +0000\n\nRelease {tag_name}\n"
    );
    write_loose_object(git_dir, format, GitObjectKind::Tag, "tag", body.as_bytes())
}

fn init_bare_git_dir(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::create_dir_all(git_dir.join("refs/tags")).expect("refs/tags");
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
}

fn import_git_dir_into_node(node: &OneNode, git_dir: &Path, key: &[u8]) {
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            git_dir,
            OWNER,
            key,
        ))
        .expect("import loose git directory");
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}

fn snapshot_refs_and_objects(
    node: &OneNode,
) -> (BTreeMap<RefName, GitOid>, BTreeMap<GitOid, Vec<u8>>) {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission())
        .expect("materialize admission");
    let refs = materialized.snapshot().refs.clone();
    let mut objects = BTreeMap::new();
    for &oid in materialized.selected_closure().closure().objects() {
        let verified = node.read_git_object(oid).expect("read admitted git object");
        objects.insert(oid, verified.payload().to_vec());
    }
    (refs, objects)
}

fn session(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("idempotency key"),
    )
}

fn read_process_cpu_ticks() -> u64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some((_, after_comm)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Fields after ')': 0=state, ..., 11=utime, 12=stime
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    utime.saturating_add(stime)
}

#[test]
fn atp_transfer_matches_standard_bundle_objects_and_refs_across_corpus() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("diff-corpus");
        let base_git = scratch.0.join("base-git");
        init_bare_git_dir(&base_git, format);

        let b_readme = write_loose_object(
            &base_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"# FrankenGit ATP Corpus\nline two\n",
        );
        let b_shared = write_loose_object(
            &base_git,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'A'; 4096],
        );
        let nested_tree = write_tree(
            &base_git,
            format,
            vec![("100644", "shared.txt".to_owned(), b_shared)],
        );
        let base_tree = write_tree(
            &base_git,
            format,
            vec![
                ("100644", "README.md".to_owned(), b_readme),
                ("40000", "dir".to_owned(), nested_tree),
            ],
        );
        let c_base = write_commit(&base_git, format, base_tree, &[], "base commit", 10);
        fs::write(base_git.join("refs/heads/main"), format!("{c_base}\n")).expect("main base");

        // Build full source repo with multi-branch, annotated tag, and duplicate-content blobs.
        let full_git = scratch.0.join("full-git");
        init_bare_git_dir(&full_git, format);
        // Re-emit base objects into full_git plus new commits.
        let _ = write_loose_object(
            &full_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"# FrankenGit ATP Corpus\nline two\n",
        );
        let _ = write_loose_object(
            &full_git,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![b'A'; 4096],
        );
        let _ = write_tree(
            &full_git,
            format,
            vec![("100644", "shared.txt".to_owned(), b_shared)],
        );
        let _ = write_tree(
            &full_git,
            format,
            vec![
                ("100644", "README.md".to_owned(), b_readme),
                ("40000", "dir".to_owned(), nested_tree),
            ],
        );
        let _ = write_commit(&full_git, format, base_tree, &[], "base commit", 10);

        let dup_payload = b"identical-content-payload-for-unique-content-delta\n".repeat(128);
        let b_dup =
            write_loose_object(&full_git, format, GitObjectKind::Blob, "blob", &dup_payload);
        // Also create a commit and a tag with distinct OIDs and a feature branch.
        let b_feature = write_loose_object(
            &full_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"feature-specific bytes\n",
        );
        let t_main2 = write_tree(
            &full_git,
            format,
            vec![
                ("100644", "README.md".to_owned(), b_readme),
                ("100644", "copy1.txt".to_owned(), b_dup),
                ("100644", "copy2.txt".to_owned(), b_dup),
                ("40000", "dir".to_owned(), nested_tree),
            ],
        );
        let c_main2 = write_commit(&full_git, format, t_main2, &[c_base], "main advance", 20);
        let t_feat = write_tree(
            &full_git,
            format,
            vec![
                ("100644", "README.md".to_owned(), b_readme),
                ("100644", "feature.txt".to_owned(), b_feature),
                ("40000", "dir".to_owned(), nested_tree),
            ],
        );
        let c_feat = write_commit(&full_git, format, t_feat, &[c_base], "feature work", 30);
        let tag_v1 = write_tag(&full_git, format, c_main2, "v1.0");
        fs::write(full_git.join("refs/heads/main"), format!("{c_main2}\n")).expect("main");
        fs::write(full_git.join("refs/heads/feature"), format!("{c_feat}\n")).expect("feature");
        fs::write(full_git.join("refs/tags/v1.0"), format!("{tag_v1}\n")).expect("tag");

        let source_node = open_fresh_node(&scratch.0, "source", format);
        import_git_dir_into_node(&source_node, &full_git, b"seed-source");

        let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");
        let feat_ref = RefName::try_new(b"refs/heads/feature").expect("ref");
        let tag_ref = RefName::try_new(b"refs/tags/v1.0").expect("ref");

        // --- Case A: Cold transfer (Standard FullBundle vs ATP cold transfer) ---
        let std_cold = open_fresh_node(&scratch.0, "std-cold", format);
        let (_, full_bundle) = source_node
            .runtime()
            .block_on(source_node.export_full_git_bundle_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("export standard full bundle");
        let std_res = std_cold
            .runtime()
            .block_on(std_cold.import_full_git_bundle_durable_in(
                &std_cold.request_context(),
                &session("std-cold"),
                full_bundle.bytes(),
                AdmissionLimits::default(),
            ))
            .expect("import standard full bundle");
        assert!(matches!(
            std_res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let atp_cold = open_fresh_node(&scratch.0, "atp-cold", format);
        let exported_cold = source_node
            .runtime()
            .block_on(source_node.export_atp_transfer_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                AtpExportQuery::default(),
            ))
            .expect("export ATP cold");
        let cold_expect = vec![
            (feat_ref.clone(), None),
            (main_ref.clone(), None),
            (tag_ref.clone(), None),
        ];
        let atp_cold_out = atp_cold
            .runtime()
            .block_on(atp_cold.import_atp_transfer_durable_in(
                &atp_cold.request_context(),
                &session("atp-cold"),
                &exported_cold.package_bytes,
                &cold_expect,
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            ))
            .expect("import ATP cold");
        assert!(matches!(atp_cold_out, AtpImportOutcome::Committed { .. }));
        assert_eq!(
            snapshot_refs_and_objects(&std_cold),
            snapshot_refs_and_objects(&atp_cold),
            "cold ATP transfer must match standard full bundle byte-for-byte ({format:?})"
        );

        // --- Case B: Shared-history incremental (IncrementalBundle vs ATP ExactObjects ObjectDelta) ---
        let std_inc = open_fresh_node(&scratch.0, "std-inc", format);
        import_git_dir_into_node(&std_inc, &base_git, b"seed-std-inc");
        let (_, inc_bundle) = source_node
            .runtime()
            .block_on(source_node.export_incremental_git_bundle_in(
                &source_node.request_context(),
                &[main_ref.clone(), feat_ref.clone(), tag_ref.clone()],
                &[c_base],
                &RefVisibility::new(),
                None,
            ))
            .expect("export standard incremental bundle");
        let inc_expect = vec![
            (feat_ref.clone(), None),
            (main_ref.clone(), Some(c_base)),
            (tag_ref.clone(), None),
        ];
        let mut cursor = Cursor::new(inc_bundle.bytes().to_vec());
        let std_inc_res = std_inc
            .runtime()
            .block_on(std_inc.import_incremental_git_bundle_reader_durable_in(
                &std_inc.request_context(),
                &session("std-inc"),
                &mut cursor,
                &inc_expect,
                StreamIncrementalBundleImportQuery::default(),
                AdmissionLimits::default(),
            ))
            .expect("import standard incremental bundle");
        assert!(matches!(
            std_inc_res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let atp_inc = open_fresh_node(&scratch.0, "atp-inc", format);
        import_git_dir_into_node(&atp_inc, &base_git, b"seed-atp-inc");
        let inv = atp_inc
            .runtime()
            .block_on(atp_inc.atp_have_summary_in(
                &atp_inc.request_context(),
                &RefVisibility::new(),
                AtpInventoryMode::ExactObjects,
                None,
            ))
            .expect("atp exact inventory");
        let exported_inc = source_node
            .runtime()
            .block_on(source_node.export_atp_transfer_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                AtpExportQuery {
                    receiver_inventory: Some(inv.wire_bytes),
                    ..AtpExportQuery::default()
                },
            ))
            .expect("export ATP incremental");
        assert_eq!(
            exported_inc.receipt.plan.plan_kind(),
            TransferPlanKind::ObjectDelta
        );
        assert!(
            exported_inc.receipt.payload_count < exported_inc.receipt.manifest_object_count,
            "exact inventory must omit already-present base objects"
        );
        let AtpImportOutcome::Committed { receipt, .. } = atp_inc
            .runtime()
            .block_on(atp_inc.import_atp_transfer_durable_in(
                &atp_inc.request_context(),
                &session("atp-inc"),
                &exported_inc.package_bytes,
                &inc_expect,
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            ))
            .expect("import ATP incremental")
        else {
            panic!("exact inventory incremental import must commit without repair");
        };
        assert!(
            !receipt.reconstruction.reused_verified().is_empty(),
            "receiver must reuse its authenticated visible base objects"
        );
        assert_eq!(
            snapshot_refs_and_objects(&std_inc),
            snapshot_refs_and_objects(&atp_inc),
            "incremental ATP transfer must match standard incremental bundle ({format:?})"
        );

        // --- Case C: Probabilistic Bloom false positive -> ExactRepairRequest -> zero staged -> repair completes ---
        let atp_bloom = open_fresh_node(&scratch.0, "atp-bloom", format);
        import_git_dir_into_node(&atp_bloom, &base_git, b"seed-atp-bloom");
        let before_bloom = snapshot_refs_and_objects(&atp_bloom);
        // 8-bit Bloom filter over 5 base objects saturates bits and forces false positives!
        let bloom_inv = atp_bloom
            .runtime()
            .block_on(atp_bloom.atp_have_summary_in(
                &atp_bloom.request_context(),
                &RefVisibility::new(),
                AtpInventoryMode::ProbabilisticBloom { bit_count: 8 },
                None,
            ))
            .expect("atp bloom inventory");
        let exported_bloom = source_node
            .runtime()
            .block_on(source_node.export_atp_transfer_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                AtpExportQuery {
                    receiver_inventory: Some(bloom_inv.wire_bytes),
                    ..AtpExportQuery::default()
                },
            ))
            .expect("export ATP bloom");
        assert!(exported_bloom.receipt.plan.requires_exact_closure_repair());

        let first_attempt = atp_bloom
            .runtime()
            .block_on(atp_bloom.import_atp_transfer_durable_in(
                &atp_bloom.request_context(),
                &session("atp-bloom-repair"),
                &exported_bloom.package_bytes,
                &inc_expect,
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            ))
            .expect("bloom import should return RepairRequired cleanly");
        let repair_request = match first_attempt {
            AtpImportOutcome::RepairRequired { request, .. } => request,
            AtpImportOutcome::Committed { .. } => {
                panic!("saturated 8-bit bloom filter must trigger exact repair")
            }
        };
        assert!(!repair_request.missing().is_empty());
        // ZERO objects or refs admitted on repair refusal!
        assert_eq!(snapshot_refs_and_objects(&atp_bloom), before_bloom);
        for &missing_oid in repair_request.missing() {
            assert!(
                atp_bloom.read_git_object(missing_oid).is_err(),
                "repair refusal must not place missing/staged objects into fabric"
            );
        }

        let repair_out = source_node
            .runtime()
            .block_on(source_node.export_atp_repair_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                repair_request.missing(),
                None,
            ))
            .expect("export exact repair");
        let second_attempt = atp_bloom
            .runtime()
            .block_on(atp_bloom.import_atp_transfer_durable_in(
                &atp_bloom.request_context(),
                &session("atp-bloom-repair"),
                &exported_bloom.package_bytes,
                &inc_expect,
                AtpImportQuery {
                    repair_packages: vec![repair_out.wire_bytes],
                    ..AtpImportQuery::default()
                },
                AdmissionLimits::default(),
            ))
            .expect("repaired import commits");
        assert!(matches!(second_attempt, AtpImportOutcome::Committed { .. }));
        assert_eq!(
            snapshot_refs_and_objects(&std_inc),
            snapshot_refs_and_objects(&atp_bloom),
            "bloom + exact repair must converge identically ({format:?})"
        );

        // --- Case D: fgit-statistics section 33 fallback (CUSUM RegimeAlarm + PolicyGate EvidenceGap) ---
        let atp_fallback = open_fresh_node(&scratch.0, "atp-fallback", format);
        let fallback_inv = atp_inc
            .runtime()
            .block_on(atp_inc.atp_have_summary_in(
                &atp_inc.request_context(),
                &RefVisibility::new(),
                AtpInventoryMode::ExactObjects,
                None,
            ))
            .expect("inventory for fallback test");
        // Feed extreme upward shift samples into fgit-statistics Cusum (target=500_000, threshold=300_000).
        let exported_cusum = source_node
            .runtime()
            .block_on(source_node.export_atp_transfer_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                AtpExportQuery {
                    receiver_inventory: Some(fallback_inv.wire_bytes.clone()),
                    adaptive: AtpAdaptiveInput {
                        gate: PolicyGate::all_clear(),
                        regime_samples_ppm: vec![950_000, 950_000, 950_000],
                        enable_compression: true,
                    },
                    ..AtpExportQuery::default()
                },
            ))
            .expect("export with CUSUM regime alarm fallback");
        assert_eq!(
            exported_cusum
                .receipt
                .controller_fallback
                .map(|f| f.trigger()),
            Some(FallbackTrigger::RegimeAlarm)
        );
        assert_eq!(
            exported_cusum.receipt.compressed_payload_count, 0,
            "fallback disables adaptive compression and sends full closure"
        );
        assert_eq!(
            exported_cusum.receipt.payload_count,
            exported_cusum.receipt.manifest_object_count
        );

        let mut gap_gate = PolicyGate::all_clear();
        gap_gate.set(FallbackTrigger::EvidenceGap);
        let exported_gap = source_node
            .runtime()
            .block_on(source_node.export_atp_transfer_in(
                &source_node.request_context(),
                &RefVisibility::new(),
                AtpExportQuery {
                    receiver_inventory: Some(fallback_inv.wire_bytes),
                    adaptive: AtpAdaptiveInput {
                        gate: gap_gate,
                        regime_samples_ppm: Vec::new(),
                        enable_compression: true,
                    },
                    ..AtpExportQuery::default()
                },
            ))
            .expect("export with EvidenceGap fallback");
        assert_eq!(
            exported_gap
                .receipt
                .controller_fallback
                .map(|f| f.trigger()),
            Some(FallbackTrigger::EvidenceGap)
        );
        let fb_import = atp_fallback
            .runtime()
            .block_on(atp_fallback.import_atp_transfer_durable_in(
                &atp_fallback.request_context(),
                &session("atp-fallback"),
                &exported_cusum.package_bytes,
                &cold_expect,
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            ))
            .expect("fallback package imports cleanly");
        assert!(matches!(fb_import, AtpImportOutcome::Committed { .. }));
        assert_eq!(
            snapshot_refs_and_objects(&std_cold),
            snapshot_refs_and_objects(&atp_fallback),
            "statistical fallback transfer must remain semantically identical ({format:?})"
        );

        source_node.shutdown().expect("shutdown source");
        std_cold.shutdown().expect("shutdown std_cold");
        atp_cold.shutdown().expect("shutdown atp_cold");
        std_inc.shutdown().expect("shutdown std_inc");
        atp_inc.shutdown().expect("shutdown atp_inc");
        atp_bloom.shutdown().expect("shutdown atp_bloom");
        atp_fallback.shutdown().expect("shutdown atp_fallback");
    }
}

#[test]
fn atp_vs_standard_transfer_measures_wire_bytes_wall_time_and_cpu_with_aa_control() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("bench");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");

    // --- Workload 1: duplicate_blobs_12x32k (UniqueContentDelta + compression vs standard pack) ---
    // Two distinct object kinds (Commit/Blob) or distinct blobs with repeated content across trees:
    // Create 12 distinct commits/blobs where 10 objects share a 32 KiB payload across a tag/blob
    // AND 10 distinct blobs with structured repetitive content + shared history.
    let w1_git = scratch.0.join("w1-git");
    init_bare_git_dir(&w1_git, format);
    // Construct two objects with identical body bytes (Blob + Tag/Commit cannot share bytes,
    // so test UniqueContentDelta via two repos or blob + same-content blob in different refs,
    // plus 12 distinct 16 KiB source blobs in base + 1 delta blob in incremental).
    let shared_text =
        b"fn frankengit_atp_workload_line(x: u64) -> u64 { x.wrapping_mul(31) }\n".repeat(480); // ~33.6 KiB
    let b_big = write_loose_object(&w1_git, format, GitObjectKind::Blob, "blob", &shared_text);
    // Create 12 distinct blob files (each slightly modified header + identical 16 KiB body)
    let mut base_entries = Vec::new();
    for idx in 0..12_u8 {
        let mut content = format!("// module {idx}\n").into_bytes();
        content.extend_from_slice(&shared_text[..16 * 1024]);
        let oid = write_loose_object(&w1_git, format, GitObjectKind::Blob, "blob", &content);
        base_entries.push(("100644", format!("mod_{idx:02}.rs"), oid));
    }
    base_entries.push(("100644", "big.rs".to_owned(), b_big));
    let base_tree = write_tree(&w1_git, format, base_entries.clone());
    let c_base = write_commit(&w1_git, format, base_tree, &[], "base 12x16k", 100);
    fs::write(w1_git.join("refs/heads/main"), format!("{c_base}\n")).expect("w1 base ref");

    let w1_base_node = open_fresh_node(&scratch.0, "w1-base", format);
    import_git_dir_into_node(&w1_base_node, &w1_git, b"w1-base");

    // Advance by 1 small commit (2 KiB change) on top of the 224 KiB base.
    let w1_adv_git = scratch.0.join("w1-adv-git");
    init_bare_git_dir(&w1_adv_git, format);
    // Copy base objects into adv_git
    let _ = write_loose_object(
        &w1_adv_git,
        format,
        GitObjectKind::Blob,
        "blob",
        &shared_text,
    );
    for idx in 0..12_u8 {
        let mut content = format!("// module {idx}\n").into_bytes();
        content.extend_from_slice(&shared_text[..16 * 1024]);
        let _ = write_loose_object(&w1_adv_git, format, GitObjectKind::Blob, "blob", &content);
    }
    let _ = write_tree(&w1_adv_git, format, base_entries.clone());
    let _ = write_commit(&w1_adv_git, format, base_tree, &[], "base 12x16k", 100);
    let b_delta = write_loose_object(
        &w1_adv_git,
        format,
        GitObjectKind::Blob,
        "blob",
        &b"delta change line\n".repeat(120),
    );
    let mut adv_entries = base_entries;
    adv_entries.push(("100644", "delta.rs".to_owned(), b_delta));
    let adv_tree = write_tree(&w1_adv_git, format, adv_entries);
    let c_adv = write_commit(&w1_adv_git, format, adv_tree, &[c_base], "small delta", 200);
    fs::write(w1_adv_git.join("refs/heads/main"), format!("{c_adv}\n")).expect("w1 adv ref");

    let w1_src = open_fresh_node(&scratch.0, "w1-src", format);
    import_git_dir_into_node(&w1_src, &w1_adv_git, b"w1-src");

    // A/A control: Standard FullBundle run A vs run B (must emit identical wire bytes!).
    let aa_start_a = Instant::now();
    let (_, std_aa_a) = w1_src
        .runtime()
        .block_on(w1_src.export_full_git_bundle_in(
            &w1_src.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("AA standard export A");
    let aa_wall_a = aa_start_a.elapsed().as_micros();

    let aa_start_b = Instant::now();
    let (_, std_aa_b) = w1_src
        .runtime()
        .block_on(w1_src.export_full_git_bundle_in(
            &w1_src.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("AA standard export B");
    let aa_wall_b = aa_start_b.elapsed().as_micros();
    assert_eq!(
        std_aa_a.bytes().len(),
        std_aa_b.bytes().len(),
        "A/A control standard bundle wire bytes must be deterministic"
    );

    // Workload A: shared_history_incremental (ATP ExactObjects vs Standard FullBundle & IncrementalBundle)
    let std_inc_cpu_0 = read_process_cpu_ticks();
    let std_inc_t0 = Instant::now();
    let (_, std_inc_bundle) = w1_src
        .runtime()
        .block_on(w1_src.export_incremental_git_bundle_in(
            &w1_src.request_context(),
            std::slice::from_ref(&main_ref),
            &[c_base],
            &RefVisibility::new(),
            None,
        ))
        .expect("standard incremental export");
    let std_inc_rx = open_fresh_node(&scratch.0, "w1-std-inc-rx", format);
    import_git_dir_into_node(&std_inc_rx, &w1_git, b"seed-rx");
    let mut std_cur = Cursor::new(std_inc_bundle.bytes().to_vec());
    std_inc_rx
        .runtime()
        .block_on(std_inc_rx.import_incremental_git_bundle_reader_durable_in(
            &std_inc_rx.request_context(),
            &session("bench-std-inc"),
            &mut std_cur,
            &[(main_ref.clone(), Some(c_base))],
            StreamIncrementalBundleImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("standard incremental import");
    let std_inc_wall_us = std_inc_t0.elapsed().as_micros();
    let std_inc_cpu = read_process_cpu_ticks().saturating_sub(std_inc_cpu_0);

    let atp_inc_rx = open_fresh_node(&scratch.0, "w1-atp-inc-rx", format);
    import_git_dir_into_node(&atp_inc_rx, &w1_git, b"seed-atp-rx");
    let atp_inc_cpu_0 = read_process_cpu_ticks();
    let atp_inc_t0 = Instant::now();
    let inv = atp_inc_rx
        .runtime()
        .block_on(atp_inc_rx.atp_have_summary_in(
            &atp_inc_rx.request_context(),
            &RefVisibility::new(),
            AtpInventoryMode::ExactObjects,
            None,
        ))
        .expect("atp inv");
    let atp_inc_pkg = w1_src
        .runtime()
        .block_on(w1_src.export_atp_transfer_in(
            &w1_src.request_context(),
            &RefVisibility::new(),
            AtpExportQuery {
                receiver_inventory: Some(inv.wire_bytes.clone()),
                ..AtpExportQuery::default()
            },
        ))
        .expect("atp inc export");
    atp_inc_rx
        .runtime()
        .block_on(atp_inc_rx.import_atp_transfer_durable_in(
            &atp_inc_rx.request_context(),
            &session("bench-atp-inc"),
            &atp_inc_pkg.package_bytes,
            &[(main_ref.clone(), Some(c_base))],
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("atp inc import");
    let atp_inc_wall_us = atp_inc_t0.elapsed().as_micros();
    let atp_inc_cpu = read_process_cpu_ticks().saturating_sub(atp_inc_cpu_0);
    let atp_inc_total_wire = inv.wire_bytes.len() + atp_inc_pkg.package_bytes.len();
    assert_eq!(
        snapshot_refs_and_objects(&std_inc_rx),
        snapshot_refs_and_objects(&atp_inc_rx)
    );
    // ATP incremental wire bytes must be dramatically smaller than a full-bundle transfer.
    assert!(
        atp_inc_total_wire < std_aa_a.bytes().len(),
        "incremental ATP ({atp_inc_total_wire} B) should beat full bundle ({} B)",
        std_aa_a.bytes().len()
    );

    // Workload B: cold_small_random (honest small-object overhead workload)
    let w2_git = scratch.0.join("w2-small-git");
    init_bare_git_dir(&w2_git, format);
    let mut small_entries = Vec::new();
    for idx in 0..4_u8 {
        let mut bytes = [0_u8; 64];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = idx
                .wrapping_mul(37)
                .wrapping_add((i as u8).wrapping_mul(73));
        }
        let oid = write_loose_object(&w2_git, format, GitObjectKind::Blob, "blob", &bytes);
        small_entries.push(("100644", format!("rand_{idx}.bin"), oid));
    }
    let w2_tree = write_tree(&w2_git, format, small_entries);
    let w2_commit = write_commit(&w2_git, format, w2_tree, &[], "small random", 300);
    fs::write(w2_git.join("refs/heads/main"), format!("{w2_commit}\n")).expect("w2 ref");
    let w2_src = open_fresh_node(&scratch.0, "w2-src", format);
    import_git_dir_into_node(&w2_src, &w2_git, b"w2-src");

    let w2_std_t0 = Instant::now();
    let (_, w2_std_bundle) = w2_src
        .runtime()
        .block_on(w2_src.export_full_git_bundle_in(
            &w2_src.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("w2 std export");
    let w2_std_wall_us = w2_std_t0.elapsed().as_micros();

    let w2_atp_t0 = Instant::now();
    let w2_atp_pkg = w2_src
        .runtime()
        .block_on(w2_src.export_atp_transfer_in(
            &w2_src.request_context(),
            &RefVisibility::new(),
            AtpExportQuery::default(),
        ))
        .expect("w2 atp export");
    let w2_atp_wall_us = w2_atp_t0.elapsed().as_micros();

    println!(
        "atp.bench aa_control std_a_bytes={} std_b_bytes={} std_a_wall_us={} std_b_wall_us={}",
        std_aa_a.bytes().len(),
        std_aa_b.bytes().len(),
        aa_wall_a,
        aa_wall_b
    );
    println!(
        "atp.bench workload=shared_history_incremental std_full_bytes={} std_inc_bytes={} atp_inv_bytes={} atp_pkg_bytes={} atp_total_bytes={} std_inc_wall_us={} atp_inc_wall_us={} std_inc_cpu_ticks={} atp_inc_cpu_ticks={}",
        std_aa_a.bytes().len(),
        std_inc_bundle.bytes().len(),
        inv.wire_bytes.len(),
        atp_inc_pkg.package_bytes.len(),
        atp_inc_total_wire,
        std_inc_wall_us,
        atp_inc_wall_us,
        std_inc_cpu,
        atp_inc_cpu
    );
    println!(
        "atp.bench workload=cold_small_random std_full_bytes={} atp_pkg_bytes={} std_wall_us={} atp_wall_us={}",
        w2_std_bundle.bytes().len(),
        w2_atp_pkg.package_bytes.len(),
        w2_std_wall_us,
        w2_atp_wall_us
    );

    w1_base_node.shutdown().expect("shutdown");
    w1_src.shutdown().expect("shutdown");
    std_inc_rx.shutdown().expect("shutdown");
    atp_inc_rx.shutdown().expect("shutdown");
    w2_src.shutdown().expect("shutdown");
}

#[test]
fn mid_transfer_cancellation_leaves_zero_admitted_objects_and_resume_completes() {
    let format = GitHashAlgorithm::Sha256;
    let scratch = Scratch::new("cancel-resume");
    let git_dir = scratch.0.join("src-git");
    init_bare_git_dir(&git_dir, format);
    let b1 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"alpha\n");
    let b2 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"beta\n");
    let b3 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"gamma\n");
    let tree = write_tree(
        &git_dir,
        format,
        vec![
            ("100644", "a.txt".to_owned(), b1),
            ("100644", "b.txt".to_owned(), b2),
            ("100644", "c.txt".to_owned(), b3),
        ],
    );
    let commit = write_commit(&git_dir, format, tree, &[], "cancel test commit", 400);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main ref");

    let source = open_fresh_node(&scratch.0, "source", format);
    import_git_dir_into_node(&source, &git_dir, b"seed-cancel");

    // 1. Mid-export cancellation drains TransferActor through [CancelRequested, Draining, Finalizing].
    let export_probes = AtomicUsize::new(0);
    let export_cancelled = source
        .runtime()
        .block_on(source.export_atp_transfer_controlled_in(
            &source.request_context(),
            &RefVisibility::new(),
            AtpExportQuery::default(),
            &mut || export_probes.fetch_add(1, Ordering::Relaxed) < 3,
        ))
        .expect_err("mid-export cancel must fail closed");
    match export_cancelled {
        AtpTransferRefusal::Cancelled {
            actor: Some(actor),
            cancellation: Some(cancel),
        } => {
            assert_eq!(
                cancel.phases(),
                &[
                    TransferActorPhase::CancelRequested,
                    TransferActorPhase::Draining,
                    TransferActorPhase::Finalizing,
                ]
            );
            assert!(actor.settled_effects() >= 1);
        }
        other => panic!("expected Cancelled with actor/cancellation receipts, got {other:?}"),
    }

    let exported = source
        .runtime()
        .block_on(source.export_atp_transfer_in(
            &source.request_context(),
            &RefVisibility::new(),
            AtpExportQuery::default(),
        ))
        .expect("complete export");

    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");
    let expectations = vec![(main_ref, None)];
    let expected_oids = [b1, b2, b3, tree, commit];

    // 2. Cancel import at multiple checkpoints (decode, cache, graph-verify, staging).
    let receiver = open_fresh_node(&scratch.0, "receiver", format);
    for cutoff in [1_usize, 3, 6, 10, 14] {
        let probes = AtomicUsize::new(0);
        let err = receiver
            .runtime()
            .block_on(receiver.import_atp_transfer_controlled_in(
                &receiver.request_context(),
                &session(&format!("cancel-cutoff-{cutoff}")),
                &exported.package_bytes,
                &expectations,
                AtpImportQuery::default(),
                AdmissionLimits::default(),
                &mut || probes.fetch_add(1, Ordering::Relaxed) < cutoff,
            ))
            .expect_err("mid-import cancellation must abort");
        match err {
            AtpTransferRefusal::Cancelled {
                actor: Some(_),
                cancellation: Some(cancel),
            } => {
                assert_eq!(
                    cancel.phases(),
                    &[
                        TransferActorPhase::CancelRequested,
                        TransferActorPhase::Draining,
                        TransferActorPhase::Finalizing,
                    ]
                );
            }
            other => panic!("cutoff {cutoff}: expected Cancelled receipt, got {other:?}"),
        }
        let (refs, objs) = snapshot_refs_and_objects(&receiver);
        assert!(refs.is_empty(), "cutoff {cutoff}: zero refs may be visible");
        assert!(
            objs.is_empty(),
            "cutoff {cutoff}: zero closure objects may be visible"
        );
        for oid in expected_oids {
            assert!(
                receiver.read_git_object(oid).is_err(),
                "cutoff {cutoff}: cancelled object {oid} must NOT be placed in fabric"
            );
        }
    }

    // 3. Resumed transfer completes cleanly on the exact same receiver node.
    let resumed = receiver
        .runtime()
        .block_on(receiver.import_atp_transfer_durable_in(
            &receiver.request_context(),
            &session("resume-after-cancel"),
            &exported.package_bytes,
            &expectations,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("resumed ATP import must succeed");
    assert!(matches!(resumed, AtpImportOutcome::Committed { .. }));
    assert_eq!(
        snapshot_refs_and_objects(&source),
        snapshot_refs_and_objects(&receiver)
    );

    source.shutdown().expect("shutdown source");
    receiver.shutdown().expect("shutdown receiver");
}

#[test]
fn atp_refusals_and_permitted_twins_enforce_cache_integrity_graph_and_authority_bounds() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("refusal-twins");
    let git_dir = scratch.0.join("src-git");
    init_bare_git_dir(&git_dir, format);
    let blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"secret-free\n",
    );
    let tree = write_tree(
        &git_dir,
        format,
        vec![("100644", "file.txt".to_owned(), blob)],
    );
    let commit = write_commit(&git_dir, format, tree, &[], "twin test", 500);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");

    let source = open_fresh_node(&scratch.0, "source", format);
    import_git_dir_into_node(&source, &git_dir, b"seed-twins");
    let exported = source
        .runtime()
        .block_on(source.export_atp_transfer_in(
            &source.request_context(),
            &RefVisibility::new(),
            AtpExportQuery::default(),
        ))
        .expect("export");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");
    let valid_expect = vec![(main_ref.clone(), None)];

    let receiver = open_fresh_node(&scratch.0, "receiver", format);

    // Twin 1: Tampered wire byte -> ChecksumMismatch vs untampered twin (tested at end).
    let mut tampered_wire = exported.package_bytes.clone();
    tampered_wire[20] ^= 0xFF;
    let err = receiver
        .runtime()
        .block_on(receiver.import_atp_transfer_durable_in(
            &receiver.request_context(),
            &session("tampered-wire"),
            &tampered_wire,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect_err("tampered wire bytes must fail checksum");
    assert!(matches!(
        err,
        AtpTransferRefusal::Wire(AtpWireError::ChecksumMismatch)
    ));

    // Twin 2: Poisoned payload (re-signed wire envelope whose payload bytes mismatch
    // claimed payload_identity) -> TrustScopedTransferCache quarantines & penalizes peer!
    let mut poisoned_pkg: WireTransferPackage =
        decode_transfer_package(&exported.package_bytes, default_atp_transfer_limits())
            .expect("decode valid pkg");
    poisoned_pkg.payloads[0].compressed = false;
    poisoned_pkg.payloads[0].wire_bytes =
        vec![0xEE; poisoned_pkg.payloads[0].logical_size as usize];
    let poisoned_bytes = encode_transfer_package(&poisoned_pkg).expect("re-encode poisoned");
    let poison_err_1 = receiver
        .runtime()
        .block_on(receiver.import_atp_transfer_durable_in(
            &receiver.request_context(),
            &session("poison-1"),
            &poisoned_bytes,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect_err("poisoned payload must be quarantined");
    assert!(matches!(
        poison_err_1,
        AtpTransferRefusal::PoisonedPayloadQuarantined { penalty: 1, .. }
    ));
    assert_eq!(receiver.atp_cache_quarantined_count(), 1);
    assert_eq!(
        receiver
            .atp_cache_peer_penalty(poisoned_pkg.source_peer, 1)
            .expect("penalty"),
        1
    );

    // Second poisoned payload from the same peer reaches exclusion_threshold (2).
    poisoned_pkg.payloads[1].compressed = false;
    poisoned_pkg.payloads[1].wire_bytes =
        vec![0xDD; poisoned_pkg.payloads[1].logical_size as usize];
    let poisoned_bytes_2 = encode_transfer_package(&poisoned_pkg).expect("re-encode poisoned 2");
    let _ = receiver
        .runtime()
        .block_on(receiver.import_atp_transfer_durable_in(
            &receiver.request_context(),
            &session("poison-2"),
            &poisoned_bytes_2,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect_err("second poisoned payload increments penalty to exclusion threshold");
    // Now even a valid package from that excluded peer at epoch 1 is refused with PeerExcluded!
    let excluded_err = receiver
        .runtime()
        .block_on(receiver.import_atp_transfer_durable_in(
            &receiver.request_context(),
            &session("excluded-peer"),
            &exported.package_bytes,
            &valid_expect,
            AtpImportQuery {
                cache_epoch: 1,
                ..AtpImportQuery::default()
            },
            AdmissionLimits::default(),
        ))
        .expect_err("excluded peer must be refused at same epoch");
    assert!(matches!(
        excluded_err,
        AtpTransferRefusal::Cache(CacheRefusal::PeerExcluded { .. })
    ));

    // Twin 3: Incomplete object graph (manifest drops the blob referenced by tree) -> IncompleteObjectGraph.
    let mut incomplete_pkg =
        decode_transfer_package(&exported.package_bytes, default_atp_transfer_limits())
            .expect("decode");
    let removed_entry = incomplete_pkg
        .manifest_entries
        .iter()
        .position(|e| e.identity == blob)
        .expect("blob entry");
    let removed_pid = incomplete_pkg
        .manifest_entries
        .remove(removed_entry)
        .payload_identity;
    incomplete_pkg
        .payloads
        .retain(|p| p.payload_identity != removed_pid);
    let incomplete_bytes = encode_transfer_package(&incomplete_pkg).expect("re-encode incomplete");
    let receiver_clean = open_fresh_node(&scratch.0, "receiver-clean", format);
    let graph_err = receiver_clean
        .runtime()
        .block_on(receiver_clean.import_atp_transfer_durable_in(
            &receiver_clean.request_context(),
            &session("incomplete-graph"),
            &incomplete_bytes,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect_err("incomplete object graph must be refused");
    assert!(matches!(
        graph_err,
        AtpTransferRefusal::IncompleteObjectGraph { missing } if missing == blob
    ));

    // Twin 4: Stale expected-old ref lease -> canonical ExpectedOldRefMismatch refusal.
    let wrong_old = git_object_id(format, GitObjectKind::Commit, b"nonexistent");
    let stale_outcome = receiver_clean
        .runtime()
        .block_on(receiver_clean.import_atp_transfer_durable_in(
            &receiver_clean.request_context(),
            &session("stale-lease"),
            &exported.package_bytes,
            &[(main_ref.clone(), Some(wrong_old))],
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("stale lease reaches canonical refusal");
    match stale_outcome {
        AtpImportOutcome::Committed { admission, receipt } => {
            assert!(matches!(
                admission.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            ));
            assert_eq!(
                receipt.cache_writes, 1,
                "stale-lease intake writes the newly present blob while reusing 2 verified entries from Twin 3"
            );
            assert_eq!(receipt.cache_hits, 2);
        }
        AtpImportOutcome::RepairRequired { .. } => panic!("expected canonical refusal"),
    }

    // Permitted twin: untampered complete package with exact lease commits AND hits trust-scoped cache!
    let AtpImportOutcome::Committed {
        admission: committed_1,
        receipt: receipt_1,
    } = receiver_clean
        .runtime()
        .block_on(receiver_clean.import_atp_transfer_durable_in(
            &receiver_clean.request_context(),
            &session("permitted-twin"),
            &exported.package_bytes,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("permitted twin must commit")
    else {
        panic!("expected committed outcome");
    };
    assert!(matches!(
        committed_1.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert_eq!(
        receipt_1.cache_hits, 3,
        "subsequent intake reuses verified entries from the trust-scoped cache"
    );

    // Cross-tenant & cross-repository cache isolation vs authorized same-scope hit!
    let cached_pid = exported
        .receipt
        .plan
        .required_closure()
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    assert_eq!(cached_pid.len(), 3);
    let sample_pid =
        decode_transfer_package(&exported.package_bytes, default_atp_transfer_limits())
            .expect("decode")
            .payloads[0]
            .payload_identity;
    assert_eq!(
        receiver_clean.atp_cache_probe_shareable(OTHER_TENANT, REPO, OWNER, 1, sample_pid),
        Err(CacheRefusal::ScopeDenied),
        "cross-tenant cache read must be refused"
    );
    assert_eq!(
        receiver_clean.atp_cache_probe_shareable(TENANT, OTHER_REPO, OWNER, 1, sample_pid),
        Err(CacheRefusal::ScopeDenied),
        "cross-repository cache read must be refused"
    );
    assert!(
        matches!(
            receiver_clean.atp_cache_probe_shareable(TENANT, REPO, OWNER, 1, sample_pid),
            Ok(CacheLookup::Hit { .. })
        ),
        "same-tenant/same-repo/same-principal twin must hit trust-scoped cache"
    );

    // Exact idempotent replay returns the exact same TxId & DecisionSequence without re-mutating.
    let AtpImportOutcome::Committed {
        admission: replayed,
        ..
    } = receiver_clean
        .runtime()
        .block_on(receiver_clean.import_atp_transfer_durable_in(
            &receiver_clean.request_context(),
            &session("permitted-twin"),
            &exported.package_bytes,
            &valid_expect,
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("exact idempotent replay must return committed decision")
    else {
        panic!("expected replayed committed outcome");
    };
    assert_eq!(replayed.commands[0].tx_id, committed_1.commands[0].tx_id);
    assert_eq!(
        replayed.commands[0].terminal.decision_sequence,
        committed_1.commands[0].terminal.decision_sequence
    );

    source.shutdown().expect("shutdown source");
    receiver.shutdown().expect("shutdown receiver");
    receiver_clean.shutdown().expect("shutdown receiver_clean");
}
