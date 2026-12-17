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
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Fixture <fixture@example.invalid> {timestamp} +0000\n\
         committer Fixture <fixture@example.invalid> {timestamp} +0000\n\n{message}\n"
        ),
    );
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
            !receipt.reused_verified().is_empty(),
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
            &[(main_ref, Some(c_base))],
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
            &[(main_ref, Some(wrong_old))],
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

fn spawn_live_atp_server(
    storage_dir: PathBuf,
    format: GitHashAlgorithm,
    token: &str,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<asupersync::sync::Notify>,
    std::thread::JoinHandle<fgit_node::atp_transfer::network::AtpTcpServerStats>,
) {
    use fgit_node::atp_transfer::network::{AtpBearerToken, AtpTcpServerConfig};
    let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_notify = std::sync::Arc::new(asupersync::sync::Notify::new());
    let (bound_tx, bound_rx) = std::sync::mpsc::channel();
    let sd = std::sync::Arc::clone(&shutdown);
    let sn = std::sync::Arc::clone(&shutdown_notify);
    let tok = AtpBearerToken::new(token).expect("valid token");
    let handle = std::thread::spawn(move || {
        let mut node = OneNode::open_existing(
            NodeConfig::new(storage_dir, TENANT, REPO)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .expect("open server node");
        node.bring_into_service_at_current_head()
            .expect("bring server into service");
        let cfg = AtpTcpServerConfig::new("127.0.0.1:0".parse().expect("loopback"), tok);
        let stats = node
            .runtime()
            .block_on(node.serve_atp_tcp_in(cfg, sd, sn, Some(bound_tx)))
            .expect("serve ATP TCP cleanly");
        node.shutdown().expect("shutdown server node");
        stats
    });
    let addr = bound_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("server bound address");
    (addr, shutdown, shutdown_notify, handle)
}

fn spawn_delay_tcp_proxy(
    target: std::net::SocketAddr,
    delay: std::time::Duration,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind delay proxy");
    listener.set_nonblocking(true).expect("nonblocking proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let accepted = std::sync::Arc::new(AtomicUsize::new(0));
    let stop_c = std::sync::Arc::clone(&stop);
    let acc_c = std::sync::Arc::clone(&accepted);
    let handle = std::thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    acc_c.fetch_add(1, Ordering::SeqCst);
                    let stop_w = std::sync::Arc::clone(&stop_c);
                    workers.push(std::thread::spawn(move || {
                        let start = Instant::now();
                        while !stop_w.load(Ordering::SeqCst) && start.elapsed() < delay {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        if stop_w.load(Ordering::SeqCst) {
                            return;
                        }
                        let Ok(mut upstream) = std::net::TcpStream::connect_timeout(
                            &target,
                            std::time::Duration::from_secs(2),
                        ) else {
                            return;
                        };
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let _ = upstream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let Ok(mut c_read) = client.try_clone() else {
                            return;
                        };
                        let Ok(mut u_write) = upstream.try_clone() else {
                            return;
                        };
                        let pump = std::thread::spawn(move || {
                            let mut buf = [0_u8; 8192];
                            while let Ok(n) = c_read.read(&mut buf) {
                                if n == 0 || u_write.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            let _ = u_write.shutdown(std::net::Shutdown::Write);
                        });
                        let mut buf = [0_u8; 8192];
                        while let Ok(n) = upstream.read(&mut buf) {
                            if n == 0 || client.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = client.shutdown(std::net::Shutdown::Write);
                        let _ = pump.join();
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (proxy_addr, stop, accepted, handle)
}

fn spawn_counting_listener() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind counting listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking counting");
    let addr = listener.local_addr().expect("counting addr");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let stop_c = std::sync::Arc::clone(&stop);
    let count_c = std::sync::Arc::clone(&count);
    let handle = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    count_c.fetch_add(1, Ordering::SeqCst);
                    drop(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, count, handle)
}

fn build_shared_history_git_dirs(
    root: &Path,
    format: GitHashAlgorithm,
    base_commits: usize,
    extra_commits: usize,
) -> (PathBuf, PathBuf, GitOid, GitOid) {
    let base_dir = root.join(format!("git-base-{format:?}"));
    let full_dir = root.join(format!("git-full-{format:?}"));
    init_bare_git_dir(&base_dir, format);
    init_bare_git_dir(&full_dir, format);

    let mut files: Vec<(String, Vec<String>)> = (0..6)
        .map(|i| {
            let mut lines = vec![
                format!("// module {i}"),
                format!("pub const ID_{i}: u64 = {};", 100 + i),
            ];
            for j in 0..32 {
                lines.push(format!(
                    "pub fn f_{i}_{j}(v: u64) -> u64 {{ v.wrapping_mul({}).wrapping_add({}) }}",
                    31 + i + j,
                    j * 7
                ));
            }
            (format!("src_mod_{i}.rs"), lines)
        })
        .collect();

    let mut parent: Option<GitOid> = None;
    let mut base_tip = None;
    for step in 1..=(base_commits + extra_commits) {
        let f_idx = step % files.len();
        let l_idx = 2 + (step % 32);
        files[f_idx].1[l_idx] = format!(
            "pub fn f_{f_idx}_{}(v: u64) -> u64 {{ v.wrapping_mul({}).wrapping_add({}) }} // step {step}",
            l_idx - 2,
            31 + step,
            step * 11
        );
        let mut entries = Vec::with_capacity(files.len());
        for (name, lines) in &files {
            let body = format!("{}\n", lines.join("\n"));
            let oid = write_loose_object(
                &full_dir,
                format,
                GitObjectKind::Blob,
                "blob",
                body.as_bytes(),
            );
            if step <= base_commits {
                let _ = write_loose_object(
                    &base_dir,
                    format,
                    GitObjectKind::Blob,
                    "blob",
                    body.as_bytes(),
                );
            }
            entries.push(("100644", name.clone(), oid));
        }
        let tree = write_tree(&full_dir, format, entries.clone());
        let parents: Vec<GitOid> = parent.into_iter().collect();
        let commit = write_commit(
            &full_dir,
            format,
            tree,
            &parents,
            &format!("commit {step}"),
            1_760_000_000 + step as u64 * 60,
        );
        if step <= base_commits {
            let _ = write_tree(&base_dir, format, entries);
            let _ = write_commit(
                &base_dir,
                format,
                tree,
                &parents,
                &format!("commit {step}"),
                1_760_000_000 + step as u64 * 60,
            );
            if step == base_commits {
                base_tip = Some(commit);
                fs::write(base_dir.join("refs/heads/main"), format!("{commit}\n"))
                    .expect("write base main");
            }
        }
        parent = Some(commit);
    }
    let head_tip = parent.expect("head commit");
    fs::write(full_dir.join("refs/heads/main"), format!("{head_tip}\n")).expect("write full main");
    (base_dir, full_dir, base_tip.expect("base tip"), head_tip)
}

#[test]
fn networked_atp_multipath_race_drains_slow_loser_and_matches_stock_git_sha1_and_sha256() {
    use fgit_atp_git::{AtpRefusal, PathAdmission, PathId, TransferAbortReason};
    use fgit_node::atp_transfer::AtpRemoteFetchQuery;
    use fgit_node::atp_transfer::broker::PersistedEffectState;
    use fgit_node::atp_transfer::multipath::AtpRemoteEndpoint;
    use fgit_node::atp_transfer::network::{AtpBearerToken, AtpNetError};

    let scratch = Scratch::new("live-multipath");
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fmt_dir = scratch.0.join(format!("{format:?}"));
        let (base_dir, full_dir, base_tip, _head_tip) =
            build_shared_history_git_dirs(&fmt_dir, format, 12, 8);

        let src_a_dir = fmt_dir.join("src-a");
        let src_b_dir = fmt_dir.join("src-b");
        {
            let node_a = open_fresh_node(&fmt_dir, "src-a", format);
            import_git_dir_into_node(&node_a, &full_dir, b"seed-src-a");
            node_a.shutdown().expect("close src-a");
            let node_b = open_fresh_node(&fmt_dir, "src-b", format);
            import_git_dir_into_node(&node_b, &full_dir, b"seed-src-b");
            node_b.shutdown().expect("close src-b");
        }
        let expected_snapshot = {
            let mut n = OneNode::open_existing(
                NodeConfig::new(src_b_dir.clone(), TENANT, REPO).with_object_format(format),
            )
            .expect("open snapshot node");
            n.bring_into_service_at_current_head().expect("serve");
            let snap = snapshot_refs_and_objects(&n);
            n.shutdown().expect("close snapshot");
            snap
        };

        let receiver = open_fresh_node(&fmt_dir, "receiver", format);
        import_git_dir_into_node(&receiver, &base_dir, b"seed-recv");
        let before_recv = snapshot_refs_and_objects(&receiver);

        let (addr_a, sd_a, sn_a, srv_a_handle) =
            spawn_live_atp_server(src_a_dir, format, "secret-token-488");
        let (addr_b, sd_b, sn_b, srv_b_handle) =
            spawn_live_atp_server(src_b_dir, format, "secret-token-488");
        let (proxy_a_addr, stop_proxy, _proxy_hits, proxy_handle) =
            spawn_delay_tcp_proxy(addr_a, std::time::Duration::from_millis(350));
        let (denied_addr, stop_denied, denied_hits, denied_handle) = spawn_counting_listener();

        // Refusal twin 1: wrong bearer token fails closed with Unauthorized and zero mutation.
        let wrong_ep = AtpRemoteEndpoint::direct_tcp(
            PathId::new(1),
            addr_b,
            AtpBearerToken::new("wrong-token").expect("tok"),
            1,
            "wrong-auth",
        );
        let unauth_err = receiver
            .runtime()
            .block_on(receiver.fetch_atp_remote_in(
                &receiver.request_context(),
                &session("unauth-twin"),
                AtpRemoteFetchQuery::new(vec![wrong_ep]),
            ))
            .expect_err("wrong bearer token must refuse");
        assert!(matches!(
            unauth_err,
            AtpTransferRefusal::Network(AtpNetError::Unauthorized)
        ));
        assert_eq!(snapshot_refs_and_objects(&receiver), before_recv);

        // Refusal twin 2: policy-denied endpoint opens ZERO sockets and returns NoEligiblePath.
        let mut denied_ep = AtpRemoteEndpoint::direct_tcp(
            PathId::new(9),
            denied_addr,
            AtpBearerToken::new("secret-token-488").expect("tok"),
            1,
            "privacy-denied",
        );
        denied_ep.admission = PathAdmission::PrivacyScopeDenied;
        let denied_err = receiver
            .runtime()
            .block_on(receiver.fetch_atp_remote_in(
                &receiver.request_context(),
                &session("denied-twin"),
                AtpRemoteFetchQuery::new(vec![denied_ep.clone()]),
            ))
            .expect_err("all policy-denied paths must refuse");
        assert!(matches!(
            denied_err,
            AtpTransferRefusal::Atp(AtpRefusal::NoEligiblePath)
        ));
        assert_eq!(
            denied_hits.load(Ordering::SeqCst),
            0,
            "policy-denied endpoint must NEVER open a TCP socket"
        );

        // Permitted multipath race: Path 1 (350ms delayed proxy) vs Path 2 (fast direct) + Path 3 (denied).
        let tok = AtpBearerToken::new("secret-token-488").expect("tok");
        let ep_slow = AtpRemoteEndpoint::direct_tcp(
            PathId::new(1),
            proxy_a_addr,
            tok.clone(),
            1,
            "slow-proxy",
        );
        let ep_fast = AtpRemoteEndpoint::direct_tcp(PathId::new(2), addr_b, tok, 2, "fast-direct");
        let mut ep_denied = denied_ep;
        ep_denied.path_id = PathId::new(3);
        let mut fetch_query = AtpRemoteFetchQuery::new(vec![ep_slow, ep_fast, ep_denied]);
        fetch_query.inventory_mode = AtpInventoryMode::CompactSegment {
            iblt_cells: Some(256),
        };
        let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");
        fetch_query.expectations_override = Some(vec![(main_ref, Some(base_tip))]);

        let outcome = receiver
            .runtime()
            .block_on(receiver.fetch_atp_remote_in(
                &receiver.request_context(),
                &session("live-multipath-win"),
                fetch_query,
            ))
            .expect("live multipath fetch must commit");

        assert!(matches!(
            outcome.admission.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(
            outcome.race_report.receipt.winner(),
            Some(PathId::new(2)),
            "fast direct path-2 must beat 350ms delayed path-1 ({format:?})"
        );
        assert_eq!(
            outcome.race_report.receipt.started(),
            &[PathId::new(1), PathId::new(2)]
        );
        assert_eq!(
            outcome.race_report.receipt.policy_rejected(),
            &[PathId::new(3)]
        );
        assert_eq!(
            outcome.race_report.receipt.drained_losers(),
            &[PathId::new(1)]
        );
        assert!(outcome.race_report.losers_quiescent);
        assert_eq!(
            outcome.race_report.joined_paths,
            vec![PathId::new(1), PathId::new(2)],
            "both spawned probe JoinHandles must be awaited to quiescence"
        );
        assert!(
            outcome.race_report.loser_drain_micros < 250_000,
            "slow loser must cancel and drain promptly before 350ms proxy delay (got {}us)",
            outcome.race_report.loser_drain_micros
        );
        assert_eq!(
            denied_hits.load(Ordering::SeqCst),
            0,
            "policy-rejected path-3 must never open a socket"
        );
        assert!(!outcome.used_pack_fallback);
        assert!(!outcome.telemetry.cusum_alarmed);
        assert!(!outcome.telemetry.e_process_alarmed);
        assert!(outcome.telemetry.samples_observed >= 1);

        // Durable broker must have persisted Path 1 as Aborted(RaceLoser) and Path 2 as Acknowledged.
        let broker = receiver.open_atp_broker().expect("open durable broker");
        let has_race_loser = broker.effects().values().any(|r| {
            matches!(
                r.state,
                PersistedEffectState::Aborted(TransferAbortReason::RaceLoser)
            )
        });
        let has_acked = broker
            .effects()
            .values()
            .any(|r| matches!(r.state, PersistedEffectState::Acknowledged(_)));
        assert!(
            has_race_loser,
            "durable broker must persist RaceLoser abort"
        );
        assert!(has_acked, "durable broker must persist Acknowledged winner");

        assert_eq!(
            snapshot_refs_and_objects(&receiver),
            expected_snapshot,
            "live networked multipath ATP-Git must match source byte-for-byte ({format:?})"
        );

        stop_proxy.store(true, Ordering::SeqCst);
        stop_denied.store(true, Ordering::SeqCst);
        sd_a.store(true, Ordering::SeqCst);
        sn_a.notify_waiters();
        sd_b.store(true, Ordering::SeqCst);
        sn_b.notify_waiters();
        let _ = proxy_handle.join();
        let _ = denied_handle.join();
        let _ = srv_a_handle.join();
        let stats_b = srv_b_handle.join().expect("join server b");
        assert_eq!(stats_b.unauthorized_rejections, 1);
        assert!(stats_b.probe_requests >= 1 && stats_b.export_requests >= 1);
        receiver.shutdown().expect("shutdown receiver");
    }
}

#[test]
fn live_cusum_and_eprocess_regime_drift_triggers_automatic_deterministic_fallback() {
    use fgit_atp_git::PathId;
    use fgit_node::atp_transfer::AtpRemoteFetchQuery;
    use fgit_node::atp_transfer::multipath::AtpRemoteEndpoint;
    use fgit_node::atp_transfer::network::AtpBearerToken;
    use fgit_node::atp_transfer::telemetry::AtpTelemetrySample;
    use fgit_statistics::PolicySelection;

    let scratch = Scratch::new("live-cusum-eprocess");
    let format = GitHashAlgorithm::Sha256;
    let (base_dir, full_dir, base_tip, _head_tip) =
        build_shared_history_git_dirs(&scratch.0, format, 6, 4);

    let src_dir = scratch.0.join("src");
    let expected_snapshot = {
        let src = open_fresh_node(&scratch.0, "src", format);
        import_git_dir_into_node(&src, &full_dir, b"seed-src");
        let snap = snapshot_refs_and_objects(&src);
        src.shutdown().expect("close src");
        snap
    };

    let (addr, sd, sn, srv_handle) = spawn_live_atp_server(src_dir, format, "cusum-token");
    let tok = AtpBearerToken::new("cusum-token").expect("tok");
    let ep = AtpRemoteEndpoint::direct_tcp(PathId::new(1), addr, tok, 1, "primary");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");

    // Healthy permitted twin: low overhead, zero faults -> adaptive candidate stays active.
    let healthy_recv = open_fresh_node(&scratch.0, "recv-healthy", format);
    import_git_dir_into_node(&healthy_recv, &base_dir, b"seed-healthy");
    let mut healthy_query = AtpRemoteFetchQuery::new(vec![ep.clone()]);
    healthy_query.expectations_override = Some(vec![(main_ref.clone(), Some(base_tip))]);
    let healthy_out = healthy_recv
        .runtime()
        .block_on(healthy_recv.fetch_atp_remote_in(
            &healthy_recv.request_context(),
            &session("healthy-twin"),
            healthy_query,
        ))
        .expect("healthy fetch commits");
    assert!(!healthy_out.used_pack_fallback);
    assert!(!healthy_out.telemetry.cusum_alarmed);
    assert!(!healthy_out.telemetry.e_process_alarmed);
    assert_eq!(healthy_out.telemetry.selection, PolicySelection::Candidate);
    assert_eq!(snapshot_refs_and_objects(&healthy_recv), expected_snapshot);

    // Regime-drift fault injection: elevated overhead + faults alarm BOTH Cusum & EProcess
    // and automatically route to deterministic PackFallback with full 7-binding evidence!
    let drift_recv = open_fresh_node(&scratch.0, "recv-drift", format);
    import_git_dir_into_node(&drift_recv, &base_dir, b"seed-drift");
    let mut drift_query = AtpRemoteFetchQuery::new(vec![ep]);
    drift_query.expectations_override = Some(vec![(main_ref, Some(base_tip))]);
    drift_query.extra_telemetry_samples = (1..=6)
        .map(|seq| AtpTelemetrySample {
            sequence: seq,
            overhead_ppm: 950_000,
            fault_observed: true,
        })
        .collect();
    let drift_out = drift_recv
        .runtime()
        .block_on(drift_recv.fetch_atp_remote_in(
            &drift_recv.request_context(),
            &session("drift-fallback"),
            drift_query,
        ))
        .expect("fallback fetch must still commit cleanly");
    assert!(
        drift_out.telemetry.cusum_alarmed,
        "CUSUM must alarm on regime drift"
    );
    assert!(
        drift_out.telemetry.e_process_alarmed,
        "anytime-valid e-process must alarm on sustained faults (wealth={})",
        drift_out.telemetry.e_process_wealth_ppm
    );
    assert!(drift_out.telemetry.e_process_wealth_ppm >= 20_000_000);
    assert_eq!(
        drift_out.telemetry.selection,
        PolicySelection::Fallback(FallbackTrigger::RegimeAlarm)
    );
    assert!(
        drift_out.used_pack_fallback,
        "regime alarm must automatically invoke PackFallback RPC"
    );
    assert_eq!(
        drift_out.receipt.controller_fallback,
        Some(FallbackTrigger::RegimeAlarm)
    );
    assert_ne!(drift_out.telemetry.evidence_digest, [0_u8; 32]);
    assert_eq!(
        drift_out.telemetry.evidence.population.as_str(),
        "atp-git-live-transfer"
    );
    assert_eq!(snapshot_refs_and_objects(&drift_recv), expected_snapshot);

    sd.store(true, Ordering::SeqCst);
    sn.notify_waiters();
    let stats = srv_handle.join().expect("join server");
    assert_eq!(stats.fallback_requests, 1);
    healthy_recv.shutdown().expect("shutdown healthy");
    drift_recv.shutdown().expect("shutdown drift");
}

#[test]
fn durable_broker_crash_recovery_and_authentic_receipt_replay_across_restart() {
    use fgit_atp_git::{
        PathId, TransferAbortReason, TransferCapability, TransferEffectBroker,
        TransferEffectIntent, TransferEffectKey, TransferEffectKind, TransferInputRoot,
    };
    use fgit_node::atp_transfer::AtpRemoteFetchQuery;
    use fgit_node::atp_transfer::broker::PersistedEffectState;
    use fgit_node::atp_transfer::multipath::AtpRemoteEndpoint;
    use fgit_node::atp_transfer::network::AtpBearerToken;

    let scratch = Scratch::new("broker-crash-replay");
    let format = GitHashAlgorithm::Sha1;
    let (base_dir, full_dir, base_tip, _head_tip) =
        build_shared_history_git_dirs(&scratch.0, format, 5, 4);

    let src_dir = scratch.0.join("src");
    {
        let src = open_fresh_node(&scratch.0, "src", format);
        import_git_dir_into_node(&src, &full_dir, b"seed-src");
        src.shutdown().expect("close src");
    }

    let recv_dir = scratch.0.join("recv");
    let orphan_key = TransferEffectKey::from_bytes([0xAB; 32]);
    {
        let recv = open_fresh_node(&scratch.0, "recv", format);
        import_git_dir_into_node(&recv, &base_dir, b"seed-recv");
        // Simulate mid-transfer crash leaving an uncommitted Reserved effect on disk!
        let mut broker = recv.open_atp_broker().expect("open broker");
        broker
            .reserve(&TransferEffectIntent::new(
                orphan_key,
                TransferEffectKind::PieceRequest,
                TransferCapability::Repository(REPO),
                TransferInputRoot::from_bytes([0xCD; 32]),
                4096,
                b"simulated-crash-orphan".to_vec(),
            ))
            .expect("persist uncommitted reservation");
        recv.shutdown().expect("simulate process stop after crash");
    }

    let (addr, sd, sn, srv_handle) = spawn_live_atp_server(src_dir, format, "replay-tok");
    let tok = AtpBearerToken::new("replay-tok").expect("tok");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");

    // Restart 1: recovers the abandoned reservation AND completes the transfer!
    let (orig_tx, orig_seq, orig_receipt) = {
        let mut recv1 = OneNode::open_existing(
            NodeConfig::new(recv_dir.clone(), TENANT, REPO)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .expect("reopen recv1");
        recv1.bring_into_service_at_current_head().expect("serve1");

        let ep = AtpRemoteEndpoint::direct_tcp(PathId::new(7), addr, tok.clone(), 1, "srv-7");
        let mut q = AtpRemoteFetchQuery::new(vec![ep]);
        q.expectations_override = Some(vec![(main_ref.clone(), Some(base_tip))]);
        let out = recv1
            .runtime()
            .block_on(recv1.fetch_atp_remote_in(
                &recv1.request_context(),
                &session("durable-idemp-key"),
                q,
            ))
            .expect("first fetch after crash recovery commits");

        assert_eq!(
            out.recovered_abandoned_effects, 1,
            "restart must recover the 1 abandoned Reserved effect"
        );
        let broker = recv1.open_atp_broker().expect("inspect broker");
        assert_eq!(
            broker.effects().get(&orphan_key).map(|r| &r.state),
            Some(&PersistedEffectState::Aborted(
                TransferAbortReason::Cancelled
            )),
            "abandoned reservation must be durably marked Aborted(Cancelled)"
        );
        assert!(!out.receipt.replayed_from_persisted_receipt);
        assert_eq!(out.receipt.path_race.winner(), Some(PathId::new(7)));
        assert!(!out.receipt.staged().is_empty());
        assert!(!out.receipt.reused_verified().is_empty());

        let tx = out.admission.commands[0].tx_id;
        let seq = out.admission.commands[0].terminal.decision_sequence;
        let receipt = out.receipt;
        recv1.shutdown().expect("shutdown recv1");
        (tx, seq, receipt)
    };

    // Restart 2: brand-new OneNode instance retries with identical IdempotencyKey & expectations.
    // Must return the EXACT persisted original receipt (PathId(7), real RTT, exact staged/reused OIDs)!
    {
        let mut recv2 = OneNode::open_existing(
            NodeConfig::new(recv_dir, TENANT, REPO)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .expect("reopen recv2");
        recv2.bring_into_service_at_current_head().expect("serve2");

        let ep = AtpRemoteEndpoint::direct_tcp(PathId::new(99), addr, tok, 1, "srv-99");
        let mut q = AtpRemoteFetchQuery::new(vec![ep.clone()]);
        q.expectations_override = Some(vec![(main_ref.clone(), Some(base_tip))]);
        let replay = recv2
            .runtime()
            .block_on(recv2.fetch_atp_remote_in(
                &recv2.request_context(),
                &session("durable-idemp-key"),
                q,
            ))
            .expect("idempotent replay across restart succeeds");

        assert_eq!(replay.admission.commands[0].tx_id, orig_tx);
        assert_eq!(
            replay.admission.commands[0].terminal.decision_sequence,
            orig_seq
        );
        assert!(
            replay.receipt.replayed_from_persisted_receipt,
            "replay must load authentic receipt from PersistentTransferEffectBroker"
        );
        assert_eq!(
            replay.receipt.path_race.winner(),
            Some(PathId::new(7)),
            "persisted receipt must preserve original winning PathId(7), not fabricate PathId(1) or PathId(99)"
        );
        assert_eq!(
            replay.receipt.winning_rtt_micros,
            orig_receipt.winning_rtt_micros
        );
        assert_eq!(replay.receipt.staged(), orig_receipt.staged());
        assert_eq!(
            replay.receipt.reused_verified(),
            orig_receipt.reused_verified()
        );
        assert_eq!(replay.receipt.closure(), orig_receipt.closure());
        assert_eq!(replay.receipt.manifest_digest, orig_receipt.manifest_digest);
        assert_eq!(
            replay.receipt.telemetry_evidence_digest,
            orig_receipt.telemetry_evidence_digest
        );

        // Refusal twin: reusing the SAME idempotency key with DIFFERENT semantics fails closed!
        let mut bad_q = AtpRemoteFetchQuery::new(vec![ep]);
        bad_q.expectations_override = Some(vec![(main_ref, None)]);
        assert!(
            recv2
                .runtime()
                .block_on(recv2.fetch_atp_remote_in(
                    &recv2.request_context(),
                    &session("durable-idemp-key"),
                    bad_q,
                ))
                .is_err(),
            "idempotency key reuse with altered expectations must fail closed"
        );
        recv2.shutdown().expect("shutdown recv2");
    }

    sd.store(true, Ordering::SeqCst);
    sn.notify_waiters();
    let _ = srv_handle.join();
}

#[test]
fn compact_iblt_segment_reconciliation_beats_v1_and_handles_divergent_histories() {
    use fgit_node::atp_transfer::reconcile::IbltSummary;
    use fgit_node::atp_transfer::wire::{
        decode_compact_transfer_package, encode_compact_transfer_package,
    };

    // 1. IBLT 1-RTT exact peeling across SHA-1 and SHA-256 + graceful overflow fallback.
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut left = IbltSummary::empty(format, 64).expect("left iblt");
        let mut right = IbltSummary::empty(format, 64).expect("right iblt");
        let mut expected_only_left = BTreeSet::new();
        let mut expected_only_right = BTreeSet::new();
        for i in 0..40u32 {
            let oid = git_object_id(
                format,
                GitObjectKind::Blob,
                format!("shared-{i}").as_bytes(),
            );
            left.insert(oid).expect("insert shared L");
            right.insert(oid).expect("insert shared R");
        }
        for i in 0..10u32 {
            let oid = git_object_id(
                format,
                GitObjectKind::Blob,
                format!("only-l-{i}").as_bytes(),
            );
            left.insert(oid).expect("insert L");
            expected_only_left.insert(oid);
        }
        for i in 0..7u32 {
            let oid = git_object_id(
                format,
                GitObjectKind::Blob,
                format!("only-r-{i}").as_bytes(),
            );
            right.insert(oid).expect("insert R");
            expected_only_right.insert(oid);
        }
        let encoded = right.encode_compact().expect("encode compact iblt");
        let decoded = IbltSummary::decode_compact(format, &encoded).expect("decode compact iblt");
        let peel = left.subtract_and_peel(&decoded).expect("peel iblt");
        assert!(
            peel.complete,
            "64-cell IBLT must peel 17-item diff completely ({format:?})"
        );
        assert_eq!(peel.only_left, expected_only_left);
        assert_eq!(peel.only_right, expected_only_right);

        // Overflow twin: tiny 4-cell IBLT with 20 diffs reports complete == false cleanly.
        let mut tiny_l = IbltSummary::empty(format, 4).expect("tiny L");
        let tiny_r = IbltSummary::empty(format, 4).expect("tiny R");
        for i in 0..20u32 {
            let oid = git_object_id(format, GitObjectKind::Blob, format!("over-{i}").as_bytes());
            tiny_l.insert(oid).expect("insert");
        }
        let overflow = tiny_l.subtract_and_peel(&tiny_r).expect("peel overflow");
        assert!(
            !overflow.complete,
            "saturated tiny IBLT must report incomplete cleanly"
        );
    }

    // 2. 60-commit shared-history wire-byte comparison: compact v2 vs v1 vs IncrementalBundle.
    let scratch = Scratch::new("compact-v2-wire");
    let format = GitHashAlgorithm::Sha1;
    let (base_dir, full_dir, base_tip, _head_tip) =
        build_shared_history_git_dirs(&scratch.0, format, 40, 20);

    let source = open_fresh_node(&scratch.0, "source", format);
    import_git_dir_into_node(&source, &full_dir, b"seed-src");
    let recv_v1 = open_fresh_node(&scratch.0, "recv-v1", format);
    import_git_dir_into_node(&recv_v1, &base_dir, b"seed-v1");
    let recv_v2 = open_fresh_node(&scratch.0, "recv-v2", format);
    import_git_dir_into_node(&recv_v2, &base_dir, b"seed-v2");

    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");

    // Standard IncrementalBundle baseline.
    let (_std_head, std_inc) = source
        .runtime()
        .block_on(source.export_incremental_git_bundle_in(
            &source.request_context(),
            std::slice::from_ref(&main_ref),
            &[base_tip],
            &RefVisibility::new(),
            None,
        ))
        .expect("export incremental bundle");

    // Old v1 exact-object ATP export.
    let inv_v1 = recv_v1
        .runtime()
        .block_on(recv_v1.atp_have_summary_in(
            &recv_v1.request_context(),
            &RefVisibility::new(),
            AtpInventoryMode::ExactObjects,
            None,
        ))
        .expect("v1 inv");
    let exp_v1 = source
        .runtime()
        .block_on(source.export_atp_transfer_in(
            &source.request_context(),
            &RefVisibility::new(),
            AtpExportQuery {
                references: vec![main_ref.clone()],
                receiver_inventory: Some(inv_v1.wire_bytes.clone()),
                prefer_compact_v2: false,
                ..AtpExportQuery::default()
            },
        ))
        .expect("v1 export");

    // New compact v2 (`FGATPI02` + `FGATPP02`) ATP export.
    let inv_v2 = recv_v2
        .runtime()
        .block_on(recv_v2.atp_have_summary_in(
            &recv_v2.request_context(),
            &RefVisibility::new(),
            AtpInventoryMode::CompactSegment { iblt_cells: None },
            None,
        ))
        .expect("v2 inv");
    let exp_v2 = source
        .runtime()
        .block_on(source.export_atp_transfer_in(
            &source.request_context(),
            &RefVisibility::new(),
            AtpExportQuery {
                references: vec![main_ref.clone()],
                receiver_inventory: Some(inv_v2.wire_bytes.clone()),
                prefer_compact_v2: true,
                ..AtpExportQuery::default()
            },
        ))
        .expect("v2 export");

    assert!(exp_v2.receipt.compact_v2);
    let stats_v2 = exp_v2.receipt.compact_stats.expect("compact segment stats");
    assert!(
        stats_v2.delta_records > 0,
        "compact v2 must delta-compress shared-history edits (stats={stats_v2:?})"
    );
    let total_v1 = inv_v1.wire_bytes.len() + exp_v1.package_bytes.len();
    let total_v2 = inv_v2.wire_bytes.len() + exp_v2.package_bytes.len();
    assert!(
        total_v2 < total_v1,
        "compact v2 ({total_v2} B) must dramatically beat v1 ({total_v1} B)"
    );
    assert!(
        total_v2 < std_inc.bytes().len(),
        "compact v2 total ({total_v2} B = {} inv + {} pkg) must beat IncrementalBundle ({} B) on 60-commit shared history",
        inv_v2.wire_bytes.len(),
        exp_v2.package_bytes.len(),
        std_inc.bytes().len()
    );

    // Refusal twin: tampered FGATPP02 checksum fails closed.
    let mut bad_bytes = exp_v2.package_bytes.clone();
    bad_bytes[16] ^= 0x55;
    assert!(matches!(
        recv_v2
            .runtime()
            .block_on(recv_v2.import_atp_transfer_durable_in(
                &recv_v2.request_context(),
                &session("tamper-v2"),
                &bad_bytes,
                &[(main_ref.clone(), Some(base_tip))],
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            )),
        Err(AtpTransferRefusal::Wire(AtpWireError::ChecksumMismatch))
    ));

    // Refusal twin: forged FGATPP02 with valid checksum but empty segment -> IncompleteObjectGraph!
    let mut forged =
        decode_compact_transfer_package(&exp_v2.package_bytes, default_atp_transfer_limits())
            .expect("decode v2");
    forged.segment_compressed = false;
    forged.segment_uncompressed_len = 4;
    forged.segment_bytes = 0u32.to_be_bytes().to_vec();
    let forged_bytes = encode_compact_transfer_package(&forged).expect("re-encode forged");
    assert!(matches!(
        recv_v2
            .runtime()
            .block_on(recv_v2.import_atp_transfer_durable_in(
                &recv_v2.request_context(),
                &session("forged-empty-v2"),
                &forged_bytes,
                &[(main_ref.clone(), Some(base_tip))],
                AtpImportQuery::default(),
                AdmissionLimits::default(),
            )),
        Err(AtpTransferRefusal::IncompleteObjectGraph { .. })
    ));

    // Permitted twin: untampered FGATPP02 commits cleanly with byte-exact parity!
    let AtpImportOutcome::Committed { receipt, .. } = recv_v2
        .runtime()
        .block_on(recv_v2.import_atp_transfer_durable_in(
            &recv_v2.request_context(),
            &session("valid-v2"),
            &exp_v2.package_bytes,
            &[(main_ref, Some(base_tip))],
            AtpImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("import compact v2")
    else {
        panic!("expected committed v2 import");
    };
    assert_eq!(receipt.plan_kind_label(), "compact_delta_segment");
    assert_eq!(
        snapshot_refs_and_objects(&recv_v2),
        snapshot_refs_and_objects(&source),
        "compact v2 import must match source byte-for-byte"
    );

    source.shutdown().expect("shutdown source");
    recv_v1.shutdown().expect("shutdown recv_v1");
    recv_v2.shutdown().expect("shutdown recv_v2");
}

#[test]
fn networked_atp_tarpit_loser_socket_closes_and_joins_before_winner_commits() {
    use std::io::Read as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use fgit_atp_git::PathId;
    use fgit_node::atp_transfer::AtpRemoteFetchQuery;
    use fgit_node::atp_transfer::multipath::AtpRemoteEndpoint;
    use fgit_node::atp_transfer::network::AtpBearerToken;

    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("atp-tarpit-quiescence");
    let (base_dir, tip_dir, base_tip, _head_tip) =
        build_shared_history_git_dirs(&scratch.0, format, 6, 4);
    let src_dir = scratch.0.join("src");
    {
        let src = open_fresh_node(&scratch.0, "src", format);
        import_git_dir_into_node(&src, &tip_dir, b"seed-src-tarpit");
        src.shutdown().expect("close src");
    }

    let (addr_fast, sd_fast, sn_fast, srv_fast) =
        spawn_live_atp_server(src_dir, format, "tarpit-tok");

    // Real TCP tarpit listener: accepts the loser probe connection, reads its request frame,
    // never writes a response, and records `tarpit_eof_observed` ONLY when the client cancels
    // and closes its socket.
    let tarpit_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tarpit");
    let tarpit_addr = tarpit_listener.local_addr().expect("tarpit addr");
    tarpit_listener
        .set_nonblocking(true)
        .expect("nonblocking tarpit");
    let stop_tarpit = Arc::new(AtomicBool::new(false));
    let tarpit_accepted = Arc::new(AtomicBool::new(false));
    let tarpit_eof_observed = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop_tarpit);
    let acc_t = Arc::clone(&tarpit_accepted);
    let eof_t = Arc::clone(&tarpit_eof_observed);
    let tarpit_thread = std::thread::spawn(move || {
        while !stop_t.load(Ordering::SeqCst) {
            match tarpit_listener.accept() {
                Ok((mut stream, _)) => {
                    acc_t.store(true, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
                    let mut buf = [0u8; 256];
                    while !stop_t.load(Ordering::SeqCst) {
                        match stream.read(&mut buf) {
                            Ok(0) => {
                                eof_t.store(true, Ordering::SeqCst);
                                break;
                            }
                            Ok(_) => {}
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => {
                                eof_t.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let receiver = open_fresh_node(&scratch.0, "recv", format);
    import_git_dir_into_node(&receiver, &base_dir, b"seed-recv-tarpit");
    let tok = AtpBearerToken::new("tarpit-tok").expect("tok");
    let ep_tarpit =
        AtpRemoteEndpoint::direct_tcp(PathId::new(1), tarpit_addr, tok.clone(), 1, "tarpit");
    let ep_fast = AtpRemoteEndpoint::direct_tcp(PathId::new(2), addr_fast, tok, 2, "fast");
    let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");
    let mut query = AtpRemoteFetchQuery::new(vec![ep_tarpit, ep_fast]);
    query.probe_timeout = std::time::Duration::from_secs(3);
    query.expectations_override = Some(vec![(main_ref, Some(base_tip))]);

    let outcome = receiver
        .runtime()
        .block_on(receiver.fetch_atp_remote_in(
            &receiver.request_context(),
            &session("tarpit-race-key"),
            query,
        ))
        .expect("fast winner must commit while draining tarpit loser");

    assert_eq!(outcome.race_report.receipt.winner(), Some(PathId::new(2)));
    assert!(outcome.race_report.losers_quiescent);
    assert_eq!(
        outcome.race_report.joined_paths,
        vec![PathId::new(1), PathId::new(2)]
    );
    assert!(
        outcome.race_report.loser_drain_micros < 500_000,
        "tarpit loser must cancel well before 3s probe timeout (got {}us)",
        outcome.race_report.loser_drain_micros
    );
    // Allow loopback kernel FIN delivery to wake the tarpit reader thread (well under 3s timeout).
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    while tarpit_accepted.load(Ordering::SeqCst)
        && !tarpit_eof_observed.load(Ordering::SeqCst)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    if tarpit_accepted.load(Ordering::SeqCst) {
        assert!(
            tarpit_eof_observed.load(Ordering::SeqCst),
            "cancelled tarpit loser probe must close its TCP socket promptly"
        );
    }

    stop_tarpit.store(true, Ordering::SeqCst);
    sd_fast.store(true, Ordering::SeqCst);
    sn_fast.notify_waiters();
    let _ = tarpit_thread.join();
    let _ = srv_fast.join();
    receiver.shutdown().expect("shutdown recv");
}

#[test]
fn atp_preauth_dos_prebounds_wire_iblt_varint_and_overhead_hardening() {
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use asupersync::sync::Notify;
    use fgit_crypto::sha256_digest;
    use fgit_node::atp_transfer::default_atp_transfer_limits;
    use fgit_node::atp_transfer::network::{AtpBearerToken, atp_rpc_probe};
    use fgit_node::atp_transfer::reconcile::{
        IbltSummary, compute_closure_digest, decode_compact_delta_segment,
    };
    use fgit_node::atp_transfer::telemetry::wire_overhead_ppm;
    use fgit_node::atp_transfer::wire::{
        AtpWireError, MAX_ATP_WIRE_BYTES, decode_inventory, encode_inventory,
    };
    use fgit_pack::PackLimits;
    use fgit_types::{GitOidSha1, RepositoryAuthorityHeadId};

    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("atp-hardening");
    let (_base_dir, tip_dir, _base_tip, _head_tip) =
        build_shared_history_git_dirs(&scratch.0, format, 3, 2);
    let src_dir = scratch.0.join("src");
    {
        let src = open_fresh_node(&scratch.0, "src", format);
        import_git_dir_into_node(&src, &tip_dir, b"seed-src-hardening");
        src.shutdown().expect("close src");
    }

    // 1. Live TCP pre-auth 128 MiB header DoS test + permitted authorized probe twin:
    //    An unauthenticated client sends ONLY the 45-byte frame header claiming a full
    //    128 MiB payload and stalls without writing any body. The server must authenticate
    //    on the 45-byte header BEFORE allocating or reading payload bytes, reply with
    //    RESP_UNAUTHORIZED promptly (well under the 30s session_timeout), and immediately
    //    serve a subsequent authorized Probe RPC.
    let (addr, sd, sn, srv_handle) =
        spawn_live_atp_server(src_dir, format, "strict-preauth-token-488");

    let started = Instant::now();
    let mut attacker = std::net::TcpStream::connect(addr).expect("connect attacker");
    attacker
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let mut fake_header = Vec::with_capacity(45);
    fake_header.extend_from_slice(b"FGATPN01");
    fake_header.push(2); // REQ_EXPORT
    fake_header.extend_from_slice(&[0xEE_u8; 32]); // wrong bearer auth_digest
    fake_header.extend_from_slice(&(MAX_ATP_WIRE_BYTES as u32).to_be_bytes());
    attacker
        .write_all(&fake_header)
        .expect("write 45-byte unauthenticated header");
    attacker.flush().expect("flush header");

    let mut resp_header = [0_u8; 45];
    attacker
        .read_exact(&mut resp_header)
        .expect("server must send RESP_UNAUTHORIZED without waiting for 128 MiB payload");
    let elapsed = started.elapsed();
    assert_eq!(&resp_header[..8], b"FGATPN01");
    assert_eq!(resp_header[8], 129, "expected RESP_UNAUTHORIZED (129)");
    assert!(
        elapsed < Duration::from_secs(2),
        "pre-auth rejection must not stall on 30s session_timeout (took {elapsed:?})"
    );
    drop(attacker);

    // Permitted twin: authorized Probe RPC immediately succeeds on the same server.
    let probe_client = open_fresh_node(&scratch.0, "probe-client", format);
    let good_token = AtpBearerToken::new("strict-preauth-token-488").expect("good token");
    let cancel = AtomicBool::new(false);
    let cancel_notify = Notify::new();
    let (probe_resp, metrics) = probe_client
        .runtime()
        .block_on(atp_rpc_probe(
            addr,
            &good_token,
            Duration::from_secs(5),
            &cancel,
            &cancel_notify,
        ))
        .expect("authorized probe must succeed right after unauthenticated DoS attempt");
    assert!(probe_resp.visible_ref_count >= 1);
    assert!(metrics.bytes_sent > 0 && metrics.bytes_received > 0);
    probe_client.shutdown().expect("shutdown probe client");

    sd.store(true, Ordering::SeqCst);
    sn.notify_waiters();
    let stats = srv_handle.join().expect("join server");
    assert_eq!(stats.unauthorized_rejections, 1);
    assert_eq!(stats.probe_requests, 1);
    assert_eq!(
        stats.bytes_received,
        45 + metrics.bytes_sent,
        "server must account for only the 45-byte unauthenticated header plus the authorized probe"
    );

    // 2. Pre-bounds allocation rejection & canonical varint enforcement in compact segment decoder:
    let mut always_live = || true;
    let pack_limits = PackLimits::default();
    // 4-byte raw segment declaring 65,536 objects must fail Truncated before reserving 65,536 slots.
    let huge_count_raw = 65_536_u32.to_be_bytes();
    assert!(matches!(
        decode_compact_delta_segment(
            format,
            false,
            huge_count_raw.len(),
            &huge_count_raw,
            &pack_limits,
            |_| None,
            &mut always_live,
        ),
        Err(AtpWireError::Truncated)
    ));

    // Overlong non-canonical varint (0x80, 0x00 encoding 0 in 2 bytes) must be rejected.
    let mut overlong_raw = Vec::new();
    overlong_raw.extend_from_slice(&1_u32.to_be_bytes());
    overlong_raw.push(0x03); // RECORD_KIND_BASE (0) | KIND_BLOB (3)
    overlong_raw.extend_from_slice(&[0x80, 0x00]); // non-canonical zero length
    assert!(matches!(
        decode_compact_delta_segment(
            format,
            false,
            overlong_raw.len(),
            &overlong_raw,
            &pack_limits,
            |_| None,
            &mut always_live,
        ),
        Err(AtpWireError::CorruptPayloadEncoding)
    ));

    // 10-byte varint with 10th byte low bits > 1 overflows u64 and must fail LimitExceeded.
    let mut overflow_varint = Vec::new();
    overflow_varint.extend_from_slice(&1_u32.to_be_bytes());
    overflow_varint.push(0x03);
    overflow_varint.extend_from_slice(&[0x80; 9]);
    overflow_varint.push(0x02);
    assert!(matches!(
        decode_compact_delta_segment(
            format,
            false,
            overflow_varint.len(),
            &overflow_varint,
            &pack_limits,
            |_| None,
            &mut always_live,
        ),
        Err(AtpWireError::LimitExceeded(_))
    ));

    // 3. Pre-bounds wire inventory rejection (valid checksum, tiny payload, huge declared count):
    let mut bad_inv_body = Vec::new();
    bad_inv_body.extend_from_slice(b"FGATPI01");
    bad_inv_body.extend_from_slice(REPO.as_bytes());
    bad_inv_body.push(1); // SHA-1
    bad_inv_body.extend_from_slice(&[0x11_u8; 32]); // peer
    let head = RepositoryAuthorityHeadId::from_digest(
        fgit_types::hash::DigestAlgorithmId::try_new(2).expect("alg"),
        fgit_types::CANONICAL_CODEC_VERSION,
        fgit_types::hash::DigestBytes::try_new(&[0x22_u8; 32]).expect("digest"),
    );
    let inner = head.as_internal_object_id();
    bad_inv_body.extend_from_slice(&inner.algorithm().code_point().to_be_bytes());
    bad_inv_body.extend_from_slice(inner.digest().as_bytes());
    bad_inv_body.push(1); // INV_EXACT_OBJECTS
    bad_inv_body.extend_from_slice(&10_000_u32.to_be_bytes()); // 10k OIDs claimed, 0 bytes present
    let inv_checksum = sha256_digest(&bad_inv_body);
    bad_inv_body.extend_from_slice(&inv_checksum);
    assert!(matches!(
        decode_inventory(&bad_inv_body, default_atp_transfer_limits()),
        Err(AtpWireError::Truncated)
    ));
    // Permitted twin: valid empty inventory round-trips cleanly.
    let valid_inv_bytes = encode_inventory(&fgit_node::atp_transfer::wire::WireInventoryEnvelope {
        repository_id: REPO,
        object_format: format,
        receiver_peer: fgit_atp_git::PeerIdentity::from_bytes([0x11_u8; 32]),
        authority_head: head,
        have: fgit_atp_git::HaveSummary::exact_objects(Vec::new(), default_atp_transfer_limits())
            .expect("empty exact inventory"),
    })
    .expect("encode valid empty inventory");
    assert!(decode_inventory(&valid_inv_bytes, default_atp_transfer_limits()).is_ok());

    // 4. Negative IBLT wire cell count rejection + permitted twin:
    let mut neg_iblt = Vec::new();
    neg_iblt.extend_from_slice(&4_u16.to_be_bytes()); // cell_count = 4
    neg_iblt.extend_from_slice(&1_u16.to_be_bytes()); // entry_count = 1
    neg_iblt.extend_from_slice(&0_u16.to_be_bytes()); // idx = 0
    neg_iblt.extend_from_slice(&(-1_i32).to_be_bytes()); // negative count (illegal)
    neg_iblt.extend_from_slice(&[0xAA_u8; 20]); // SHA-1 oid_xor
    neg_iblt.extend_from_slice(&1_u64.to_be_bytes()); // hash_check_xor
    assert!(matches!(
        IbltSummary::decode_compact(format, &neg_iblt),
        Err(AtpWireError::CorruptPayloadEncoding)
    ));
    let mut pos_iblt = neg_iblt.clone();
    pos_iblt[6..10].copy_from_slice(&1_i32.to_be_bytes());
    assert!(IbltSummary::decode_compact(format, &pos_iblt).is_ok());

    // 5. Streaming closure digest determinism & u128 wire_overhead_ppm precision:
    let oid_a = GitOid::Sha1(GitOidSha1::from_bytes([0x10_u8; 20]));
    let oid_b = GitOid::Sha1(GitOidSha1::from_bytes([0x20_u8; 20]));
    assert_eq!(
        compute_closure_digest(format, &[oid_a, oid_b]),
        compute_closure_digest(format, &[oid_a, oid_b])
    );
    assert_ne!(
        compute_closure_digest(format, &[oid_a, oid_b]),
        compute_closure_digest(format, &[oid_a])
    );
    assert_eq!(wire_overhead_ppm(u64::MAX / 2, u64::MAX / 2), 500_000);
    assert_eq!(wire_overhead_ppm(u64::MAX, u64::MAX / 2), 1_000_000);
    assert_eq!(wire_overhead_ppm(0, u64::MAX), 0);
}
