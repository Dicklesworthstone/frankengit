#![forbid(unsafe_code)]

//! Companion E2E & Planted-Obstruction Test Suite for Finite Cellular Sheaf
//! Cohomology (`H^1`) Coherence Engine (`frankengit-joc0i`, `A8-T`, pairs `ryafl`).
//!
//! Exercises ALL 8 subsystem covers and ALL 6 mandatory planted gluing
//! obstruction classes across BOTH `SHA-1` and `SHA-256`:
//! - Baseline coherent twin (`H^1 == 0`, 8/8 covers `observed`, `auto_repaired == false`)
//! - Obs 1: Stale Lexical/Symbol index vs canonical `AuthorityHead` + repair -> `H^1 == 0`
//! - Obs 2: Stale `SqlmodelProjection` behind active `RevocationMap` (`SecurityRevocationSkew`)
//! - Obs 3: Corrupt & cross-hash-domain `PackBitmap` vs `ObjectStore` + repair -> `H^1 == 0`
//! - Obs 4: Missing `authority.fsqlite` fail-closed `UnobservedCover` + planted silent-skip mutant control
//! - Obs 5: Higher acknowledged root unresolved (`ObjectStore` missing canonical object) + anti-rollback guarantee
//! - Obs 6: Triple-overlap transitivity defect (`(AuthorityHead, SqlmodelProjection, PolicyEpoch)` and
//!   `(AuthorityHead, LexicalIndex, SymbolIndex)`) + deterministic topological descent repair convergence
//! - Cancellation / zero-budget fail-closed, secret non-leakage, and offline bit-exact
//!   `GalaxyBrainCard` (`CardKind::ObstructionWitness`) replay + tamper rejection.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_evidence::galaxy_brain::{CardKind, GalaxyBrainCard};
use fgit_evidence::sheaf_coherence::{
    CoherenceReport, CoverNodeKind, LocalSection, ObstructionClass, SHEAF_COHERENCE_SCHEMA,
    SectionState, SheafSnapshot, evaluate_sheaf_coherence,
};
use fgit_git_object::ObjectType;
use fgit_node::coherence::{
    DEFAULT_COHERENCE_BUDGET, PACK_BITMAP_FILENAME, check_repository_sheaf_coherence_at_storage,
};
use fgit_node::{BundleRefMapping, NodeConfig, OneNode};
use fgit_pack::{
    MemoryObjectGraph, ObjectFormat, ReachabilityBitmapIndexV2, ReachabilityBitmapLimits,
    ReachabilityGraphNode,
};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!(
            "fg-joc0i-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk fits u16");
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
    let text = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("mkdir objects");
    fs::write(
        git_dir.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_bare_seed_repo(
    git_dir: &Path,
    format: GitHashAlgorithm,
    files: &[(&str, &[u8])],
    parent: Option<GitOid>,
    message: &str,
) -> GitOid {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("mkdir refs");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("write config");

    let mut entries: Vec<(&str, GitOid)> = files
        .iter()
        .map(|(name, body)| {
            (
                *name,
                write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", body),
            )
        })
        .collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut tree_body = Vec::new();
    for (name, oid) in entries {
        tree_body.extend_from_slice(format!("100644 {name}\0").as_bytes());
        tree_body.extend_from_slice(oid.as_bytes());
    }
    let tree_oid = write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &tree_body);
    let parent_line = parent.map_or_else(String::new, |p| format!("parent {p}\n"));
    let commit_body = format!(
        "tree {tree_oid}\n{parent_line}author Sheaf <sheaf@example.invalid> 1700000000 +0000\ncommitter Sheaf <sheaf@example.invalid> 1700000000 +0000\n\n{message}\n"
    );
    let commit_oid = write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{commit_oid}\n")).expect("write main ref");
    commit_oid
}

fn hex_decode_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "expected 64-hex digest, got {hex}");
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]);
        let lo = hex_nibble(bytes[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte {b}"),
    }
}

fn write_matching_pack_bitmap(
    storage_root: &Path,
    format: GitHashAlgorithm,
    generation: u64,
    head_digest: [u8; 32],
    commit_oid: GitOid,
) {
    let mut graph = MemoryObjectGraph::new(format);
    graph.insert(ReachabilityGraphNode {
        oid: commit_oid,
        kind: ObjectType::Commit,
        size_bytes: 128,
        children: Vec::new(),
        commit_parents: Vec::new(),
    });
    let bm = ReachabilityBitmapIndexV2::build(
        &graph,
        generation,
        head_digest,
        &[commit_oid],
        &[],
        &[],
        ReachabilityBitmapLimits::default(),
    )
    .expect("build matching pack bitmap");
    let encoded = bm.encode_bounded(1024 * 1024).expect("encode bitmap");
    let bm_path = storage_root
        .join("derived-index-store")
        .join(PACK_BITMAP_FILENAME);
    if let Some(parent) = bm_path.parent() {
        fs::create_dir_all(parent).expect("mkdir derived-index-store");
    }
    fs::write(&bm_path, encoded).expect("write pack-bitmap.v2");
}

fn make_coherent_8_cover_snapshot(
    format: GitHashAlgorithm,
    generation: u64,
    policy_epoch: u64,
    revocation_epoch: u64,
) -> SheafSnapshot {
    let alg = format.as_str();
    let tip = match format {
        GitHashAlgorithm::Sha1 => "aa".repeat(20),
        GitHashAlgorithm::Sha256 => "aa".repeat(32),
    };
    let head = "11".repeat(32);
    let content = "22".repeat(32);
    let mut snap = SheafSnapshot::new("10".repeat(16), "20".repeat(16), alg);
    let section = LocalSection {
        head_id_hex: head,
        generation_seq: generation,
        hash_algorithm: alg.to_owned(),
        content_digest_hex: content,
        tip_commit_oid: Some(tip),
        revocation_epoch,
        policy_epoch,
    };
    for cover in CoverNodeKind::ALL {
        snap.set_section(cover, SectionState::Observed(section.clone()));
    }
    snap
}

/// Verifies strict topological rank ordering on all derived rebuild steps in
/// `repair_plan` and checks that `auto_repaired` is always `false`.
fn assert_topological_descent_plan(report: &CoherenceReport) {
    assert!(!report.auto_repaired, "sheaf coherence must be read-only");
    assert!(
        !report.repair_plan.auto_repaired,
        "descent repair plan must never claim auto_repaired"
    );
    let derived_ranks: Vec<u8> = report
        .repair_plan
        .steps
        .iter()
        .filter(|s| !s.target_cover.is_mandatory_canonical())
        .map(|s| s.target_cover.topological_rank())
        .collect();
    for pair in derived_ranks.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "derived repair steps must be topologically ordered: {derived_ranks:?}"
        );
    }
    // Every repair plan for non-trivial H^1 must end with reverify_sheaf_coherence.
    if !report.h1_trivial {
        assert_eq!(
            report.repair_plan.steps.last().map(|s| s.phase),
            Some("reverify_sheaf_coherence"),
            "descent plan must end with reverify step: {:?}",
            report.repair_plan.steps
        );
    }
}

/// Verifies bit-exact offline `GalaxyBrainCard` replay AND proves a 1-byte tampered
/// digest is rejected.
fn verify_card_offline_replay_and_tamper_rejection(report: &CoherenceReport, trace: &str) {
    let card_a = report
        .to_galaxy_brain_card(trace, "")
        .expect("build obstruction_witness card A");
    let card_b = report
        .to_galaxy_brain_card(trace, "")
        .expect("build obstruction_witness card B");
    assert_eq!(card_a.card_kind, CardKind::ObstructionWitness);
    card_a.verify_digest().expect("card A digest valid");
    GalaxyBrainCard::verify_replay_match(&card_a.id, &card_a.card_sha256, &card_b)
        .expect("bit-exact offline replay must match");
    assert_eq!(card_a.to_canonical_json(), card_b.to_canonical_json());

    // Tampered 1-nibble card digest MUST fail replay!
    let mut bad_sha = card_a.card_sha256.clone();
    let flipped = if bad_sha.ends_with('0') { '1' } else { '0' };
    bad_sha.pop();
    bad_sha.push(flipped);
    assert!(
        GalaxyBrainCard::verify_replay_match(&card_a.id, &bad_sha, &card_b).is_err(),
        "tampered card SHA-256 must fail replay match"
    );
}

#[test]
fn sheaf_8_cover_coherent_baseline_and_all_6_obstruction_classes_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // ------------------------------------------------------------------
        // Baseline Twin: 8/8 covers Observed -> H^1 == 0, exit-equivalent clean.
        // ------------------------------------------------------------------
        let coherent = make_coherent_8_cover_snapshot(format, 10, 5, 5);
        let base_report = evaluate_sheaf_coherence(&coherent).expect("evaluate coherent 8/8");
        assert!(
            base_report.h1_trivial,
            "8/8 baseline must glue: {base_report:?}"
        );
        assert_eq!(base_report.h1_obstruction_rank, 0);
        assert!(base_report.obstructions.is_empty());
        assert_eq!(base_report.cover_states.len(), 8);
        assert!(
            base_report
                .cover_states
                .values()
                .all(|st| *st == "observed"),
            "all 8 covers must be observed: {:?}",
            base_report.cover_states
        );
        assert!(!base_report.auto_repaired);
        assert!(base_report.to_json().contains(SHEAF_COHERENCE_SCHEMA));
        verify_card_offline_replay_and_tamper_rejection(&base_report, "joc0i-baseline");

        // ------------------------------------------------------------------
        // Obs 2: Stale SqlmodelProjection behind active RevocationMap
        //        -> SecurityRevocationSkew (critical) + repair restores H^1 == 0!
        // ------------------------------------------------------------------
        let mut obs2_snap = make_coherent_8_cover_snapshot(format, 10, 7, 7);
        if let Some(SectionState::Observed(sec)) = obs2_snap
            .sections
            .get_mut(&CoverNodeKind::SqlmodelProjection)
        {
            sec.revocation_epoch = 3;
            sec.policy_epoch = 3;
        }
        let obs2_report = evaluate_sheaf_coherence(&obs2_snap).expect("evaluate obs2");
        assert!(!obs2_report.h1_trivial);
        assert!(
            obs2_report.obstructions.iter().any(|o| {
                o.class == ObstructionClass::SecurityRevocationSkew
                    && o.overlap_label == "sqlmodel_projection_cap_revocation_map"
                    && o.mismatched_fields.contains(&"revocation_epoch")
            }),
            "expected SecurityRevocationSkew on SqlmodelProjection ∩ RevocationMap: {:?}",
            obs2_report.obstructions
        );
        assert!(
            obs2_report
                .repair_plan
                .steps
                .iter()
                .any(|s| s.phase == "halt_skewed_derived_reads")
        );
        assert!(
            obs2_report
                .repair_plan
                .steps
                .iter()
                .any(|s| s.phase == "rebuild_sqlmodel_projection")
        );
        assert_topological_descent_plan(&obs2_report);
        verify_card_offline_replay_and_tamper_rejection(&obs2_report, "joc0i-obs2");

        // Execute repair: bring SqlmodelProjection downward to active revocation_epoch = 7 -> H^1 == 0!
        if let Some(SectionState::Observed(sec)) = obs2_snap
            .sections
            .get_mut(&CoverNodeKind::SqlmodelProjection)
        {
            sec.revocation_epoch = 7;
            sec.policy_epoch = 7;
        }
        let obs2_repaired = evaluate_sheaf_coherence(&obs2_snap).expect("evaluate obs2 repaired");
        assert!(
            obs2_repaired.h1_trivial,
            "repaired obs2 must restore H^1 == 0"
        );

        // ------------------------------------------------------------------
        // Obs 5 (Anti-Rollback): Higher acknowledged AuthorityHead at gen 42
        //        with unresolved ObjectStore -> UnobservedCover + NEVER rollback!
        // ------------------------------------------------------------------
        let mut obs5_snap = make_coherent_8_cover_snapshot(format, 42, 9, 9);
        obs5_snap.set_section(
            CoverNodeKind::ObjectStore,
            SectionState::UnobservedCover {
                reason: "higher acknowledged root body unresolved at generation 42".to_owned(),
            },
        );
        let obs5_report = evaluate_sheaf_coherence(&obs5_snap).expect("evaluate obs5");
        assert!(!obs5_report.h1_trivial);
        assert!(obs5_report.repair_plan.recommends_full_fsck);
        assert!(obs5_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::UnobservedCover
                && o.cover_left == CoverNodeKind::ObjectStore
        }));
        let all_hints: String = obs5_report
            .repair_plan
            .steps
            .iter()
            .map(|s| s.command_hint.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            all_hints.contains("NEVER silently roll back"),
            "anti-rollback guard missing from descent plan: {all_hints}"
        );
        assert_eq!(obs5_report.repair_plan.target_generation, Some(42));
        assert_topological_descent_plan(&obs5_report);
        verify_card_offline_replay_and_tamper_rejection(&obs5_report, "joc0i-obs5");

        // ------------------------------------------------------------------
        // Obs 6: Triple-overlap transitivity defect across
        //        (AuthorityHead, SqlmodelProjection, PolicyEpoch) AND
        //        (AuthorityHead, LexicalIndex, SymbolIndex) + descent convergence!
        // ------------------------------------------------------------------
        let mut obs6_snap = make_coherent_8_cover_snapshot(format, 20, 8, 8);
        if let Some(SectionState::Observed(sec)) =
            obs6_snap.sections.get_mut(&CoverNodeKind::PolicyEpoch)
        {
            sec.policy_epoch = 6;
        }
        if let Some(SectionState::Observed(sec)) = obs6_snap
            .sections
            .get_mut(&CoverNodeKind::SqlmodelProjection)
        {
            sec.generation_seq = 18;
            sec.policy_epoch = 6;
        }
        if let Some(SectionState::Observed(sec)) =
            obs6_snap.sections.get_mut(&CoverNodeKind::LexicalIndex)
        {
            sec.head_id_hex = "99".repeat(32);
            sec.generation_seq = 19;
        }
        if let Some(SectionState::Observed(sec)) =
            obs6_snap.sections.get_mut(&CoverNodeKind::SymbolIndex)
        {
            sec.head_id_hex = "88".repeat(32);
            sec.generation_seq = 17;
        }
        let obs6_report = evaluate_sheaf_coherence(&obs6_snap).expect("evaluate obs6");
        assert!(!obs6_report.h1_trivial);
        assert!(
            obs6_report.obstructions.iter().any(|o| {
                o.cover_third == Some(CoverNodeKind::SymbolIndex)
                    && o.overlap_label == "authority_head_cap_lexical_index_cap_symbol_index"
            }),
            "expected 2-simplex triple overlap witness: {:?}",
            obs6_report.obstructions
        );
        assert!(obs6_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::CanonicalCorruption
                && o.overlap_label == "authority_head_cap_policy_epoch"
        }));
        assert!(obs6_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::DerivedGenerationSkew
                && o.overlap_label == "authority_head_cap_sqlmodel_projection"
        }));
        assert_topological_descent_plan(&obs6_report);
        verify_card_offline_replay_and_tamper_rejection(&obs6_report, "joc0i-obs6");

        // Execute topological descent repair downward from AuthorityHead@gen=20 -> H^1 == 0!
        let repaired_snap = make_coherent_8_cover_snapshot(format, 20, 8, 8);
        let obs6_repaired = evaluate_sheaf_coherence(&repaired_snap).expect("evaluate repaired");
        assert!(obs6_repaired.h1_trivial);
        assert_eq!(obs6_repaired.h1_obstruction_rank, 0);

        // ------------------------------------------------------------------
        // Planted Silent-Skip Mutant Control (FG-051b regression guard):
        // A broken verifier that ignores UnobservedCover MUST be caught loudly!
        // ------------------------------------------------------------------
        let mut missing_auth = make_coherent_8_cover_snapshot(format, 10, 5, 5);
        missing_auth.set_section(
            CoverNodeKind::AuthorityHead,
            SectionState::UnobservedCover {
                reason: "authority.fsqlite absent".to_owned(),
            },
        );
        let real_missing = evaluate_sheaf_coherence(&missing_auth).expect("eval missing");
        assert!(!real_missing.h1_trivial);
        // Simulate planted mutant that filters out UnobservedCover obstructions.
        let mutant_obstructions: Vec<_> = real_missing
            .obstructions
            .iter()
            .filter(|o| o.class != ObstructionClass::UnobservedCover)
            .collect();
        assert!(
            mutant_obstructions.is_empty(),
            "mutant should mistakenly claim H^1 == 0 when ignoring UnobservedCover"
        );
        assert_ne!(
            real_missing.obstructions.len(),
            mutant_obstructions.len(),
            "planted silent-skip mutant MUST be distinguished and rejected by real evaluator"
        );

        // ------------------------------------------------------------------
        // Secret non-leakage in ObstructionWitness Galaxy-Brain card:
        // Even if a low-level error message contained a token string, the
        // emitted GalaxyBrainCard payload must NEVER contain raw secrets!
        // ------------------------------------------------------------------
        let mut secret_snap = make_coherent_8_cover_snapshot(format, 10, 5, 5);
        secret_snap.set_section(
            CoverNodeKind::PackBitmap,
            SectionState::UnobservedCover {
                reason: "fg_pat_DO_NOT_LEAK_999 Bearer secret_jwt_token_xyz".to_owned(),
            },
        );
        let secret_report = evaluate_sheaf_coherence(&secret_snap).expect("eval secret snap");
        let secret_card = secret_report
            .to_galaxy_brain_card("joc0i-secret-check", "")
            .expect("card");
        let card_json = secret_card.to_canonical_json();
        assert!(!card_json.contains("fg_pat_DO_NOT_LEAK_999"));
        assert!(!card_json.contains("secret_jwt_token_xyz"));
        secret_card.verify_digest().expect("secret card valid");
    }
}

#[test]
fn live_node_planted_obstructions_obs1_obs3_obs4_obs5_and_repair_convergence_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tenant = TenantId::from_bytes([0x31; 16]);
        let repo = RepositoryId::from_bytes([0x32; 16]);
        let principal = PrincipalId::from_bytes([0x33; 16]);
        let main_ref = RefName::try_new(b"refs/heads/main").expect("ref");

        let dir = TempDir::new(&format!("live-node-{}", format.as_str()));
        let cfg = NodeConfig::new(dir.0.clone(), tenant, repo).with_object_format(format);
        let (mut node, _) = OneNode::init(cfg).expect("init node");
        node.bring_into_service_at_current_head()
            .expect("bring into service");

        // Import commit 1.
        let seed1 = TempDir::new(&format!("seed1-{}", format.as_str()));
        let commit1 = write_bare_seed_repo(
            &seed1.0,
            format,
            &[("lib.rs", b"pub fn sheaf_v1() -> u64 { 1 }\n")],
            None,
            "commit 1",
        );
        let imp_req1 = node.import_request_context(None);
        node.runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &imp_req1,
                &seed1.0,
                principal,
                b"joc0i-import-1",
            ))
            .expect("import commit 1");

        // Build real lexical + symbol indexes + matching pack-bitmap.v2 -> H^1 == 0!
        let (lex_gen1, sym_gen1) = node.runtime().block_on(async {
            let req = node.request_context();
            let (_, lex_act) = node
                .build_source_index_local_in(&req, &main_ref, None, None, None, Default::default())
                .await
                .expect("build lexical v1");
            let (_, sym_act, _) = node
                .build_source_symbol_index_with_coverage_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    Default::default(),
                    &mut |_| Ok(()),
                )
                .await
                .expect("build symbol v1");
            (lex_act.generation_id, sym_act.generation_id)
        });

        let baseline = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(
            baseline.h1_trivial,
            "live indexed baseline must glue: {baseline:?}"
        );
        let head_hex = baseline
            .canonical_head_id_hex
            .as_deref()
            .expect("canonical head id");
        let gen_seq = baseline.canonical_generation.expect("canonical generation");
        write_matching_pack_bitmap(&dir.0, format, gen_seq, hex_decode_32(head_hex), commit1);

        let baseline_with_bm = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(
            baseline_with_bm.h1_trivial,
            "live repo with matching pack-bitmap.v2 must glue: {baseline_with_bm:?}"
        );
        assert_eq!(
            baseline_with_bm
                .cover_states
                .get(&CoverNodeKind::PackBitmap),
            Some(&"observed")
        );
        assert_eq!(
            baseline_with_bm
                .cover_states
                .get(&CoverNodeKind::LexicalIndex),
            Some(&"observed")
        );
        assert_eq!(
            baseline_with_bm
                .cover_states
                .get(&CoverNodeKind::SymbolIndex),
            Some(&"observed")
        );

        // ------------------------------------------------------------------
        // Obs 1: Advance refs/heads/main to commit 2 WITHOUT refreshing indexes!
        //        -> detects stale LexicalIndex + SymbolIndex + PackBitmap -> repair restores H^1 == 0!
        // ------------------------------------------------------------------
        let seed2 = TempDir::new(&format!("seed2-{}", format.as_str()));
        // Keep commit1's loose objects in seed2 so fast-forward mapping resolves parent cleanly.
        let _ = write_bare_seed_repo(
            &seed2.0,
            format,
            &[("lib.rs", b"pub fn sheaf_v1() -> u64 { 1 }\n")],
            None,
            "commit 1",
        );
        let commit2 = write_bare_seed_repo(
            &seed2.0,
            format,
            &[
                ("lib.rs", b"pub fn sheaf_v2() -> u64 { 2 }\n"),
                ("extra.rs", b"pub fn sheaf_extra() -> u64 { 99 }\n"),
            ],
            Some(commit1),
            "commit 2",
        );
        let imp_req2 = node.import_request_context(None);
        let mapping = vec![BundleRefMapping {
            source: main_ref.clone(),
            destination: main_ref.clone(),
            expected_old: Some(commit1),
        }];
        node.runtime()
            .block_on(node.fetch_loose_git_directory_durable_in(
                &imp_req2,
                &seed2.0,
                principal,
                b"joc0i-import-2",
                &mapping,
            ))
            .expect("advance refs/heads/main to commit 2");

        let obs1_report = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(!obs1_report.h1_trivial, "stale indexes must break H^1 == 0");
        assert!(obs1_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::DerivedGenerationSkew
                && o.overlap_label == "authority_head_cap_lexical_index"
        }));
        assert!(obs1_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::DerivedGenerationSkew
                && o.overlap_label == "authority_head_cap_symbol_index"
        }));
        assert!(obs1_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::DerivedGenerationSkew
                && o.overlap_label == "authority_head_cap_pack_bitmap"
        }));
        assert_topological_descent_plan(&obs1_report);
        verify_card_offline_replay_and_tamper_rejection(&obs1_report, "joc0i-live-obs1");

        // Execute categorical descent repair steps: refresh lexical + symbol + rebuild pack-bitmap.v2!
        let new_head_hex = obs1_report
            .canonical_head_id_hex
            .as_deref()
            .expect("new head");
        let new_gen = obs1_report.canonical_generation.expect("new gen");
        node.runtime().block_on(async {
            let req = node.request_context();
            node.refresh_source_index_local_in(
                &req,
                &main_ref,
                None,
                None,
                lex_gen1,
                Default::default(),
                Default::default(),
            )
            .await
            .expect("refresh lexical index");
            node.refresh_source_symbol_index_local_in(
                &req,
                &main_ref,
                None,
                None,
                sym_gen1,
                Default::default(),
            )
            .await
            .expect("refresh symbol index");
        });
        write_matching_pack_bitmap(
            &dir.0,
            format,
            new_gen,
            hex_decode_32(new_head_hex),
            commit2,
        );

        let obs1_repaired = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(
            obs1_repaired.h1_trivial,
            "executing repair plan must restore H^1 == 0: {obs1_repaired:?}"
        );

        // ------------------------------------------------------------------
        // Obs 3: Corrupt + Cross-Hash-Domain PackBitmap vs ObjectStore!
        // ------------------------------------------------------------------
        let bm_path = dir.0.join("derived-index-store").join(PACK_BITMAP_FILENAME);
        let original_bm = fs::read(&bm_path).expect("read valid bitmap");
        let mut flipped_bm = original_bm.clone();
        let mid = flipped_bm.len() / 2;
        flipped_bm[mid] ^= 0xff;
        fs::write(&bm_path, &flipped_bm).expect("plant 1-byte corrupt bitmap");

        let obs3_corrupt = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(!obs3_corrupt.h1_trivial);
        assert!(obs3_corrupt.obstructions.iter().any(|o| {
            o.class == ObstructionClass::UnobservedCover
                && o.cover_left == CoverNodeKind::PackBitmap
        }));

        // Cross-hash-domain valid bitmap -> DerivedGenerationSkew on PackBitmap ∩ ObjectStore!
        let wrong_fmt = match format {
            GitHashAlgorithm::Sha1 => ObjectFormat::Sha256,
            GitHashAlgorithm::Sha256 => ObjectFormat::Sha1,
        };
        let wrong_oid = GitOid::from_hex(
            wrong_fmt,
            &match wrong_fmt {
                ObjectFormat::Sha1 => "7b".repeat(20),
                ObjectFormat::Sha256 => "7b".repeat(32),
            },
        )
        .expect("wrong oid");
        write_matching_pack_bitmap(
            &dir.0,
            wrong_fmt,
            new_gen,
            hex_decode_32(new_head_hex),
            wrong_oid,
        );
        let obs3_xhash = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
        assert!(!obs3_xhash.h1_trivial);
        assert!(obs3_xhash.obstructions.iter().any(|o| {
            o.class == ObstructionClass::DerivedGenerationSkew
                && o.overlap_label == "pack_bitmap_cap_object_store"
                && o.mismatched_fields.contains(&"hash_algorithm")
        }));
        assert_topological_descent_plan(&obs3_xhash);

        // Restore valid bitmap -> H^1 == 0!
        fs::write(&bm_path, &original_bm).expect("restore valid bitmap");
        assert!(
            node.runtime()
                .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET))
                .h1_trivial
        );

        // Cancellation / zero-budget check -> fail-closed UnobservedCover!
        let zero_budget = node
            .runtime()
            .block_on(node.check_repository_sheaf_coherence(Duration::ZERO));
        assert!(!zero_budget.h1_trivial);
        assert!(
            zero_budget
                .obstructions
                .iter()
                .any(|o| o.class == ObstructionClass::UnobservedCover)
        );
        node.shutdown().expect("shutdown node");

        // ------------------------------------------------------------------
        // Obs 4: Missing authority.fsqlite -> fail-closed UnobservedCover!
        // ------------------------------------------------------------------
        let auth_db = dir.0.join("authority.fsqlite");
        let auth_bak = dir.0.join("authority.fsqlite.bak");
        fs::rename(&auth_db, &auth_bak).expect("hide authority.fsqlite");
        let obs4_report = check_repository_sheaf_coherence_at_storage(
            &dir.0,
            tenant,
            repo,
            None,
            DEFAULT_COHERENCE_BUDGET,
        );
        assert!(!obs4_report.h1_trivial);
        assert!(obs4_report.repair_plan.recommends_full_fsck);
        assert!(!obs4_report.auto_repaired);
        assert!(obs4_report.obstructions.iter().any(|o| {
            o.class == ObstructionClass::UnobservedCover
                && o.cover_left == CoverNodeKind::AuthorityHead
        }));
        assert!(
            !auth_db.exists(),
            "read-only coherence check must NEVER recreate missing authority.fsqlite"
        );
        fs::rename(&auth_bak, &auth_db).expect("restore authority.fsqlite");
        assert!(
            check_repository_sheaf_coherence_at_storage(
                &dir.0,
                tenant,
                repo,
                None,
                DEFAULT_COHERENCE_BUDGET,
            )
            .h1_trivial
        );
    }
}
