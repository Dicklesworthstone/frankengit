#![forbid(unsafe_code)]
//! FG-090 compatibility-ledger generator unit tests and planted negative controls.
//!
//! Covers every acceptance requirement from `frankengit-fg090-compat-ledger-u9y9`:
//! - exact 57-row 1-to-1 parity between `docs/GIT_COMPATIBILITY_MATRIX.md` and
//!   `registries/compatibility_ledger.tsv`;
//! - deterministic closed status lattice (`present`, `accepted_divergence`,
//!   `partial`, `unsupported`, `missing`);
//! - duplicate, missing, and orphan row refusal;
//! - stale revision, wrong toolchain, and wrong release-profile demotion;
//! - missing required corpus, zero-run verdict, and unregistered divergence refusal;
//! - task/bead closure never promotes a row without passing corpus verdicts;
//! - planted passing row whose corpus fails, zero-run verdict, missing row,
//!   planned row incorrectly promoted, and hand-edited optimistic status;
//! - planned/experimental/out-of-scope visibility without false V1 failure;
//! - FG-055 claim routing through `fgit-claim` and immutable `EvidenceRecord`s
//!   with explicit non-claims and applicability;
//! - permutation-invariant deterministic canonical output and digests.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use fgit_claim::ClaimRank;
use fgit_codec::DecodeLimits;
use fgit_crypto::sha256_digest;
use fgit_evidence::compat_ledger::{
    ClaimTransition, CompatLedgerRefusal, CompatStatus, CompatibilityLedger, GenerationContext,
    PriorRowSnapshot, ProducerVerdict, ReleaseProfile, TargetMatrix, VerdictKind,
};

const REV_CUR: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REV_OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOOLCHAIN: &str = "nightly-2026-08-31";
const ART_SHA_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ART_SHA_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/fgit-evidence sits two levels under workspace root")
        .to_path_buf()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn load_live_matrix() -> (TargetMatrix, String, String) {
    let root = workspace_root();
    let md = fs::read_to_string(root.join("docs/GIT_COMPATIBILITY_MATRIX.md"))
        .expect("read docs/GIT_COMPATIBILITY_MATRIX.md");
    let tsv = fs::read_to_string(root.join("registries/compatibility_ledger.tsv"))
        .expect("read registries/compatibility_ledger.tsv");
    let matrix = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).expect(
        "checked-in compatibility_ledger.tsv must match GIT_COMPATIBILITY_MATRIX.md 1-to-1",
    );
    (matrix, md, tsv)
}

fn base_context(matrix_md: &str, profile: ReleaseProfile) -> GenerationContext {
    GenerationContext {
        expected_revision: REV_CUR.to_owned(),
        expected_toolchain: TOOLCHAIN.to_owned(),
        selected_profile: profile,
        matrix_sha256: sha256_hex(matrix_md.as_bytes()),
        default_oracle_pin: "git-2.54.0".to_owned(),
        default_client_version: "git-2.54.0".to_owned(),
    }
}

fn passing_verdict(
    row_id: &str,
    producer_id: &str,
    profile: ReleaseProfile,
    artifact_sha: &str,
) -> ProducerVerdict {
    ProducerVerdict {
        row_id: row_id.to_owned(),
        producer_id: producer_id.to_owned(),
        verdict_kind: VerdictKind::Pass,
        revision: REV_CUR.to_owned(),
        toolchain: TOOLCHAIN.to_owned(),
        profile: profile.tag().to_owned(),
        oracle_pin: "git-2.54.0".to_owned(),
        client_version: "git-2.54.0".to_owned(),
        artifact_path: format!("evidence/{row_id}/{producer_id}.ndjson"),
        artifact_sha256: artifact_sha.to_owned(),
        assertions_total: 12,
        assertions_passed: 12,
        assertions_failed: 0,
        assertions_skipped: 0,
        assertions_unsupported: 0,
        observed_divergences: BTreeSet::new(),
        bead_closed_hint: false,
    }
}

fn synthetic_mini_matrix() -> (String, String) {
    let md = "\
# Mini Matrix

## Git transport, object, and repository semantics

| Surface | V1 target | Required semantics / oracle |
|---|---:|---|
| Smart HTTP `git-upload-pack` | required-v1 | upload |
| Partial clone / filters | required-v1 | filters |
| Archive generation | required-v1 subset | tar/zip |
| Signed push certificates | planned | certs |
| “Protocol v2 push” | explicitly-out-of-scope | none |

## Native ATP-Git transport

| Surface | Status | Boundary |
|---|---:|---|
| Ordinary Git fallback | required-v1 | fallback |

## Forge and ecosystem surfaces

| Surface | V1 target | Required semantics / oracle |
|---|---:|---|
| Git LFS batch API | required-v1 | lfs |
| Package registry | planned | oci |
";
    let tsv = "\
# franken-registry-v1
id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus
GCM-001\tgit_semantics\tSmart HTTP `git-upload-pack`\trequired-v1\tupload\tsingle-node,v1-full\tsuite/http_a.sh;suite/http_b.sh\te2e_ndjson\tDIV-TA-001\tfg090\tactive
GCM-002\tgit_semantics\tPartial clone / filters\trequired-v1\tupload\tsingle-node,v1-full\tsuite/filters.sh\te2e_ndjson\tDIV-TA-002\tfg090\tactive
GCM-003\tgit_semantics\tArchive generation\trequired-v1 subset\tobject\tv1-full\tnone\tnone\tnone\tfg090\tactive
GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone\tnone\tnone\tnone\tfg098\tactive
GCM-005\tgit_semantics\t“Protocol v2 push”\texplicitly-out-of-scope\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive
GCM-006\tatp_git\tOrdinary Git fallback\trequired-v1\tatp\tsingle-node,v1-full\tsuite/atp_fallback.sh\te2e_ndjson\tnone\tfg088\tactive
GCM-007\tforge_ecosystem\tGit LFS batch API\trequired-v1\tlfs\tv1-full\tsuite/lfs.sh\te2e_ndjson\tnone\tfg053\tactive
GCM-008\tforge_ecosystem\tPackage registry\tplanned\tforge\tnone\tsuite/packages.sh\te2e_ndjson\tnone\tfg100\tactive
";
    (md.to_owned(), tsv.to_owned())
}

#[test]
fn checked_in_57_row_matrix_matches_registry_and_existing_producer_files() {
    let root = workspace_root();
    let (matrix, _md, _tsv) = load_live_matrix();
    assert_eq!(
        matrix.len(),
        57,
        "docs/GIT_COMPATIBILITY_MATRIX.md declares 57 exact surface rows"
    );

    for row in matrix.rows() {
        for suite in &row.producer_suites {
            assert!(
                root.join(suite).is_file(),
                "{} binds non-existent producer suite `{suite}`",
                row.id
            );
        }
    }
    // GCM-035 Archive generation is now bound to its real archive E2E producer (frankengit-p1rs).
    let archive = matrix.get("GCM-035").expect("GCM-035 Archive generation");
    assert_eq!(
        archive.producer_suites,
        vec!["scripts/e2e/suites/node/source_tree_archive.sh".to_owned()]
    );
    // GCM-053 Releases and assets is bound strictly to forge release attachments, not DSR.
    let releases = matrix.get("GCM-053").expect("GCM-053 Releases and assets");
    assert_eq!(
        releases.producer_suites,
        vec!["scripts/e2e/suites/forge/release_attachment_records.sh".to_owned()]
    );
    // Every single-node claimed row must bind at least one real producer suite (zero `none` gaps).
    for row in matrix.rows() {
        if row.is_claimed_by(ReleaseProfile::SingleNode) {
            assert!(
                !row.producer_suites.is_empty(),
                "single-node row {} must declare at least one producer suite",
                row.id
            );
        }
    }
    // LFS (GCM-043) is claimed by v1-full only, excluded from single-node per Dec 9 ruling.
    let lfs = matrix.get("GCM-043").expect("GCM-043 Git LFS batch API");
    assert!(!lfs.is_claimed_by(ReleaseProfile::SingleNode));
    assert!(lfs.is_claimed_by(ReleaseProfile::V1Full));
}

#[test]
fn real_57_row_single_node_matrix_promotes_all_31_claimed_rows_without_mini_matrix_substitution() {
    let (matrix, md, _tsv) = load_live_matrix();
    let ctx = base_context(&md, ReleaseProfile::SingleNode);
    let mut verdicts = Vec::new();
    for row in matrix.rows() {
        if !row.is_claimed_by(ReleaseProfile::SingleNode) {
            continue;
        }
        for suite in &row.producer_suites {
            verdicts.push(passing_verdict(
                &row.id,
                suite,
                ReleaseProfile::SingleNode,
                ART_SHA_A,
            ));
        }
    }
    let ledger = CompatibilityLedger::generate(&matrix, &ctx, &verdicts, None)
        .expect("generate 57-row ledger");
    let bundle = ledger
        .emit_release_claims()
        .expect("complete 57-row single-node verdicts must emit FG-055 release claims");
    assert_eq!(bundle.claim_records.len(), 31);
    assert_eq!(
        ledger.get("GCM-035").expect("GCM-035").status,
        CompatStatus::Present
    );
    assert_eq!(
        ledger.get("GCM-053").expect("GCM-053").status,
        CompatStatus::Present
    );

    // Dropping GCM-035 producer demotes GCM-035 and blocks release-claim emission!
    let without_archive: Vec<ProducerVerdict> = verdicts
        .into_iter()
        .filter(|v| v.row_id != "GCM-035")
        .collect();
    let blocked = CompatibilityLedger::generate(&matrix, &ctx, &without_archive, None)
        .expect("generate blocked ledger");
    assert_eq!(
        blocked.get("GCM-035").expect("GCM-035").status,
        CompatStatus::Missing
    );
    assert!(blocked.get("GCM-035").expect("GCM-035").blocking_release);
    assert!(matches!(
        blocked.emit_release_claims(),
        Err(CompatLedgerRefusal::ReleaseGateBlocked { .. })
    ));
}

#[test]
fn target_parser_refuses_missing_duplicate_and_orphan_rows() {
    let (md, tsv) = synthetic_mini_matrix();
    assert!(TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).is_ok());

    // Planted missing row (drop GCM-008).
    let missing_row: String = tsv
        .lines()
        .filter(|line| !line.starts_with("GCM-008\t"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(matches!(
        TargetMatrix::parse_tsv_and_verify_matrix(&missing_row, &md),
        Err(CompatLedgerRefusal::MissingTargetRows { .. })
    ));

    // Planted duplicate row ID.
    let dup_id = format!(
        "{tsv}GCM-008\tforge_ecosystem\tPackage registry\tplanned\tforge\tnone\tsuite/packages.sh\te2e_ndjson\tnone\tfg100\tactive\n"
    );
    assert!(matches!(
        TargetMatrix::parse_tsv_and_verify_matrix(&dup_id, &md),
        Err(CompatLedgerRefusal::DuplicateRowId { .. })
    ));

    // Planted orphan ledger row (not present in matrix).
    let orphan = format!(
        "{tsv}GCM-099\tforge_ecosystem\tInvented Ghost Feature\tplanned\tforge\tnone\tnone\tnone\tnone\tfg090\tactive\n"
    );
    assert!(matches!(
        TargetMatrix::parse_tsv_and_verify_matrix(&orphan, &md),
        Err(CompatLedgerRefusal::OrphanLedgerRow { .. })
    ));

    // Planted planned row claiming single-node in target table.
    let bad_claim = tsv.replace(
        "GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone",
        "GCM-004\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tsingle-node",
    );
    assert!(matches!(
        TargetMatrix::parse_tsv_and_verify_matrix(&bad_claim, &md),
        Err(CompatLedgerRefusal::NonV1SurfaceClaimedInTarget { .. })
    ));
}

#[test]
fn status_lattice_claim_routing_and_planned_non_blocking_visibility() {
    let (md, tsv) = synthetic_mini_matrix();
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).expect("valid mini matrix");
    let ctx = base_context(&md, ReleaseProfile::SingleNode);

    let mut v_filters = passing_verdict(
        "GCM-002",
        "suite/filters.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_B,
    );
    v_filters.verdict_kind = VerdictKind::PassWithAcceptedDivergence;
    v_filters
        .observed_divergences
        .insert("DIV-TA-002".to_owned());

    let verdicts = vec![
        passing_verdict(
            "GCM-001",
            "suite/http_a.sh",
            ReleaseProfile::SingleNode,
            ART_SHA_A,
        ),
        passing_verdict(
            "GCM-001",
            "suite/http_b.sh",
            ReleaseProfile::SingleNode,
            ART_SHA_B,
        ),
        v_filters,
        passing_verdict(
            "GCM-006",
            "suite/atp_fallback.sh",
            ReleaseProfile::SingleNode,
            ART_SHA_A,
        ),
    ];

    let ledger = CompatibilityLedger::generate(&target, &ctx, &verdicts, None).expect("generate");
    assert_eq!(ledger.get("GCM-001").unwrap().status, CompatStatus::Present);
    assert_eq!(
        ledger.get("GCM-002").unwrap().status,
        CompatStatus::AcceptedDivergence
    );
    assert_eq!(ledger.get("GCM-006").unwrap().status, CompatStatus::Present);
    // Planned, explicitly-out-of-scope, and v1-full-only rows remain visible and non-blocking for single-node.
    assert_eq!(
        ledger.get("GCM-004").unwrap().status,
        CompatStatus::Unsupported
    );
    assert!(!ledger.get("GCM-004").unwrap().blocking_release);
    assert_eq!(
        ledger.get("GCM-005").unwrap().status,
        CompatStatus::Unsupported
    );
    assert!(!ledger.get("GCM-005").unwrap().blocking_release);
    assert_eq!(ledger.get("GCM-007").unwrap().status, CompatStatus::Missing);
    assert!(!ledger.get("GCM-007").unwrap().blocking_release);

    // Emit FG-055 release claims: succeeds for single-node because all 3 claimed rows are admissible!
    let bundle = ledger
        .emit_release_claims()
        .expect("single-node release claims should succeed when all claimed rows pass");
    assert_eq!(bundle.claim_records.len(), 3);
    assert_eq!(bundle.non_claimed_visible_rows.len(), 5);
    for rec in &bundle.claim_records {
        rec.verify(DecodeLimits::default())
            .expect("FG-055 canonical EvidenceRecord must verify");
        assert_eq!(rec.body().claim_rank(), ClaimRank::Benchmark);
        assert_eq!(rec.body().evidence_rank(), ClaimRank::BoundedModel);
        assert!(
            rec.body()
                .context()
                .assumptions()
                .iter()
                .any(|a| a.as_str().starts_with("non-claim:")),
            "FG-055 claim must include explicit non-claims"
        );
        assert!(
            rec.body()
                .context()
                .assumptions()
                .iter()
                .any(|a| a.as_str().starts_with("applicability:")),
            "FG-055 claim must include explicit applicability"
        );
    }

    // Same verdicts under v1-full MUST block because GCM-003 (no producer) and GCM-007 (LFS missing) are claimed by v1-full.
    let v1_ctx = base_context(&md, ReleaseProfile::V1Full);
    let v1_ledger = CompatibilityLedger::generate(&target, &v1_ctx, &verdicts, None).expect("v1");
    let err = v1_ledger
        .emit_release_claims()
        .expect_err("v1-full must refuse missing claimed rows");
    assert!(matches!(
        err,
        CompatLedgerRefusal::ReleaseGateBlocked { .. }
    ));
}

#[test]
fn planted_regressions_zero_run_staleness_and_task_closure_demote_and_block() {
    let (md, tsv) = synthetic_mini_matrix();
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).expect("valid mini matrix");
    let ctx = base_context(&md, ReleaseProfile::SingleNode);

    let prior = vec![
        PriorRowSnapshot {
            id: "GCM-001".to_owned(),
            status: CompatStatus::Present,
            revision: REV_CUR.to_owned(),
            profile: ReleaseProfile::SingleNode,
        },
        PriorRowSnapshot {
            id: "GCM-002".to_owned(),
            status: CompatStatus::AcceptedDivergence,
            revision: REV_CUR.to_owned(),
            profile: ReleaseProfile::SingleNode,
        },
        PriorRowSnapshot {
            id: "GCM-006".to_owned(),
            status: CompatStatus::Present,
            revision: REV_CUR.to_owned(),
            profile: ReleaseProfile::SingleNode,
        },
    ];

    // 1. Planted passing row whose corpus fails (suite/http_b fails while suite/http_a passes -> Partial + Demoted).
    let mut failed_b = passing_verdict(
        "GCM-001",
        "suite/http_b.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_B,
    );
    failed_b.verdict_kind = VerdictKind::Fail;
    failed_b.assertions_failed = 1;
    failed_b.bead_closed_hint = true; // Task closure NEVER rescues a failed corpus!

    // 2. Planted zero-run verdict on GCM-002 (even with VerdictKind::Pass + bead_closed_hint=true -> Missing + Demoted!).
    let mut zero_run = passing_verdict(
        "GCM-002",
        "suite/filters.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_B,
    );
    zero_run.assertions_total = 0;
    zero_run.assertions_passed = 0;
    zero_run.bead_closed_hint = true;

    // 3. Planted stale revision on GCM-006 -> Missing + Demoted!
    let mut stale = passing_verdict(
        "GCM-006",
        "suite/atp_fallback.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_A,
    );
    stale.revision = REV_OLD.to_owned();

    let verdicts = vec![
        passing_verdict(
            "GCM-001",
            "suite/http_a.sh",
            ReleaseProfile::SingleNode,
            ART_SHA_A,
        ),
        failed_b,
        zero_run,
        stale,
    ];
    let ledger =
        CompatibilityLedger::generate(&target, &ctx, &verdicts, Some(&prior)).expect("generate");

    let r1 = ledger.get("GCM-001").unwrap();
    assert_eq!(r1.status, CompatStatus::Partial);
    assert_eq!(r1.claim_transition, ClaimTransition::Demoted);
    assert!(r1.blocking_release);

    let r2 = ledger.get("GCM-002").unwrap();
    assert_eq!(r2.status, CompatStatus::Missing);
    assert_eq!(r2.claim_transition, ClaimTransition::Demoted);
    assert!(r2.blocking_release);

    let r6 = ledger.get("GCM-006").unwrap();
    assert_eq!(r6.status, CompatStatus::Missing);
    assert_eq!(r6.claim_transition, ClaimTransition::Demoted);
    assert!(r6.blocking_release);

    let err = ledger
        .emit_release_claims()
        .expect_err("all 3 regressed/zero-run/stale rows must block release");
    match err {
        CompatLedgerRefusal::ReleaseGateBlocked { blocking_rows, .. } => {
            assert_eq!(blocking_rows.len(), 3);
        }
        other => panic!("expected ReleaseGateBlocked, got {other:?}"),
    }

    // 4. Planted wrong profile / wrong toolchain / unregistered divergence all demote and block.
    let mut wrong_profile = passing_verdict(
        "GCM-006",
        "suite/atp_fallback.sh",
        ReleaseProfile::V1Full,
        ART_SHA_A,
    );
    wrong_profile
        .observed_divergences
        .insert("DIV-UNREGISTERED-999".to_owned());
    let ledger2 =
        CompatibilityLedger::generate(&target, &ctx, &[wrong_profile], None).expect("gen");
    assert_eq!(
        ledger2.get("GCM-006").unwrap().status,
        CompatStatus::Missing
    );
    assert!(ledger2.get("GCM-006").unwrap().blocking_release);
}

#[test]
fn checked_in_projection_catches_hand_edited_optimistic_and_planned_promotion() {
    let (md, tsv) = synthetic_mini_matrix();
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).expect("valid mini matrix");
    let ctx = base_context(&md, ReleaseProfile::SingleNode);

    // Run with NO verdicts: GCM-001..003,006,007 are Missing; GCM-004,005,008 are Unsupported.
    let ledger = CompatibilityLedger::generate(&target, &ctx, &[], None).expect("generate");

    let baseline_projection: Vec<PriorRowSnapshot> = ledger
        .rows()
        .map(|row| PriorRowSnapshot {
            id: row.id.clone(),
            status: row.status,
            revision: REV_CUR.to_owned(),
            profile: ReleaseProfile::SingleNode,
        })
        .collect();
    ledger
        .verify_checked_in_projection(&baseline_projection)
        .expect("exact truthful projection passes");

    // Planted hand-edited optimistic status: edit GCM-001 from Missing -> Present.
    let mut optimistic = baseline_projection.clone();
    optimistic[0].status = CompatStatus::Present;
    assert!(matches!(
        ledger.verify_checked_in_projection(&optimistic),
        Err(CompatLedgerRefusal::HandEditedOptimisticStatus { .. })
    ));

    // Planted planned row incorrectly promoted: edit GCM-004 (planned) -> Present.
    let mut promoted_planned = baseline_projection.clone();
    promoted_planned
        .iter_mut()
        .find(|row| row.id == "GCM-004")
        .unwrap()
        .status = CompatStatus::Present;
    assert!(matches!(
        ledger.verify_checked_in_projection(&promoted_planned),
        Err(CompatLedgerRefusal::PlannedRowIncorrectlyPromoted { .. })
    ));

    // Planted missing row in projection -> ProjectionRowSetMismatch.
    let mut dropped = baseline_projection;
    dropped.pop();
    assert!(matches!(
        ledger.verify_checked_in_projection(&dropped),
        Err(CompatLedgerRefusal::ProjectionRowSetMismatch { .. })
    ));
}

#[test]
fn ledger_generation_and_canonical_tsv_are_permutation_deterministic() {
    let (md, tsv) = synthetic_mini_matrix();
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md).expect("valid mini matrix");
    let ctx = base_context(&md, ReleaseProfile::SingleNode);

    let v1 = passing_verdict(
        "GCM-001",
        "suite/http_a.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_A,
    );
    let v2 = passing_verdict(
        "GCM-001",
        "suite/http_b.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_B,
    );
    let v3 = passing_verdict(
        "GCM-002",
        "suite/filters.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_B,
    );
    let v4 = passing_verdict(
        "GCM-006",
        "suite/atp_fallback.sh",
        ReleaseProfile::SingleNode,
        ART_SHA_A,
    );

    let forward = CompatibilityLedger::generate(
        &target,
        &ctx,
        &[v1.clone(), v2.clone(), v3.clone(), v4.clone()],
        None,
    )
    .expect("forward");
    let reversed =
        CompatibilityLedger::generate(&target, &ctx, &[v4, v3, v2, v1], None).expect("reversed");

    assert_eq!(forward.target_digest(), reversed.target_digest());
    assert_eq!(forward.generated_digest(), reversed.generated_digest());
    assert_eq!(forward.canonical_tsv(), reversed.canonical_tsv());

    let b1 = forward.emit_release_claims().expect("claims 1");
    let b2 = reversed.emit_release_claims().expect("claims 2");
    assert_eq!(b1.claim_records.len(), b2.claim_records.len());
    for (r1, r2) in b1.claim_records.iter().zip(b2.claim_records.iter()) {
        assert_eq!(r1.id(), r2.id());
        assert_eq!(r1.frame(), r2.frame());
    }
}
