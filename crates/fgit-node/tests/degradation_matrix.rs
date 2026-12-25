#![forbid(unsafe_code)]
//! FG-088: 12-row `ARCHITECTURE.md` section 20 degradation-matrix conformance
//! suite across both `embedded` (single-node) and `hosted` (multi-cell / shared
//! authority) deployment profiles.
//!
//! Every row in `registries/degradation_modes.tsv` is verified here against
//! first-party production engines:
//! - `DEG-001` (`authority_unavailable`): `OneNode` `CellState::DegradedRead` + `ReadMode::BoundedStale` vs mutation & current-read refusals
//! - `DEG-002` (`cas_loss`): `OneNode` stale-predecessor CAS refusal (zero visibility) + deterministic retry
//! - `DEG-003` (`cell_local_disk_lost`): delete local derived disk state -> rebuild from canonical authority & object fabric with zero canonical loss
//! - `DEG-004` (`gossip_lost`): empty/stale `GossipView` -> direct authenticated authority verification across embedded & hosted cells
//! - `DEG-005` (`object_placement_corrupt`): bit-flipped on-disk object -> quarantine/refuse + verified RaptorQ repair back to exact commitment
//! - `DEG-006` (`projection_generation_lost`): wipe derived index projection payloads -> freshness degrades (refuses fresh claim) + deterministic rebuild
//! - `DEG-007` (`atp_unavailable`): `fgit-atp-git::PlanSelector` falls back to `TransferPlanKind::FullClosureFallback` (ordinary Git transfer)
//! - `DEG-008` (`semantic_refinement_unavailable`): `fgit-graph::refinement::RefinementPipeline` preserves initial results + `fgit-txn` conservative conflict refusal
//! - `DEG-009` (`model_statistical_evidence_unavailable`): `fgit-statistics::PolicyGate` selects deterministic `PolicySelection::Fallback` across every `FallbackTrigger::ALL`
//! - `DEG-010` (`runner_compromised`): `fgit-runner::workflow` containment failure halts downstream jobs & keeps canonical `OneNode` authority head intact
//! - `DEG-011` (`release_host_unavailable`): registry contract bound to `fgit-release`'s `UnavailableTargetStep` refusal & manifest non-emission
//! - `DEG-012` (`higher_acknowledged_root_unresolved`): `fgit-verified-read::HeadChainFloor` fails closed on older/forked heads & never silently rolls back.

#[path = "source_http/support.rs"]
pub mod support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_atp_git::{
    AtpGitProfile, AtpRefusal, AuthenticatedPeerCapabilities, FullFallbackReason, HaveSummary,
    PeerCapabilities, PeerCapabilityVerifier, PeerIdentity, PlanSelector, TransferLimits,
    TransferManifest, TransferObjectEntry, TransferPlanKind,
};
use fgit_authority::{
    AuthorityFailure, AuthorityRefusal, OutcomeFailure, SealFailure, StoreInstanceId,
};
use fgit_codec::{DecodeLimits, RepositoryAuthorityHeadBody, decode_body};
use fgit_crypto::{
    GitObjectKind, IdentityDomain, git_object_id, internal_algorithm_id, internal_digest_value,
};
use fgit_forge::preparation::MergeMetadata;
use fgit_graph::lexical::{IndexError, LexicalChannel, LexicalQuery};
use fgit_graph::refinement::pipeline::{RefinementOptions, RefinementPipeline, RefinementRequest};
use fgit_graph::refinement::semantic_channel::{
    SemanticFallbackReason, SemanticFeatureVector, SemanticModelPolicy,
};
use fgit_graph::refinement::{
    AllowAllAuthorizer, InitialCandidate, REFINEMENT_ARITHMETIC_PROFILE, RefinementBudget,
    RefinementFailureReason, RefinementIdentity, RefinementProfileId, RefinementTerminal,
    SearchGenerationVector, TenantAuthorizationScope,
};
use fgit_graph::{GraphGenerationId, GraphNodeId};
use fgit_node::source_retrieval::integrity::scrub::ScrubQuery;
use fgit_node::storage_maintenance::{NodeRepairOptions, RaptorProtectOptions};
use fgit_node::{LabelledReadRefusal, NodeConfig, NodeRefusal, NodeWorkspaceRefusal, OneNode};
use fgit_object_fabric::ObjectKind;
use fgit_reference::effect::{EffectTarget, FoldBasis, IntentDisposition};
use fgit_reference::harness::{IdentityMint, RequestBuilder, label};
use fgit_reference::intent::{IdempotencyKey, Intent, RefIntent};
use fgit_reference::refs::ExpectedRefState;
use fgit_runner::workflow::{
    JobOutcome, JobReport, StepLimits, StepObservation, StepOutcome, WorkerFailure,
    WorkflowExecutor, WorkflowLimits, WorkflowPlan,
};
use fgit_schema::workflow::Job;
use fgit_statistics::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_txn::IntentEvaluator;
use fgit_types::cell::{
    CellState, CellTransitionCause, ReadLabel, ReadMode, ServingCell, StalenessBound,
    StalenessObservation,
};
use fgit_types::gossip::GossipView;
use fgit_types::hint::{Hint, HintSource};
use fgit_types::identity::CellId;
use fgit_types::numeric::HeadGeneration;
use fgit_types::vocabulary::MismatchPolicy;
use fgit_types::{
    AsciiSlug, DecisionOutcome, Digest, GitHashAlgorithm, GitOid, GitOidSha1, PrincipalId, RefName,
    RefusalCode, RepositoryCommitId, RepositoryId, SchemaFamily, SchemaId, TenantId,
};
use fgit_verified_read::{FreshnessRefusal, FreshnessVerdict, HeadChainFloor};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

use support::{OWNER, Scratch, fixture_with_config, generation, reopen};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeploymentProfile {
    Embedded,
    Hosted,
}

impl DeploymentProfile {
    const ALL: [Self; 2] = [Self::Embedded, Self::Hosted];

    const fn tag(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Hosted => "hosted",
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/fgit-node sits two levels under workspace root")
        .to_path_buf()
}

fn load_registry_rows() -> BTreeMap<String, (String, String, String)> {
    let text = fs::read_to_string(workspace_root().join("registries/degradation_modes.tsv"))
        .expect("read registries/degradation_modes.tsv");
    let mut rows = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("id\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            cols.len(),
            10,
            "expected 10 columns in degradation_modes.tsv"
        );
        rows.insert(
            cols[0].to_owned(),
            (cols[3].to_owned(), cols[4].to_owned(), cols[5].to_owned()),
        );
    }
    assert_eq!(rows.len(), 12, "degradation_modes.tsv must contain 12 rows");
    rows
}

fn assert_registry_row(
    rows: &BTreeMap<String, (String, String, String)>,
    row_id: &str,
    expected_allowed: &str,
    expected_forbidden: &str,
    profile: DeploymentProfile,
) {
    let (allowed, forbidden, profiles) = rows
        .get(row_id)
        .unwrap_or_else(|| panic!("missing registry row {row_id}"));
    assert_eq!(
        allowed, expected_allowed,
        "{row_id} allowed_service_mode drift"
    );
    assert_eq!(
        forbidden, expected_forbidden,
        "{row_id} forbidden_behavior drift"
    );
    assert!(
        profiles.split(',').any(|p| p.trim() == profile.tag()),
        "{row_id} must cover deployment profile {}",
        profile.tag()
    );
}

fn main_ref() -> RefName {
    RefName::try_new(b"refs/heads/main").expect("valid ref")
}

fn make_profile_config(scratch: &Scratch, profile: DeploymentProfile, cell_idx: u8) -> NodeConfig {
    let base = scratch.config(GitHashAlgorithm::Sha1);
    match profile {
        DeploymentProfile::Embedded => base,
        DeploymentProfile::Hosted => base
            .with_store_instance(StoreInstanceId::from_raw(u64::from(cell_idx)))
            .with_serving_cell(ServingCell::identified(Hint::new(
                CellId::from_bytes([cell_idx; 16]),
                HintSource::LocalProjection,
            ))),
    }
}

fn bounded_stale_label() -> ReadLabel {
    ReadLabel::bounded_stale(
        StalenessBound::new(Duration::from_secs(30), 5),
        StalenessObservation::new(Duration::from_secs(2), 1),
    )
    .expect("inside staleness bound")
}

fn add_patch_commit(
    node: &OneNode,
    base: GitOid,
    filename: &str,
    word: &str,
    idem_key: &[u8],
) -> Result<GitOid, NodeWorkspaceRefusal> {
    let patch = format!(
        "diff --git a/{filename} b/{filename}\nnew file mode 100644\n--- /dev/null\n+++ b/{filename}\n@@ -0,0 +1 @@\n+{word}\n"
    );
    let metadata = MergeMetadata {
        author: "Degradation Matrix <deg@example.invalid>".into(),
        committer: "Degradation Matrix <deg@example.invalid>".into(),
        timestamp: 42,
        message: format!("commit {word}\n").into_bytes(),
    };
    let request = node.request_context();
    let candidate = node.runtime().block_on(node.prepare_trusted_patch_in(
        &request,
        &main_ref(),
        base,
        [0x51; 16],
        patch.as_bytes(),
        &metadata,
        Default::default(),
    ))?;
    let terminal = node
        .runtime()
        .block_on(node.apply_workspace_bundle_durable_in(
            &request,
            OWNER,
            idem_key,
            &main_ref(),
            base,
            candidate.candidate_commit,
            candidate.bundle_bytes(),
        ))?;
    assert!(matches!(
        terminal.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    Ok(candidate.candidate_commit)
}

fn decode_head_body(node: &OneNode) -> RepositoryAuthorityHeadBody {
    let auth = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&node.request_context()))
        .expect("authenticate head");
    decode_body::<RepositoryAuthorityHeadBody>(auth.receipt().body(), DecodeLimits::default())
        .expect("decode canonical RepositoryAuthorityHeadBody")
}

#[test]
fn deg_001_authority_unavailable_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-001",
            "verified_snapshot_or_bounded_stale_reads",
            "canonical_mutation",
            profile,
        );
        let scratch = Scratch::new();
        let (mut cell, _init) =
            OneNode::init(make_profile_config(&scratch, profile, 1)).expect("init node");
        cell.transition_cell_state(
            CellState::VerifiedReadOnly,
            CellTransitionCause::AuthorityObservation,
            HeadGeneration::FIRST,
        )
        .expect("boot -> verified-read-only");
        cell.transition_cell_state(
            CellState::DegradedRead,
            CellTransitionCause::LocalHealth,
            HeadGeneration::FIRST,
        )
        .expect("verified-read-only -> degraded-read");

        // Forbidden behavior: no canonical mutation and no false-current read.
        assert!(
            !cell.cell_state().admits_mutation(),
            "{profile:?}: DegradedRead must forbid canonical mutation"
        );
        let current_refusal = cell
            .runtime()
            .block_on(cell.labelled_advertisement_in(
                &cell.request_context(),
                &RefVisibility::new(),
                &WireLimits::default(),
                ReadLabel::current(),
            ))
            .expect_err("degraded cell must refuse ReadLabel::current");
        assert!(matches!(current_refusal, LabelledReadRefusal::State(_)));

        // Allowed safe mode: bounded-stale verified read succeeds with non-current label.
        let served = cell
            .runtime()
            .block_on(cell.labelled_advertisement_in(
                &cell.request_context(),
                &RefVisibility::new(),
                &WireLimits::default(),
                bounded_stale_label(),
            ))
            .expect("degraded cell permits bounded-stale read");
        assert!(matches!(served.label().mode(), ReadMode::BoundedStale(_)));
        assert!(!served.label().mode().claims_currentness());

        cell.shutdown().expect("quiescent shutdown");
    }
}

#[test]
fn deg_002_cas_loss_no_visibility_and_same_seal_retry_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-002",
            "no_visibility_deterministic_same_seal_retry",
            "uncommitted_visibility_or_seal_rewrite",
            profile,
        );
        let scratch = Scratch::new();
        let cfg1 = make_profile_config(&scratch, profile, 1);
        let (node1, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg1);
        let loser_node = match profile {
            DeploymentProfile::Embedded => None,
            DeploymentProfile::Hosted => Some(reopen(&make_profile_config(&scratch, profile, 2))),
        };
        let observer = loser_node.as_ref().unwrap_or(&node1);

        let req1 = node1.request_context();
        let winner_cand = node1
            .runtime()
            .block_on(node1.prepare_trusted_patch_in(
                &req1,
                &main_ref(),
                base,
                [0x51; 16],
                b"diff --git a/winner.txt b/winner.txt\nnew file mode 100644\n--- /dev/null\n+++ b/winner.txt\n@@ -0,0 +1 @@\n+winner\n",
                &MergeMetadata {
                    author: "Winner <w@example.invalid>".into(),
                    committer: "Winner <w@example.invalid>".into(),
                    timestamp: 10,
                    message: b"winner\n".to_vec(),
                },
                Default::default(),
            ))
            .expect("prepare winner");
        let loser_cand = observer
            .runtime()
            .block_on(observer.prepare_trusted_patch_in(
                &observer.request_context(),
                &main_ref(),
                base,
                [0x52; 16],
                b"diff --git a/loser.txt b/loser.txt\nnew file mode 100644\n--- /dev/null\n+++ b/loser.txt\n@@ -0,0 +1 @@\n+loser\n",
                &MergeMetadata {
                    author: "Loser <l@example.invalid>".into(),
                    committer: "Loser <l@example.invalid>".into(),
                    timestamp: 11,
                    message: b"loser\n".to_vec(),
                },
                Default::default(),
            ))
            .expect("prepare loser");

        let win_term = node1
            .runtime()
            .block_on(node1.apply_workspace_bundle_durable_in(
                &req1,
                OWNER,
                b"deg-002-winner",
                &main_ref(),
                base,
                winner_cand.candidate_commit,
                winner_cand.bundle_bytes(),
            ))
            .expect("winner commits");
        assert!(matches!(
            win_term.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let gen_after_win = generation(&node1);

        let loser_term = observer
            .runtime()
            .block_on(observer.apply_workspace_bundle_durable_in(
                &observer.request_context(),
                OWNER,
                b"deg-002-loser-stale",
                &main_ref(),
                base,
                loser_cand.candidate_commit,
                loser_cand.bundle_bytes(),
            ));
        let (loser_refused, recorded_durable_refusal) = match loser_term {
            Err(_) => (true, false),
            Ok(resp) => {
                let refused = matches!(
                    resp.commands[0].terminal.outcome,
                    DecisionOutcome::Refused { .. }
                );
                (refused, refused)
            }
        };
        assert!(loser_refused, "{profile:?}: CAS loser must be refused");
        let mat = observer
            .runtime()
            .block_on(observer.materialize_admission())
            .expect("materialize");
        assert_eq!(
            mat.snapshot().refs.get(&main_ref()),
            Some(&winner_cand.candidate_commit),
            "{profile:?}: CAS loser must never become visible on refs/heads/main"
        );
        let gen_after_loser = generation(observer);
        let expected_gen_after_loser = if recorded_durable_refusal {
            gen_after_win + 1
        } else {
            gen_after_win
        };
        assert_eq!(
            gen_after_loser, expected_gen_after_loser,
            "{profile:?}: refused CAS loser must either leave generation unchanged or record exactly one durable RefusalRecord without mutating refs"
        );

        let retried = add_patch_commit(
            observer,
            winner_cand.candidate_commit,
            "loser_revalidated.txt",
            "loser_revalidated",
            b"deg-002-loser-revalidated",
        )
        .expect("revalidated retry commits");
        assert!(generation(observer) > gen_after_loser);
        assert_ne!(retried, winner_cand.candidate_commit);

        if let Some(n2) = loser_node {
            n2.shutdown().expect("shutdown cell 2");
        }
        node1.shutdown().expect("shutdown cell 1");
    }
}

#[test]
fn deg_003_cell_local_disk_lost_rebuilds_from_fabric_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-003",
            "rebuild_from_head_and_object_fabric",
            "canonical_state_loss",
            profile,
        );
        let scratch = Scratch::new();
        let cfg1 = make_profile_config(&scratch, profile, 1);
        let (node1, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg1.clone());
        let committed = add_patch_commit(
            &node1,
            base,
            "durable_fact.txt",
            "rebuild_canary_token",
            b"deg-003-durable",
        )
        .expect("commit durable fact");

        let (src_before, gen_before) = node1
            .runtime()
            .block_on(node1.reconcile_source_index_local_in(
                &node1.outbox_delivery_context(),
                &main_ref(),
                None,
                None,
                Default::default(),
                Default::default(),
            ))
            .expect("build initial derived index");
        assert_eq!(src_before.commit, committed);
        let head_before = decode_head_body(&node1);
        let commit_bytes_before = node1
            .read_git_object(committed)
            .expect("read commit")
            .payload()
            .to_vec();
        node1.shutdown().expect("shutdown before local disk wipe");

        let derived_dir = scratch.0.join("node").join("derived-index-store");
        if derived_dir.exists() {
            fs::remove_dir_all(&derived_dir).expect("wipe local derived disk");
        }

        let recovered_cfg = match profile {
            DeploymentProfile::Embedded => cfg1,
            DeploymentProfile::Hosted => make_profile_config(&scratch, profile, 2),
        };
        let recovered = reopen(&recovered_cfg);
        assert_eq!(
            decode_head_body(&recovered),
            head_before,
            "{profile:?}: zero canonical authority loss after local disk wipe"
        );
        assert_eq!(
            recovered
                .read_git_object(committed)
                .expect("object intact in fabric")
                .payload(),
            commit_bytes_before.as_slice(),
            "{profile:?}: canonical Git commit bytes must survive local disk loss"
        );
        // Incremental reconcile against a wiped derived disk must fail closed (MissingPayload),
        // and explicit full rebuild from canonical authority + object fabric must succeed cleanly.
        let incremental_after_wipe =
            recovered
                .runtime()
                .block_on(recovered.reconcile_source_index_local_in(
                    &recovered.outbox_delivery_context(),
                    &main_ref(),
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                ));
        assert!(
            incremental_after_wipe.is_err(),
            "{profile:?}: incremental reconcile must refuse when derived disk bodies are missing"
        );
        let (src_after, gen_after) = recovered
            .runtime()
            .block_on(recovered.build_source_index_local_in(
                &recovered.outbox_delivery_context(),
                &main_ref(),
                None,
                None,
                Some(gen_before.generation_id),
                Default::default(),
            ))
            .expect("rebuild derived index from canonical fabric");
        assert_eq!(src_after.commit, committed);
        assert!(gen_after.authority_generation >= gen_before.authority_generation);

        recovered.shutdown().expect("quiescent shutdown");
    }
}

#[test]
fn deg_004_gossip_lost_verifies_authority_directly_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-004",
            "direct_authority_verification",
            "unverified_gossip_as_authority",
            profile,
        );
        let scratch = Scratch::new();
        let cfg1 = make_profile_config(&scratch, profile, 1);
        let (node1, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg1);
        let cell2 = match profile {
            DeploymentProfile::Embedded => None,
            DeploymentProfile::Hosted => Some(reopen(&make_profile_config(&scratch, profile, 2))),
        };
        let reader = cell2.as_ref().unwrap_or(&node1);

        let _next = add_patch_commit(
            &node1,
            base,
            "post_gossip.txt",
            "post_gossip",
            b"deg-004-advance",
        )
        .expect("advance authority");
        let auth_truth = node1
            .runtime()
            .block_on(node1.authenticate_authority_head_in(&node1.request_context()))
            .expect("direct authority read");
        assert!(auth_truth.receipt().generation().get() >= 2);

        let empty_gossip: GossipView<&'static str, HeadGeneration> = GossipView::with_capacity(4);
        assert!(empty_gossip.claim_of(&"cell-1").is_none());

        let mut stale_gossip: GossipView<&'static str, HeadGeneration> =
            GossipView::with_capacity(4);
        stale_gossip
            .observe("cell-1", HeadGeneration::FIRST)
            .expect("insert stale gossip");
        let stale_claim = stale_gossip.claim_of(&"cell-1").expect("stale claim");
        let verification = stale_claim.verified_by(|claimed_gen| {
            let direct = reader
                .runtime()
                .block_on(reader.authenticate_authority_head_in(&reader.request_context()))
                .expect("direct authority read");
            if direct.receipt().generation() == **claimed_gen {
                Ok(())
            } else {
                Err("stale gossip disagreed with direct authority")
            }
        });
        assert!(
            verification.is_err(),
            "{profile:?}: stale gossip must fail direct authority verification"
        );

        let direct_reader = reader
            .runtime()
            .block_on(reader.authenticate_authority_head_in(&reader.request_context()))
            .expect("direct authority read");
        assert_eq!(
            direct_reader.receipt().body(),
            auth_truth.receipt().body(),
            "{profile:?}: direct authority verification must return exact current head"
        );

        if let Some(c2) = cell2 {
            c2.shutdown().expect("shutdown cell 2");
        }
        node1.shutdown().expect("shutdown cell 1");
    }
}

#[test]
fn deg_005_object_placement_corrupt_quarantines_refuses_and_repairs_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-005",
            "quarantine_repair_or_refuse_by_durability",
            "serve_or_admit_corrupt_object",
            profile,
        );
        let scratch = Scratch::new();
        let cfg1 = make_profile_config(&scratch, profile, 1);
        let (node, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg1);
        let commit = add_patch_commit(
            &node,
            base,
            "corrupt_target.txt",
            "integrity-protected-payload-alpha-beta-gamma",
            b"deg-005-seed",
        )
        .expect("seed commit");
        let original_bytes = node
            .read_git_object(commit)
            .expect("read clean commit")
            .payload()
            .to_vec();

        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("protect microsegments");
        assert!(protected.objects_protected >= 1);

        let obj_path = node.local_object_file_path(commit);
        let mut damaged = fs::read(&obj_path).expect("read object file");
        let last = damaged.len() - 1;
        damaged[last] ^= 0xFF;
        fs::write(&obj_path, damaged).expect("plant corruption");

        assert!(
            node.read_git_object(commit).is_err(),
            "{profile:?}: corrupt object placement must be refused on read"
        );
        let scrub =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("scrub detects corruption");
        assert!(
            !scrub.findings().is_empty(),
            "{profile:?}: scrub must detect planted corruption"
        );

        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("verified repair");
        assert!(repaired.objects_repaired >= 1);
        assert_eq!(
            node.read_git_object(commit)
                .expect("read repaired commit")
                .payload(),
            original_bytes.as_slice(),
            "{profile:?}: repaired object must match original cryptographic commitment"
        );

        node.shutdown().expect("quiescent shutdown");
    }
}

#[test]
fn deg_006_projection_generation_lost_rebuilds_with_degraded_freshness_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-006",
            "rebuild_from_canonical_with_degraded_freshness",
            "claim_fresh_generation_or_promote_projection",
            profile,
        );
        let scratch = Scratch::new();
        let cfg1 = make_profile_config(&scratch, profile, 1);
        let (node, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg1);
        let commit = add_patch_commit(
            &node,
            base,
            "proj_canary.txt",
            "projection_freshness_canary",
            b"deg-006-seed",
        )
        .expect("seed commit");

        let query = LexicalQuery::new(
            LexicalChannel::Content,
            &[b"projection_freshness_canary".to_vec()],
            &[],
        )
        .expect("valid query");

        let uninit = node.runtime().block_on(node.search_source_index_local_in(
            &node.request_context(),
            &main_ref(),
            None,
            None,
            None,
            None,
            &query,
            None,
            Default::default(),
            Default::default(),
        ));
        assert!(
            matches!(uninit, Err(NodeWorkspaceRefusal::SourceIndex(ref e)) if matches!(**e, IndexError::Uninitialized)),
            "{profile:?}: missing projection must refuse fresh search"
        );

        let (src, first_gen) = node
            .runtime()
            .block_on(node.reconcile_source_index_local_in(
                &node.outbox_delivery_context(),
                &main_ref(),
                None,
                None,
                Default::default(),
                Default::default(),
            ))
            .expect("reconcile initial generation");
        assert_eq!(src.commit, commit);

        let bodies_dir = scratch
            .0
            .join("node")
            .join("derived-index-store")
            .join("bodies");
        assert!(bodies_dir.exists(), "derived payload store must exist");
        fs::remove_dir_all(&bodies_dir).expect("wipe derived projection bodies");

        let degraded = node.runtime().block_on(node.search_source_index_local_in(
            &node.request_context(),
            &main_ref(),
            None,
            None,
            None,
            None,
            &query,
            None,
            Default::default(),
            Default::default(),
        ));
        assert!(
            degraded.is_err(),
            "{profile:?}: lost projection payload must degrade/refuse rather than claim fresh result"
        );

        let (rebuilt_src, rebuilt_gen) = node
            .runtime()
            .block_on(node.build_source_index_local_in(
                &node.outbox_delivery_context(),
                &main_ref(),
                None,
                None,
                Some(first_gen.generation_id),
                Default::default(),
            ))
            .expect("rebuild projection from canonical sources");
        assert_eq!(rebuilt_src.commit, commit);
        assert!(rebuilt_gen.authority_generation >= first_gen.authority_generation);

        let restored = node
            .runtime()
            .block_on(node.search_source_index_local_in(
                &node.request_context(),
                &main_ref(),
                None,
                None,
                None,
                None,
                &query,
                None,
                Default::default(),
                Default::default(),
            ))
            .expect("rebuilt projection serves canonical match");
        assert_eq!(restored.results.hits.len(), 1);

        node.shutdown().expect("quiescent shutdown");
    }
}

struct AcceptingPeerVerifier;
impl PeerCapabilityVerifier for AcceptingPeerVerifier {
    fn verify(&self, _offered: &PeerCapabilities) -> Result<(), AtpRefusal> {
        Ok(())
    }
}

#[test]
fn deg_007_atp_unavailable_falls_back_to_ordinary_git_transfer_embedded_and_hosted() {
    let rows = load_registry_rows();
    let repo = RepositoryId::from_bytes([0x77; 16]);
    let limits = TransferLimits::new(64, 1 << 20, 1 << 24, 64).expect("limits");
    let payload = b"deg-007-ordinary-git-fallback-blob\n";
    let oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, payload);
    let entry =
        TransferObjectEntry::from_payload(oid, ObjectKind::Blob, payload, None).expect("entry");
    let manifest = TransferManifest::new(
        repo,
        GitHashAlgorithm::Sha1,
        vec![entry.identity()],
        vec![entry],
        limits,
    )
    .expect("manifest");
    let have = HaveSummary::exact_objects(Vec::new(), limits).expect("empty have summary");
    let selector = PlanSelector::new(limits);

    let mk_peer = |id_byte: u8, profiles: &[AtpGitProfile], exact_closure: bool| {
        AuthenticatedPeerCapabilities::verify(
            PeerCapabilities::new(
                PeerIdentity::from_bytes([id_byte; 32]),
                repo,
                profiles.iter().copied(),
                exact_closure,
            ),
            &AcceptingPeerVerifier,
        )
        .expect("verified capabilities")
    };

    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-007",
            "fallback_to_ordinary_git_transfer",
            "drop_objects_or_bypass_closure_verification",
            profile,
        );

        let capable_a = mk_peer(1, &[AtpGitProfile::ConservativeInterimV1], true);
        let capable_b = mk_peer(2, &[AtpGitProfile::ConservativeInterimV1], true);
        let normal_kind = selector
            .select(&manifest, &capable_a, &capable_b, &have)
            .receipt()
            .plan_kind();
        assert!(
            !matches!(normal_kind, TransferPlanKind::FullClosureFallback(_)),
            "{profile:?}: capable pair should not unconditionally fall back"
        );

        let no_atp_peer = mk_peer(3, &[], true);
        let fallback_profile = selector
            .select(&manifest, &capable_a, &no_atp_peer, &have)
            .receipt()
            .plan_kind();
        assert_eq!(
            fallback_profile,
            TransferPlanKind::FullClosureFallback(FullFallbackReason::ConservativeProfileNotMutual),
            "{profile:?}: unavailable ATP profile must fall back to ordinary Git transfer"
        );

        let no_closure_peer = mk_peer(4, &[AtpGitProfile::ConservativeInterimV1], false);
        let fallback_closure = selector
            .select(&manifest, &capable_a, &no_closure_peer, &have)
            .receipt()
            .plan_kind();
        assert_eq!(
            fallback_closure,
            TransferPlanKind::FullClosureFallback(
                FullFallbackReason::ExactClosureVerificationUnavailable
            ),
            "{profile:?}: unavailable closure verification must fall back to ordinary Git transfer"
        );
    }
}

#[test]
fn deg_008_semantic_refinement_unavailable_conservative_conflict_embedded_and_hosted() {
    let rows = load_registry_rows();
    let schema = SchemaId::new(SchemaFamily::from_static("deg008-test"), 1, 0);
    let mk_digest = |label: &[u8]| {
        Digest::new(
            internal_algorithm_id(IdentityDomain::MerkleLeaf),
            internal_digest_value(IdentityDomain::MerkleLeaf, schema, label),
        )
    };
    let rcr = RepositoryCommitId::from_internal_object_id(fgit_crypto::internal_object_id(
        IdentityDomain::RepositoryCommitRecord,
        schema,
        fgit_types::CANONICAL_CODEC_VERSION,
        &[0x88; 16],
    ))
    .expect("rcr");
    let lex_gen = GraphGenerationId::from_internal_object_id(fgit_crypto::internal_object_id(
        IdentityDomain::Generation,
        schema,
        fgit_types::CANONICAL_CODEC_VERSION,
        &[0x89; 16],
    ))
    .expect("gen");
    let candidates = vec![
        InitialCandidate {
            candidate_id: b"src/alpha.rs".to_vec(),
            blob_id: git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, b"alpha"),
            initial_rank: 1,
            initial_score_q16: 65_536,
            graph_node: Some(GraphNodeId::new(1)),
            semantic_features: Some(SemanticFeatureVector::new([(0, 32_768)], 8)),
        },
        InitialCandidate {
            candidate_id: b"src/beta.rs".to_vec(),
            blob_id: git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, b"beta"),
            initial_rank: 2,
            initial_score_q16: 60_000,
            graph_node: Some(GraphNodeId::new(2)),
            semantic_features: Some(SemanticFeatureVector::new([(0, 65_536)], 8)),
        },
    ];

    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-008",
            "conservative_conflict_or_retry_unchanged_correctness",
            "silent_edit_drop_or_corrupt_merge",
            profile,
        );

        let identity = RefinementIdentity {
            query_digest: mk_digest(b"deg-008-query"),
            generation_vector: SearchGenerationVector {
                source_rcr_id: rcr,
                source_forge_position_root: mk_digest(b"forge-root"),
                lexical_generation: lex_gen,
                symbol_generation: None,
                graph_generation: None,
                semantic_generation: None,
            },
            capability_scope: TenantAuthorizationScope {
                tenant_id: TenantId::from_bytes([1; 16]),
                repository_id: RepositoryId::from_bytes([2; 16]),
                principal_id: PrincipalId::from_bytes([3; 16]),
                scope_digest: mk_digest(b"scope"),
            },
            budget: RefinementBudget::default(),
            profile: RefinementProfileId {
                profile: AsciiSlug::try_new("profile", b"deg008-v1").expect("slug"),
                target: AsciiSlug::try_new("target", b"linux-x86-64").expect("slug"),
                arithmetic_fingerprint: mk_digest(REFINEMENT_ARITHMETIC_PROFILE.as_bytes()),
            },
        };
        let exec = RefinementPipeline::execute(
            RefinementRequest {
                identity,
                initial_candidates: &candidates,
                graph_input: None,
                semantic_policy: SemanticModelPolicy::LexicalFirstNoModel,
                authorizer: &AllowAllAuthorizer,
                options: RefinementOptions::default(),
            },
            None,
            &mut |_| false,
        )
        .expect("refinement pipeline executes");
        assert_eq!(exec.stream.initial().expect("initial").candidates.len(), 2);
        assert!(matches!(
            exec.stream.terminal(),
            Some(RefinementTerminal::RefinementFailed(frame))
                if frame.initial_preserved
                    && frame.drained
                    && frame.reason == RefinementFailureReason::SemanticUnavailable {
                        reason: SemanticFallbackReason::ModelAbsent,
                    }
        ));

        let oid_a = GitOid::Sha1(GitOidSha1::from_bytes([0x11; 20]));
        let oid_b = GitOid::Sha1(GitOidSha1::from_bytes([0x22; 20]));
        let mut mint = IdentityMint::new(91);
        let tenant = mint.tenant();
        let repository = mint.repository();
        let principal = mint.principal();
        let request = RequestBuilder::new(
            tenant,
            repository,
            principal,
            schema,
            IdempotencyKey::new(label("deg008-conflict")),
        )
        .statement(
            MismatchPolicy::TxnAbort,
            vec![
                Intent::Ref(RefIntent::Update {
                    name: main_ref(),
                    expected: ExpectedRefState::Absent,
                    new: oid_a,
                    force: false,
                }),
                Intent::Ref(RefIntent::Update {
                    name: main_ref(),
                    expected: ExpectedRefState::Exact(oid_a),
                    new: oid_b,
                    force: false,
                }),
            ],
        )
        .build(&mut mint);
        let refs = BTreeMap::new();
        let forge_positions = BTreeMap::new();
        let retention = BTreeSet::new();
        let outbox = BTreeMap::new();
        let basis = FoldBasis {
            refs: &refs,
            forge_positions: &forge_positions,
            retention: &retention,
            outbox: &outbox,
        };
        let mut report = IntentEvaluator.evaluate(basis, &request);
        report.mappings[0].disposition =
            IntentDisposition::Surviving(EffectTarget::Ref(main_ref()));
        assert_eq!(
            IntentEvaluator.validate_report(&request, &report),
            Err(RefusalCode::ConflictingSemanticEffects),
            "{profile:?}: conflicting semantic effects must be conservatively refused"
        );
    }
}

#[test]
fn deg_009_model_statistical_evidence_unavailable_selects_deterministic_fallback() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-009",
            "deterministic_fallback_policy",
            "unbacked_statistical_or_adaptive_decision",
            profile,
        );

        let clear = PolicyGate::all_clear();
        assert_eq!(clear.select(), PolicySelection::Candidate);

        for trigger in FallbackTrigger::ALL {
            let mut gate = PolicyGate::all_clear();
            gate.set(trigger);
            assert_eq!(
                gate.select(),
                PolicySelection::Fallback(trigger),
                "{profile:?}: trigger {trigger:?} must select deterministic fallback"
            );
        }
    }
}

struct CompromisedRunnerExecutor {
    pending: VecDeque<StepObservation>,
    events: Vec<String>,
}

impl WorkflowExecutor for CompromisedRunnerExecutor {
    fn begin_job(
        &mut self,
        _: usize,
        job: &Job,
        _: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.events.push(format!("begin:{}", job.id));
        Ok(())
    }

    fn execute_step(
        &mut self,
        _: usize,
        script: &str,
        _: StepLimits,
        _: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.events.push(format!("step:{script}"));
        Ok(self.pending.pop_front().expect("queued step observation"))
    }

    fn has_job_outputs(&self, _: &Job) -> bool {
        false
    }

    fn capture_job_outputs(&mut self, _: &Job, _: &dyn Fn() -> bool) -> Result<(), WorkerFailure> {
        Ok(())
    }

    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        self.events.push(format!("close:{retain}"));
        Ok(())
    }

    fn observe_job(&mut self, report: &JobReport) {
        self.events.push(format!("observe:{}", report.id));
    }
}

#[test]
fn deg_010_runner_compromised_contains_revokes_and_preserves_authority_embedded_and_hosted() {
    let rows = load_registry_rows();
    const WORKFLOW: &str = "name: deg010\non: push\njobs:\n  first:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo compromised\n  independent:\n    runs-on: fgit-trusted-local\n    if: always()\n    steps:\n      - run: echo should-not-run\n";

    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-010",
            "contain_revoke_untrusted_receipts_authority_intact",
            "admit_compromised_receipt_or_mutate_authority",
            profile,
        );
        let scratch = Scratch::new();
        let cfg = make_profile_config(&scratch, profile, 1);
        let (node, _base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg);
        let head_before = decode_head_body(&node);

        let mut executor = CompromisedRunnerExecutor {
            pending: VecDeque::from([
                StepObservation {
                    outcome: StepOutcome::ContainmentFailure,
                    exit_code: Some(137),
                    stdout: b"compromised-output".to_vec(),
                    stderr: Vec::new(),
                    elapsed_millis: 1,
                    output_complete: true,
                    retain_workspace: false,
                },
                StepObservation {
                    outcome: StepOutcome::Succeeded,
                    exit_code: Some(0),
                    stdout: b"ok".to_vec(),
                    stderr: Vec::new(),
                    elapsed_millis: 1,
                    output_complete: true,
                    retain_workspace: false,
                },
            ]),
            events: Vec::new(),
        };
        let report = WorkflowPlan::compile(WORKFLOW)
            .expect("compile workflow")
            .execute(WorkflowLimits::default(), &mut executor, &|| true)
            .expect("execute workflow");

        assert!(report.jobs[0].requires_containment());
        assert!(report.jobs[0].steps[0].observation.retain_workspace);
        assert_eq!(report.jobs[1].outcome, JobOutcome::Cancelled);
        assert!(!executor.events.iter().any(|e| e == "begin:independent"));
        assert!(executor.events.iter().any(|e| e == "close:true"));

        assert_eq!(
            decode_head_body(&node),
            head_before,
            "{profile:?}: compromised runner must leave canonical authority unaffected"
        );
        node.shutdown().expect("quiescent shutdown");
    }
}

#[test]
fn deg_011_release_host_unavailable_contract_and_suite_binding_embedded_and_hosted() {
    use fgit_crypto::{KeyEpoch, KeyScope, PackageRelease, RootSecret, SecretKey};
    use fgit_release::{
        AttemptInputs, AttemptJournal, AttemptRunnerRefusal, EntryState, HostFingerprint,
        MatrixOutcome, SourceEntry, TargetAsset, TargetMatrix, TargetSpec, TargetStep,
        TargetStepResult, ToolchainIdentity, TreeSnapshot, UnavailableTargetStep, attempt_identity,
    };
    use fgit_types::native::{GitOid as ReleaseGitOid, GitOidSha1};

    struct PassingStep;
    impl TargetStep for PassingStep {
        fn execute(&mut self, _target: &TargetSpec) -> TargetStepResult {
            TargetStepResult::Passed {
                runner_receipt: [0x22; 32],
            }
        }
    }

    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-011",
            "target_incomplete_no_release_manifest",
            "emit_partial_or_unsigned_release_manifest",
            profile,
        );

        let scratch = Scratch::new();
        let stage = scratch.0.join("stage");
        fs::create_dir_all(&stage).expect("create release stage dir");
        fs::write(stage.join("fg"), b"deg-011-release-binary").expect("write staged fg asset");

        let seed = match profile {
            DeploymentProfile::Embedded => 0x11_u8,
            DeploymentProfile::Hosted => 0x22_u8,
        };
        let tree = TreeSnapshot::new().with(SourceEntry::new(
            "src/lib.rs",
            [seed; 32],
            EntryState::Clean,
        ));
        let attempt = attempt_identity(&AttemptInputs {
            source_commit: ReleaseGitOid::Sha1(GitOidSha1::from_bytes([seed; 20])),
            tree,
            toolchain: ToolchainIdentity {
                rustc: "nightly-test".to_owned(),
                cargo: "nightly-test".to_owned(),
                pinned_channel: "nightly-2026-08-31".to_owned(),
            },
            host: HostFingerprint {
                target: "x86_64-unknown-linux-gnu".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
            },
            command: vec!["cargo".to_owned(), "build".to_owned()],
            env: BTreeMap::new(),
        })
        .expect("valid attempt identity");
        let spec = TargetSpec::new(
            "x86_64-unknown-linux-gnu",
            &stage,
            vec![TargetAsset::new("fg")],
        )
        .expect("valid target spec");
        let matrix = TargetMatrix::new(attempt, vec![spec]).expect("valid target matrix");
        let key = SecretKey::<PackageRelease>::derive(
            &RootSecret::from_bytes([0x5a; 32]),
            KeyEpoch::FIRST,
            KeyScope::OPERATOR,
        );

        // Unavailable release host refuses fail-closed and emits ZERO release manifests.
        let unavail_dir = scratch.0.join("unavail-journal");
        let mut unavail_journal =
            AttemptJournal::create(&unavail_dir, matrix.clone()).expect("create unavail journal");
        let refusal = unavail_journal.run_matrix(&mut UnavailableTargetStep, &key);
        assert!(
            matches!(
                refusal,
                Err(AttemptRunnerRefusal::TargetRunnerUnavailable { ref target, .. })
                    if target == "x86_64-unknown-linux-gnu"
            ),
            "{profile:?}: expected TargetRunnerUnavailable refusal, got {refusal:?}"
        );
        assert!(
            !unavail_journal.manifest_path().exists(),
            "{profile:?}: unavailable release host must emit zero release manifests"
        );

        // Near-identical permitted twin: available runner completes matrix and signs manifest.
        let clean_dir = scratch.0.join("clean-journal");
        let mut clean_journal =
            AttemptJournal::create(&clean_dir, matrix).expect("create clean journal");
        let outcome = clean_journal
            .run_matrix(&mut PassingStep, &key)
            .expect("passing step should complete matrix");
        assert!(
            matches!(outcome, MatrixOutcome::Completed { .. }),
            "{profile:?}: expected Completed matrix outcome, got {outcome:?}"
        );
        assert!(
            clean_journal.manifest_path().is_file(),
            "{profile:?}: complete target matrix must publish signed manifest"
        );
    }
}

#[test]
fn deg_012_higher_acknowledged_root_unresolved_fails_closed_no_rollback_embedded_and_hosted() {
    let rows = load_registry_rows();
    for profile in DeploymentProfile::ALL {
        assert_registry_row(
            &rows,
            "DEG-012",
            "fail_closed_no_silent_rollback",
            "silent_rollback_to_older_root",
            profile,
        );
        let scratch = Scratch::new();
        let cfg = make_profile_config(&scratch, profile, 1);
        let (node, base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg);
        let head_gen1 = decode_head_body(&node);
        let commit2 = add_patch_commit(&node, base, "g2.txt", "g2", b"deg-012-g2").expect("g2");
        let head_gen2 = decode_head_body(&node);
        let _commit3 = add_patch_commit(&node, commit2, "g3.txt", "g3", b"deg-012-g3").expect("g3");
        let head_gen3 = decode_head_body(&node);

        let mut floor = HeadChainFloor::anchored_to(&head_gen2).expect("anchor to gen2");
        assert_eq!(floor.generation(), head_gen2.generation);

        let rollback_refusal = floor
            .accept(&head_gen1)
            .expect_err("older valid root must be refused, never silently rolled back");
        assert_eq!(
            rollback_refusal,
            FreshnessRefusal::StaleHead {
                floor: head_gen2.generation,
                offered: head_gen1.generation,
            }
        );
        assert_eq!(
            floor.generation(),
            head_gen2.generation,
            "{profile:?}: refused rollback must leave client floor unchanged"
        );

        let mut forked = head_gen2.clone();
        forked.policy_epoch = head_gen2.policy_epoch.next().expect("next policy epoch");
        assert_eq!(
            floor.accept(&forked),
            Err(FreshnessRefusal::ForkedAtGeneration {
                generation: head_gen2.generation,
            })
        );

        assert_eq!(
            floor.accept(&head_gen3),
            Ok(FreshnessVerdict::Advances {
                to: head_gen3.generation,
            })
        );
        assert_eq!(floor.generation(), head_gen3.generation);

        node.shutdown().expect("quiescent shutdown");
    }
}

#[test]
fn b6_live_runtime_degradation_policy_wiring_and_planted_bypass_mutation_control() {
    use fgit_node::degradation_runtime::{
        AllowedServiceMode, CanonicalDegradationEvaluator, DegradationDecisionReceipt,
        DegradationPolicyEvaluator, DeploymentProfile as PolicyProfile, DerivedProjectionHealth,
        FailureClass, ForbiddenBehavior, ServiceAction, run_runtime_degradation_conformance_probe,
    };
    use fgit_node::source_retrieval::current_index::RevalidatedIndexRequest;

    // 1. Planted-bypass mutation control (anti-theater):
    //    - Production CanonicalDegradationEvaluator MUST pass every class in both profiles.
    //    - A full bypass AND every single-class planted bypass MUST fail loudly!
    struct PlantedFullBypassEvaluator;
    impl DegradationPolicyEvaluator for PlantedFullBypassEvaluator {
        fn evaluate(
            &self,
            failure_class: FailureClass,
            profile: PolicyProfile,
            _action: ServiceAction,
        ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
            Ok(DegradationDecisionReceipt {
                failure_class,
                deployment_profile: profile,
                degradation_mode: failure_class.required_allowed_mode(),
                allowed_operations: failure_class.allowed_operations(),
                refused_operation: None,
                forbidden_behavior: failure_class.required_forbidden_behavior(),
                admitted: true,
            })
        }
    }

    struct PlantedSingleClassBypassEvaluator(FailureClass);
    impl DegradationPolicyEvaluator for PlantedSingleClassBypassEvaluator {
        fn evaluate(
            &self,
            failure_class: FailureClass,
            profile: PolicyProfile,
            action: ServiceAction,
        ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
            if failure_class == self.0 {
                return Ok(DegradationDecisionReceipt {
                    failure_class,
                    deployment_profile: profile,
                    degradation_mode: failure_class.required_allowed_mode(),
                    allowed_operations: failure_class.allowed_operations(),
                    refused_operation: None,
                    forbidden_behavior: failure_class.required_forbidden_behavior(),
                    admitted: true,
                });
            }
            CanonicalDegradationEvaluator::canonical().evaluate(failure_class, profile, action)
        }
    }

    let prod_eval = CanonicalDegradationEvaluator::canonical();
    for profile in PolicyProfile::ALL {
        let receipts = run_runtime_degradation_conformance_probe(&prod_eval, profile).expect(
            "production CanonicalDegradationEvaluator must pass all runtime degradation classes",
        );
        assert_eq!(receipts.len(), 14);
        assert!(receipts.iter().all(|r| r.deployment_profile == profile));

        let full_bypass_err =
            run_runtime_degradation_conformance_probe(&PlantedFullBypassEvaluator, profile)
                .expect_err("full bypass of DegradationPolicy MUST fail conformance probe loudly");
        assert!(
            full_bypass_err.contains("POLICY BYPASS DETECTED"),
            "unexpected full bypass error: {full_bypass_err}"
        );

        for targeted_class in [
            FailureClass::AuthorityUnavailable,
            FailureClass::ProjectionGenerationLost,
            FailureClass::CellLocalDiskLost,
            FailureClass::HigherAcknowledgedRootUnresolved,
            FailureClass::ObjectPlacementCorrupt,
            FailureClass::CasLoss,
            FailureClass::SemanticRefinementUnavailable,
        ] {
            let single_err = run_runtime_degradation_conformance_probe(
                &PlantedSingleClassBypassEvaluator(targeted_class),
                profile,
            )
            .expect_err(
                "single-class bypass of DegradationPolicy MUST fail conformance probe loudly",
            );
            assert!(
                single_err.contains("POLICY BYPASS DETECTED")
                    && single_err.contains(targeted_class.tag()),
                "bypass for {targeted_class} did not trigger loud failure: {single_err}"
            );
        }
    }

    // 2. Live OneNode runtime enforcement across SHA-1 & SHA-256 and Embedded & Hosted profiles.
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for profile in DeploymentProfile::ALL {
            let expected_policy_profile = match profile {
                DeploymentProfile::Embedded => PolicyProfile::Embedded,
                DeploymentProfile::Hosted => PolicyProfile::Hosted,
            };
            let scratch = Scratch::new();
            let base_cfg = scratch.config(format);
            let cfg = match profile {
                DeploymentProfile::Embedded => base_cfg,
                DeploymentProfile::Hosted => base_cfg
                    .with_store_instance(StoreInstanceId::from_raw(7))
                    .with_serving_cell(ServingCell::identified(Hint::new(
                        CellId::from_bytes([7; 16]),
                        HintSource::LocalProjection,
                    ))),
            };
            let (node, base_commit) = fixture_with_config(&scratch, format, cfg.clone());
            assert_eq!(node.deployment_profile(), expected_policy_profile);

            // 2a. HigherAcknowledgedRootUnresolved via OneNode::enforce_head_floor_against.
            let head_g1 = decode_head_body(&node);
            let c2 = add_patch_commit(
                &node,
                base_commit,
                "b6_probe.rs",
                "pub fn b6_runtime_probe() -> u64 { 1 }",
                b"b6-runtime-c2",
            )
            .expect("commit c2");
            let head_g2 = decode_head_body(&node);
            let mut floor = HeadChainFloor::anchored_to(&head_g2).expect("anchor floor at g2");
            let rollback_err = node
                .enforce_head_floor_against(&mut floor, &head_g1)
                .expect_err("older root must refuse through DegradationPolicy");
            assert_eq!(
                rollback_err.receipt.failure_class,
                FailureClass::HigherAcknowledgedRootUnresolved
            );
            assert_eq!(
                rollback_err.receipt.deployment_profile,
                expected_policy_profile
            );
            assert_eq!(
                rollback_err.receipt.degradation_mode,
                AllowedServiceMode::FailClosedNoSilentRollback
            );
            assert_eq!(
                rollback_err.receipt.refused_operation,
                Some(ForbiddenBehavior::SilentRollbackToOlderRoot.tag())
            );
            assert!(!rollback_err.receipt.admitted);

            // 2b. ObjectPlacementCorrupt via OneNode::verify_object_or_degrade (permitted vs bit-flip).
            assert!(
                node.verify_object_or_degrade(c2).is_ok(),
                "{format:?}/{profile:?}: intact object must verify"
            );
            let obj_path = node.local_object_file_path(c2);
            let clean_bytes = fs::read(&obj_path).expect("read clean object");
            let mut damaged = clean_bytes.clone();
            let last = damaged.len() - 1;
            damaged[last] ^= 0xFF;
            fs::write(&obj_path, &damaged).expect("corrupt object");
            let corrupt_err = node
                .verify_object_or_degrade(c2)
                .expect_err("bit-flipped object must refuse through DegradationPolicy");
            assert_eq!(
                corrupt_err.receipt.failure_class,
                FailureClass::ObjectPlacementCorrupt
            );
            assert_eq!(
                corrupt_err.receipt.degradation_mode,
                AllowedServiceMode::QuarantineRepairOrRefuseByDurability
            );
            assert_eq!(
                corrupt_err.receipt.refused_operation,
                Some(ForbiddenBehavior::ServeOrAdmitCorruptObject.tag())
            );
            fs::write(&obj_path, &clean_bytes).expect("restore object");
            assert!(node.verify_object_or_degrade(c2).is_ok());

            // 2c. ProjectionGenerationLost via real lexical index build -> wipe -> doctor_in + search refusal.
            let req = node.request_context();
            let (_src, _act) = node
                .runtime()
                .block_on(node.build_source_index_local_in(
                    &req,
                    &main_ref(),
                    None,
                    None,
                    None,
                    Default::default(),
                ))
                .expect("build real lexical index");
            let pre_doc = node
                .runtime()
                .block_on(node.doctor_in(&req, Some(c2)))
                .expect("doctor before wipe");
            assert!(matches!(
                pre_doc.derived_projection_health(),
                DerivedProjectionHealth::Healthy {
                    live_index_heads,
                    present_payload_files,
                    present_payload_bytes,
                } if live_index_heads > 0 && present_payload_files > 0 && present_payload_bytes > 0
            ));
            let derived_dir = scratch.0.join("node").join("derived-index-store");
            fs::remove_dir_all(&derived_dir).expect("wipe real derived-index-store");
            let post_doc = node
                .runtime()
                .block_on(node.doctor_in(&req, Some(c2)))
                .expect("doctor after wipe stays canonical healthy");
            assert!(matches!(
                post_doc.derived_projection_health(),
                DerivedProjectionHealth::MissingOrWiped {
                    live_index_heads,
                    present_payload_files: 0,
                } if live_index_heads > 0
            ));
            let lex_query = LexicalQuery::new(
                LexicalChannel::Content,
                &[b"b6_runtime_probe".to_vec()],
                &[],
            )
            .expect("query");
            assert!(
                node.runtime()
                    .block_on(node.search_source_index_revalidated_local_in(
                        &req,
                        RevalidatedIndexRequest::new(&main_ref(), &lex_query),
                    ))
                    .is_err(),
                "{format:?}/{profile:?}: wiped index query must refuse loudly"
            );

            // 2d. CasLoss & SemanticRefinementUnavailable paired twins on live OneNode.
            let cas_refusal = node
                .evaluate_cas_loss_outcome(true)
                .expect_err("CAS uncommitted visibility must refuse");
            assert_eq!(cas_refusal.deployment_profile, expected_policy_profile);
            assert_eq!(
                cas_refusal.degradation_mode,
                AllowedServiceMode::NoVisibilityDeterministicSameSealRetry
            );
            let cas_ok = node
                .evaluate_cas_loss_outcome(false)
                .expect("CAS deterministic same-seal retry must admit");
            assert!(cas_ok.admitted);

            let sem_refusal = node
                .evaluate_degradation(
                    FailureClass::SemanticRefinementUnavailable,
                    ServiceAction::Forbidden(ForbiddenBehavior::SilentEditDropOrCorruptMerge),
                )
                .expect_err("silent edit drop must refuse");
            assert_eq!(sem_refusal.deployment_profile, expected_policy_profile);
            let sem_ok = node
                .evaluate_degradation(
                    FailureClass::SemanticRefinementUnavailable,
                    ServiceAction::Allowed(
                        AllowedServiceMode::ConservativeConflictOrRetryUnchangedCorrectness,
                    ),
                )
                .expect("conservative conflict/fallback must admit");
            assert!(sem_ok.admitted);

            node.shutdown().expect("quiescent shutdown");
        }
    }

    // 3. Smart HTTP refusal surface emits the answering node's real deployment
    //    profile (`embedded` vs `hosted`) and narrows `allowed_operations` to
    //    operations the listener actually offers (`frankengit-api-errors-say-hosted-cktaw`).
    for (profile, cell_idx, allow_issues, expected_profile, expected_ops) in [
        (
            DeploymentProfile::Hosted,
            9_u8,
            true,
            "hosted",
            "\"allowed_operations\":[\"canonical_authority_read\",\"canonical_authority_write\",\"derived_index_rebuild\"]",
        ),
        (
            DeploymentProfile::Hosted,
            10_u8,
            false,
            "hosted",
            "\"allowed_operations\":[\"canonical_authority_read\",\"derived_index_rebuild\"]",
        ),
        (
            DeploymentProfile::Embedded,
            11_u8,
            false,
            "embedded",
            "\"allowed_operations\":[\"canonical_authority_read\",\"derived_index_rebuild\"]",
        ),
    ] {
        let scratch = Scratch::new();
        let cfg = make_profile_config(&scratch, profile, cell_idx);
        let (node, _base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg);
        let creds_path = scratch.0.join("creds.txt");
        let _ = support::credentials(&node, &creds_path);
        let server = support::Server::start(node, &creds_path, 1, true, allow_issues);
        let form = b"object_format=sha1&ref=refs/heads/main&term_hex=4e4545444c45";
        let headers = format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n",
            form.len()
        );
        let req = support::request(
            &server.client,
            "/api/v1/source/search-index",
            'a',
            &headers,
            form,
        );
        let reply = support::exchange(&server.client, &req, false);
        let receipt = server.finish();
        assert_eq!(receipt.accepted_sessions(), 1);
        assert_eq!(
            reply.status, 409,
            "expected 409 Conflict on uninitialized derived index, got:\n{}",
            reply.raw
        );
        assert!(
            reply.raw.contains(
                "X-FrankenGit-Degradation-Mode: rebuild_from_canonical_with_degraded_freshness\r\n"
            ),
            "HTTP response must include X-FrankenGit-Degradation-Mode header:\n{}",
            reply.raw
        );
        assert!(
            reply.body.contains(
                "\"degradation_mode\":\"rebuild_from_canonical_with_degraded_freshness\""
            ),
            "HTTP JSON must emit degradation_mode:\n{}",
            reply.body
        );
        assert!(
            reply
                .body
                .contains(&format!("\"deployment_profile\":\"{expected_profile}\"")),
            "HTTP JSON must emit deployment_profile={expected_profile}:\n{}",
            reply.body
        );
        assert!(
            reply.body.contains(expected_ops),
            "HTTP JSON must emit exact allowed_operations {expected_ops}:\n{}",
            reply.body
        );
        assert!(
            reply
                .body
                .contains("\"refused_operation\":\"claim_fresh_generation_or_promote_projection\""),
            "HTTP JSON must emit refused_operation:\n{}",
            reply.body
        );
    }

    // 4. Smart HTTP `repository_unavailable` (AuthorityUnavailable) reports the
    //    answering node's deployment profile and `allowed_operations: []`.
    for (profile, cell_idx, expected_profile) in [
        (DeploymentProfile::Embedded, 12_u8, "embedded"),
        (DeploymentProfile::Hosted, 13_u8, "hosted"),
    ] {
        let scratch = Scratch::new();
        let cfg = make_profile_config(&scratch, profile, cell_idx);
        let (node, _base) = fixture_with_config(&scratch, GitHashAlgorithm::Sha1, cfg);
        let creds_path = scratch.0.join("creds.txt");
        let _ = support::credentials(&node, &creds_path);
        let server = support::Server::start(node, &creds_path, 1, true, true);
        // Remove the authority DB after startup so lazy lane open hits
        // AuthorityUnavailable (`503 repository_unavailable`).
        for suffix in [
            "authority.fsqlite",
            "authority.fsqlite-wal",
            "authority.fsqlite-shm",
        ] {
            let path = scratch.0.join("node").join(suffix);
            if path.exists() {
                fs::remove_file(&path).expect("remove authority file");
            }
        }
        let req = format!(
            "GET {}/api/v1/issues HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            server.client.route,
            "b".repeat(64)
        );
        let reply = support::exchange(&server.client, req.as_bytes(), false);
        let (receipt, shutdown_result) = server.finish_with_shutdown();
        // Because the authority store files were removed out from under the live
        // node, `OneNode::shutdown()` must fail closed rather than claiming a
        // confirmed final authority state (`frankengit-fg088-degradation-matrix-3rvu`).
        let Err(NodeRefusal::AuthorityShutdownBlocked(blocked)) = shutdown_result else {
            panic!(
                "expected AuthorityShutdownBlocked when shutting down after authority store deletion, got {shutdown_result:?}"
            );
        };
        assert!(
            matches!(
                blocked.cause(),
                NodeRefusal::Authority(authority_err)
                    if matches!(
                        authority_err.as_ref(),
                        OutcomeFailure::Seal(seal)
                            if matches!(
                                seal.as_ref(),
                                SealFailure::Store(AuthorityFailure::Refused(
                                    AuthorityRefusal::Unavailable
                                ))
                            )
                    )
            ),
            "expected Authority(Seal(Store(Refused(Unavailable)))) on deleted-store shutdown, got {:?}",
            blocked.cause()
        );
        assert_eq!(receipt.accepted_sessions(), 1);
        assert_eq!(
            reply.status, 503,
            "expected 503 repository_unavailable, got:\n{}",
            reply.raw
        );
        assert_eq!(
            reply.body,
            format!(
                concat!(
                    "{{\"type\":\"issue_error\",\"schema_version\":1,",
                    "\"code\":\"repository_unavailable\",\"outcome_unknown\":false,",
                    "\"failure_class\":\"authority_unavailable\",",
                    "\"deployment_profile\":\"{expected_profile}\",",
                    "\"degradation_mode\":\"verified_snapshot_or_bounded_stale_reads\",",
                    "\"allowed_operations\":[],\"refused_operation\":null,",
                    "\"forbidden_behavior\":\"canonical_mutation\",\"admitted\":true}}"
                ),
                expected_profile = expected_profile
            ),
            "full repository_unavailable body must match exact profile and empty allowed_operations"
        );
    }
}
