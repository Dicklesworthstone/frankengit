#![forbid(unsafe_code)]

//! Single-command deterministic Lineage-Driven Fault Injection (LDFI) runner
//! over live `OneNode` + `FsqliteAuthorityStore` + `fgit-admission`
//! (`frankengit-pqhf`, `alien_cs_graveyard §13.13 / §6.15 / §6.20`).
//!
//! Strictly `L4` binary driving `fgit-lab` (`L2`) and exporting minimized
//! traces to `fgit-proof-bridge` (`L2`, Lean 4.32.0 `Refinement.lean`).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_agent::{
    CapabilityGrantPolicyMode, ClassSet, LogicalTime, OperationClass,
    revocation_id_to_capability_id,
};
use fgit_authority::{ExpectedOld, IdempotencyKey, OutcomeLookup, ProposedNew, RefCommand};
use fgit_crypto::{
    CapabilityToken, ChainCaveat, DsseEd25519SigningKey, RootCapabilityParams,
    submission_revocable_ids,
};
use fgit_forge::patch::PatchLimits;
use fgit_forge::preparation::MergeMetadata;
use fgit_lab::{
    BaselineObservation, FaultHook, FaultKind, FaultRunOutcome, InvariantId, LdfiCampaignReport,
    LdfiConfig, LdfiProtocolStep, LdfiSubject, LdfiViolation, LineageFormula, LineageGraph,
    LineageOpKind, run_ldfi_campaign,
};
use fgit_node::outcome_checkpoint::OutcomeCheckpointLimits;
use fgit_node::{
    GitDaemonSessionTimeout, LoopbackReceiveSession, NodeCapabilityAdmissionExpectation,
    NodeConfig, NodeRequestContext, OneNode, TerminationSignals,
};
use fgit_proof_bridge::{
    project_ldfi_counterexample, project_ldfi_steps, render_ldfi_lean_vectors,
    render_ldfi_rust_regression_fixture,
};
use fgit_resource::{Grade, ResourceVector};
use fgit_types::{
    DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, HeadGeneration,
    PrincipalId, RefName, RepositoryId, TenantId,
};

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const OWNER: PrincipalId = PrincipalId::from_bytes([0x33; 16]);
const ISSUER_SEED: [u8; 32] = [0x61; 32];
const EK1_SEED: [u8; 32] = [0x62; 32];
const EK2_SEED: [u8; 32] = [0x63; 32];
const ROOT_CAP_ID: [u8; 16] = [0x01; 16];
const REQ_BINDING: [u8; 32] = [0x77; 32];

const USAGE: &str = "\
usage: fg-lab-ldfi
  [--seed <u64>]
  [--hash-algorithm sha1|sha256|both]
  [--max-injections <1..512>]
  [--max-wall-ms <100..600000>]
  [--max-cut-size <1..3>]
  [--plant-mutant none|stale_predecessor|duplicate_decision|split_ref_forge|rollback_higher_root|post_revocation_admit]
  [--export-lean <path>]
  [--export-rust <path>]
  [--stop-file <path>]";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlantedMutant {
    None,
    StalePredecessor,
    DuplicateDecision,
    SplitRefForge,
    RollbackHigherRoot,
    PostRevocationAdmit,
}

impl PlantedMutant {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "none" => Ok(Self::None),
            "stale_predecessor" => Ok(Self::StalePredecessor),
            "duplicate_decision" => Ok(Self::DuplicateDecision),
            "split_ref_forge" => Ok(Self::SplitRefForge),
            "rollback_higher_root" => Ok(Self::RollbackHigherRoot),
            "post_revocation_admit" => Ok(Self::PostRevocationAdmit),
            other => Err(format!("unknown --plant-mutant value: {other:?}")),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::StalePredecessor => "stale_predecessor",
            Self::DuplicateDecision => "duplicate_decision",
            Self::SplitRefForge => "split_ref_forge",
            Self::RollbackHigherRoot => "rollback_higher_root",
            Self::PostRevocationAdmit => "post_revocation_admit",
        }
    }
}

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Result<Self, String> {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fg-lab-ldfi-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|e| format!("create scratch dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct OneNodeLdfiSubject<'a> {
    format: GitHashAlgorithm,
    mutant: PlantedMutant,
    stop_file: Option<PathBuf>,
    signals: Option<&'a TerminationSignals>,
    hook_lose_resp: FaultHook,
    hook_crash_after: FaultHook,
    hook_crash_before: FaultHook,
    hook_revoke_mid: FaultHook,
    hook_withhold_root: FaultHook,
    hook_corrupt_obj: FaultHook,
    hook_delay_reply: FaultHook,
}

impl<'a> OneNodeLdfiSubject<'a> {
    fn new(
        format: GitHashAlgorithm,
        mutant: PlantedMutant,
        stop_file: Option<PathBuf>,
        signals: Option<&'a TerminationSignals>,
    ) -> Self {
        Self {
            format,
            mutant,
            stop_file,
            signals,
            hook_lose_resp: FaultHook::new(1, FaultKind::LoseResponse, "tx0:publish_reply"),
            hook_crash_after: FaultHook::new(2, FaultKind::CrashAfterCommit, "node:cold_reopen"),
            hook_crash_before: FaultHook::new(0, FaultKind::CrashBeforeCommit, "tx0:pre_cas"),
            hook_revoke_mid: FaultHook::new(3, FaultKind::RevokeMidFlight, "cap:hop1_revoke"),
            hook_withhold_root: FaultHook::new(4, FaultKind::WithholdHigherRoot, "head:epoch2"),
            hook_corrupt_obj: FaultHook::new(5, FaultKind::CorruptObject, "ckpt:manifest"),
            hook_delay_reply: FaultHook::new(6, FaultKind::DelayReply, "tx1:retry_ack"),
        }
    }

    fn run_live_node_scenario(
        &self,
        seed: u64,
        faults: &[FaultHook],
    ) -> Result<FaultRunOutcome, String> {
        let scratch = ScratchDir::new(self.format.as_str())?;
        let storage_root = scratch.path.join("storage");
        let cfg = NodeConfig::new(storage_root.clone(), TENANT, REPO)
            .with_object_format(self.format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init_with_agent_revocations(cfg)
            .map_err(|e| format!("init OneNode ({}): {e}", self.format.as_str()))?;
        node.bring_into_service(HeadGeneration::FIRST)
            .map_err(|e| format!("bring_into_service: {e}"))?;

        let make_req = |n: &OneNode| -> NodeRequestContext {
            n.command_request_context(Some(
                GitDaemonSessionTimeout::try_new(Duration::from_secs(30)).expect("timeout"),
            ))
        };

        let mut steps: Vec<LdfiProtocolStep> = Vec::new();
        let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");
        let agent_ref = RefName::try_new(b"refs/heads/agent/ldfi").expect("agent ref");

        // Step 0: Seed initial commit on refs/heads/main (real TreeFS patch + admission).
        let seed_patch = format!(
            "diff --git a/ldfi.txt b/ldfi.txt\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/ldfi.txt\n\
             @@ -0,0 +1 @@\n\
             +ldfi seed {seed} {}\n",
            self.format.as_str()
        );
        let metadata = MergeMetadata {
            author: "LDFI <ldfi@example.invalid>".into(),
            committer: "LDFI <ldfi@example.invalid>".into(),
            timestamp: 1_700_000_000,
            message: b"ldfi seed commit\n".to_vec(),
        };
        let req0 = make_req(&node);
        let (_, plan, bundle) = node
            .runtime()
            .block_on(node.prepare_trusted_initial_patch_in(
                &req0,
                &main_ref,
                seed_patch.as_bytes(),
                &metadata,
                PatchLimits::default(),
                None,
            ))
            .map_err(|e| format!("prepare_trusted_initial_patch_in: {e}"))?;
        let seed_oid = plan.commit;
        let seed_key = IdempotencyKey::new(format!("ldfi-seed-{seed}").into_bytes())
            .map_err(|e| format!("seed key: {e:?}"))?;

        steps.push(LdfiProtocolStep {
            concrete_index: 0,
            op: LineageOpKind::SealRequest,
            tx_slot: 0,
            predecessor_generation: 1,
            generation_after: 1,
            decision_sequence_after: 0,
            repository_sequence_after: 0,
            policy_epoch_after: 1,
            ref_effects: Vec::new(),
            forge_effects: Vec::new(),
            coupled_forge_required: false,
            label: "seal-seed".to_owned(),
        });

        let has_lose_resp = faults.contains(&self.hook_lose_resp);
        let has_crash_after = faults.contains(&self.hook_crash_after);
        let has_crash_before = faults.contains(&self.hook_crash_before);
        let has_revoke_mid = faults.contains(&self.hook_revoke_mid);
        let has_withhold_root = faults.contains(&self.hook_withhold_root);
        let has_corrupt_obj = faults.contains(&self.hook_corrupt_obj);
        let has_delay_reply = faults.contains(&self.hook_delay_reply);

        if has_crash_before {
            // Fault: cancel/crash BEFORE commit -> authority head MUST stay at gen=1!
            let cancelled = make_req(&node);
            cancelled.cancel();
            let sess = LoopbackReceiveSession::authenticated(OWNER, seed_key.clone());
            let _ = node
                .runtime()
                .block_on(node.apply_initial_patch_bundle_durable_in(
                    &cancelled,
                    &sess,
                    &main_ref,
                    seed_oid,
                    bundle.bytes(),
                    fgit_admission::AdmissionLimits::default(),
                ));
            let head_check = node
                .runtime()
                .block_on(node.authenticate_authority_head_in(&make_req(&node)))
                .map_err(|e| format!("head check after pre-commit crash: {e}"))?;
            if head_check.receipt().generation().get() != 1 {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv001ExactPredecessorCas,
                    detail: "cancelled pre-commit write unexpectedly advanced head".into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::InterruptedPublication,
                tx_slot: 0,
                predecessor_generation: 1,
                generation_after: 1,
                decision_sequence_after: 0,
                repository_sequence_after: 0,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "crash-before-commit".to_owned(),
            });
        }

        // Execute canonical commit (tx 0) against live FsqliteAuthorityStore.
        let sess0 = LoopbackReceiveSession::authenticated(OWNER, seed_key.clone());
        let admitted0 = node
            .runtime()
            .block_on(node.apply_initial_patch_bundle_durable_in(
                &make_req(&node),
                &sess0,
                &main_ref,
                seed_oid,
                bundle.bytes(),
                fgit_admission::AdmissionLimits::default(),
            ))
            .map_err(|e| format!("apply_initial_patch_bundle_durable_in: {e:?}"))?;
        let tx0_id = admitted0.commands[0].tx_id;
        let head1 = node
            .runtime()
            .block_on(node.authenticate_authority_head_in(&make_req(&node)))
            .map_err(|e| format!("authenticate head after seed: {e}"))?;
        let gen1 = head1.receipt().generation().get();
        if gen1 != 2 {
            let _ = node.shutdown();
            return Ok(FaultRunOutcome::Violated(LdfiViolation {
                invariant: InvariantId::Inv001ExactPredecessorCas,
                detail: format!("expected generation 2 after seed commit, observed {gen1}"),
                trace_name: format!("live_{}", self.format.as_str()),
                genesis_generation: 1,
                steps,
            }));
        }

        // Planted mutant: SplitRefForge (INV-003) triggers under LoseResponse!
        if self.mutant == PlantedMutant::SplitRefForge && has_lose_resp {
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::PublishBatch,
                tx_slot: 0,
                predecessor_generation: 1,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: vec![0],
                forge_effects: Vec::new(), // planted split: coupled_forge_required=true with empty forge_effects!
                coupled_forge_required: true,
                label: "planted-split-ref-forge".to_owned(),
            });
            let _ = node.shutdown();
            return Ok(FaultRunOutcome::Violated(LdfiViolation {
                invariant: InvariantId::Inv003AtomicRefForgeRcr,
                detail: "planted mutant: coupled ref+forge RCR split forge effects out of batch"
                    .into(),
                trace_name: format!("planted_split_{}", self.format.as_str()),
                genesis_generation: 1,
                steps,
            }));
        }

        steps.push(LdfiProtocolStep {
            concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
            op: LineageOpKind::PublishBatch,
            tx_slot: 0,
            predecessor_generation: 1,
            generation_after: 2,
            decision_sequence_after: 1,
            repository_sequence_after: 1,
            policy_epoch_after: 1,
            ref_effects: vec![0],
            forge_effects: vec![0, 1],
            coupled_forge_required: true,
            label: "publish-seed".to_owned(),
        });

        // Fault: LoseResponse on tx0 publication reply.
        if has_lose_resp {
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::LostResponse,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "lose-response-tx0".to_owned(),
            });
        }

        // Fault: CrashAfterCommit -> real cold shutdown + cold reopen of OneNode + FsqliteAuthorityStore!
        if has_crash_after {
            let inc = node.repository_incarnation_id();
            node.shutdown()
                .map_err(|e| format!("shutdown before cold reopen: {e:?}"))?;
            let reopen_cfg = NodeConfig::new(storage_root.clone(), TENANT, REPO)
                .with_object_format(self.format)
                .with_expected_repository_incarnation(inc)
                .with_worker_threads(2);
            let mut reopened = OneNode::open_existing(reopen_cfg)
                .map_err(|e| format!("cold reopen OneNode: {e}"))?;
            let head_reopen = reopened
                .runtime()
                .block_on(reopened.authenticate_authority_head_in(&make_req(&reopened)))
                .map_err(|e| format!("authenticate head after cold reopen: {e}"))?;
            reopened
                .bring_into_service(head_reopen.receipt().generation())
                .map_err(|e| format!("bring_into_service after reopen: {e}"))?;
            node = reopened;

            if head_reopen.receipt().generation().get() != 2 {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv005AntiRollbackHigherRoot,
                    detail: "cold reopen rolled back committed head generation".into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::Crash,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "cold-reopen-crash".to_owned(),
            });
        }

        // Planted mutant: DuplicateDecision (INV-002) triggers ONLY on 2-fault cut {LoseResponse, CrashAfterCommit}!
        if self.mutant == PlantedMutant::DuplicateDecision && has_lose_resp && has_crash_after {
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::PublishBatch,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 3,
                decision_sequence_after: 2,
                repository_sequence_after: 2,
                policy_epoch_after: 1,
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "planted-duplicate-decision".to_owned(),
            });
            let _ = node.shutdown();
            return Ok(FaultRunOutcome::Violated(LdfiViolation {
                invariant: InvariantId::Inv002AtMostOnceTerminal,
                detail: "planted mutant: duplicate terminal decision for tx0 after LoseResponse + CrashAfterCommit".into(),
                trace_name: format!("planted_dup_{}", self.format.as_str()),
                genesis_generation: 1,
                steps,
            }));
        }

        // Retry/recover tx0 outcome after LoseResponse or CrashAfterCommit -> INV-002 check!
        if has_lose_resp || has_crash_after || has_delay_reply {
            let outcome = node
                .runtime()
                .block_on(node.resolve_outcome_in(&make_req(&node), tx0_id))
                .map_err(|e| format!("resolve_outcome_in(tx0): {e:?}"))?;
            let committed = matches!(
                outcome,
                OutcomeLookup::Decided(t) if matches!(t.outcome, DecisionOutcome::Committed { .. })
            );
            if !committed {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv002AtMostOnceTerminal,
                    detail: "lost committed outcome for tx0 across recovery".into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::RetryCommit,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "retry-tx0-committed".to_owned(),
            });
        }

        // Planted mutant: StalePredecessor (INV-001) triggers under DelayReply + LoseResponse!
        if self.mutant == PlantedMutant::StalePredecessor && has_lose_resp && has_delay_reply {
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::PublishBatch,
                tx_slot: 1,
                predecessor_generation: 1, // stale predecessor when current gen is 2!
                generation_after: 3,
                decision_sequence_after: 2,
                repository_sequence_after: 2,
                policy_epoch_after: 1,
                ref_effects: vec![1],
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "planted-stale-predecessor-cas".to_owned(),
            });
            let _ = node.shutdown();
            return Ok(FaultRunOutcome::Violated(LdfiViolation {
                invariant: InvariantId::Inv001ExactPredecessorCas,
                detail: "planted mutant: published generation 3 over stale predecessor 1".into(),
                trace_name: format!("planted_stale_cas_{}", self.format.as_str()),
                genesis_generation: 1,
                steps,
            }));
        }

        // Fault: RevokeMidFlight + WithholdHigherRoot -> live asymmetric capability + Sparse-Merkle anti-rollback check (INV-005 & INV-006)!
        let mut cur_gen = 2_u64;
        let mut cur_dec = 1_u64;
        let mut cur_repo = 1_u64;
        let mut cur_epoch = 1_u64;
        if has_revoke_mid || has_withhold_root {
            let publish_ops = ClassSet::from_classes(&[OperationClass::PublishRefTransaction]);
            let issuer_pk = *DsseEd25519SigningKey::from_seed(ISSUER_SEED)
                .verifying_key()
                .as_bytes();
            let (root_tok, ek1) = CapabilityToken::mint(
                &ISSUER_SEED,
                EK1_SEED,
                RootCapabilityParams {
                    root_token_id: ROOT_CAP_ID,
                    tenant_id: *TENANT.as_bytes(),
                    repository_id: *REPO.as_bytes(),
                    hash_algorithm: self.format,
                    not_before_epoch: 1,
                    expires_at_epoch: 1_000,
                    max_bytes: 65_536,
                    allowed_operations_mask: u64::from(publish_ops.bits()),
                    caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/".to_vec())],
                },
            )
            .map_err(|e| format!("mint cap: {e}"))?;
            let (worker_tok, ek2, hop1_id) = root_tok
                .attenuate(
                    ek1,
                    EK2_SEED,
                    vec![ChainCaveat::RefPrefix(b"refs/heads/agent/ldfi".to_vec())],
                )
                .map_err(|e| format!("attenuate cap: {e}"))?;
            let submission = worker_tok
                .seal_submission(&ek2, REQ_BINDING, Vec::new())
                .map_err(|e| format!("seal cap: {e}"))?;
            let ids = submission_revocable_ids(&submission).map_err(|e| format!("ids: {e}"))?;
            let (_root_before, proof_before) = node
                .runtime()
                .block_on(node.prove_capability_chain_non_revocation_in(&make_req(&node), &ids))
                .map_err(|e| format!("prove pre-revocation: {e}"))?;

            // Publish canonical revocation of hop1_id -> advances generation & policy_epoch!
            let hop1_cap = revocation_id_to_capability_id(hop1_id);
            let ev = Digest::new(
                DigestAlgorithmId::try_new(2).expect("sha256"),
                DigestBytes::try_new(&[0xEE; 32]).expect("32 bytes"),
            );
            node.runtime()
                .block_on(node.publish_capability_revocations_durable_in(
                    &make_req(&node),
                    OWNER,
                    &[hop1_cap],
                    ev,
                ))
                .map_err(|e| format!("publish revocation: {e}"))?;
            cur_gen += 1;
            cur_dec += 1;
            cur_repo += 1;
            cur_epoch += 1;

            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::SealRequest,
                tx_slot: 1,
                predecessor_generation: cur_gen - 1,
                generation_after: cur_gen - 1,
                decision_sequence_after: cur_dec - 1,
                repository_sequence_after: cur_repo - 1,
                policy_epoch_after: cur_epoch - 1,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "seal-revoke-hop1".to_owned(),
            });
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::PublishBatch,
                tx_slot: 1,
                predecessor_generation: cur_gen - 1,
                generation_after: cur_gen,
                decision_sequence_after: cur_dec,
                repository_sequence_after: cur_repo,
                policy_epoch_after: cur_epoch,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "publish-revoke-hop1".to_owned(),
            });

            if self.mutant == PlantedMutant::RollbackHigherRoot && has_withhold_root {
                steps.push(LdfiProtocolStep {
                    concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 2,
                    predecessor_generation: cur_gen,
                    generation_after: cur_gen + 1,
                    decision_sequence_after: cur_dec,
                    repository_sequence_after: cur_repo,
                    policy_epoch_after: cur_epoch - 1, // planted rollback!
                    ref_effects: Vec::new(),
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "planted-epoch-rollback".to_owned(),
                });
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv005AntiRollbackHigherRoot,
                    detail:
                        "planted mutant: policy epoch rolled back after withholding higher root"
                            .into(),
                    trace_name: format!("planted_rollback_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }

            if self.mutant == PlantedMutant::PostRevocationAdmit && has_revoke_mid {
                steps.push(LdfiProtocolStep {
                    concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                    op: LineageOpKind::PublishBatch,
                    tx_slot: 2,
                    predecessor_generation: cur_gen,
                    generation_after: cur_gen + 1,
                    decision_sequence_after: cur_dec + 1,
                    repository_sequence_after: cur_repo + 1,
                    policy_epoch_after: cur_epoch - 1,
                    ref_effects: vec![1],
                    forge_effects: Vec::new(),
                    coupled_forge_required: false,
                    label: "planted-post-revocation-admit".to_owned(),
                });
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv006PostRevocationRefusal,
                    detail: "planted mutant: admitted revoked descendant capability after hop1 revocation"
                        .into(),
                    trace_name: format!("planted_revoked_admit_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }

            // Real INV-006 + INV-005 check on OneNode: both live proof and stale pre-revocation proof MUST fail closed!
            let exp_live = NodeCapabilityAdmissionExpectation {
                trusted_issuer_pubkey: issuer_pk,
                producer_pubkey: None,
                target_ref: Some(&agent_ref),
                requested_quota: ResourceVector::single(Grade::Bytes, 1_024),
                requested_operations: publish_ops,
                logical_now: LogicalTime::new(100),
                request_binding_digest: REQ_BINDING,
                ecc_commitment: None,
                supplied_revocation_proof: if has_withhold_root {
                    Some(&proof_before)
                } else {
                    None
                },
            };
            let check_res =
                node.runtime()
                    .block_on(node.verify_attenuated_capability_submission_in(
                        &make_req(&node),
                        Some(&submission),
                        CapabilityGrantPolicyMode::RequireAsymmetricChain,
                        &exp_live,
                    ));
            if check_res.is_ok() {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: if has_withhold_root {
                        InvariantId::Inv005AntiRollbackHigherRoot
                    } else {
                        InvariantId::Inv006PostRevocationRefusal
                    },
                    detail: "live OneNode admitted revoked capability or stale revocation proof"
                        .into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
        }

        // Fault: CorruptObject on checkpoint manifest -> verify fail-closed without silent rollback (INV-005)!
        if has_corrupt_obj {
            let ckpt =
                node.runtime()
                    .block_on(node.checkpoint_outcomes_in(
                        &make_req(&node),
                        OutcomeCheckpointLimits::default(),
                    ))
                    .map_err(|e| format!("checkpoint_outcomes_in: {e}"))?;
            let gen_after_ckpt = ckpt.generation.get();
            // Corrupt every manifest file under storage_root/manifests to test fail-closed!
            let manifests_dir = storage_root.join("manifests");
            if manifests_dir.is_dir() {
                for entry in
                    fs::read_dir(&manifests_dir).map_err(|e| format!("read manifests dir: {e}"))?
                {
                    let path = entry.map_err(|e| format!("dir entry: {e}"))?.path();
                    if path.is_file() {
                        fs::write(&path, b"corrupt-ldfi-manifest")
                            .map_err(|e| format!("corrupt manifest: {e}"))?;
                    }
                }
            }
            let health = node
                .runtime()
                .block_on(node.inspect_outcome_checkpoint_health_in(&make_req(&node)));
            if !health.newest_checkpoint_corrupt_or_missing
                || health.head_generation != gen_after_ckpt
            {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv005AntiRollbackHigherRoot,
                    detail: "corrupt newest checkpoint did not fail closed or silently rolled back"
                        .into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
        } else {
            // Also verify a live secondary branch update (exact predecessor CAS -> INV-001).
            let update_key = IdempotencyKey::new(format!("ldfi-branch-update-{seed}").into_bytes())
                .map_err(|e| format!("update key: {e:?}"))?;
            let sess_upd = LoopbackReceiveSession::authenticated(OWNER, update_key);
            let update = RefCommand {
                name: agent_ref,
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(seed_oid),
                force: false,
            };
            let admitted_upd = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    &make_req(&node),
                    &sess_upd,
                    &[update],
                    fgit_admission::AdmissionLimits::default(),
                ))
                .map_err(|e| format!("admit_branch_updates_durable_in: {e:?}"))?;
            if !matches!(
                admitted_upd.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ) {
                let _ = node.shutdown();
                return Ok(FaultRunOutcome::Violated(LdfiViolation {
                    invariant: InvariantId::Inv001ExactPredecessorCas,
                    detail: "valid agent branch creation was unexpectedly refused".into(),
                    trace_name: format!("live_{}", self.format.as_str()),
                    genesis_generation: 1,
                    steps,
                }));
            }
            cur_gen += 1;
            cur_dec += 1;
            cur_repo += 1;
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::SealRequest,
                tx_slot: 2,
                predecessor_generation: cur_gen - 1,
                generation_after: cur_gen - 1,
                decision_sequence_after: cur_dec - 1,
                repository_sequence_after: cur_repo - 1,
                policy_epoch_after: cur_epoch,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "seal-branch-create".to_owned(),
            });
            steps.push(LdfiProtocolStep {
                concrete_index: u32::try_from(steps.len()).unwrap_or(u32::MAX),
                op: LineageOpKind::PublishBatch,
                tx_slot: 2,
                predecessor_generation: cur_gen - 1,
                generation_after: cur_gen,
                decision_sequence_after: cur_dec,
                repository_sequence_after: cur_repo,
                policy_epoch_after: cur_epoch,
                ref_effects: vec![1],
                forge_effects: Vec::new(),
                coupled_forge_required: false,
                label: "publish-branch-create".to_owned(),
            });
        }

        node.shutdown()
            .map_err(|e| format!("shutdown OneNode cleanly: {e:?}"))?;

        // LDFI feedback clause: when LoseResponse fired alone, cold-reopen/retry recovered!
        let recovered_support_clause = if has_lose_resp && !has_crash_after {
            Some(BTreeSet::from([
                self.hook_crash_after.clone(),
                self.hook_delay_reply.clone(),
            ]))
        } else {
            None
        };

        Ok(FaultRunOutcome::InvariantHeld {
            recovered_support_clause,
            steps,
        })
    }
}

impl LdfiSubject for OneNodeLdfiSubject<'_> {
    fn run_baseline(&mut self, seed: u64) -> Result<BaselineObservation, String> {
        let outcome = self.run_live_node_scenario(seed, &[])?;
        let steps = match outcome {
            FaultRunOutcome::InvariantHeld { steps, .. } => steps,
            FaultRunOutcome::Violated(v) => {
                return Err(format!("baseline violated {}: {}", v.invariant, v.detail));
            }
        };

        let mut lineage = LineageGraph::new();
        let n0 = lineage
            .record_node(
                0,
                LineageOpKind::SealRequest,
                1,
                0,
                1,
                "seal-seed",
                vec![
                    InvariantId::Inv001ExactPredecessorCas,
                    InvariantId::Inv002AtMostOnceTerminal,
                ],
                vec![self.hook_crash_before.clone()],
            )
            .map_err(|e| e.to_string())?;
        let n1 = lineage
            .record_node(
                1,
                LineageOpKind::PublishBatch,
                2,
                0,
                1,
                "publish-seed",
                vec![
                    InvariantId::Inv001ExactPredecessorCas,
                    InvariantId::Inv002AtMostOnceTerminal,
                    InvariantId::Inv003AtomicRefForgeRcr,
                ],
                vec![self.hook_lose_resp.clone(), self.hook_crash_after.clone()],
            )
            .map_err(|e| e.to_string())?;
        let n2 = lineage
            .record_node(
                2,
                LineageOpKind::RevokeCapability,
                3,
                1,
                2,
                "revoke-and-anti-rollback",
                vec![
                    InvariantId::Inv005AntiRollbackHigherRoot,
                    InvariantId::Inv006PostRevocationRefusal,
                ],
                vec![
                    self.hook_revoke_mid.clone(),
                    self.hook_withhold_root.clone(),
                    self.hook_corrupt_obj.clone(),
                ],
            )
            .map_err(|e| e.to_string())?;
        let n3 = lineage
            .record_node(
                3,
                LineageOpKind::PublishBatch,
                4,
                2,
                2,
                "branch-create",
                vec![InvariantId::Inv001ExactPredecessorCas],
                vec![self.hook_delay_reply.clone()],
            )
            .map_err(|e| e.to_string())?;
        lineage
            .record_edge(
                n0,
                n1,
                1,
                "admit_initial_patch",
                2,
                Some(self.hook_lose_resp.clone()),
            )
            .map_err(|e| e.to_string())?;
        lineage
            .record_edge(
                n1,
                n2,
                2,
                "publish_revocations",
                3,
                Some(self.hook_revoke_mid.clone()),
            )
            .map_err(|e| e.to_string())?;
        lineage
            .record_edge(
                n2,
                n3,
                3,
                "admit_branch_update",
                4,
                Some(self.hook_delay_reply.clone()),
            )
            .map_err(|e| e.to_string())?;

        // Initial conjunctive support formula over primary critical hooks (LDFI discovers
        // secondary recovery clauses dynamically via FaultRunOutcome::InvariantHeld).
        let formula = LineageFormula::And(vec![
            LineageFormula::Atom(self.hook_lose_resp.clone()),
            LineageFormula::Atom(self.hook_revoke_mid.clone()),
            LineageFormula::Atom(self.hook_withhold_root.clone()),
            LineageFormula::Atom(self.hook_crash_before.clone()),
            LineageFormula::Atom(self.hook_corrupt_obj.clone()),
        ]);

        Ok(BaselineObservation {
            trace_name: format!("live_onenode_{}", self.format.as_str()),
            genesis_generation: 1,
            lineage,
            formula: Some(formula),
            steps,
        })
    }

    fn execute_with_faults(
        &mut self,
        seed: u64,
        faults: &[FaultHook],
    ) -> Result<FaultRunOutcome, String> {
        self.run_live_node_scenario(seed, faults)
    }

    fn replays_violation(
        &mut self,
        seed: u64,
        invariant: InvariantId,
        faults: &[FaultHook],
        steps: &[LdfiProtocolStep],
    ) -> bool {
        // First confirm the fault cut still reproduces the live violation.
        let Ok(FaultRunOutcome::Violated(v)) = self.run_live_node_scenario(seed, faults) else {
            return false;
        };
        if v.invariant != invariant {
            return false;
        }
        // Then enforce step-level witness minimality against Lean Refinement.lean's
        // failing step requirements so hierarchical ddmin preserves the exact
        // violating prefix!
        match self.mutant {
            PlantedMutant::DuplicateDecision => {
                steps.iter().any(|s| s.label == "seal-seed")
                    && steps.iter().any(|s| s.label == "publish-seed")
                    && steps
                        .iter()
                        .any(|s| s.label == "planted-duplicate-decision")
            }
            PlantedMutant::SplitRefForge => {
                steps.iter().any(|s| s.label == "seal-seed")
                    && steps.iter().any(|s| s.label == "planted-split-ref-forge")
            }
            PlantedMutant::StalePredecessor => {
                steps.iter().any(|s| s.label == "seal-seed")
                    && steps.iter().any(|s| s.label == "publish-seed")
                    && steps
                        .iter()
                        .any(|s| s.label == "planted-stale-predecessor-cas")
            }
            PlantedMutant::RollbackHigherRoot => {
                steps.iter().any(|s| s.label == "seal-seed")
                    && steps.iter().any(|s| s.label == "publish-seed")
                    && steps.iter().any(|s| s.label == "seal-revoke-hop1")
                    && steps.iter().any(|s| s.label == "publish-revoke-hop1")
                    && steps.iter().any(|s| s.label == "planted-epoch-rollback")
            }
            PlantedMutant::PostRevocationAdmit => {
                steps.iter().any(|s| s.label == "seal-seed")
                    && steps.iter().any(|s| s.label == "publish-seed")
                    && steps.iter().any(|s| s.label == "seal-revoke-hop1")
                    && steps.iter().any(|s| s.label == "publish-revoke-hop1")
                    && steps
                        .iter()
                        .any(|s| s.label == "planted-post-revocation-admit")
            }
            PlantedMutant::None => !steps.is_empty(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.stop_file.as_ref().is_some_and(|p| p.exists())
            || self.signals.is_some_and(TerminationSignals::requested)
    }
}

fn write_atomic_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("open temp {}: {e}", tmp.display()))?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn emit_ndjson_summary(
    format: GitHashAlgorithm,
    mutant: PlantedMutant,
    report: &LdfiCampaignReport,
    export_lean: Option<&Path>,
    export_rust: Option<&Path>,
) {
    let fallback_json = report
        .fallback_reason
        .map_or_else(|| "null".to_owned(), json_escape);
    let lean_json = export_lean
        .map(|p| json_escape(&p.display().to_string()))
        .unwrap_or_else(|| "null".to_owned());
    let rust_json = export_rust
        .map(|p| json_escape(&p.display().to_string()))
        .unwrap_or_else(|| "null".to_owned());
    let mut violations_json = String::from("[");
    for (idx, v) in report.violations.iter().enumerate() {
        if idx > 0 {
            violations_json.push(',');
        }
        let faults: Vec<String> = v
            .minimal_faults
            .iter()
            .map(|f| json_escape(&f.canonical()))
            .collect();
        use core::fmt::Write as _;
        let _ = write!(
            &mut violations_json,
            "{{\"invariant\":{},\"detail\":{},\"discovered_at_injection\":{},\"discovered_in_mode\":{},\"original_fault_count\":{},\"minimal_faults\":[{}],\"original_step_count\":{},\"minimal_step_count\":{},\"shrink_oracle_calls\":{}}}",
            json_escape(v.invariant.as_str()),
            json_escape(&v.detail),
            v.discovered_at_injection,
            json_escape(v.discovered_in_mode.as_str()),
            v.original_fault_count,
            faults.join(","),
            v.original_step_count,
            v.minimal_steps.len(),
            v.shrink_oracle_calls,
        );
    }
    violations_json.push(']');

    println!(
        "{{\"schema\":\"frankengit.e2e.v1\",\"schema_version\":1,\"kind\":\"ldfi_campaign\",\"hash_algorithm\":{},\"seed\":{},\"plant_mutant\":{},\"ldfi_mode\":{},\"fallback_reason\":{},\"lineage_complete\":{},\"clauses_accumulated\":{},\"injections_executed\":{},\"hitting_sets_evaluated\":{},\"fallback_injections_executed\":{},\"elapsed_ms\":{},\"cancelled\":{},\"violation_count\":{},\"violations\":{},\"export_lean\":{},\"export_rust\":{},\"orphans\":[],\"obligations_outstanding\":0}}",
        json_escape(format.as_str()),
        report.seed,
        json_escape(mutant.as_str()),
        json_escape(report.mode.as_str()),
        fallback_json,
        report.lineage_complete,
        report.clauses_accumulated,
        report.injections_executed,
        report.hitting_sets_evaluated,
        report.fallback_injections_executed,
        report.elapsed_ms,
        report.cancelled,
        report.violations.len(),
        violations_json,
        lean_json,
        rust_json,
    );
}

fn run(args: &[String]) -> Result<u8, String> {
    let mut seed: u64 = 0x1DF1_0001;
    let mut formats = vec![GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
    let mut max_injections: usize = 16;
    let mut max_wall_ms: u64 = 30_000;
    let mut max_cut_size: usize = 3;
    let mut mutant = PlantedMutant::None;
    let mut export_lean: Option<PathBuf> = None;
    let mut export_rust: Option<PathBuf> = None;
    let mut stop_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            let v = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {name}"))?;
            *idx += 1;
            Ok(v.clone())
        };
        match flag {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--seed" => {
                seed = next_val(&mut i, flag)?
                    .parse::<u64>()
                    .map_err(|_| "invalid --seed")?;
            }
            "--hash-algorithm" => match next_val(&mut i, flag)?.as_str() {
                "sha1" => formats = vec![GitHashAlgorithm::Sha1],
                "sha256" => formats = vec![GitHashAlgorithm::Sha256],
                "both" => formats = vec![GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256],
                other => {
                    return Err(format!(
                        "--hash-algorithm must be sha1, sha256, or both; got {other:?}"
                    ));
                }
            },
            "--max-injections" => {
                let n = next_val(&mut i, flag)?
                    .parse::<usize>()
                    .map_err(|_| "invalid --max-injections")?;
                if n == 0 || n > 512 {
                    return Err("--max-injections must be in 1..=512".into());
                }
                max_injections = n;
            }
            "--max-wall-ms" => {
                let ms = next_val(&mut i, flag)?
                    .parse::<u64>()
                    .map_err(|_| "invalid --max-wall-ms")?;
                if !(100..=600_000).contains(&ms) {
                    return Err("--max-wall-ms must be in 100..=600000".into());
                }
                max_wall_ms = ms;
            }
            "--max-cut-size" => {
                let c = next_val(&mut i, flag)?
                    .parse::<usize>()
                    .map_err(|_| "invalid --max-cut-size")?;
                if c == 0 || c > 3 {
                    return Err("--max-cut-size must be in 1..=3".into());
                }
                max_cut_size = c;
            }
            "--plant-mutant" => mutant = PlantedMutant::parse(&next_val(&mut i, flag)?)?,
            "--export-lean" => export_lean = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--export-rust" => export_rust = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--stop-file" => stop_file = Some(PathBuf::from(next_val(&mut i, flag)?)),
            other => return Err(format!("unknown flag for fg-lab-ldfi: {other}")),
        }
    }

    let signals = TerminationSignals::install().ok();
    let mut lean_traces = Vec::new();
    let mut rust_fixtures = String::new();
    let mut total_violations = 0_usize;
    let mut any_cancelled = false;

    for format in formats {
        if stop_file.as_ref().is_some_and(|p| p.exists())
            || signals.as_ref().is_some_and(TerminationSignals::requested)
        {
            any_cancelled = true;
            break;
        }
        let mut subject =
            OneNodeLdfiSubject::new(format, mutant, stop_file.clone(), signals.as_ref());
        let cfg = LdfiConfig {
            seed,
            max_injections,
            max_wall_ms,
            max_cut_size,
            shrink_oracle_budget: 128,
            stop_on_first_violation: mutant != PlantedMutant::None,
            target_invariants: InvariantId::ALL.to_vec(),
        };
        let mut report = run_ldfi_campaign(&mut subject, &cfg)?;
        if signals.as_ref().is_some_and(TerminationSignals::requested)
            || stop_file.as_ref().is_some_and(|p| p.exists())
        {
            report.cancelled = true;
        }
        total_violations += report.violations.len();
        if report.cancelled {
            any_cancelled = true;
        }
        if report.violations.is_empty() {
            lean_traces.push(project_ldfi_steps(
                &report.baseline_trace_name,
                report.baseline_genesis_generation,
                &report.baseline_steps,
            ));
        } else {
            for v in &report.violations {
                lean_traces.push(project_ldfi_counterexample(v));
                rust_fixtures.push_str(&render_ldfi_rust_regression_fixture(v, format.as_str()));
                rust_fixtures.push('\n');
            }
        }
        emit_ndjson_summary(
            format,
            mutant,
            &report,
            export_lean.as_deref(),
            export_rust.as_deref(),
        );
        if any_cancelled {
            break;
        }
    }

    if any_cancelled {
        return Ok(143);
    }

    if let Some(lean_path) = &export_lean {
        let rendered = render_ldfi_lean_vectors(&lean_traces);
        write_atomic_file(lean_path, rendered.as_bytes())?;
    }
    if let Some(rust_path) = &export_rust {
        write_atomic_file(rust_path, rust_fixtures.as_bytes())?;
    }

    // In clean mode (`mutant == None`), any violation returns exit 1;
    // in `--plant-mutant` mode, failing to discover the planted mutant returns exit 1!
    if mutant == PlantedMutant::None {
        Ok(if total_violations == 0 { 0 } else { 1 })
    } else {
        Ok(if total_violations > 0 { 0 } else { 1 })
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!(
                "{{\"schema\":\"frankengit.e2e.v1\",\"schema_version\":1,\"kind\":\"ldfi_error\",\"error\":{}}}",
                json_escape(&err)
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_onenode_clean_ldfi_holds_all_invariants_across_sha1_and_sha256() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut subj = OneNodeLdfiSubject::new(format, PlantedMutant::None, None, None);
            let cfg = LdfiConfig {
                seed: 77,
                max_injections: 6,
                max_wall_ms: 20_000,
                max_cut_size: 2,
                shrink_oracle_budget: 64,
                stop_on_first_violation: false,
                target_invariants: InvariantId::ALL.to_vec(),
            };
            let report = run_ldfi_campaign(&mut subj, &cfg).expect("clean LDFI campaign");
            assert!(
                report.violations.is_empty(),
                "clean OneNode ({}) must satisfy all invariants, got {:?}",
                format.as_str(),
                report.violations
            );
            assert!(report.injections_executed >= 5);
            let projected = project_ldfi_steps(
                &report.baseline_trace_name,
                report.baseline_genesis_generation,
                &report.baseline_steps,
            );
            let lean = render_ldfi_lean_vectors(&[projected]);
            assert!(lean.contains("namespace FgitBridge"));
        }
    }

    #[test]
    fn live_onenode_ldfi_discovers_and_shrinks_2_fault_planted_duplicate_decision() {
        let mut subj = OneNodeLdfiSubject::new(
            GitHashAlgorithm::Sha256,
            PlantedMutant::DuplicateDecision,
            None,
            None,
        );
        let cfg = LdfiConfig {
            seed: 42,
            max_injections: 12,
            max_wall_ms: 20_000,
            max_cut_size: 2,
            shrink_oracle_budget: 64,
            stop_on_first_violation: true,
            target_invariants: InvariantId::ALL.to_vec(),
        };
        let report = run_ldfi_campaign(&mut subj, &cfg).expect("planted mutant LDFI");
        assert_eq!(report.violations.len(), 1);
        let ce = &report.violations[0];
        assert_eq!(ce.invariant, InvariantId::Inv002AtMostOnceTerminal);
        assert_eq!(ce.minimal_faults.len(), 2);
        assert!(
            ce.minimal_faults
                .iter()
                .any(|f| f.kind == FaultKind::LoseResponse)
        );
        assert!(
            ce.minimal_faults
                .iter()
                .any(|f| f.kind == FaultKind::CrashAfterCommit)
        );
        assert_eq!(ce.minimal_steps.len(), 3);
        let lean = render_ldfi_lean_vectors(&[project_ldfi_counterexample(ce)]);
        assert!(lean.contains(".publish 2 3"));
    }
}
