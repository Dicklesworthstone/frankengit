#![forbid(unsafe_code)]

//! Live generation-bound collectors for all ten [`SituationComponentKind`]
//! control-plane components (`frankengit-audit-agent-collectors-sjzo`).
//!
//! Every component resolves directly from its published immutable owner on
//! [`OneNode`] or explicit run-bound custody inputs against ONE pinned
//! [`IntentRun`] and [`AuthorityReadReceipt`]:
//!
//! 1. `TaskProjection` — pinned [`NativeTaskView`] (or task-projection basis)
//! 2. `ClaimRegistry` — canonical `registries/claims.tsv` blob in the pinned commit tree
//! 3. `CompatibilityRegistry` — canonical `registries/compatibility_ledger.tsv` blob parsed via `fgit_evidence::compat_ledger`
//! 4. `SourceGraph` — live [`GraphViewKind::ObjectClosure`] (`GRAPH-002`)
//! 5. `SymbolGraph` — live [`GraphViewKind::SymbolImpact`] (`GRAPH-004`)
//! 6. `Ownership` — live [`GraphViewKind::ReviewOwnership`] (`GRAPH-005`)
//! 7. `Search` — bounded deterministic search over visible canonical tree blobs at the pinned commit
//! 8. `TestEvidence` — live [`GraphViewKind::BuildProvenance`] (`GRAPH-006`) + revision-bound [`TestEvidenceRecord`]s
//! 9. `ActivePeers` — live [`GraphViewKind::AgentCoordination`] (`GRAPH-007`) + policy-filtered [`ActivePeerRecord`]s
//! 10. `Obligations` — anchored [`RecoveredEffectJournal`] reconciled against the exact [`IntentRun`]
//!
//! Filtering and authorization always precede source, graph, search, and
//! peer-work disclosure. Missing, malformed, stale, unauthorized, or
//! over-budget sources become explicit typed [`SituationOmissionReason`]s with
//! exact affected action classes — never invented digests or silent fallback to
//! mutable state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use fgit_agent::effect_journal::{EffectJournalPosition, RecoveredEffectJournal};
use fgit_agent::native_tasks::NativeTaskView;
use fgit_agent::{
    AgentSituationReceipt, FrontierRefusal, IntentRun, LogicalTime, RunId, RunReconciliationReport,
    SITUATION_COMPONENT_COUNT, SituationComponent, SituationComponentKind, SituationDelta,
    SituationOmissionReason, SituationRefusal, SituationWorkspace, WorkFrontier, WorkItem,
};
use fgit_crypto::sha256_digest;
use fgit_evidence::compat_ledger::{MatrixSection, ReleaseProfile, TargetStatusBase};
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_commit, parse_tree};
use fgit_object_fabric::ObjectKind;
use fgit_types::{
    GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryAuthorityHeadId, RepositoryId,
};
use fgit_wire::visibility::RefVisibility;

use crate::graph_views::{
    GraphLimits, GraphViewKind, GraphViewRefusal, GraphViewReport, GraphViewRequest,
};
use crate::{NodeRequestContext, OneNode};

/// Stable profile identifier for the live 10-component situation collector.
pub const AGENT_SITUATION_COLLECTOR_PROFILE: &str = "live-agent-situation-collectors-v1";

/// Schema identifier emitted by [`CollectedAgentSituation::to_json_log_line`].
pub const AGENT_SITUATION_LOG_SCHEMA: &str = "frankengit.agent.situation.collection.v1";

const DEFAULT_CLAIMS_PATH: &str = "registries/claims.tsv";
const DEFAULT_COMPAT_LEDGER_PATH: &str = "registries/compatibility_ledger.tsv";
const MAX_TREE_DEPTH: usize = 64;
const MAX_TREE_ENTRIES: usize = 2_048;

/// Closed set of downstream agent action classes gated by component evidence.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AgentActionClass {
    /// Read bounded source/context packets.
    ReadContext,
    /// Assemble work plans and frontiers.
    PlanWork,
    /// Claim or renew a task lease.
    ClaimTask,
    /// Mutate an isolated TreeFS workspace.
    ModifyWorkspace,
    /// Run verification checks against workspace state.
    RunVerification,
    /// Publish canonical repository refs or forge outcomes.
    PublishChange,
}

impl AgentActionClass {
    /// All action classes in deterministic order.
    pub const ALL: [Self; 6] = [
        Self::ReadContext,
        Self::PlanWork,
        Self::ClaimTask,
        Self::ModifyWorkspace,
        Self::RunVerification,
        Self::PublishChange,
    ];

    /// Stable machine label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadContext => "read_context",
            Self::PlanWork => "plan_work",
            Self::ClaimTask => "claim_task",
            Self::ModifyWorkspace => "modify_workspace",
            Self::RunVerification => "run_verification",
            Self::PublishChange => "publish_change",
        }
    }
}

/// Pre-disclosure visibility level granted to a caller for a component family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentDisclosureLevel {
    /// Full authorized observation including structured metadata/hits.
    Authorized,
    /// Commitment and counts only; source text, graph neighbors, search
    /// snippets, and peer-work payloads are redacted before output.
    Redacted,
    /// Denied before reading or probing underlying content; emits
    /// [`SituationOmissionReason::Unauthorized`].
    Denied,
}

impl ComponentDisclosureLevel {
    /// Stable machine label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::Redacted => "redacted",
            Self::Denied => "denied",
        }
    }
}

/// Per-component pre-disclosure policy enforced BEFORE reading source, graph,
/// search, registry, evidence, or peer-work payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentSituationDisclosurePolicy {
    pub task_projection: ComponentDisclosureLevel,
    pub registries: ComponentDisclosureLevel,
    pub source_graph: ComponentDisclosureLevel,
    pub symbol_graph: ComponentDisclosureLevel,
    pub ownership: ComponentDisclosureLevel,
    pub search: ComponentDisclosureLevel,
    pub test_evidence: ComponentDisclosureLevel,
    pub active_peers: ComponentDisclosureLevel,
    pub obligations: ComponentDisclosureLevel,
}

impl AgentSituationDisclosurePolicy {
    /// Full authorized disclosure across all ten components.
    #[must_use]
    pub const fn full_authorized() -> Self {
        Self {
            task_projection: ComponentDisclosureLevel::Authorized,
            registries: ComponentDisclosureLevel::Authorized,
            source_graph: ComponentDisclosureLevel::Authorized,
            symbol_graph: ComponentDisclosureLevel::Authorized,
            ownership: ComponentDisclosureLevel::Authorized,
            search: ComponentDisclosureLevel::Authorized,
            test_evidence: ComponentDisclosureLevel::Authorized,
            active_peers: ComponentDisclosureLevel::Authorized,
            obligations: ComponentDisclosureLevel::Authorized,
        }
    }

    /// Redacted twin: preserves generation commitments and counts without
    /// disclosing private source excerpts, graph neighbors, search hits, or
    /// peer-work payloads.
    #[must_use]
    pub const fn redacted() -> Self {
        Self {
            task_projection: ComponentDisclosureLevel::Redacted,
            registries: ComponentDisclosureLevel::Redacted,
            source_graph: ComponentDisclosureLevel::Redacted,
            symbol_graph: ComponentDisclosureLevel::Redacted,
            ownership: ComponentDisclosureLevel::Redacted,
            search: ComponentDisclosureLevel::Redacted,
            test_evidence: ComponentDisclosureLevel::Redacted,
            active_peers: ComponentDisclosureLevel::Redacted,
            obligations: ComponentDisclosureLevel::Redacted,
        }
    }

    /// Denied twin: refuses before reading source/graph/search/peer content.
    #[must_use]
    pub const fn denied() -> Self {
        Self {
            task_projection: ComponentDisclosureLevel::Denied,
            registries: ComponentDisclosureLevel::Denied,
            source_graph: ComponentDisclosureLevel::Denied,
            symbol_graph: ComponentDisclosureLevel::Denied,
            ownership: ComponentDisclosureLevel::Denied,
            search: ComponentDisclosureLevel::Denied,
            test_evidence: ComponentDisclosureLevel::Denied,
            active_peers: ComponentDisclosureLevel::Denied,
            obligations: ComponentDisclosureLevel::Denied,
        }
    }

    #[must_use]
    pub const fn level_for(&self, kind: SituationComponentKind) -> ComponentDisclosureLevel {
        match kind {
            SituationComponentKind::TaskProjection => self.task_projection,
            SituationComponentKind::ClaimRegistry
            | SituationComponentKind::CompatibilityRegistry => self.registries,
            SituationComponentKind::SourceGraph => self.source_graph,
            SituationComponentKind::SymbolGraph => self.symbol_graph,
            SituationComponentKind::Ownership => self.ownership,
            SituationComponentKind::Search => self.search,
            SituationComponentKind::TestEvidence => self.test_evidence,
            SituationComponentKind::ActivePeers => self.active_peers,
            SituationComponentKind::Obligations => self.obligations,
        }
    }
}

impl Default for AgentSituationDisclosurePolicy {
    fn default() -> Self {
        Self::full_authorized()
    }
}

/// Explicit finite resource budgets checked before allocating or scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentSituationBudgets {
    pub graph_limits: GraphLimits,
    pub max_registry_bytes: usize,
    pub max_search_files: usize,
    pub max_search_bytes: usize,
    pub max_search_results: usize,
    pub max_search_work_units: u64,
    pub max_test_evidence_records: usize,
    pub max_active_peer_records: usize,
}

impl Default for AgentSituationBudgets {
    fn default() -> Self {
        Self {
            graph_limits: GraphLimits {
                nodes: 1_024,
                edges: 8_192,
            },
            max_registry_bytes: 512 * 1024,
            max_search_files: 256,
            max_search_bytes: 2 * 1024 * 1024,
            max_search_results: 64,
            max_search_work_units: 100_000,
            max_test_evidence_records: 128,
            max_active_peer_records: 128,
        }
    }
}

/// Revision-bound test/verification evidence observation supplied for
/// [`SituationComponentKind::TestEvidence`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestEvidenceRecord {
    /// Stable suite or verification lane identifier.
    pub suite_id: String,
    /// Exact repository authority head that this evidence was observed at.
    pub authority_head_id: RepositoryAuthorityHeadId,
    /// Exact canonical Git commit OID that was tested.
    pub commit_oid: GitOid,
    /// Digest of the retained verification evidence artifact/log.
    pub artifact_digest: [u8; 32],
    /// Number of passed assertions.
    pub passed: u32,
    /// Number of failed assertions (non-zero blocks publish eligibility).
    pub failed: u32,
}

/// Policy-visible peer-work record supplied for
/// [`SituationComponentKind::ActivePeers`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivePeerRecord {
    /// Peer run identity.
    pub peer_run_id: RunId,
    /// Authority head the peer observed.
    pub authority_head_id: RepositoryAuthorityHeadId,
    /// Private/scoped peer work summary (NEVER disclosed under Redacted/Denied).
    pub work_scope: String,
    /// Paths reserved by the peer (NEVER disclosed under Redacted/Denied).
    pub reserved_paths: Vec<String>,
}

/// Complete request to collect all ten generation-bound situation components
/// from their live product sources against ONE pinned [`IntentRun`].
#[derive(Clone, Debug)]
pub struct AgentSituationCollectionRequest<'a> {
    pub run: &'a IntentRun,
    pub observed_at: LogicalTime,
    pub principal: Option<PrincipalId>,
    pub target_ref: RefName,
    pub visibility: RefVisibility,
    pub workspace: Option<SituationWorkspace>,
    pub budgets: AgentSituationBudgets,
    pub disclosure: AgentSituationDisclosurePolicy,
    pub changed_paths: Vec<String>,
    pub search_terms: Vec<String>,
    pub claims_registry_path: String,
    pub compat_ledger_path: String,
    pub task_view: Option<&'a NativeTaskView>,
    pub obligations: Option<&'a RecoveredEffectJournal>,
    pub test_evidence: Vec<TestEvidenceRecord>,
    pub active_peers: Vec<ActivePeerRecord>,
}

impl<'a> AgentSituationCollectionRequest<'a> {
    /// Constructs a default-bounded collection request pinned to `run` and `target_ref`.
    #[must_use]
    pub fn new(run: &'a IntentRun, observed_at: LogicalTime, target_ref: RefName) -> Self {
        Self {
            run,
            observed_at,
            principal: None,
            target_ref,
            visibility: RefVisibility::new(),
            workspace: None,
            budgets: AgentSituationBudgets::default(),
            disclosure: AgentSituationDisclosurePolicy::full_authorized(),
            changed_paths: Vec::new(),
            search_terms: Vec::new(),
            claims_registry_path: DEFAULT_CLAIMS_PATH.to_owned(),
            compat_ledger_path: DEFAULT_COMPAT_LEDGER_PATH.to_owned(),
            task_view: None,
            obligations: None,
            test_evidence: Vec::new(),
            active_peers: Vec::new(),
        }
    }
}

/// Typed refusal returned by [`OneNode::collect_agent_situation_in`].
#[derive(Debug)]
pub enum AgentSituationRefusal {
    /// `IntentRun` lacks a complete §4.1 `AuthorityReadReceipt` or mismatches the node repository.
    RunAuthorityBinding(&'static str),
    /// `IntentRun` has already expired at `observed_at`.
    RunExpired {
        expiry: LogicalTime,
        observed_at: LogicalTime,
    },
    /// Live repository authority head changed before or during collection.
    AuthorityHeadChanged {
        expected: RepositoryAuthorityHeadId,
        current: RepositoryAuthorityHeadId,
    },
    /// Request was cancelled or exceeded its deadline.
    Cancelled,
    /// Underlying authority or object storage could not be authenticated.
    AuthorityUnavailable(String),
    /// Supplied effect journal did not match the complete pinned `IntentRun`.
    ObligationsBinding(&'static str),
    /// Receipt construction or refresh monotonicity check failed.
    Situation(SituationRefusal),
}

impl fmt::Display for AgentSituationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunAuthorityBinding(reason) => {
                write!(f, "agent situation run authority binding refused: {reason}")
            }
            Self::RunExpired {
                expiry,
                observed_at,
            } => write!(
                f,
                "agent situation run expired at {} (observed at {})",
                expiry.value(),
                observed_at.value()
            ),
            Self::AuthorityHeadChanged { expected, current } => write!(
                f,
                "agent situation authority head changed: expected {expected}, observed {current}"
            ),
            Self::Cancelled => f.write_str("agent situation collection cancelled"),
            Self::AuthorityUnavailable(msg) => {
                write!(f, "agent situation authority unavailable: {msg}")
            }
            Self::ObligationsBinding(msg) => {
                write!(f, "agent situation obligations binding refused: {msg}")
            }
            Self::Situation(err) => write!(f, "agent situation receipt refused: {err:?}"),
        }
    }
}

impl core::error::Error for AgentSituationRefusal {}

/// Structured disclosed search hit (omitted completely under Redacted/Denied).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SituationSearchHit {
    pub path: String,
    pub blob_oid: GitOid,
    pub matched_terms: Vec<String>,
    pub match_count: u32,
}

/// Structured disclosed peer-work summary (omitted completely under Redacted/Denied).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisclosedPeerSummary {
    pub peer_run_id: RunId,
    pub work_scope: String,
    pub reserved_paths: Vec<String>,
}

/// One entry in the explicit compatible generation vector for a single component.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SituationComponentObservation {
    pub kind: SituationComponentKind,
    pub component: SituationComponent,
    pub disclosure: ComponentDisclosureLevel,
    /// Stable non-secret source position tag (e.g., `commit:<oid>:path:<p>`, `graph-002:<gen>`).
    pub source_position: String,
    /// Item count observed (0 when omitted or denied).
    pub item_count: u64,
    /// Actions explicitly affected/restricted when this component is omitted or degraded.
    pub affected_actions: Vec<AgentActionClass>,
    /// Secret-safe diagnostic note (never contains private file contents or peer scopes).
    pub detail: String,
}

/// Explicit per-action-class eligibility derived from all ten live components.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SituationActionEligibility {
    pub eligible: BTreeSet<AgentActionClass>,
    pub blocked_reasons: BTreeMap<AgentActionClass, Vec<String>>,
}

impl SituationActionEligibility {
    /// Returns `true` iff `action` is currently eligible with zero blocking reasons.
    #[must_use]
    pub fn is_eligible(&self, action: AgentActionClass) -> bool {
        self.eligible.contains(&action)
    }
}

/// Complete generation-bound output of [`OneNode::collect_agent_situation_in`].
#[derive(Clone, Debug)]
pub struct CollectedAgentSituation {
    pub receipt: AgentSituationReceipt,
    pub pinned_commit_oid: Option<GitOid>,
    pub observations: [SituationComponentObservation; SITUATION_COMPONENT_COUNT],
    pub action_eligibility: SituationActionEligibility,
    pub reconciliation: Option<RunReconciliationReport>,
    pub effect_position: Option<EffectJournalPosition>,
    /// Disclosed graph node labels per graph view (empty under Redacted/Denied).
    pub disclosed_graph_nodes: BTreeMap<GraphViewKind, Vec<String>>,
    /// Disclosed search hits (empty under Redacted/Denied).
    pub disclosed_search_hits: Vec<SituationSearchHit>,
    /// Disclosed peer summaries (empty under Redacted/Denied).
    pub disclosed_peers: Vec<DisclosedPeerSummary>,
    /// Disclosed registry row counts (claim_count, compat_row_count).
    pub claim_row_count: u64,
    pub compat_row_count: u64,
    /// Disclosed test evidence totals (passed, failed).
    pub test_passed_total: u64,
    pub test_failed_total: u64,
}

impl CollectedAgentSituation {
    /// Look up one component's detailed observation.
    #[must_use]
    pub fn observation(&self, kind: SituationComponentKind) -> &SituationComponentObservation {
        self.observations
            .iter()
            .find(|obs| obs.kind == kind)
            .expect("observations always contains all 10 SituationComponentKind variants")
    }

    /// Computes a deterministic [`SituationDelta`] from an earlier collected
    /// situation, refusing repository mismatch, authority rollback, and
    /// logical-time rollback.
    pub fn refresh_delta_from(&self, earlier: &Self) -> Result<SituationDelta, SituationRefusal> {
        SituationDelta::between(&earlier.receipt, &self.receipt)
    }

    /// Builds a downstream [`WorkFrontier`] bound to this live
    /// [`AgentSituationReceipt`].
    pub fn build_work_frontier(
        &self,
        items: Vec<WorkItem>,
    ) -> Result<WorkFrontier, FrontierRefusal> {
        WorkFrontier::build(&self.receipt, items)
    }

    /// Emits one secret-safe structured JSON log line binding the authority
    /// head, pinned commit, run ID, `SituationId`, all ten component positions
    /// and states, and action eligibility — never exposing private source text,
    /// search snippets, graph neighbor payloads, or peer work scopes.
    #[must_use]
    pub fn to_json_log_line(&self) -> String {
        let auth = self.receipt.authority_read_receipt();
        let mut out = String::with_capacity(1024);
        let _ = write!(
            out,
            "{{\"schema\":{},\"profile\":{},\"situation_id\":{},\"repository_id\":{},\"authority_head_id\":{},\"authority_generation\":{},\"pinned_commit_oid\":{},\"observed_at\":{},\"observed_count\":{},\"omitted_count\":{},\"components\":[",
            json_quote(AGENT_SITUATION_LOG_SCHEMA),
            json_quote(AGENT_SITUATION_COLLECTOR_PROFILE),
            json_quote(&self.receipt.situation_id().to_string()),
            json_quote(&auth.repository_id().to_string()),
            json_quote(&auth.authority_head_id().to_string()),
            auth.authority_head_generation().get(),
            self.pinned_commit_oid
                .map_or_else(|| "null".to_owned(), |oid| json_quote(&oid.to_string())),
            self.receipt.observed_at().value(),
            self.receipt.observed_component_count(),
            self.receipt.omitted_component_count(),
        );
        for (idx, obs) in self.observations.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let status = if obs.component.is_observed() {
                "observed"
            } else {
                "omitted"
            };
            let commitment_hex = obs
                .component
                .generation_commitment()
                .map_or_else(|| "null".to_owned(), |bytes| json_quote(&hex_32(bytes)));
            let omission_label = obs
                .component
                .omission_reason()
                .map_or_else(|| "null".to_owned(), |r| json_quote(r.label()));
            let _ = write!(
                out,
                "{{\"kind\":{},\"status\":{},\"disclosure\":{},\"source_position\":{},\"item_count\":{},\"commitment\":{},\"omission_reason\":{},\"affected_actions\":[",
                json_quote(obs.kind.label()),
                json_quote(status),
                json_quote(obs.disclosure.label()),
                json_quote(&obs.source_position),
                obs.item_count,
                commitment_hex,
                omission_label,
            );
            for (a_idx, action) in obs.affected_actions.iter().enumerate() {
                if a_idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(action.label()));
            }
            out.push_str("]}");
        }
        out.push_str("],\"eligible_actions\":[");
        for (idx, action) in self.action_eligibility.eligible.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&json_quote(action.label()));
        }
        out.push_str("]}");
        out
    }
}

impl OneNode {
    /// Collects all ten generation-bound agent situation components from their
    /// live product sources against ONE pinned [`IntentRun`] and authenticated
    /// `RepositoryAuthorityHead`.
    ///
    /// Revalidates the live authority head at completion so mid-collection head
    /// advancement refuses cleanly instead of producing a mixed-generation
    /// receipt.
    pub async fn collect_agent_situation_in(
        &self,
        request: &NodeRequestContext,
        input: &AgentSituationCollectionRequest<'_>,
    ) -> Result<CollectedAgentSituation, AgentSituationRefusal> {
        check_live(request)?;

        let authority = input
            .run
            .authority_read_receipt()
            .ok_or(AgentSituationRefusal::RunAuthorityBinding(
                "intent run lacks an authenticated AuthorityReadReceipt",
            ))?
            .clone();
        if authority.repository_id() != self.repository_id {
            return Err(AgentSituationRefusal::RunAuthorityBinding(
                "intent run repository_id differs from node repository_id",
            ));
        }
        if !input.run.is_open_at(input.observed_at) {
            return Err(AgentSituationRefusal::RunExpired {
                expiry: input.run.expiry(),
                observed_at: input.observed_at,
            });
        }
        let run_commitment = input.run.commitment().map_err(|_| {
            AgentSituationRefusal::RunAuthorityBinding("cannot compute IntentRun commitment")
        })?;

        // 1. Pre-disclosure canonical repository read authorization check.
        let repo_read_authorized = match self
            .enforce_graph_read_access_in(request, input.principal)
            .await
        {
            Ok(()) => true,
            Err(GraphViewRefusal::Unauthorized) => false,
            Err(GraphViewRefusal::Cancelled) => return Err(AgentSituationRefusal::Cancelled),
            Err(other) => {
                return Err(AgentSituationRefusal::AuthorityUnavailable(format!(
                    "{other:?}"
                )));
            }
        };
        check_live(request)?;

        // 2. Materialize ONE immutable authenticated authority basis and confirm
        //    it matches the IntentRun's pinned AuthorityReadReceipt exactly.
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?;
        check_live(request)?;
        let live_head = selected.basis().id();
        if live_head != authority.authority_head_id() {
            return Err(AgentSituationRefusal::AuthorityHeadChanged {
                expected: authority.authority_head_id(),
                current: live_head,
            });
        }

        // Resolve the visible pinned commit + tree blobs only if repo read is authorized.
        let canonical_hidden = &selected.snapshot().hidden_refs;
        let ref_visible = !canonical_hidden.hides(input.target_ref.as_bytes())
            && !input.visibility.hides(input.target_ref.as_bytes());
        let closure_objects = selected.selected_closure().closure().objects();
        let pinned_commit_oid = if repo_read_authorized && ref_visible {
            selected
                .snapshot()
                .refs
                .get(&input.target_ref)
                .copied()
                .filter(|oid| !oid.is_zero() && closure_objects.contains(oid))
        } else {
            None
        };
        let tree_blobs = if let Some(commit_oid) = pinned_commit_oid {
            self.collect_commit_tree_blobs(request, commit_oid, closure_objects)?
        } else {
            BTreeMap::new()
        };

        let mut disclosed_graph_nodes: BTreeMap<GraphViewKind, Vec<String>> = BTreeMap::new();

        // Component 1: TaskProjection
        let obs_task = collect_task_projection(
            live_head,
            self.repository_id,
            repo_read_authorized,
            input.disclosure.task_projection,
            input.task_view,
        );

        // Component 2: ClaimRegistry
        let (obs_claims, claim_row_count) = self.collect_claim_registry(
            request,
            live_head,
            repo_read_authorized,
            pinned_commit_oid,
            &tree_blobs,
            &input.claims_registry_path,
            input.budgets.max_registry_bytes,
            input.disclosure.registries,
        )?;

        // Component 3: CompatibilityRegistry
        let (obs_compat, compat_row_count) = self.collect_compat_registry(
            request,
            live_head,
            repo_read_authorized,
            pinned_commit_oid,
            &tree_blobs,
            &input.compat_ledger_path,
            input.budgets.max_registry_bytes,
            input.disclosure.registries,
        )?;

        // Component 4: SourceGraph (GRAPH-002)
        let obs_source_graph = self
            .collect_graph_component(
                request,
                SituationComponentKind::SourceGraph,
                GraphViewKind::ObjectClosure,
                live_head,
                input.principal,
                &input.visibility,
                input.budgets.graph_limits,
                &[],
                input.disclosure.source_graph,
                &mut disclosed_graph_nodes,
            )
            .await?;

        // Component 5: SymbolGraph (GRAPH-004)
        let obs_symbol_graph = self
            .collect_graph_component(
                request,
                SituationComponentKind::SymbolGraph,
                GraphViewKind::SymbolImpact,
                live_head,
                input.principal,
                &input.visibility,
                input.budgets.graph_limits,
                &input.changed_paths,
                input.disclosure.symbol_graph,
                &mut disclosed_graph_nodes,
            )
            .await?;

        // Component 6: Ownership (GRAPH-005)
        let obs_ownership = self
            .collect_graph_component(
                request,
                SituationComponentKind::Ownership,
                GraphViewKind::ReviewOwnership,
                live_head,
                input.principal,
                &input.visibility,
                input.budgets.graph_limits,
                &input.changed_paths,
                input.disclosure.ownership,
                &mut disclosed_graph_nodes,
            )
            .await?;

        // Component 7: Search (consults persisted fgit-graph::lexical generation
        // first when current, falling back to bounded deterministic canonical tree scan)
        let (obs_search, disclosed_search_hits) = self
            .collect_search_component(
                request,
                live_head,
                &input.target_ref,
                repo_read_authorized,
                pinned_commit_oid,
                &tree_blobs,
                &input.search_terms,
                input.budgets,
                input.disclosure.search,
            )
            .await?;

        // Component 8: TestEvidence (GRAPH-006 + revision-bound test evidence records)
        let (obs_test_evidence, test_passed_total, test_failed_total) = self
            .collect_test_evidence_component(
                request,
                live_head,
                pinned_commit_oid,
                input.principal,
                &input.visibility,
                input.budgets,
                input.disclosure.test_evidence,
                &input.test_evidence,
                &mut disclosed_graph_nodes,
            )
            .await?;

        // Component 9: ActivePeers (GRAPH-007 + policy-filtered peer work records)
        let (obs_active_peers, disclosed_peers) = self
            .collect_active_peers_component(
                request,
                live_head,
                input.principal,
                &input.visibility,
                input.budgets,
                input.disclosure.active_peers,
                &input.active_peers,
                &mut disclosed_graph_nodes,
            )
            .await?;

        // Component 10: Obligations (anchored RecoveredEffectJournal)
        let (obs_obligations, reconciliation, effect_position) = collect_obligations_component(
            live_head,
            repo_read_authorized,
            input.run,
            run_commitment.as_bytes(),
            input.observed_at,
            input.disclosure.obligations,
            input.obligations,
        )?;

        // 3. Post-read authority revalidation: guarantee head did not advance mid-collection.
        check_live(request)?;
        let post_head = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?;
        let post_head_id = fgit_authority::authority_head_identity(
            &post_head
                .body()
                .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?,
        )
        .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?;
        if post_head_id != live_head {
            return Err(AgentSituationRefusal::AuthorityHeadChanged {
                expected: live_head,
                current: post_head_id,
            });
        }

        let observations = [
            obs_task,
            obs_claims,
            obs_compat,
            obs_source_graph,
            obs_symbol_graph,
            obs_ownership,
            obs_search,
            obs_test_evidence,
            obs_active_peers,
            obs_obligations,
        ];
        let components = observations.each_ref().map(|obs| obs.component);
        let receipt = AgentSituationReceipt::build(
            authority,
            Some(input.run),
            input.workspace,
            input.observed_at,
            components,
        )
        .map_err(AgentSituationRefusal::Situation)?;

        let action_eligibility =
            compute_action_eligibility(&observations, reconciliation.as_ref(), test_failed_total);

        Ok(CollectedAgentSituation {
            receipt,
            pinned_commit_oid,
            observations,
            action_eligibility,
            reconciliation,
            effect_position,
            disclosed_graph_nodes,
            disclosed_search_hits,
            disclosed_peers,
            claim_row_count,
            compat_row_count,
            test_passed_total,
            test_failed_total,
        })
    }

    fn collect_commit_tree_blobs(
        &self,
        request: &NodeRequestContext,
        commit_oid: GitOid,
        closure: &BTreeSet<GitOid>,
    ) -> Result<BTreeMap<String, GitOid>, AgentSituationRefusal> {
        check_live(request)?;
        let mut parse_limits = ParseLimits::default();
        parse_limits.tree_reference_bytes = match self.object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        };
        parse_limits.max_object_bytes =
            usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX);
        let Ok(verified) = self.read_git_object(commit_oid) else {
            return Ok(BTreeMap::new());
        };
        if verified.envelope().object_kind() != ObjectKind::Commit {
            return Ok(BTreeMap::new());
        }
        let Ok(commit) = parse_commit(
            verified.payload(),
            AcceptanceProfile::GitCompatibleImport,
            &parse_limits,
        ) else {
            return Ok(BTreeMap::new());
        };
        let Some(tree_oid) = commit
            .tree_reference()
            .and_then(|hex| parse_oid_hex(self.object_format, hex))
        else {
            return Ok(BTreeMap::new());
        };

        let mut out = BTreeMap::new();
        let mut stack = vec![(tree_oid, String::new(), 0_usize)];
        while let Some((dir_oid, prefix, depth)) = stack.pop() {
            check_live(request)?;
            if depth >= MAX_TREE_DEPTH
                || out.len() >= MAX_TREE_ENTRIES
                || !closure.contains(&dir_oid)
            {
                continue;
            }
            let Ok(tree_obj) = self.read_git_object(dir_oid) else {
                continue;
            };
            if tree_obj.envelope().object_kind() != ObjectKind::Tree {
                continue;
            }
            let Ok(entries) = parse_tree(
                tree_obj.payload(),
                AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            ) else {
                continue;
            };
            for entry in entries {
                if out.len() >= MAX_TREE_ENTRIES {
                    break;
                }
                let Some(child_oid) = parse_oid_raw(self.object_format, &entry.object_id) else {
                    continue;
                };
                let name = String::from_utf8_lossy(&entry.name);
                let full_path = if prefix.is_empty() {
                    name.into_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                if entry.is_tree() {
                    stack.push((child_oid, full_path, depth + 1));
                } else if closure.contains(&child_oid) {
                    out.insert(full_path, child_oid);
                }
            }
        }
        Ok(out)
    }

    fn collect_claim_registry(
        &self,
        request: &NodeRequestContext,
        head_id: RepositoryAuthorityHeadId,
        repo_read_authorized: bool,
        pinned_commit_oid: Option<GitOid>,
        tree_blobs: &BTreeMap<String, GitOid>,
        registry_path: &str,
        max_bytes: usize,
        disclosure: ComponentDisclosureLevel,
    ) -> Result<(SituationComponentObservation, u64), AgentSituationRefusal> {
        check_live(request)?;
        let kind = SituationComponentKind::ClaimRegistry;
        if !repo_read_authorized || disclosure == ComponentDisclosureLevel::Denied {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::Unauthorized,
                    disclosure,
                    "claim_registry:unauthorized".to_owned(),
                    "pre-disclosure authorization denied",
                ),
                0,
            ));
        }
        let Some(commit_oid) = pinned_commit_oid else {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    disclosure,
                    "claim_registry:no_visible_commit".to_owned(),
                    "target ref has no visible pinned commit",
                ),
                0,
            ));
        };
        let Some(&blob_oid) = tree_blobs.get(registry_path) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:path:{registry_path}:missing")
            } else {
                format!("commit:{commit_oid}:claim_registry:missing:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    disclosure,
                    pos,
                    "claim registry file absent from pinned tree",
                ),
                0,
            ));
        };
        let verified = self
            .read_git_object(blob_oid)
            .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?;
        if verified.envelope().object_kind() != ObjectKind::Blob {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:non_blob")
            } else {
                format!("commit:{commit_oid}:claim_registry:non_blob:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "claim registry entry is not a Git blob",
                ),
                0,
            ));
        }
        let bytes = verified.payload();
        if bytes.len() > max_bytes {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:oversized")
            } else {
                format!("commit:{commit_oid}:claim_registry:oversized:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::BudgetExceeded,
                    disclosure,
                    pos,
                    "claim registry exceeds max_registry_bytes budget",
                ),
                0,
            ));
        }
        let Ok(text) = core::str::from_utf8(bytes) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:invalid_utf8")
            } else {
                format!("commit:{commit_oid}:claim_registry:invalid_utf8:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "claim registry is not valid UTF-8",
                ),
                0,
            ));
        };
        let Some((row_count, canonical_digest)) = parse_claims_tsv(text) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:malformed_tsv")
            } else {
                format!("commit:{commit_oid}:claim_registry:malformed_tsv:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "claim registry TSV header or rows failed validation",
                ),
                0,
            ));
        };
        let commitment = domain_commit(
            b"frankengit/agent-situation/claim-registry/v1\0",
            &[
                head_id.as_internal_object_id().digest().as_bytes(),
                commit_oid.as_bytes(),
                blob_oid.as_bytes(),
                &canonical_digest,
                &row_count.to_be_bytes(),
            ],
        );
        let pos = if disclosure == ComponentDisclosureLevel::Authorized {
            format!("commit:{commit_oid}:path:{registry_path}:blob:{blob_oid}")
        } else {
            format!("commit:{commit_oid}:claim_registry:redacted")
        };
        Ok((
            SituationComponentObservation {
                kind,
                component: SituationComponent::observed(kind, head_id, commitment),
                disclosure,
                source_position: pos,
                item_count: row_count,
                affected_actions: Vec::new(),
                detail: format!("parsed {row_count} claim registry rows"),
            },
            row_count,
        ))
    }

    fn collect_compat_registry(
        &self,
        request: &NodeRequestContext,
        head_id: RepositoryAuthorityHeadId,
        repo_read_authorized: bool,
        pinned_commit_oid: Option<GitOid>,
        tree_blobs: &BTreeMap<String, GitOid>,
        ledger_path: &str,
        max_bytes: usize,
        disclosure: ComponentDisclosureLevel,
    ) -> Result<(SituationComponentObservation, u64), AgentSituationRefusal> {
        check_live(request)?;
        let kind = SituationComponentKind::CompatibilityRegistry;
        if !repo_read_authorized || disclosure == ComponentDisclosureLevel::Denied {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::Unauthorized,
                    disclosure,
                    "compatibility_registry:unauthorized".to_owned(),
                    "pre-disclosure authorization denied",
                ),
                0,
            ));
        }
        let Some(commit_oid) = pinned_commit_oid else {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    disclosure,
                    "compatibility_registry:no_visible_commit".to_owned(),
                    "target ref has no visible pinned commit",
                ),
                0,
            ));
        };
        let Some(&blob_oid) = tree_blobs.get(ledger_path) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:path:{ledger_path}:missing")
            } else {
                format!("commit:{commit_oid}:compatibility_registry:missing:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    disclosure,
                    pos,
                    "compatibility ledger file absent from pinned tree",
                ),
                0,
            ));
        };
        let verified = self
            .read_git_object(blob_oid)
            .map_err(|err| AgentSituationRefusal::AuthorityUnavailable(err.to_string()))?;
        if verified.envelope().object_kind() != ObjectKind::Blob {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:non_blob")
            } else {
                format!("commit:{commit_oid}:compatibility_registry:non_blob:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "compatibility ledger entry is not a Git blob",
                ),
                0,
            ));
        }
        let bytes = verified.payload();
        if bytes.len() > max_bytes {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:oversized")
            } else {
                format!("commit:{commit_oid}:compatibility_registry:oversized:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::BudgetExceeded,
                    disclosure,
                    pos,
                    "compatibility ledger exceeds max_registry_bytes budget",
                ),
                0,
            ));
        }
        let Ok(text) = core::str::from_utf8(bytes) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:invalid_utf8")
            } else {
                format!("commit:{commit_oid}:compatibility_registry:invalid_utf8:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "compatibility ledger is not valid UTF-8",
                ),
                0,
            ));
        };
        let Some((row_count, canonical_digest)) = parse_compat_ledger_tsv(text) else {
            let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                format!("commit:{commit_oid}:blob:{blob_oid}:malformed_ledger")
            } else {
                format!("commit:{commit_oid}:compatibility_registry:malformed_ledger:redacted")
            };
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::ProjectionFailed,
                    disclosure,
                    pos,
                    "compatibility ledger TSV failed fgit_evidence::compat_ledger validation",
                ),
                0,
            ));
        };
        let commitment = domain_commit(
            b"frankengit/agent-situation/compatibility-registry/v1\0",
            &[
                head_id.as_internal_object_id().digest().as_bytes(),
                commit_oid.as_bytes(),
                blob_oid.as_bytes(),
                &canonical_digest,
                &row_count.to_be_bytes(),
            ],
        );
        let pos = if disclosure == ComponentDisclosureLevel::Authorized {
            format!("commit:{commit_oid}:path:{ledger_path}:blob:{blob_oid}")
        } else {
            format!("commit:{commit_oid}:compatibility_registry:redacted")
        };
        Ok((
            SituationComponentObservation {
                kind,
                component: SituationComponent::observed(kind, head_id, commitment),
                disclosure,
                source_position: pos,
                item_count: row_count,
                affected_actions: Vec::new(),
                detail: format!("parsed {row_count} compatibility ledger rows"),
            },
            row_count,
        ))
    }

    async fn collect_graph_component(
        &self,
        request: &NodeRequestContext,
        kind: SituationComponentKind,
        view: GraphViewKind,
        head_id: RepositoryAuthorityHeadId,
        principal: Option<PrincipalId>,
        visibility: &RefVisibility,
        limits: GraphLimits,
        changed_paths: &[String],
        disclosure: ComponentDisclosureLevel,
        disclosed_nodes: &mut BTreeMap<GraphViewKind, Vec<String>>,
    ) -> Result<SituationComponentObservation, AgentSituationRefusal> {
        check_live(request)?;
        if disclosure == ComponentDisclosureLevel::Denied {
            return Ok(omitted_observation(
                kind,
                SituationOmissionReason::Unauthorized,
                disclosure,
                format!("{}:unauthorized", view.slug()),
                "pre-disclosure graph access denied",
            ));
        }
        let mut query = GraphViewRequest::new(view, principal)
            .with_expected_head(head_id)
            .with_visibility(visibility.clone())
            .with_limits(limits);
        if !changed_paths.is_empty() {
            query = query.with_changed_paths(changed_paths.to_vec());
        }
        match self.read_graph_view_in(request, &query).await {
            Ok(report) => {
                let commitment = commit_graph_report(view, head_id, &report);
                let item_count = u64::try_from(report.nodes.len()).unwrap_or(u64::MAX);
                if disclosure == ComponentDisclosureLevel::Authorized {
                    let labels: Vec<String> = report
                        .nodes
                        .iter()
                        .map(|n| format!("{}:{}", n.kind, n.label))
                        .collect();
                    disclosed_nodes.insert(view, labels);
                }
                Ok(SituationComponentObservation {
                    kind,
                    component: SituationComponent::observed(kind, head_id, commitment),
                    disclosure,
                    source_position: format!("{}:gen:{}", view.slug(), report.graph_generation_id),
                    item_count,
                    affected_actions: Vec::new(),
                    detail: format!(
                        "{} nodes={} edges={}",
                        view.registry_id(),
                        report.nodes.len(),
                        report.edges.len()
                    ),
                })
            }
            Err(GraphViewRefusal::Unauthorized) => Ok(omitted_observation(
                kind,
                SituationOmissionReason::Unauthorized,
                disclosure,
                format!("{}:unauthorized", view.slug()),
                "repository read authorization refused graph view",
            )),
            Err(GraphViewRefusal::StaleAuthorityHead { expected, current }) => {
                Err(AgentSituationRefusal::AuthorityHeadChanged { expected, current })
            }
            Err(GraphViewRefusal::ResourceLimit { .. }) => Ok(omitted_observation(
                kind,
                SituationOmissionReason::BudgetExceeded,
                disclosure,
                format!("{}:budget_exceeded", view.slug()),
                "graph node/edge budget exceeded",
            )),
            Err(GraphViewRefusal::Cancelled) => Err(AgentSituationRefusal::Cancelled),
            Err(other) => Ok(omitted_observation(
                kind,
                SituationOmissionReason::ProjectionFailed,
                disclosure,
                format!("{}:projection_failed", view.slug()),
                &format!("graph view failed: {other:?}"),
            )),
        }
    }

    async fn collect_search_component(
        &self,
        request: &NodeRequestContext,
        head_id: RepositoryAuthorityHeadId,
        target_ref: &RefName,
        repo_read_authorized: bool,
        pinned_commit_oid: Option<GitOid>,
        tree_blobs: &BTreeMap<String, GitOid>,
        terms: &[String],
        budgets: AgentSituationBudgets,
        disclosure: ComponentDisclosureLevel,
    ) -> Result<(SituationComponentObservation, Vec<SituationSearchHit>), AgentSituationRefusal>
    {
        check_live(request)?;
        let kind = SituationComponentKind::Search;
        if !repo_read_authorized || disclosure == ComponentDisclosureLevel::Denied {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::Unauthorized,
                    disclosure,
                    "search:unauthorized".to_owned(),
                    "pre-disclosure search authorization denied",
                ),
                Vec::new(),
            ));
        }
        let Some(commit_oid) = pinned_commit_oid else {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    disclosure,
                    "search:no_visible_commit".to_owned(),
                    "target ref has no visible pinned commit",
                ),
                Vec::new(),
            ));
        };
        if budgets.max_search_files == 0
            || budgets.max_search_bytes == 0
            || budgets.max_search_results == 0
            || budgets.max_search_work_units == 0
        {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::BudgetExceeded,
                    disclosure,
                    format!("commit:{commit_oid}:search:zero_budget"),
                    "search resource budget exhausted",
                ),
                Vec::new(),
            ));
        }

        let normalized_terms: Vec<String> = terms
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut scanned_files = 0_usize;
        let mut scanned_bytes = 0_usize;
        let mut work_units = 0_u64;
        let mut hits: Vec<SituationSearchHit> = Vec::new();
        let mut digest_preimage = Vec::new();
        digest_preimage.extend_from_slice(b"frankengit/agent-situation/search/v1\0");
        digest_preimage.extend_from_slice(head_id.as_internal_object_id().digest().as_bytes());
        digest_preimage.extend_from_slice(commit_oid.as_bytes());
        for term in &normalized_terms {
            digest_preimage.extend_from_slice(term.as_bytes());
            digest_preimage.push(0);
        }

        // Prefer persisted current `fgit-graph::lexical` index generation when
        // available for this exact `(head_id, target_ref, commit_oid)` rather
        // than performing a raw lowercase blob scan.
        if !normalized_terms.is_empty() {
            let term_bytes: Vec<Vec<u8>> = normalized_terms
                .iter()
                .map(|t| t.as_bytes().to_vec())
                .collect();
            let query_limits = fgit_graph::lexical::LexicalQueryLimits {
                max_results: budgets.max_search_results.clamp(1, 100),
                max_work: budgets.max_search_work_units.max(1),
            };
            let read_limits = fgit_graph::lexical::LexicalReadLimits::default();
            if let Ok(lexical_query) = fgit_graph::lexical::LexicalQuery::new(
                fgit_graph::lexical::LexicalChannel::Content,
                &term_bytes,
                &[],
            ) && let Ok(report) = Box::pin(self.search_source_index_local_in(
                request,
                target_ref,
                Some(head_id),
                Some(commit_oid),
                None,
                None,
                &lexical_query,
                None,
                query_limits,
                read_limits,
            ))
            .await
            {
                let mut indexed_hits = Vec::with_capacity(report.results.hits.len());
                for hit in &report.results.hits {
                    let path_str = String::from_utf8_lossy(&hit.path).into_owned();
                    let count = u32::try_from(hit.spans.len().max(1)).unwrap_or(u32::MAX);
                    digest_preimage.extend_from_slice(path_str.as_bytes());
                    digest_preimage.push(0);
                    digest_preimage.extend_from_slice(hit.blob.as_bytes());
                    digest_preimage.extend_from_slice(&count.to_be_bytes());
                    indexed_hits.push(SituationSearchHit {
                        path: path_str,
                        blob_oid: hit.blob,
                        matched_terms: normalized_terms.clone(),
                        match_count: count,
                    });
                }
                let commitment = sha256_digest(&digest_preimage);
                let hit_count = u64::try_from(indexed_hits.len()).unwrap_or(u64::MAX);
                let disclosed = if disclosure == ComponentDisclosureLevel::Authorized {
                    indexed_hits
                } else {
                    Vec::new()
                };
                let gen_num = report.generation.authority_generation.get();
                let pos = format!("commit:{commit_oid}:lexical_index_generation:{gen_num}");
                return Ok((
                    SituationComponentObservation {
                        kind,
                        component: SituationComponent::observed(kind, head_id, commitment),
                        disclosure,
                        source_position: pos,
                        item_count: hit_count,
                        affected_actions: Vec::new(),
                        detail: format!(
                            "persisted lexical generation {gen_num}: {hit_count} matching files ({} indexed docs)",
                            report.indexed_documents
                        ),
                    },
                    disclosed,
                ));
            }
        }

        for (path, &blob_oid) in tree_blobs {
            check_live(request)?;
            scanned_files += 1;
            if scanned_files > budgets.max_search_files {
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::BudgetExceeded,
                        disclosure,
                        format!("commit:{commit_oid}:search:file_budget"),
                        "search exceeded max_search_files budget",
                    ),
                    Vec::new(),
                ));
            }
            let Ok(verified) = self.read_git_object(blob_oid) else {
                continue;
            };
            if verified.envelope().object_kind() != ObjectKind::Blob {
                continue;
            }
            let payload = verified.payload();
            scanned_bytes = scanned_bytes.saturating_add(payload.len());
            if scanned_bytes > budgets.max_search_bytes {
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::BudgetExceeded,
                        disclosure,
                        format!("commit:{commit_oid}:search:byte_budget"),
                        "search exceeded max_search_bytes budget",
                    ),
                    Vec::new(),
                ));
            }
            work_units = work_units.saturating_add(
                u64::try_from(payload.len().max(1)).unwrap_or(u64::MAX)
                    * u64::try_from(normalized_terms.len().max(1)).unwrap_or(1),
            );
            if work_units > budgets.max_search_work_units {
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::BudgetExceeded,
                        disclosure,
                        format!("commit:{commit_oid}:search:work_budget"),
                        "search exceeded max_search_work_units budget",
                    ),
                    Vec::new(),
                ));
            }
            if normalized_terms.is_empty() {
                digest_preimage.extend_from_slice(path.as_bytes());
                digest_preimage.push(0);
                digest_preimage.extend_from_slice(blob_oid.as_bytes());
                continue;
            }
            let Ok(text) = core::str::from_utf8(payload) else {
                continue;
            };
            let lowered = text.to_ascii_lowercase();
            let mut matched = Vec::new();
            let mut count = 0_u32;
            for term in &normalized_terms {
                let occurrences = lowered.matches(term.as_str()).count();
                if occurrences > 0 {
                    matched.push(term.clone());
                    count = count.saturating_add(u32::try_from(occurrences).unwrap_or(u32::MAX));
                }
            }
            if !matched.is_empty() {
                if hits.len() >= budgets.max_search_results {
                    return Ok((
                        omitted_observation(
                            kind,
                            SituationOmissionReason::BudgetExceeded,
                            disclosure,
                            format!("commit:{commit_oid}:search:result_budget"),
                            "search exceeded max_search_results budget",
                        ),
                        Vec::new(),
                    ));
                }
                digest_preimage.extend_from_slice(path.as_bytes());
                digest_preimage.push(0);
                digest_preimage.extend_from_slice(blob_oid.as_bytes());
                digest_preimage.extend_from_slice(&count.to_be_bytes());
                hits.push(SituationSearchHit {
                    path: path.clone(),
                    blob_oid,
                    matched_terms: matched,
                    match_count: count,
                });
            }
        }

        let commitment = sha256_digest(&digest_preimage);
        let hit_count = u64::try_from(hits.len()).unwrap_or(u64::MAX);
        let disclosed = if disclosure == ComponentDisclosureLevel::Authorized {
            hits
        } else {
            Vec::new()
        };
        let pos = format!("commit:{commit_oid}:search:scanned_files:{scanned_files}");
        Ok((
            SituationComponentObservation {
                kind,
                component: SituationComponent::observed(kind, head_id, commitment),
                disclosure,
                source_position: pos,
                item_count: hit_count,
                affected_actions: Vec::new(),
                detail: format!(
                    "scanned {scanned_files} visible blobs, {hit_count} matching files"
                ),
            },
            disclosed,
        ))
    }

    async fn collect_test_evidence_component(
        &self,
        request: &NodeRequestContext,
        head_id: RepositoryAuthorityHeadId,
        pinned_commit_oid: Option<GitOid>,
        principal: Option<PrincipalId>,
        visibility: &RefVisibility,
        budgets: AgentSituationBudgets,
        disclosure: ComponentDisclosureLevel,
        records: &[TestEvidenceRecord],
        disclosed_nodes: &mut BTreeMap<GraphViewKind, Vec<String>>,
    ) -> Result<(SituationComponentObservation, u64, u64), AgentSituationRefusal> {
        check_live(request)?;
        let kind = SituationComponentKind::TestEvidence;
        if disclosure == ComponentDisclosureLevel::Denied {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::Unauthorized,
                    disclosure,
                    "test_evidence:unauthorized".to_owned(),
                    "pre-disclosure test evidence access denied",
                ),
                0,
                0,
            ));
        }
        if records.len() > budgets.max_test_evidence_records {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::BudgetExceeded,
                    disclosure,
                    "test_evidence:budget_exceeded".to_owned(),
                    "test evidence record count exceeded max_test_evidence_records",
                ),
                0,
                0,
            ));
        }

        // Read GRAPH-006 (BuildProvenance) at the pinned head.
        let graph_obs = self
            .collect_graph_component(
                request,
                kind,
                GraphViewKind::BuildProvenance,
                head_id,
                principal,
                visibility,
                budgets.graph_limits,
                &[],
                disclosure,
                disclosed_nodes,
            )
            .await?;
        let Some(graph_commit) = graph_obs.component.generation_commitment() else {
            return Ok((graph_obs, 0, 0));
        };

        // Validate every supplied revision-bound test record against the exact
        // pinned head AND commit OID: stale revisions emit SituationOmissionReason::Stale!
        let mut sorted: Vec<&TestEvidenceRecord> = records.iter().collect();
        sorted.sort_by(|a, b| {
            a.suite_id
                .cmp(&b.suite_id)
                .then_with(|| a.artifact_digest.cmp(&b.artifact_digest))
        });

        let mut passed_total = 0_u64;
        let mut failed_total = 0_u64;
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"frankengit/agent-situation/test-evidence/v1\0");
        preimage.extend_from_slice(&graph_commit);
        for rec in &sorted {
            if rec.authority_head_id != head_id {
                let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                    format!("test_evidence:stale_head:{}", rec.suite_id)
                } else {
                    "test_evidence:stale_head:redacted".to_owned()
                };
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::Stale,
                        disclosure,
                        pos,
                        "test evidence record is bound to a different authority head",
                    ),
                    0,
                    0,
                ));
            }
            if let Some(expected_commit) = pinned_commit_oid
                && rec.commit_oid != expected_commit
            {
                let pos = if disclosure == ComponentDisclosureLevel::Authorized {
                    format!("test_evidence:stale_commit:{}", rec.suite_id)
                } else {
                    "test_evidence:stale_commit:redacted".to_owned()
                };
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::Stale,
                        disclosure,
                        pos,
                        "test evidence record targets a stale Git commit revision",
                    ),
                    0,
                    0,
                ));
            }
            passed_total = passed_total.saturating_add(u64::from(rec.passed));
            failed_total = failed_total.saturating_add(u64::from(rec.failed));
            preimage.extend_from_slice(rec.suite_id.as_bytes());
            preimage.push(0);
            preimage.extend_from_slice(rec.commit_oid.as_bytes());
            preimage.extend_from_slice(&rec.artifact_digest);
            preimage.extend_from_slice(&rec.passed.to_be_bytes());
            preimage.extend_from_slice(&rec.failed.to_be_bytes());
        }

        let commitment = sha256_digest(&preimage);
        let affected_actions = if failed_total > 0 {
            vec![AgentActionClass::PublishChange]
        } else {
            Vec::new()
        };
        let item_count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
        Ok((
            SituationComponentObservation {
                kind,
                component: SituationComponent::observed(kind, head_id, commitment),
                disclosure,
                source_position: format!("{}:records:{}", graph_obs.source_position, sorted.len()),
                item_count,
                affected_actions,
                detail: format!(
                    "verified {} revision-bound test records (passed={passed_total}, failed={failed_total})",
                    sorted.len()
                ),
            },
            passed_total,
            failed_total,
        ))
    }

    async fn collect_active_peers_component(
        &self,
        request: &NodeRequestContext,
        head_id: RepositoryAuthorityHeadId,
        principal: Option<PrincipalId>,
        visibility: &RefVisibility,
        budgets: AgentSituationBudgets,
        disclosure: ComponentDisclosureLevel,
        records: &[ActivePeerRecord],
        disclosed_nodes: &mut BTreeMap<GraphViewKind, Vec<String>>,
    ) -> Result<(SituationComponentObservation, Vec<DisclosedPeerSummary>), AgentSituationRefusal>
    {
        check_live(request)?;
        let kind = SituationComponentKind::ActivePeers;
        if disclosure == ComponentDisclosureLevel::Denied {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::Unauthorized,
                    disclosure,
                    "active_peers:unauthorized".to_owned(),
                    "pre-disclosure active peer observation denied",
                ),
                Vec::new(),
            ));
        }
        if records.len() > budgets.max_active_peer_records {
            return Ok((
                omitted_observation(
                    kind,
                    SituationOmissionReason::BudgetExceeded,
                    disclosure,
                    "active_peers:budget_exceeded".to_owned(),
                    "active peer count exceeded max_active_peer_records",
                ),
                Vec::new(),
            ));
        }

        let graph_obs = self
            .collect_graph_component(
                request,
                kind,
                GraphViewKind::AgentCoordination,
                head_id,
                principal,
                visibility,
                budgets.graph_limits,
                &[],
                disclosure,
                disclosed_nodes,
            )
            .await?;
        let Some(graph_commit) = graph_obs.component.generation_commitment() else {
            return Ok((graph_obs, Vec::new()));
        };

        let mut sorted: Vec<&ActivePeerRecord> = records.iter().collect();
        sorted.sort_by_key(|r| r.peer_run_id);

        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"frankengit/agent-situation/active-peers/v1\0");
        preimage.extend_from_slice(&graph_commit);
        let mut disclosed = Vec::new();
        for rec in &sorted {
            if rec.authority_head_id != head_id {
                return Ok((
                    omitted_observation(
                        kind,
                        SituationOmissionReason::Stale,
                        disclosure,
                        format!("active_peers:stale_head:{}", rec.peer_run_id),
                        "peer observation is bound to a different authority head",
                    ),
                    Vec::new(),
                ));
            }
            preimage.extend_from_slice(&rec.peer_run_id.value().to_be_bytes());
            preimage.extend_from_slice(rec.work_scope.as_bytes());
            preimage.push(0);
            let mut paths = rec.reserved_paths.clone();
            paths.sort();
            for p in &paths {
                preimage.extend_from_slice(p.as_bytes());
                preimage.push(0);
            }
            if disclosure == ComponentDisclosureLevel::Authorized {
                disclosed.push(DisclosedPeerSummary {
                    peer_run_id: rec.peer_run_id,
                    work_scope: rec.work_scope.clone(),
                    reserved_paths: paths,
                });
            }
        }

        let commitment = sha256_digest(&preimage);
        let item_count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
        Ok((
            SituationComponentObservation {
                kind,
                component: SituationComponent::observed(kind, head_id, commitment),
                disclosure,
                source_position: format!("{}:peers:{}", graph_obs.source_position, sorted.len()),
                item_count,
                affected_actions: Vec::new(),
                detail: format!("observed {} active peer runs", sorted.len()),
            },
            disclosed,
        ))
    }
}

fn collect_task_projection(
    head_id: RepositoryAuthorityHeadId,
    repo_id: RepositoryId,
    repo_read_authorized: bool,
    disclosure: ComponentDisclosureLevel,
    task_view: Option<&NativeTaskView>,
) -> SituationComponentObservation {
    let kind = SituationComponentKind::TaskProjection;
    if !repo_read_authorized || disclosure == ComponentDisclosureLevel::Denied {
        return omitted_observation(
            kind,
            SituationOmissionReason::Unauthorized,
            disclosure,
            "task_projection:unauthorized".to_owned(),
            "pre-disclosure task projection denied",
        );
    }
    let Some(view) = task_view else {
        return omitted_observation(
            kind,
            SituationOmissionReason::NotAvailable,
            disclosure,
            "task_projection:not_available".to_owned(),
            "no pinned native task view supplied",
        );
    };
    if view.repository != repo_id
        || view.snapshot.authority_read_receipt().authority_head_id() != head_id
    {
        return omitted_observation(
            kind,
            SituationOmissionReason::Stale,
            disclosure,
            format!(
                "task_projection:stale_head:entries:{}",
                view.position.entries
            ),
            "task projection is bound to a different repository or authority head",
        );
    }
    let commitment = *view.snapshot.generation();
    SituationComponentObservation {
        kind,
        component: SituationComponent::observed(kind, head_id, commitment),
        disclosure,
        source_position: format!(
            "native_task:entries:{}:bytes:{}",
            view.position.entries, view.position.bytes
        ),
        item_count: view.position.entries,
        affected_actions: Vec::new(),
        detail: "observed native task projection at pinned authority head".to_owned(),
    }
}

fn collect_obligations_component(
    head_id: RepositoryAuthorityHeadId,
    repo_read_authorized: bool,
    run: &IntentRun,
    run_commitment: &[u8],
    observed_at: LogicalTime,
    disclosure: ComponentDisclosureLevel,
    journal: Option<&RecoveredEffectJournal>,
) -> Result<
    (
        SituationComponentObservation,
        Option<RunReconciliationReport>,
        Option<EffectJournalPosition>,
    ),
    AgentSituationRefusal,
> {
    let kind = SituationComponentKind::Obligations;
    if !repo_read_authorized || disclosure == ComponentDisclosureLevel::Denied {
        return Ok((
            omitted_observation(
                kind,
                SituationOmissionReason::Unauthorized,
                disclosure,
                "obligations:unauthorized".to_owned(),
                "pre-disclosure obligations access denied",
            ),
            None,
            None,
        ));
    }
    let Some(journal) = journal else {
        return Ok((
            omitted_observation(
                kind,
                SituationOmissionReason::NotAvailable,
                disclosure,
                "obligations:independent_effect_tail_unavailable".to_owned(),
                "independent effect journal unavailable; unknown responsibility",
            ),
            None,
            None,
        ));
    };
    let report = journal
        .reconciliation_report(run, observed_at)
        .map_err(|_| {
            AgentSituationRefusal::ObligationsBinding(
                "effect journal does not carry complete anchored original-run inventory",
            )
        })?;
    let position = journal.position();
    let commitment = domain_commit(
        b"frankengit/agent-situation/obligations/v1\0",
        &[
            run_commitment,
            &position.entries.to_be_bytes(),
            &position.bytes.to_be_bytes(),
            &position.digest,
        ],
    );
    let affected_actions = if report.has_unsettled_effects() {
        vec![AgentActionClass::ClaimTask, AgentActionClass::PublishChange]
    } else {
        Vec::new()
    };
    Ok((
        SituationComponentObservation {
            kind,
            component: SituationComponent::observed(kind, head_id, commitment),
            disclosure,
            source_position: format!(
                "effect_journal:entries:{}:bytes:{}",
                position.entries, position.bytes
            ),
            item_count: position.entries,
            affected_actions,
            detail: if report.has_unsettled_effects() {
                "effect journal observed with unsettled obligations".to_owned()
            } else {
                "effect journal observed with zero unsettled obligations".to_owned()
            },
        },
        Some(report),
        Some(position),
    ))
}

fn default_affected_actions_for_omission(
    kind: SituationComponentKind,
    reason: SituationOmissionReason,
) -> Vec<AgentActionClass> {
    match kind {
        SituationComponentKind::TaskProjection => vec![
            AgentActionClass::PlanWork,
            AgentActionClass::ClaimTask,
            AgentActionClass::PublishChange,
        ],
        SituationComponentKind::Obligations => {
            vec![AgentActionClass::ClaimTask, AgentActionClass::PublishChange]
        }
        SituationComponentKind::TestEvidence => vec![AgentActionClass::PublishChange],
        SituationComponentKind::ClaimRegistry | SituationComponentKind::CompatibilityRegistry => {
            if reason == SituationOmissionReason::Unauthorized {
                vec![
                    AgentActionClass::ReadContext,
                    AgentActionClass::PublishChange,
                ]
            } else {
                vec![AgentActionClass::PublishChange]
            }
        }
        SituationComponentKind::SourceGraph
        | SituationComponentKind::SymbolGraph
        | SituationComponentKind::Search => {
            if reason == SituationOmissionReason::Unauthorized {
                vec![
                    AgentActionClass::ReadContext,
                    AgentActionClass::PlanWork,
                    AgentActionClass::ModifyWorkspace,
                ]
            } else {
                vec![AgentActionClass::PlanWork]
            }
        }
        SituationComponentKind::Ownership | SituationComponentKind::ActivePeers => {
            vec![AgentActionClass::PlanWork, AgentActionClass::ClaimTask]
        }
    }
}

fn omitted_observation(
    kind: SituationComponentKind,
    reason: SituationOmissionReason,
    disclosure: ComponentDisclosureLevel,
    source_position: String,
    detail: &str,
) -> SituationComponentObservation {
    let detail_commitment = domain_commit(
        b"frankengit/agent-situation/omission/v1\0",
        &[
            kind.label().as_bytes(),
            reason.label().as_bytes(),
            detail.as_bytes(),
        ],
    );
    let affected_actions = default_affected_actions_for_omission(kind, reason);
    SituationComponentObservation {
        kind,
        component: SituationComponent::omitted(kind, reason, detail_commitment),
        disclosure,
        source_position,
        item_count: 0,
        affected_actions,
        detail: detail.to_owned(),
    }
}

fn compute_action_eligibility(
    observations: &[SituationComponentObservation; SITUATION_COMPONENT_COUNT],
    reconciliation: Option<&RunReconciliationReport>,
    test_failed_total: u64,
) -> SituationActionEligibility {
    let mut blocked_reasons: BTreeMap<AgentActionClass, Vec<String>> = BTreeMap::new();
    for obs in observations {
        if let Some(reason) = obs.component.omission_reason() {
            for &action in &obs.affected_actions {
                blocked_reasons.entry(action).or_default().push(format!(
                    "{}:omitted:{}",
                    obs.kind.label(),
                    reason.label()
                ));
            }
        } else if !obs.affected_actions.is_empty() {
            for &action in &obs.affected_actions {
                blocked_reasons
                    .entry(action)
                    .or_default()
                    .push(format!("{}:degraded", obs.kind.label()));
            }
        }
    }
    if reconciliation.is_some_and(RunReconciliationReport::has_unsettled_effects) {
        for action in [AgentActionClass::ClaimTask, AgentActionClass::PublishChange] {
            let entry = blocked_reasons.entry(action).or_default();
            let marker = "obligations:unsettled_effects".to_owned();
            if !entry.contains(&marker) {
                entry.push(marker);
            }
        }
    }
    if test_failed_total > 0 {
        let entry = blocked_reasons
            .entry(AgentActionClass::PublishChange)
            .or_default();
        let marker = "test_evidence:failed_assertions".to_owned();
        if !entry.contains(&marker) {
            entry.push(marker);
        }
    }
    let mut eligible = BTreeSet::new();
    for action in AgentActionClass::ALL {
        if !blocked_reasons.contains_key(&action) {
            eligible.insert(action);
        }
    }
    SituationActionEligibility {
        eligible,
        blocked_reasons,
    }
}

fn commit_graph_report(
    view: GraphViewKind,
    head_id: RepositoryAuthorityHeadId,
    report: &GraphViewReport,
) -> [u8; 32] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"frankengit/agent-situation/graph-view/v1\0");
    preimage.extend_from_slice(view.registry_id().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(head_id.as_internal_object_id().digest().as_bytes());
    preimage.extend_from_slice(report.graph_generation_id.to_string().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(
        &u64::try_from(report.nodes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    preimage.extend_from_slice(
        &u64::try_from(report.edges.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for node in &report.nodes {
        preimage.extend_from_slice(node.kind.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(node.label.as_bytes());
        preimage.push(0);
    }
    sha256_digest(&preimage)
}

fn parse_claims_tsv(text: &str) -> Option<(u64, [u8; 32])> {
    let mut lines = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let header = lines.next()?;
    let cols: Vec<&str> = header.split('\t').collect();
    if cols.len() < 4 || cols[0] != "id" {
        return None;
    }
    let mut rows: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != cols.len() {
            return None;
        }
        let id = fields[0].trim();
        if id.is_empty() || !id.starts_with("CLM-") {
            return None;
        }
        if rows.insert(id.to_owned(), line.to_owned()).is_some() {
            return None;
        }
    }
    let mut canonical = Vec::new();
    canonical.extend_from_slice(b"frankengit/claims-tsv/v1\0");
    for (id, row) in &rows {
        canonical.extend_from_slice(id.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(row.as_bytes());
        canonical.push(b'\n');
    }
    Some((
        u64::try_from(rows.len()).unwrap_or(u64::MAX),
        sha256_digest(&canonical),
    ))
}

fn parse_compat_ledger_tsv(text: &str) -> Option<(u64, [u8; 32])> {
    let mut lines = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let header = lines.next()?;
    let expected = "id\tfamily\tsurface\ttarget\tcategory\trelease_profiles\tproducer_suites\tevidence_kind\tnon_claim\towner\tstatus";
    if header != expected {
        return None;
    }
    let mut rows: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 11 {
            return None;
        }
        let id = fields[0];
        if !id.starts_with("GCM-") {
            return None;
        }
        MatrixSection::parse(fields[1])?;
        TargetStatusBase::parse_prefix(fields[3])?;
        if fields[5] != "none" {
            for prof in fields[5].split(',') {
                ReleaseProfile::parse(prof)?;
            }
        }
        if !matches!(
            fields[7],
            "e2e_ndjson" | "cargo_test" | "static_check" | "none"
        ) {
            return None;
        }
        if !matches!(fields[10], "active" | "deprecated" | "retired") {
            return None;
        }
        if rows.insert(id.to_owned(), line.to_owned()).is_some() {
            return None;
        }
    }
    let mut canonical = Vec::new();
    canonical.extend_from_slice(b"frankengit/compat-ledger-tsv/v1\0");
    for (id, row) in &rows {
        canonical.extend_from_slice(id.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(row.as_bytes());
        canonical.push(b'\n');
    }
    Some((
        u64::try_from(rows.len()).unwrap_or(u64::MAX),
        sha256_digest(&canonical),
    ))
}

fn domain_commit(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(domain);
    for part in parts {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part);
    }
    sha256_digest(&buf)
}

fn check_live(request: &NodeRequestContext) -> Result<(), AgentSituationRefusal> {
    if request.is_live() {
        Ok(())
    } else {
        Err(AgentSituationRefusal::Cancelled)
    }
}

fn parse_oid_hex(format: GitHashAlgorithm, raw: &[u8]) -> Option<GitOid> {
    let text = core::str::from_utf8(raw).ok()?;
    GitOid::from_hex(format, text).ok()
}

fn parse_oid_raw(format: GitHashAlgorithm, bytes: &[u8]) -> Option<GitOid> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = bytes.try_into().ok()?;
            Some(GitOid::from(fgit_types::native::GitOidSha1::from_bytes(
                arr,
            )))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = bytes.try_into().ok()?;
            Some(GitOid::from(fgit_types::native::GitOidSha256::from_bytes(
                arr,
            )))
        }
    }
}

fn hex_32(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
