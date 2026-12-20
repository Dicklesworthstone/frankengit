//! Bounded, deterministic, interruptible cross-repository impact solver
//! connected to `fgit-graph`'s generation and architecture algorithms.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fgit_codec::{CodecRefusal, DecodeLimits, Decoder, Encoder};
use fgit_types::{
    CodecVersion, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, GitOidSha1,
    GitOidSha256, OPAQUE_ID_LEN, PolicyEpoch, PrincipalId, PrincipalSnapshotId, RepositoryId,
    TenantId,
};

use crate::{
    ArchitectureAdvisoryFence, ArchitectureAnalysis, ArchitectureLimits, ArchitectureRefusal,
    BuilderProfileId, GraphAuthorityClass, GraphBuilder, GraphEdge, GraphGenerationBody,
    GraphGenerationId, GraphLimits, GraphNodeId, GraphSourceStamp, GraphViewId,
};

use super::{
    ArtifactLifecycle, ImpactEdge, ImpactEdgeKind, ImpactEvidenceClass, ImpactEvidencePath,
    ImpactNodeKey, ImpactOmission, ImpactTieGroup, InvalidationReason, MAX_ORG_IMPACT_EDGES,
    MAX_ORG_IMPACT_LABEL_BYTES, MAX_ORG_IMPACT_NODES, ORG_IMPACT_SCHEMA,
    ORG_IMPACT_TIE_BREAK_POLICY, OrgAuthorizationView, OrgImpactRefusal, OrgImpactRequest,
    OrgImpactSnapshot, OrgImpactWorkBudget, OrgLiveState, RepoSnapshotBinding, encode_digest,
    encode_impact_edge, encode_internal_id, encode_node_key, encode_path, org_impact_digest,
};

const CHECKPOINT_MAGIC: &[u8; 8] = b"FGORGCP1";
const MAX_CHECKPOINT_BYTES: usize = 8 * 1024 * 1024;

/// Structural shape reported by the underlying [`ArchitectureAnalysis`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArchitectureGraphShape {
    /// Authorized subgraph is acyclic; carries exact transitive-reduction counts.
    Acyclic {
        retained_edges: u64,
        redundant_edges: u64,
        reduction_witness_root: Digest,
    },
    /// Authorized subgraph contains directed cycles; feedback-edge set computed
    /// when within the exact search bound.
    Cyclic {
        minimum_feedback_edges: Option<u64>,
        feedback_witness_root: Option<Digest>,
    },
}

/// Architecture-analysis summary attached to every [`OrgImpactReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgArchitectureSummary {
    /// Synthetic immutable generation ID built for the filtered authorized view.
    pub derived_generation_id: GraphGenerationId,
    /// Weakest preserved authority class across participating authorized repos.
    pub preserved_authority_class: GraphAuthorityClass,
    /// Maximum weakly-undirected core number observed by `core_decomposition`.
    pub max_core_number: u32,
    /// Digest of `core_decomposition`'s canonical witness.
    pub core_witness_root: Digest,
    /// Acyclic vs cyclic structural summary from `transitive_reduction` / `feedback_edge_set`.
    pub shape: ArchitectureGraphShape,
}

/// Measured work, edge, output, memory, and witness counters for one query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrgImpactResourceCounters {
    /// Authorized nodes admitted after pre-exploration filtering.
    pub total_authorized_nodes: u64,
    /// Authorized deduplicated directed edges admitted after filtering.
    pub total_authorized_edges: u64,
    /// Directed edge inspections performed during traversal.
    pub visited_edges: u64,
    /// Paths omitted due to `max_paths` or `max_output_bytes`.
    pub truncated_paths: u64,
    /// Cycle-closing edges encountered and pruned.
    pub cycle_back_edges: u64,
    /// Canonical byte size of emitted evidence paths.
    pub output_bytes: u64,
    /// Canonical byte size of the encoded decision witness.
    pub witness_bytes: u64,
    /// Peak frontier path count held in memory during BFS.
    pub peak_frontier_nodes: u64,
    /// Deterministic upper-bound estimate of solver working memory in bytes.
    pub estimated_memory_bytes: u64,
    /// Number of execution steps taken (1 for uninterrupted, >=1 for resumed).
    pub steps_executed: u64,
}

/// Reproducibility witness binding every participating authorized repository,
/// policy snapshot, tie-break policy, decision trace, and result root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactWitness {
    /// Organization scope.
    pub organization: TenantId,
    /// Principal whose authorized view produced this answer.
    pub principal: PrincipalId,
    /// Policy snapshot bound before exploration.
    pub policy_snapshot: PrincipalSnapshotId,
    /// Policy epoch bound before exploration.
    pub policy_epoch: PolicyEpoch,
    /// Organization membership epoch bound before exploration.
    pub membership_epoch: u64,
    /// Digest of the canonical authorized repository generation vector.
    pub snapshot_vector_digest: Digest,
    /// Authorized participating repository bindings in ascending `RepositoryId` order.
    pub bound_repositories: Vec<RepoSnapshotBinding>,
    /// Closed tie-break policy.
    pub tie_break_policy: &'static str,
    /// Canonical digest of the deterministic traversal decision trace.
    pub decision_path_root: Digest,
    /// Canonical digest of the emitted result payload.
    pub result_root: Digest,
    /// Encoded witness byte length.
    pub witness_bytes: u64,
}

/// Final advisory cross-repository impact explanation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactReport {
    /// Query seed node.
    pub seed: ImpactNodeKey,
    /// Ordered minimal-hop evidence paths (canonical tie-break order).
    pub ordered_paths: Vec<ImpactEvidencePath>,
    /// Targets reached by two or more minimal-hop tied paths.
    pub ties: Vec<ImpactTieGroup>,
    /// Explicit non-leaking omissions caused by cycles or work bounds.
    pub omissions: Vec<ImpactOmission>,
    /// Exact work, edge, truncation, memory, and witness counters.
    pub counters: OrgImpactResourceCounters,
    /// Connected `fgit-graph` architecture-analysis summary.
    pub architecture: OrgArchitectureSummary,
    /// Reproducibility witness bound to the exact authorized generation vector.
    pub witness: OrgImpactWitness,
    fence: ArchitectureAdvisoryFence,
}

impl OrgImpactReport {
    /// Proves structurally that this impact explanation cannot authorize access,
    /// move refs, or mutate repository state.
    #[must_use]
    pub const fn authority_fence(&self) -> ArchitectureAdvisoryFence {
        self.fence
    }
}

/// Terminal outcome of an uninterrupted cross-repository impact query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrgImpactExecutionOutcome {
    /// Seed node was absent from the authorized view (indistinguishable whether
    /// nonexistent or residing in an unauthorized repository).
    SeedNotDisclosable {
        /// Counters strictly bounded to the authorized view (0 visited edges).
        counters: OrgImpactResourceCounters,
        /// Non-leaking witness bound only to the authorized vector and caller seed.
        witness: OrgImpactWitness,
    },
    /// Completed read-only impact explanation.
    Explained(Box<OrgImpactReport>),
}

impl OrgImpactExecutionOutcome {
    /// Authority fence is always [`ArchitectureAdvisoryFence::AdvisoryOnly`].
    #[must_use]
    pub const fn authority_fence(&self) -> ArchitectureAdvisoryFence {
        ArchitectureAdvisoryFence::AdvisoryOnly
    }
}

/// One frontier path entry stored inside a live session or serialized checkpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FrontierEntry {
    nodes: Vec<ImpactNodeKey>,
    edges: Vec<ImpactEdge>,
    next_edge_idx: u32,
}

/// Serializable checkpoint produced when a query is interrupted mid-traversal.
///
/// Resuming this checkpoint requires matching organization, principal, policy
/// snapshot/epoch, membership epoch, and pinned authorized generation vector;
/// any force-push, retained-generation loss, revocation, or membership change
/// fails closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactCheckpoint {
    pub organization: TenantId,
    pub principal: PrincipalId,
    pub policy_snapshot: PrincipalSnapshotId,
    pub policy_epoch: PolicyEpoch,
    pub membership_epoch: u64,
    pub snapshot_vector_digest: Digest,
    pub seed: ImpactNodeKey,
    pub budget: OrgImpactWorkBudget,
    pub steps_executed: u64,
    pub visited_edges: u64,
    pub cycle_back_edges: u64,
    pub truncated_paths: u64,
    pub output_bytes: u64,
    pub peak_frontier_nodes: u64,
    min_depth: BTreeMap<ImpactNodeKey, u32>,
    frontier: VecDeque<FrontierEntry>,
    ordered_paths: Vec<ImpactEvidencePath>,
    omissions: BTreeSet<ImpactOmission>,
}

impl OrgImpactCheckpoint {
    /// Encodes the checkpoint into tamper-evident canonical bytes suitable for
    /// cross-process persistence and resumption.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, OrgImpactRefusal> {
        let mut body = Encoder::new();
        body.write_bytes("cp.org", self.organization.as_bytes())?;
        body.write_bytes("cp.principal", self.principal.as_bytes())?;
        encode_internal_id(
            &mut body,
            "cp.policy_snapshot",
            self.policy_snapshot.as_internal_object_id(),
        )?;
        body.write_scalar(self.policy_epoch.get());
        body.write_scalar(self.membership_epoch);
        encode_digest(&mut body, &self.snapshot_vector_digest)?;
        encode_node_key(&mut body, &self.seed)?;
        encode_budget(&mut body, self.budget);
        body.write_scalar(self.steps_executed);
        body.write_scalar(self.visited_edges);
        body.write_scalar(self.cycle_back_edges);
        body.write_scalar(self.truncated_paths);
        body.write_scalar(self.output_bytes);
        body.write_scalar(self.peak_frontier_nodes);

        let depth_rows: Vec<(&ImpactNodeKey, u32)> =
            self.min_depth.iter().map(|(k, &v)| (k, v)).collect();
        body.write_sequence("cp.min_depth", &depth_rows, |out, (node, depth)| {
            encode_node_key(out, node)?;
            out.write_scalar(*depth);
            Ok(())
        })?;
        let frontier_rows: Vec<&FrontierEntry> = self.frontier.iter().collect();
        body.write_sequence("cp.frontier", &frontier_rows, |out, entry| {
            out.write_sequence("entry.nodes", &entry.nodes, encode_node_key)?;
            out.write_sequence("entry.edges", &entry.edges, encode_impact_edge)?;
            out.write_scalar(entry.next_edge_idx);
            Ok(())
        })?;
        body.write_sequence("cp.paths", &self.ordered_paths, encode_path)?;
        let omission_rows: Vec<&ImpactOmission> = self.omissions.iter().collect();
        body.write_sequence("cp.omissions", &omission_rows, |out, omission| {
            encode_omission(out, omission)
        })?;

        let payload = body.as_bytes();
        let checksum = org_impact_digest(b"checkpoint-v1", payload)?;
        let mut framed = Vec::with_capacity(CHECKPOINT_MAGIC.len() + 32 + payload.len());
        framed.extend_from_slice(CHECKPOINT_MAGIC);
        framed.extend_from_slice(checksum.bytes().as_bytes());
        framed.extend_from_slice(payload);
        if framed.len() > MAX_CHECKPOINT_BYTES {
            return Err(OrgImpactRefusal::ResourceLimit {
                resource: "checkpoint_bytes",
                observed: u64::try_from(framed.len())
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
                limit: u64::try_from(MAX_CHECKPOINT_BYTES)
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
            });
        }
        Ok(framed)
    }

    /// Decodes and integrity-checks a serialized checkpoint.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, OrgImpactRefusal> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(OrgImpactRefusal::ResourceLimit {
                resource: "checkpoint_bytes",
                observed: u64::try_from(bytes.len())
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
                limit: u64::try_from(MAX_CHECKPOINT_BYTES)
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
            });
        }
        if bytes.len() < CHECKPOINT_MAGIC.len() + 32 {
            return Err(OrgImpactRefusal::InvalidCheckpoint("truncated checkpoint"));
        }
        if &bytes[..CHECKPOINT_MAGIC.len()] != CHECKPOINT_MAGIC {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "invalid checkpoint magic header",
            ));
        }
        let stored_checksum = &bytes[CHECKPOINT_MAGIC.len()..CHECKPOINT_MAGIC.len() + 32];
        let payload = &bytes[CHECKPOINT_MAGIC.len() + 32..];
        let computed = org_impact_digest(b"checkpoint-v1", payload)?;
        if computed.bytes().as_bytes() != stored_checksum {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint integrity checksum mismatch",
            ));
        }

        let mut dec = Decoder::new(payload, DecodeLimits::default());
        let organization = decode_opaque_tenant(&mut dec)?;
        let principal = decode_opaque_principal(&mut dec)?;
        let policy_snapshot = decode_principal_snapshot_id(&mut dec)?;
        let policy_epoch = PolicyEpoch::try_new(dec.read_scalar::<u64>("cp.policy_epoch")?)
            .map_err(|_| OrgImpactRefusal::InvalidCheckpoint("zero policy epoch"))?;
        let membership_epoch = dec.read_scalar::<u64>("cp.membership_epoch")?;
        let snapshot_vector_digest = decode_digest(&mut dec)?;
        let seed = decode_node_key(&mut dec)?;
        let budget = decode_budget(&mut dec)?;
        let steps_executed = dec.read_scalar::<u64>("cp.steps_executed")?;
        let visited_edges = dec.read_scalar::<u64>("cp.visited_edges")?;
        let cycle_back_edges = dec.read_scalar::<u64>("cp.cycle_back_edges")?;
        let truncated_paths = dec.read_scalar::<u64>("cp.truncated_paths")?;
        let output_bytes = dec.read_scalar::<u64>("cp.output_bytes")?;
        let peak_frontier_nodes = dec.read_scalar::<u64>("cp.peak_frontier_nodes")?;

        let depth_vec = dec.read_sequence("cp.min_depth", |d| {
            let node = decode_node_key(d)?;
            let depth = d.read_scalar::<u32>("cp.min_depth.depth")?;
            Ok((node, depth))
        })?;
        let mut min_depth = BTreeMap::new();
        for (node, depth) in depth_vec {
            min_depth.insert(node, depth);
        }
        let frontier_vec = dec.read_sequence("cp.frontier", |d| {
            let nodes = d.read_sequence("entry.nodes", decode_node_key)?;
            let edges = d.read_sequence("entry.edges", decode_impact_edge)?;
            let next_edge_idx = d.read_scalar::<u32>("entry.next_edge_idx")?;
            Ok(FrontierEntry {
                nodes,
                edges,
                next_edge_idx,
            })
        })?;
        let ordered_paths = dec.read_sequence("cp.paths", decode_path)?;
        let omission_vec = dec.read_sequence("cp.omissions", decode_omission)?;
        let omissions: BTreeSet<ImpactOmission> = omission_vec.into_iter().collect();
        if dec.remaining() != 0 {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "trailing bytes in checkpoint payload",
            ));
        }
        Ok(Self {
            organization,
            principal,
            policy_snapshot,
            policy_epoch,
            membership_epoch,
            snapshot_vector_digest,
            seed,
            budget,
            steps_executed,
            visited_edges,
            cycle_back_edges,
            truncated_paths,
            output_bytes,
            peak_frontier_nodes,
            min_depth,
            frontier: frontier_vec.into(),
            ordered_paths,
            omissions,
        })
    }
}

/// Result of one bounded traversal step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrgImpactStepOutcome {
    /// Step hit its per-step edge cap and suspended with a resumable checkpoint.
    Suspended(Box<OrgImpactCheckpoint>),
    /// Query completed (either explained or non-disclosable seed).
    Completed(OrgImpactExecutionOutcome),
}

struct PreparedAuthorizedView {
    organization: TenantId,
    principal: PrincipalId,
    policy_snapshot: PrincipalSnapshotId,
    policy_epoch: PolicyEpoch,
    membership_epoch: u64,
    bound_repositories: Vec<RepoSnapshotBinding>,
    snapshot_vector_digest: Digest,
    authorized_nodes: BTreeSet<ImpactNodeKey>,
    adjacency: BTreeMap<ImpactNodeKey, Vec<ImpactEdge>>,
    artifact_lifecycles: BTreeMap<ImpactNodeKey, ArtifactLifecycle>,
    total_authorized_nodes: u64,
    total_authorized_edges: u64,
    architecture: Option<OrgArchitectureSummary>,
}

/// Stateful, interruptible read-only query session pinned to one authorized
/// organization snapshot.
pub struct OrgImpactSession {
    prepared: PreparedAuthorizedView,
    seed: ImpactNodeKey,
    seed_disclosable: bool,
    budget: OrgImpactWorkBudget,
    steps_executed: u64,
    visited_edges: u64,
    cycle_back_edges: u64,
    truncated_paths: u64,
    output_bytes: u64,
    peak_frontier_nodes: u64,
    min_depth: BTreeMap<ImpactNodeKey, u32>,
    frontier: VecDeque<FrontierEntry>,
    ordered_paths: Vec<ImpactEvidencePath>,
    omissions: BTreeSet<ImpactOmission>,
}

impl OrgImpactSession {
    /// Advances the pinned query by at most `max_edges_this_step` edge
    /// inspections after re-validating the live authority vector.
    pub fn step(
        &mut self,
        live: &OrgLiveState,
        max_edges_this_step: u64,
    ) -> Result<OrgImpactStepOutcome, OrgImpactRefusal> {
        validate_live_state_against_bound(&self.prepared, live)?;
        if max_edges_this_step == 0 {
            return Err(OrgImpactRefusal::ResourceLimit {
                resource: "max_edges_this_step",
                observed: 0,
                limit: 1,
            });
        }
        self.steps_executed = self
            .steps_executed
            .checked_add(1)
            .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;

        if !self.seed_disclosable {
            let outcome = build_non_disclosable_outcome(
                &self.prepared,
                &self.seed,
                self.budget.max_witness_bytes,
                self.steps_executed,
            )?;
            return Ok(OrgImpactStepOutcome::Completed(outcome));
        }

        let mut edges_this_step: u64 = 0;
        let mut budget_halted = false;

        while let Some(mut entry) = self.frontier.pop_front() {
            let depth_usize = entry.edges.len();
            let depth =
                u32::try_from(depth_usize).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
            let Some(current) = entry.nodes.last().cloned() else {
                return Err(OrgImpactRefusal::InvalidCheckpoint("empty frontier path"));
            };
            let outgoing = self
                .prepared
                .adjacency
                .get(&current)
                .map_or(&[][..], Vec::as_slice);

            if depth >= self.budget.max_depth {
                if !outgoing.is_empty() {
                    record_omission(
                        &mut self.omissions,
                        self.budget.max_omissions,
                        ImpactOmission::MaxDepthReached {
                            at_node: current,
                            depth,
                        },
                    );
                }
                continue;
            }

            let mut idx = usize::try_from(entry.next_edge_idx)
                .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
            let mut suspended_mid_entry = false;

            while idx < outgoing.len() {
                if self.visited_edges >= self.budget.max_total_visited_edges {
                    record_omission(
                        &mut self.omissions,
                        self.budget.max_omissions,
                        ImpactOmission::MaxVisitedEdgesReached {
                            limit: self.budget.max_total_visited_edges,
                        },
                    );
                    budget_halted = true;
                    break;
                }
                if edges_this_step >= max_edges_this_step {
                    entry.next_edge_idx =
                        u32::try_from(idx).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
                    self.frontier.push_front(entry);
                    suspended_mid_entry = true;
                    break;
                }

                let edge = &outgoing[idx];
                idx += 1;
                edges_this_step += 1;
                self.visited_edges = self
                    .visited_edges
                    .checked_add(1)
                    .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;

                let next = &edge.to;
                if entry.nodes.contains(next) {
                    self.cycle_back_edges = self
                        .cycle_back_edges
                        .checked_add(1)
                        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
                    record_omission(
                        &mut self.omissions,
                        self.budget.max_omissions,
                        ImpactOmission::CycleBackEdgePruned {
                            from: current.clone(),
                            to: next.clone(),
                        },
                    );
                    continue;
                }

                let next_depth = depth
                    .checked_add(1)
                    .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
                if self
                    .min_depth
                    .get(next)
                    .is_some_and(|&best| best < next_depth)
                {
                    continue;
                }

                let mut child_nodes = Vec::with_capacity(entry.nodes.len() + 1);
                child_nodes.extend_from_slice(&entry.nodes);
                child_nodes.push(next.clone());
                let mut child_edges = Vec::with_capacity(entry.edges.len() + 1);
                child_edges.extend_from_slice(&entry.edges);
                child_edges.push(edge.clone());

                let superseded_artifacts =
                    collect_superseded_artifacts(&child_nodes, &self.prepared.artifact_lifecycles);
                let evidence_path = ImpactEvidencePath {
                    hops: next_depth,
                    nodes: child_nodes.clone(),
                    edges: child_edges.clone(),
                    superseded_artifacts,
                };
                let path_byte_len = canonical_path_byte_len(&evidence_path)?;

                let emitted_count = u32::try_from(self.ordered_paths.len())
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
                if emitted_count >= self.budget.max_paths {
                    self.truncated_paths = self
                        .truncated_paths
                        .checked_add(1)
                        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
                    record_omission(
                        &mut self.omissions,
                        self.budget.max_omissions,
                        ImpactOmission::MaxPathsReached {
                            limit: self.budget.max_paths,
                        },
                    );
                    continue;
                }
                let next_output_bytes = self
                    .output_bytes
                    .checked_add(path_byte_len)
                    .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
                if next_output_bytes > self.budget.max_output_bytes {
                    self.truncated_paths = self
                        .truncated_paths
                        .checked_add(1)
                        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
                    record_omission(
                        &mut self.omissions,
                        self.budget.max_omissions,
                        ImpactOmission::MaxOutputBytesReached {
                            limit: self.budget.max_output_bytes,
                        },
                    );
                    continue;
                }

                self.output_bytes = next_output_bytes;
                self.min_depth.insert(next.clone(), next_depth);
                self.ordered_paths.push(evidence_path);
                self.frontier.push_back(FrontierEntry {
                    nodes: child_nodes,
                    edges: child_edges,
                    next_edge_idx: 0,
                });
                let frontier_len = u64::try_from(self.frontier.len())
                    .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
                if frontier_len > self.peak_frontier_nodes {
                    self.peak_frontier_nodes = frontier_len;
                }
            }

            if budget_halted {
                self.frontier.clear();
                break;
            }
            if suspended_mid_entry {
                return Ok(OrgImpactStepOutcome::Suspended(Box::new(self.checkpoint())));
            }
            if edges_this_step >= max_edges_this_step && !self.frontier.is_empty() {
                return Ok(OrgImpactStepOutcome::Suspended(Box::new(self.checkpoint())));
            }
        }

        let report = self.finalize_report()?;
        Ok(OrgImpactStepOutcome::Completed(
            OrgImpactExecutionOutcome::Explained(Box::new(report)),
        ))
    }

    fn checkpoint(&self) -> OrgImpactCheckpoint {
        OrgImpactCheckpoint {
            organization: self.prepared.organization,
            principal: self.prepared.principal,
            policy_snapshot: self.prepared.policy_snapshot,
            policy_epoch: self.prepared.policy_epoch,
            membership_epoch: self.prepared.membership_epoch,
            snapshot_vector_digest: self.prepared.snapshot_vector_digest,
            seed: self.seed.clone(),
            budget: self.budget,
            steps_executed: self.steps_executed,
            visited_edges: self.visited_edges,
            cycle_back_edges: self.cycle_back_edges,
            truncated_paths: self.truncated_paths,
            output_bytes: self.output_bytes,
            peak_frontier_nodes: self.peak_frontier_nodes,
            min_depth: self.min_depth.clone(),
            frontier: self.frontier.clone(),
            ordered_paths: self.ordered_paths.clone(),
            omissions: self.omissions.clone(),
        }
    }

    fn finalize_report(&self) -> Result<OrgImpactReport, OrgImpactRefusal> {
        let mut ordered_paths = self.ordered_paths.clone();
        ordered_paths.sort();
        let omissions: Vec<ImpactOmission> = self.omissions.iter().cloned().collect();

        let mut by_target: BTreeMap<ImpactNodeKey, Vec<ImpactEvidencePath>> = BTreeMap::new();
        for path in &ordered_paths {
            if let Some(target) = path.nodes.last() {
                by_target
                    .entry(target.clone())
                    .or_default()
                    .push(path.clone());
            }
        }
        let mut ties = Vec::new();
        for (target, group) in by_target {
            if group.len() >= 2 {
                let hops = group[0].hops;
                ties.push(ImpactTieGroup {
                    target,
                    hops,
                    tied_paths: group,
                    tie_break_policy: ORG_IMPACT_TIE_BREAK_POLICY,
                });
            }
        }

        let mut trace_enc = Encoder::new();
        encode_digest(&mut trace_enc, &self.prepared.snapshot_vector_digest)?;
        encode_node_key(&mut trace_enc, &self.seed)?;
        trace_enc.write_scalar(self.visited_edges);
        trace_enc.write_scalar(self.cycle_back_edges);
        trace_enc.write_scalar(self.truncated_paths);
        trace_enc.write_sequence("trace.omissions", &omissions, encode_omission)?;
        let decision_path_root = org_impact_digest(b"decision-path", trace_enc.as_bytes())?;

        let mut result_enc = Encoder::new();
        result_enc.write_sequence("result.paths", &ordered_paths, encode_path)?;
        result_enc.write_sequence("result.omissions", &omissions, encode_omission)?;
        let result_root = org_impact_digest(b"result", result_enc.as_bytes())?;

        let architecture =
            self.prepared
                .architecture
                .clone()
                .ok_or(OrgImpactRefusal::InvalidCheckpoint(
                    "missing architecture summary for disclosable query",
                ))?;

        let witness_bytes = encode_witness_byte_len(
            &self.prepared,
            &decision_path_root,
            &result_root,
            &architecture,
        )?;
        if witness_bytes > self.budget.max_witness_bytes {
            return Err(OrgImpactRefusal::ResourceLimit {
                resource: "witness_bytes",
                observed: witness_bytes,
                limit: self.budget.max_witness_bytes,
            });
        }

        let estimated_memory_bytes = estimate_working_memory_bytes(
            self.prepared.total_authorized_nodes,
            self.prepared.total_authorized_edges,
            self.peak_frontier_nodes,
            self.output_bytes,
            witness_bytes,
        )?;

        let counters = OrgImpactResourceCounters {
            total_authorized_nodes: self.prepared.total_authorized_nodes,
            total_authorized_edges: self.prepared.total_authorized_edges,
            visited_edges: self.visited_edges,
            truncated_paths: self.truncated_paths,
            cycle_back_edges: self.cycle_back_edges,
            output_bytes: self.output_bytes,
            witness_bytes,
            peak_frontier_nodes: self.peak_frontier_nodes,
            estimated_memory_bytes,
            steps_executed: self.steps_executed,
        };

        let witness = OrgImpactWitness {
            organization: self.prepared.organization,
            principal: self.prepared.principal,
            policy_snapshot: self.prepared.policy_snapshot,
            policy_epoch: self.prepared.policy_epoch,
            membership_epoch: self.prepared.membership_epoch,
            snapshot_vector_digest: self.prepared.snapshot_vector_digest,
            bound_repositories: self.prepared.bound_repositories.clone(),
            tie_break_policy: ORG_IMPACT_TIE_BREAK_POLICY,
            decision_path_root,
            result_root,
            witness_bytes,
        };

        Ok(OrgImpactReport {
            seed: self.seed.clone(),
            ordered_paths,
            ties,
            omissions,
            counters,
            architecture,
            witness,
            fence: ArchitectureAdvisoryFence::AdvisoryOnly,
        })
    }
}

/// Entry point for bounded, generation-pinned cross-repository impact queries.
pub struct OrgImpactEngine;

impl OrgImpactEngine {
    /// Runs a complete read-only cross-repository impact query in a single step.
    pub fn run_query(
        snapshot: &OrgImpactSnapshot,
        auth: &OrgAuthorizationView,
        live: &OrgLiveState,
        request: &OrgImpactRequest,
    ) -> Result<OrgImpactExecutionOutcome, OrgImpactRefusal> {
        let mut session = Self::begin_query(snapshot, auth, live, request)?;
        let step_cap = request
            .budget
            .max_total_visited_edges
            .saturating_add(1)
            .max(1);
        match session.step(live, step_cap)? {
            OrgImpactStepOutcome::Completed(outcome) => Ok(outcome),
            OrgImpactStepOutcome::Suspended(_) => Err(OrgImpactRefusal::ArithmeticOverflow),
        }
    }

    /// Admits and filters a pinned organization snapshot before exploration and
    /// opens an interruptible [`OrgImpactSession`].
    pub fn begin_query(
        snapshot: &OrgImpactSnapshot,
        auth: &OrgAuthorizationView,
        live: &OrgLiveState,
        request: &OrgImpactRequest,
    ) -> Result<OrgImpactSession, OrgImpactRefusal> {
        let prepared = prepare_authorized_view(snapshot, auth, live)?;
        validate_node_labels(&request.seed)?;
        let seed_disclosable = prepared.authorized_nodes.contains(&request.seed);

        let mut min_depth = BTreeMap::new();
        let mut frontier = VecDeque::new();
        let peak_frontier_nodes = if seed_disclosable {
            min_depth.insert(request.seed.clone(), 0);
            frontier.push_back(FrontierEntry {
                nodes: vec![request.seed.clone()],
                edges: Vec::new(),
                next_edge_idx: 0,
            });
            1
        } else {
            0
        };

        Ok(OrgImpactSession {
            prepared,
            seed: request.seed.clone(),
            seed_disclosable,
            budget: request.budget,
            steps_executed: 0,
            visited_edges: 0,
            cycle_back_edges: 0,
            truncated_paths: 0,
            output_bytes: 0,
            peak_frontier_nodes,
            min_depth,
            frontier,
            ordered_paths: Vec::new(),
            omissions: BTreeSet::new(),
        })
    }

    /// Re-validates live authority state and resumes a previously suspended
    /// [`OrgImpactCheckpoint`] for at most `max_edges_this_step` edge checks.
    pub fn resume_checkpoint(
        snapshot: &OrgImpactSnapshot,
        auth: &OrgAuthorizationView,
        live: &OrgLiveState,
        checkpoint: OrgImpactCheckpoint,
        max_edges_this_step: u64,
    ) -> Result<OrgImpactStepOutcome, OrgImpactRefusal> {
        if checkpoint.organization != live.organization {
            return Err(OrgImpactRefusal::OrganizationMismatch {
                pinned: checkpoint.organization,
                observed: live.organization,
            });
        }
        if checkpoint.policy_snapshot != live.policy_snapshot
            || checkpoint.policy_epoch != live.policy_epoch
        {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged {
                    pinned_epoch: checkpoint.policy_epoch,
                    observed_epoch: live.policy_epoch,
                },
            ));
        }
        if checkpoint.membership_epoch != live.membership_epoch {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::MembershipChanged {
                    pinned_epoch: checkpoint.membership_epoch,
                    observed_epoch: live.membership_epoch,
                },
            ));
        }
        if checkpoint.principal != auth.principal {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint principal does not match authorization view",
            ));
        }

        let prepared = prepare_authorized_view(snapshot, auth, live)?;
        if checkpoint.snapshot_vector_digest != prepared.snapshot_vector_digest {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint snapshot vector digest does not match authorized snapshot",
            ));
        }
        validate_node_labels(&checkpoint.seed)?;
        let seed_disclosable = prepared.authorized_nodes.contains(&checkpoint.seed);
        validate_checkpoint_invariants(&prepared, seed_disclosable, &checkpoint)?;

        let mut session = OrgImpactSession {
            prepared,
            seed: checkpoint.seed,
            seed_disclosable,
            budget: checkpoint.budget,
            steps_executed: checkpoint.steps_executed,
            visited_edges: checkpoint.visited_edges,
            cycle_back_edges: checkpoint.cycle_back_edges,
            truncated_paths: checkpoint.truncated_paths,
            output_bytes: checkpoint.output_bytes,
            peak_frontier_nodes: checkpoint.peak_frontier_nodes,
            min_depth: checkpoint.min_depth,
            frontier: checkpoint.frontier,
            ordered_paths: checkpoint.ordered_paths,
            omissions: checkpoint.omissions,
        };
        session.step(live, max_edges_this_step)
    }
}

fn validate_checkpoint_invariants(
    prepared: &PreparedAuthorizedView,
    seed_disclosable: bool,
    checkpoint: &OrgImpactCheckpoint,
) -> Result<(), OrgImpactRefusal> {
    if checkpoint.visited_edges > checkpoint.budget.max_total_visited_edges {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint visited_edges exceeds budget",
        ));
    }
    let emitted_paths = u32::try_from(checkpoint.ordered_paths.len()).map_err(|_| {
        OrgImpactRefusal::InvalidCheckpoint("checkpoint ordered_paths count overflow")
    })?;
    if emitted_paths > checkpoint.budget.max_paths {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint ordered_paths exceeds max_paths budget",
        ));
    }
    if checkpoint.output_bytes > checkpoint.budget.max_output_bytes {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint output_bytes exceeds budget",
        ));
    }
    let omission_count = u32::try_from(checkpoint.omissions.len())
        .map_err(|_| OrgImpactRefusal::InvalidCheckpoint("checkpoint omissions count overflow"))?;
    if omission_count > checkpoint.budget.max_omissions {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint omissions exceeds max_omissions budget",
        ));
    }
    if !seed_disclosable
        && (!checkpoint.frontier.is_empty()
            || !checkpoint.ordered_paths.is_empty()
            || !checkpoint.min_depth.is_empty())
    {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "non-disclosable checkpoint carries traversal state",
        ));
    }
    for node in checkpoint.min_depth.keys() {
        if !prepared.authorized_nodes.contains(node) {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint min_depth references unauthorized node",
            ));
        }
    }
    for entry in &checkpoint.frontier {
        validate_checkpoint_chain(prepared, &checkpoint.seed, &entry.nodes, &entry.edges)?;
        let last = &entry.nodes[entry.nodes.len() - 1];
        let outgoing_len = prepared.adjacency.get(last).map_or(0, Vec::len);
        let next_idx = usize::try_from(entry.next_edge_idx).map_err(|_| {
            OrgImpactRefusal::InvalidCheckpoint("checkpoint next_edge_idx overflow")
        })?;
        if next_idx > outgoing_len {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint next_edge_idx exceeds adjacency degree",
            ));
        }
    }
    for path in &checkpoint.ordered_paths {
        if u32::try_from(path.edges.len()).ok() != Some(path.hops) {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint path hops does not match edge count",
            ));
        }
        validate_checkpoint_chain(prepared, &checkpoint.seed, &path.nodes, &path.edges)?;
    }
    Ok(())
}

fn validate_checkpoint_chain(
    prepared: &PreparedAuthorizedView,
    seed: &ImpactNodeKey,
    nodes: &[ImpactNodeKey],
    edges: &[ImpactEdge],
) -> Result<(), OrgImpactRefusal> {
    if nodes.is_empty() || nodes.len() != edges.len().saturating_add(1) {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint path node/edge arity mismatch",
        ));
    }
    if &nodes[0] != seed {
        return Err(OrgImpactRefusal::InvalidCheckpoint(
            "checkpoint path does not start at seed",
        ));
    }
    for node in nodes {
        if !prepared.authorized_nodes.contains(node) {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint path references unauthorized node",
            ));
        }
    }
    for (idx, edge) in edges.iter().enumerate() {
        if edge.from != nodes[idx] || edge.to != nodes[idx + 1] {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint edge endpoints do not match path nodes",
            ));
        }
        let outgoing = prepared
            .adjacency
            .get(&edge.from)
            .map_or(&[][..], Vec::as_slice);
        if outgoing.binary_search(edge).is_err() {
            return Err(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint edge is not present in authorized adjacency",
            ));
        }
    }
    Ok(())
}

fn record_omission(
    omissions: &mut BTreeSet<ImpactOmission>,
    max_omissions: u32,
    omission: ImpactOmission,
) {
    let cap = usize::try_from(max_omissions).unwrap_or(usize::MAX);
    if omissions.len() < cap {
        omissions.insert(omission);
    }
}

impl OrgImpactSnapshot {
    /// Canonical inputs for joins over a pinned snapshot. This enforces the
    /// same policy, binding and relation checks as traversal. Callers are
    /// responsible for acquiring a current authorized snapshot. Live queries
    /// additionally revalidate their authority vector in the session.
    pub fn authorized_relations(
        &self,
        auth: &OrgAuthorizationView,
    ) -> Result<(BTreeSet<ImpactNodeKey>, BTreeSet<ImpactEdge>), OrgImpactRefusal> {
        if self.repositories.is_empty() {
            return Err(OrgImpactRefusal::EmptySnapshotVector);
        }
        validate_pinned_policy(self, auth)?;
        let bindings = bind_authorized_repositories(self, auth)?;
        collect_authorized_relations(self, &bindings)
    }
}

fn validate_pinned_policy(
    snapshot: &OrgImpactSnapshot,
    auth: &OrgAuthorizationView,
) -> Result<(), OrgImpactRefusal> {
    if snapshot.policy_snapshot != auth.policy_snapshot
        || snapshot.policy_epoch != auth.policy_epoch
    {
        return Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::PolicySnapshotChanged {
                pinned_epoch: snapshot.policy_epoch,
                observed_epoch: auth.policy_epoch,
            },
        ));
    }
    Ok(())
}

fn bind_authorized_repositories(
    snapshot: &OrgImpactSnapshot,
    auth: &OrgAuthorizationView,
) -> Result<BTreeMap<RepositoryId, RepoSnapshotBinding>, OrgImpactRefusal> {
    // PRE-EXPLORATION AUTHORIZATION FILTER:
    // Bind ONLY repositories present in both `snapshot.repositories` AND
    // `auth.authorized_repos`. Unauthorized repositories never enter the
    // bound vector, node set, edge table, architecture snapshot, or counts.
    let mut effective_repos: BTreeMap<RepositoryId, RepoSnapshotBinding> = BTreeMap::new();
    for (&repo_id, binding) in &snapshot.repositories {
        if !auth.authorized_repos.contains(&repo_id)
            && !auth.authorized_repos.contains(&binding.repository_id)
        {
            continue;
        }
        if binding.repository_id != repo_id {
            return Err(OrgImpactRefusal::RepositoryBindingKeyMismatch {
                key: repo_id,
                binding: binding.repository_id,
            });
        }
        if !auth.authorized_repos.contains(&repo_id) {
            continue;
        }
        if binding.head_oid.algorithm() != binding.hash_algorithm {
            return Err(OrgImpactRefusal::HashDomainMismatch {
                repository_id: repo_id,
                expected: binding.hash_algorithm,
                observed: binding.head_oid.algorithm(),
            });
        }
        if !binding.retained_generation {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::RetainedGenerationLost {
                    repository_id: repo_id,
                    generation_id: binding.graph_generation_id,
                },
            ));
        }
        effective_repos.insert(repo_id, binding.clone());
    }

    Ok(effective_repos)
}

// Charge unique authorized rows only. At the ceiling, a duplicate is
// still admissible, but do not allocate a new entry to discover overflow.
fn insert_bounded<T: Ord + Clone>(
    rows: &mut BTreeSet<T>,
    item: &T,
    resource: &'static str,
    limit: u32,
) -> Result<(), OrgImpactRefusal> {
    if rows.len() >= usize::try_from(limit).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)? {
        if rows.contains(item) {
            return Ok(());
        }
        return Err(OrgImpactRefusal::ResourceLimit {
            resource,
            observed: u64::from(limit) + 1,
            limit: u64::from(limit),
        });
    }
    rows.insert(item.clone());
    Ok(())
}

fn collect_authorized_relations(
    snapshot: &OrgImpactSnapshot,
    effective_repos: &BTreeMap<RepositoryId, RepoSnapshotBinding>,
) -> Result<(BTreeSet<ImpactNodeKey>, BTreeSet<ImpactEdge>), OrgImpactRefusal> {
    // Filter nodes strictly to authorized repositories and validate hash domains.
    let mut authorized_nodes: BTreeSet<ImpactNodeKey> = BTreeSet::new();
    for node in &snapshot.nodes {
        let repo_id = node.repository_id();
        let Some(binding) = effective_repos.get(&repo_id) else {
            continue;
        };
        validate_node_against_binding(node, binding)?;
        insert_bounded(
            &mut authorized_nodes,
            node,
            "authorized_nodes",
            MAX_ORG_IMPACT_NODES,
        )?;
    }

    // Filter edges strictly to pairs whose BOTH endpoints reside in authorized
    // repositories, validating mixed generations and hash domains on every
    // admitted edge. Deduplicate and sort canonically so input order has zero effect.
    let mut edge_set: BTreeSet<ImpactEdge> = BTreeSet::new();
    for edge in &snapshot.edges {
        let src_repo = edge.from.repository_id();
        let dst_repo = edge.to.repository_id();
        let (Some(src_binding), Some(dst_binding)) = (
            effective_repos.get(&src_repo),
            effective_repos.get(&dst_repo),
        ) else {
            continue;
        };
        validate_node_against_binding(&edge.from, src_binding)?;
        validate_node_against_binding(&edge.to, dst_binding)?;

        if edge.source_generation != src_binding.graph_generation_id {
            return Err(OrgImpactRefusal::MixedGeneration {
                repository_id: src_repo,
                pinned: src_binding.graph_generation_id,
                observed: edge.source_generation,
            });
        }
        if edge.target_generation != dst_binding.graph_generation_id {
            return Err(OrgImpactRefusal::MixedGeneration {
                repository_id: dst_repo,
                pinned: dst_binding.graph_generation_id,
                observed: edge.target_generation,
            });
        }

        for node in [&edge.from, &edge.to] {
            insert_bounded(
                &mut authorized_nodes,
                node,
                "authorized_nodes",
                MAX_ORG_IMPACT_NODES,
            )?;
        }
        insert_bounded(
            &mut edge_set,
            edge,
            "authorized_edges",
            MAX_ORG_IMPACT_EDGES,
        )?;
    }
    Ok((authorized_nodes, edge_set))
}

fn prepare_authorized_view(
    snapshot: &OrgImpactSnapshot,
    auth: &OrgAuthorizationView,
    live: &OrgLiveState,
) -> Result<PreparedAuthorizedView, OrgImpactRefusal> {
    if snapshot.repositories.is_empty() {
        return Err(OrgImpactRefusal::EmptySnapshotVector);
    }
    if snapshot.organization != live.organization {
        return Err(OrgImpactRefusal::OrganizationMismatch {
            pinned: snapshot.organization,
            observed: live.organization,
        });
    }
    validate_pinned_policy(snapshot, auth)?;
    if snapshot.policy_snapshot != live.policy_snapshot
        || snapshot.policy_epoch != live.policy_epoch
    {
        return Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::PolicySnapshotChanged {
                pinned_epoch: snapshot.policy_epoch,
                observed_epoch: live.policy_epoch,
            },
        ));
    }
    if snapshot.membership_epoch != live.membership_epoch {
        return Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::MembershipChanged {
                pinned_epoch: snapshot.membership_epoch,
                observed_epoch: live.membership_epoch,
            },
        ));
    }
    let effective_repos = bind_authorized_repositories(snapshot, auth)?;
    let bound_repositories: Vec<RepoSnapshotBinding> = effective_repos.values().cloned().collect();
    validate_live_repos(&bound_repositories, snapshot.membership_epoch, live)?;
    let (authorized_nodes, edge_set) = collect_authorized_relations(snapshot, &effective_repos)?;

    // Derive artifact supersession lifecycles from the canonically sorted
    // `edge_set` with first-writer-wins so replacement selection is strictly
    // invariant to input edge ordering even under multiple supersession edges.
    let mut artifact_lifecycles: BTreeMap<ImpactNodeKey, ArtifactLifecycle> = BTreeMap::new();
    for edge in &edge_set {
        if edge.kind == ImpactEdgeKind::SupersedesArtifact
            && let ImpactNodeKey::Artifact { artifact_id, .. } = &edge.to
        {
            artifact_lifecycles
                .entry(edge.from.clone())
                .or_insert(ArtifactLifecycle::Superseded {
                    replaced_by: *artifact_id,
                });
        }
    }

    let node_count =
        u64::try_from(authorized_nodes.len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
    let edge_count =
        u64::try_from(edge_set.len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;

    let mut adjacency: BTreeMap<ImpactNodeKey, Vec<ImpactEdge>> = BTreeMap::new();
    for edge in &edge_set {
        adjacency
            .entry(edge.from.clone())
            .or_default()
            .push(edge.clone());
    }
    for list in adjacency.values_mut() {
        list.sort();
    }

    let snapshot_vector_digest = compute_snapshot_vector_digest(
        snapshot.organization,
        snapshot.policy_snapshot,
        snapshot.policy_epoch,
        snapshot.membership_epoch,
        &bound_repositories,
    )?;

    let architecture = if authorized_nodes.is_empty() || bound_repositories.is_empty() {
        None
    } else {
        Some(run_connected_architecture_analysis(
            &bound_repositories,
            &authorized_nodes,
            &edge_set,
            snapshot_vector_digest,
        )?)
    };

    Ok(PreparedAuthorizedView {
        organization: snapshot.organization,
        principal: auth.principal,
        policy_snapshot: snapshot.policy_snapshot,
        policy_epoch: snapshot.policy_epoch,
        membership_epoch: snapshot.membership_epoch,
        bound_repositories,
        snapshot_vector_digest,
        authorized_nodes,
        adjacency,
        artifact_lifecycles,
        total_authorized_nodes: node_count,
        total_authorized_edges: edge_count,
        architecture,
    })
}

fn validate_live_state_against_bound(
    prepared: &PreparedAuthorizedView,
    live: &OrgLiveState,
) -> Result<(), OrgImpactRefusal> {
    if prepared.organization != live.organization {
        return Err(OrgImpactRefusal::OrganizationMismatch {
            pinned: prepared.organization,
            observed: live.organization,
        });
    }
    if prepared.policy_snapshot != live.policy_snapshot
        || prepared.policy_epoch != live.policy_epoch
    {
        return Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::PolicySnapshotChanged {
                pinned_epoch: prepared.policy_epoch,
                observed_epoch: live.policy_epoch,
            },
        ));
    }
    if prepared.membership_epoch != live.membership_epoch {
        return Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::MembershipChanged {
                pinned_epoch: prepared.membership_epoch,
                observed_epoch: live.membership_epoch,
            },
        ));
    }
    validate_live_repos(
        &prepared.bound_repositories,
        prepared.membership_epoch,
        live,
    )
}

fn validate_live_repos(
    bound_repositories: &[RepoSnapshotBinding],
    pinned_membership_epoch: u64,
    live: &OrgLiveState,
) -> Result<(), OrgImpactRefusal> {
    for binding in bound_repositories {
        let Some(live_repo) = live.repositories.get(&binding.repository_id) else {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::MembershipChanged {
                    pinned_epoch: pinned_membership_epoch,
                    observed_epoch: live.membership_epoch,
                },
            ));
        };
        if !live_repo.active_member {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::MembershipChanged {
                    pinned_epoch: pinned_membership_epoch,
                    observed_epoch: live.membership_epoch,
                },
            ));
        }
        if live_repo.incarnation_id != binding.incarnation_id {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::IncarnationChanged {
                    repository_id: binding.repository_id,
                    pinned: binding.incarnation_id,
                    observed: live_repo.incarnation_id,
                },
            ));
        }
        if live_repo.force_push_epoch != binding.force_push_epoch {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::ForcePushDetected {
                    repository_id: binding.repository_id,
                    pinned_epoch: binding.force_push_epoch,
                    observed_epoch: live_repo.force_push_epoch,
                },
            ));
        }
        if !live_repo.retained_generation {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::RetainedGenerationLost {
                    repository_id: binding.repository_id,
                    generation_id: binding.graph_generation_id,
                },
            ));
        }
        if live_repo.graph_generation_id != binding.graph_generation_id {
            return Err(OrgImpactRefusal::MixedGeneration {
                repository_id: binding.repository_id,
                pinned: binding.graph_generation_id,
                observed: live_repo.graph_generation_id,
            });
        }
        if live_repo.decision_root != binding.decision_root {
            return Err(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::DecisionRootChanged {
                    repository_id: binding.repository_id,
                    pinned: binding.decision_root,
                    observed: live_repo.decision_root,
                },
            ));
        }
    }
    Ok(())
}

fn validate_node_labels(node: &ImpactNodeKey) -> Result<(), OrgImpactRefusal> {
    match node {
        ImpactNodeKey::Artifact { label, .. } => validate_label("artifact.label", label),
        ImpactNodeKey::PackageDependency { package_name, .. } => {
            validate_label("package_dependency.package_name", package_name)
        }
        ImpactNodeKey::SourceCommit { .. }
        | ImpactNodeKey::BuildCapsule { .. }
        | ImpactNodeKey::ReleaseManifest { .. } => Ok(()),
    }
}

fn validate_label(field: &'static str, value: &str) -> Result<(), OrgImpactRefusal> {
    if value.is_empty() {
        return Err(OrgImpactRefusal::InvalidLabel {
            field,
            reason: "must not be empty",
        });
    }
    if value.len() > MAX_ORG_IMPACT_LABEL_BYTES {
        return Err(OrgImpactRefusal::InvalidLabel {
            field,
            reason: "exceeds bounded label length",
        });
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(OrgImpactRefusal::InvalidLabel {
            field,
            reason: "must contain only printable ASCII without whitespace",
        });
    }
    Ok(())
}

fn validate_node_against_binding(
    node: &ImpactNodeKey,
    binding: &RepoSnapshotBinding,
) -> Result<(), OrgImpactRefusal> {
    validate_node_labels(node)?;
    if let ImpactNodeKey::SourceCommit { oid, .. } = node
        && oid.algorithm() != binding.hash_algorithm
    {
        return Err(OrgImpactRefusal::HashDomainMismatch {
            repository_id: binding.repository_id,
            expected: binding.hash_algorithm,
            observed: oid.algorithm(),
        });
    }
    Ok(())
}

fn compute_snapshot_vector_digest(
    organization: TenantId,
    policy_snapshot: PrincipalSnapshotId,
    policy_epoch: PolicyEpoch,
    membership_epoch: u64,
    bound_repositories: &[RepoSnapshotBinding],
) -> Result<Digest, OrgImpactRefusal> {
    let mut enc = Encoder::new();
    enc.write_bytes("org_vec.org", organization.as_bytes())?;
    enc.write_bytes(
        "org_vec.policy_snapshot",
        policy_snapshot.as_internal_object_id().digest().as_bytes(),
    )?;
    enc.write_scalar(policy_epoch.get());
    enc.write_scalar(membership_epoch);
    enc.write_sequence("org_vec.repos", bound_repositories, |out, repo| {
        out.write_bytes("repo.id", repo.repository_id.as_bytes())?;
        out.write_bytes("repo.incarnation", repo.incarnation_id.as_bytes())?;
        let alg_tag: u8 = match repo.hash_algorithm {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        };
        out.write_raw_byte(alg_tag);
        out.write_bytes("repo.head_oid", repo.head_oid.as_bytes())?;
        out.write_bytes(
            "repo.authority_head",
            repo.authority_head_id
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_bytes(
            "repo.decision_root",
            repo.decision_root
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_bytes(
            "repo.graph_gen",
            repo.graph_generation_id
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        let class_tag: u8 = match repo.graph_authority_class {
            GraphAuthorityClass::Exact => 0,
            GraphAuthorityClass::DeterministicDerived => 1,
            GraphAuthorityClass::Statistical => 2,
        };
        out.write_raw_byte(class_tag);
        out.write_bytes("repo.profile", repo.extraction_profile.as_bytes())?;
        out.write_scalar(repo.force_push_epoch);
        out.write_raw_byte(u8::from(repo.retained_generation));
        Ok(())
    })?;
    org_impact_digest(b"snapshot-vector", enc.as_bytes())
}

fn run_connected_architecture_analysis(
    bound_repositories: &[RepoSnapshotBinding],
    authorized_nodes: &BTreeSet<ImpactNodeKey>,
    edges: &BTreeSet<ImpactEdge>,
    snapshot_vector_digest: Digest,
) -> Result<OrgArchitectureSummary, OrgImpactRefusal> {
    let preserved_authority_class = bound_repositories
        .iter()
        .map(|repo| repo.graph_authority_class)
        .fold(
            GraphAuthorityClass::DeterministicDerived,
            |acc, class| match (acc, class) {
                (GraphAuthorityClass::Statistical, _) | (_, GraphAuthorityClass::Statistical) => {
                    GraphAuthorityClass::Statistical
                }
                _ => GraphAuthorityClass::DeterministicDerived,
            },
        );

    let mut dense_map: BTreeMap<&ImpactNodeKey, GraphNodeId> = BTreeMap::new();
    let mut dense_nodes = Vec::with_capacity(authorized_nodes.len());
    for (idx, node) in authorized_nodes.iter().enumerate() {
        let id = GraphNodeId::new(
            u64::try_from(idx + 1).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
        );
        dense_map.insert(node, id);
        dense_nodes.push(id);
    }

    let mut dense_edge_set: BTreeSet<GraphEdge> = BTreeSet::new();
    for edge in edges {
        if let (Some(&from), Some(&to)) = (dense_map.get(&edge.from), dense_map.get(&edge.to)) {
            dense_edge_set.insert(GraphEdge::new(from, to, 1));
        }
    }
    let dense_edges: Vec<GraphEdge> = dense_edge_set.into_iter().collect();

    let primary_rcr = bound_repositories[0].decision_root;
    let profile = BuilderProfileId::try_new(b"org-impact-v1")
        .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
    let view_id = GraphViewId::try_new(b"org-dependency-impact")
        .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;

    let mut vertices_enc = Encoder::new();
    vertices_enc.write_scalar(
        u64::try_from(authorized_nodes.len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
    );
    for node in authorized_nodes {
        encode_node_key(&mut vertices_enc, node)?;
    }
    let vertices_root = org_impact_digest(b"org-vertices", vertices_enc.as_bytes())?;

    let mut edges_enc = Encoder::new();
    edges_enc.write_scalar(
        u64::try_from(edges.len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
    );
    for edge in edges {
        encode_impact_edge(&mut edges_enc, edge)?;
    }
    let edges_root = org_impact_digest(b"org-edges", edges_enc.as_bytes())?;

    let generation_body = GraphGenerationBody::new(
        view_id,
        ORG_IMPACT_SCHEMA,
        preserved_authority_class,
        GraphSourceStamp {
            source_rcr_id: primary_rcr,
            source_forge_position_root: snapshot_vector_digest,
            builder_profile: profile,
            parser_model_root: snapshot_vector_digest,
        },
        vertices_root,
        edges_root,
        snapshot_vector_digest,
        snapshot_vector_digest,
        None,
    );

    let graph_snapshot = GraphBuilder::new(
        generation_body,
        GraphLimits {
            nodes: MAX_ORG_IMPACT_NODES,
            edges: MAX_ORG_IMPACT_EDGES,
        },
    )
    .build(true, &dense_nodes, &dense_edges)?;

    let analysis = ArchitectureAnalysis::try_new(
        &graph_snapshot,
        ArchitectureLimits {
            nodes: MAX_ORG_IMPACT_NODES,
            edges: MAX_ORG_IMPACT_EDGES,
            feedback_search_edges: 20,
        },
    )?;

    let core_proposal = analysis.core_decomposition()?;
    let max_core_number = core_proposal
        .value
        .memberships
        .iter()
        .map(|row| row.core)
        .max()
        .unwrap_or(0);
    let core_witness_root = core_proposal.witness.result_root;

    let shape = match analysis.transitive_reduction() {
        Ok(reduction) => ArchitectureGraphShape::Acyclic {
            retained_edges: u64::try_from(reduction.value.retained_edges.len())
                .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
            redundant_edges: u64::try_from(reduction.value.redundant_edges.len())
                .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
            reduction_witness_root: reduction.witness.result_root,
        },
        Err(ArchitectureRefusal::AcyclicGraphRequired) => match analysis.feedback_edge_set() {
            Ok(feedback) => ArchitectureGraphShape::Cyclic {
                minimum_feedback_edges: Some(
                    u64::try_from(feedback.value.removed_edges.len())
                        .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?,
                ),
                feedback_witness_root: Some(feedback.witness.result_root),
            },
            Err(ArchitectureRefusal::FeedbackSearchBound { .. }) => {
                ArchitectureGraphShape::Cyclic {
                    minimum_feedback_edges: None,
                    feedback_witness_root: None,
                }
            }
            Err(other) => return Err(OrgImpactRefusal::Architecture(other)),
        },
        Err(other) => return Err(OrgImpactRefusal::Architecture(other)),
    };

    Ok(OrgArchitectureSummary {
        derived_generation_id: graph_snapshot.generation_id(),
        preserved_authority_class,
        max_core_number,
        core_witness_root,
        shape,
    })
}

fn build_non_disclosable_outcome(
    prepared: &PreparedAuthorizedView,
    seed: &ImpactNodeKey,
    max_witness_bytes: u64,
    steps_executed: u64,
) -> Result<OrgImpactExecutionOutcome, OrgImpactRefusal> {
    let mut trace_enc = Encoder::new();
    encode_digest(&mut trace_enc, &prepared.snapshot_vector_digest)?;
    encode_node_key(&mut trace_enc, seed)?;
    trace_enc.write_raw_byte(0);
    let decision_path_root = org_impact_digest(b"non-disclosable-trace", trace_enc.as_bytes())?;

    let mut result_enc = Encoder::new();
    encode_node_key(&mut result_enc, seed)?;
    result_enc.write_raw_byte(0);
    let result_root = org_impact_digest(b"non-disclosable-result", result_enc.as_bytes())?;

    let mut witness_enc = Encoder::new();
    encode_digest(&mut witness_enc, &prepared.snapshot_vector_digest)?;
    encode_digest(&mut witness_enc, &decision_path_root)?;
    encode_digest(&mut witness_enc, &result_root)?;
    witness_enc.write_bytes("tie_break", ORG_IMPACT_TIE_BREAK_POLICY.as_bytes())?;
    let witness_bytes = u64::try_from(witness_enc.as_bytes().len())
        .map_err(|_| OrgImpactRefusal::ArithmeticOverflow)?;
    if witness_bytes > max_witness_bytes {
        return Err(OrgImpactRefusal::ResourceLimit {
            resource: "witness_bytes",
            observed: witness_bytes,
            limit: max_witness_bytes,
        });
    }

    let estimated_memory_bytes = estimate_working_memory_bytes(
        prepared.total_authorized_nodes,
        prepared.total_authorized_edges,
        0,
        0,
        witness_bytes,
    )?;

    Ok(OrgImpactExecutionOutcome::SeedNotDisclosable {
        counters: OrgImpactResourceCounters {
            total_authorized_nodes: prepared.total_authorized_nodes,
            total_authorized_edges: prepared.total_authorized_edges,
            visited_edges: 0,
            truncated_paths: 0,
            cycle_back_edges: 0,
            output_bytes: 0,
            witness_bytes,
            peak_frontier_nodes: 0,
            estimated_memory_bytes,
            steps_executed,
        },
        witness: OrgImpactWitness {
            organization: prepared.organization,
            principal: prepared.principal,
            policy_snapshot: prepared.policy_snapshot,
            policy_epoch: prepared.policy_epoch,
            membership_epoch: prepared.membership_epoch,
            snapshot_vector_digest: prepared.snapshot_vector_digest,
            bound_repositories: prepared.bound_repositories.clone(),
            tie_break_policy: ORG_IMPACT_TIE_BREAK_POLICY,
            decision_path_root,
            result_root,
            witness_bytes,
        },
    })
}

fn collect_superseded_artifacts(
    nodes: &[ImpactNodeKey],
    lifecycles: &BTreeMap<ImpactNodeKey, ArtifactLifecycle>,
) -> Vec<(ImpactNodeKey, Digest)> {
    let mut superseded = Vec::new();
    for node in nodes {
        if let Some(ArtifactLifecycle::Superseded { replaced_by }) = lifecycles.get(node) {
            superseded.push((node.clone(), *replaced_by));
        }
    }
    superseded
}

fn canonical_path_byte_len(path: &ImpactEvidencePath) -> Result<u64, OrgImpactRefusal> {
    let mut enc = Encoder::new();
    encode_path(&mut enc, path)?;
    u64::try_from(enc.as_bytes().len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)
}

fn encode_witness_byte_len(
    prepared: &PreparedAuthorizedView,
    decision_path_root: &Digest,
    result_root: &Digest,
    architecture: &OrgArchitectureSummary,
) -> Result<u64, OrgImpactRefusal> {
    let mut enc = Encoder::new();
    encode_digest(&mut enc, &prepared.snapshot_vector_digest)?;
    encode_digest(&mut enc, decision_path_root)?;
    encode_digest(&mut enc, result_root)?;
    encode_digest(&mut enc, &architecture.core_witness_root)?;
    enc.write_scalar(u64::from(architecture.max_core_number));
    enc.write_bytes("tie_break", ORG_IMPACT_TIE_BREAK_POLICY.as_bytes())?;
    enc.write_bytes(
        "arch.gen",
        architecture
            .derived_generation_id
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    )?;
    match &architecture.shape {
        ArchitectureGraphShape::Acyclic {
            retained_edges,
            redundant_edges,
            reduction_witness_root,
        } => {
            enc.write_raw_byte(0);
            enc.write_scalar(*retained_edges);
            enc.write_scalar(*redundant_edges);
            encode_digest(&mut enc, reduction_witness_root)?;
        }
        ArchitectureGraphShape::Cyclic {
            minimum_feedback_edges,
            feedback_witness_root,
        } => {
            enc.write_raw_byte(1);
            if let Some(count) = minimum_feedback_edges {
                enc.write_raw_byte(1);
                enc.write_scalar(*count);
            } else {
                enc.write_raw_byte(0);
            }
            if let Some(root) = feedback_witness_root {
                enc.write_raw_byte(1);
                encode_digest(&mut enc, root)?;
            } else {
                enc.write_raw_byte(0);
            }
        }
    }
    u64::try_from(enc.as_bytes().len()).map_err(|_| OrgImpactRefusal::ArithmeticOverflow)
}

fn estimate_working_memory_bytes(
    total_nodes: u64,
    total_edges: u64,
    peak_frontier: u64,
    output_bytes: u64,
    witness_bytes: u64,
) -> Result<u64, OrgImpactRefusal> {
    let node_mem = total_nodes
        .checked_mul(128)
        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
    let edge_mem = total_edges
        .checked_mul(256)
        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
    let frontier_mem = peak_frontier
        .checked_mul(256)
        .ok_or(OrgImpactRefusal::ArithmeticOverflow)?;
    node_mem
        .checked_add(edge_mem)
        .and_then(|v| v.checked_add(frontier_mem))
        .and_then(|v| v.checked_add(output_bytes))
        .and_then(|v| v.checked_add(witness_bytes))
        .ok_or(OrgImpactRefusal::ArithmeticOverflow)
}

fn encode_budget(out: &mut Encoder, budget: OrgImpactWorkBudget) {
    out.write_scalar(budget.max_depth);
    out.write_scalar(budget.max_paths);
    out.write_scalar(budget.max_total_visited_edges);
    out.write_scalar(budget.max_output_bytes);
    out.write_scalar(budget.max_witness_bytes);
    out.write_scalar(budget.max_omissions);
}

fn decode_budget(dec: &mut Decoder<'_>) -> Result<OrgImpactWorkBudget, CodecRefusal> {
    Ok(OrgImpactWorkBudget {
        max_depth: dec.read_scalar::<u32>("budget.max_depth")?,
        max_paths: dec.read_scalar::<u32>("budget.max_paths")?,
        max_total_visited_edges: dec.read_scalar::<u64>("budget.max_total_visited_edges")?,
        max_output_bytes: dec.read_scalar::<u64>("budget.max_output_bytes")?,
        max_witness_bytes: dec.read_scalar::<u64>("budget.max_witness_bytes")?,
        max_omissions: dec.read_scalar::<u32>("budget.max_omissions")?,
    })
}

fn encode_omission(out: &mut Encoder, omission: &ImpactOmission) -> Result<(), CodecRefusal> {
    match omission {
        ImpactOmission::CycleBackEdgePruned { from, to } => {
            out.write_raw_byte(0);
            encode_node_key(out, from)?;
            encode_node_key(out, to)
        }
        ImpactOmission::MaxDepthReached { at_node, depth } => {
            out.write_raw_byte(1);
            encode_node_key(out, at_node)?;
            out.write_scalar(*depth);
            Ok(())
        }
        ImpactOmission::MaxPathsReached { limit } => {
            out.write_raw_byte(2);
            out.write_scalar(*limit);
            Ok(())
        }
        ImpactOmission::MaxVisitedEdgesReached { limit } => {
            out.write_raw_byte(3);
            out.write_scalar(*limit);
            Ok(())
        }
        ImpactOmission::MaxOutputBytesReached { limit } => {
            out.write_raw_byte(4);
            out.write_scalar(*limit);
            Ok(())
        }
    }
}

fn decode_omission(dec: &mut Decoder<'_>) -> Result<ImpactOmission, CodecRefusal> {
    let tag = dec.read_raw_byte("impact_omission.tag")?;
    match tag {
        0 => Ok(ImpactOmission::CycleBackEdgePruned {
            from: decode_node_key(dec)?,
            to: decode_node_key(dec)?,
        }),
        1 => Ok(ImpactOmission::MaxDepthReached {
            at_node: decode_node_key(dec)?,
            depth: dec.read_scalar::<u32>("impact_omission.depth")?,
        }),
        2 => Ok(ImpactOmission::MaxPathsReached {
            limit: dec.read_scalar::<u32>("impact_omission.max_paths")?,
        }),
        3 => Ok(ImpactOmission::MaxVisitedEdgesReached {
            limit: dec.read_scalar::<u64>("impact_omission.max_edges")?,
        }),
        4 => Ok(ImpactOmission::MaxOutputBytesReached {
            limit: dec.read_scalar::<u64>("impact_omission.max_output_bytes")?,
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "impact_omission.tag",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

fn decode_opaque_bytes(
    dec: &mut Decoder<'_>,
    field: &'static str,
) -> Result<[u8; OPAQUE_ID_LEN], CodecRefusal> {
    let raw = dec.read_bytes(field)?;
    raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
        field,
        observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
        offset: 0,
    })
}

fn decode_opaque_tenant(dec: &mut Decoder<'_>) -> Result<TenantId, CodecRefusal> {
    Ok(TenantId::from_bytes(decode_opaque_bytes(dec, "cp.org")?))
}

fn decode_opaque_principal(dec: &mut Decoder<'_>) -> Result<PrincipalId, CodecRefusal> {
    Ok(PrincipalId::from_bytes(decode_opaque_bytes(
        dec,
        "cp.principal",
    )?))
}

fn decode_opaque_repo(dec: &mut Decoder<'_>) -> Result<RepositoryId, CodecRefusal> {
    Ok(RepositoryId::from_bytes(decode_opaque_bytes(
        dec,
        "node.repo",
    )?))
}

fn decode_principal_snapshot_id(
    dec: &mut Decoder<'_>,
) -> Result<PrincipalSnapshotId, OrgImpactRefusal> {
    let alg = DigestAlgorithmId::try_new(dec.read_scalar::<u16>("cp.policy_snapshot.alg")?)
        .map_err(|_| OrgImpactRefusal::InvalidCheckpoint("invalid digest alg"))?;
    let major = dec.read_scalar::<u16>("cp.policy_snapshot.major")?;
    let minor = dec.read_scalar::<u16>("cp.policy_snapshot.minor")?;
    let raw = dec.read_bytes("cp.policy_snapshot")?;
    let digest = DigestBytes::try_new(raw)
        .map_err(|_| OrgImpactRefusal::InvalidCheckpoint("invalid snapshot digest bytes"))?;
    Ok(PrincipalSnapshotId::from_digest(
        alg,
        CodecVersion::new(major, minor),
        digest,
    ))
}

fn decode_digest(dec: &mut Decoder<'_>) -> Result<Digest, CodecRefusal> {
    let alg_code = dec.read_scalar::<u16>("digest.algorithm")?;
    let alg = DigestAlgorithmId::try_new(alg_code).map_err(|_| CodecRefusal::VariantUnknown {
        field: "digest.algorithm",
        observed: u32::from(alg_code),
        offset: 0,
    })?;
    let raw = dec.read_bytes("digest.bytes")?;
    let bytes = DigestBytes::try_new(raw).map_err(|_| CodecRefusal::VariantUnknown {
        field: "digest.bytes",
        observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
        offset: 0,
    })?;
    Ok(Digest::new(alg, bytes))
}

fn decode_git_oid(dec: &mut Decoder<'_>) -> Result<GitOid, CodecRefusal> {
    let alg_tag = dec.read_raw_byte("git_oid.alg")?;
    let raw = dec.read_bytes("git_oid.bytes")?;
    match alg_tag {
        1 => {
            let arr: [u8; GitOidSha1::LEN] =
                raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
                    field: "git_oid.sha1",
                    observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
                    offset: 0,
                })?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        2 => {
            let arr: [u8; GitOidSha256::LEN] =
                raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
                    field: "git_oid.sha256",
                    observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
                    offset: 0,
                })?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
        observed => Err(CodecRefusal::VariantUnknown {
            field: "git_oid.alg",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

fn decode_utf8_string(dec: &mut Decoder<'_>, field: &'static str) -> Result<String, CodecRefusal> {
    let raw = dec.read_bytes(field)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| CodecRefusal::VariantUnknown {
            field,
            observed: 0,
            offset: 0,
        })
}

fn decode_node_key(dec: &mut Decoder<'_>) -> Result<ImpactNodeKey, CodecRefusal> {
    let tag = dec.read_raw_byte("node.tag")?;
    match tag {
        0 => Ok(ImpactNodeKey::SourceCommit {
            repo: decode_opaque_repo(dec)?,
            oid: decode_git_oid(dec)?,
        }),
        1 => Ok(ImpactNodeKey::BuildCapsule {
            repo: decode_opaque_repo(dec)?,
            digest: decode_digest(dec)?,
        }),
        2 => Ok(ImpactNodeKey::Artifact {
            repo: decode_opaque_repo(dec)?,
            artifact_id: decode_digest(dec)?,
            label: decode_utf8_string(dec, "node.label")?,
        }),
        3 => Ok(ImpactNodeKey::PackageDependency {
            repo: decode_opaque_repo(dec)?,
            package_name: decode_utf8_string(dec, "node.package")?,
            artifact_id: decode_digest(dec)?,
        }),
        4 => Ok(ImpactNodeKey::ReleaseManifest {
            repo: decode_opaque_repo(dec)?,
            digest: decode_digest(dec)?,
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "node.tag",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

fn decode_generation_id(
    dec: &mut Decoder<'_>,
    field: &'static str,
) -> Result<GraphGenerationId, CodecRefusal> {
    let alg_code = dec.read_scalar::<u16>("gen.alg")?;
    let alg = DigestAlgorithmId::try_new(alg_code).map_err(|_| CodecRefusal::VariantUnknown {
        field,
        observed: u32::from(alg_code),
        offset: 0,
    })?;
    let major = dec.read_scalar::<u16>("gen.major")?;
    let minor = dec.read_scalar::<u16>("gen.minor")?;
    let raw = dec.read_bytes(field)?;
    let bytes = DigestBytes::try_new(raw).map_err(|_| CodecRefusal::VariantUnknown {
        field,
        observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
        offset: 0,
    })?;
    Ok(GraphGenerationId::from_digest(
        alg,
        CodecVersion::new(major, minor),
        bytes,
    ))
}

fn decode_impact_edge(dec: &mut Decoder<'_>) -> Result<ImpactEdge, CodecRefusal> {
    let from = decode_node_key(dec)?;
    let to = decode_node_key(dec)?;
    let kind_tag = dec.read_raw_byte("edge.kind")?;
    let kind = ImpactEdgeKind::from_tag(kind_tag).map_err(|_| CodecRefusal::VariantUnknown {
        field: "edge.kind",
        observed: u32::from(kind_tag),
        offset: 0,
    })?;
    let ev_tag = dec.read_raw_byte("edge.evidence_class")?;
    let evidence_class =
        ImpactEvidenceClass::from_tag(ev_tag).map_err(|_| CodecRefusal::VariantUnknown {
            field: "edge.evidence_class",
            observed: u32::from(ev_tag),
            offset: 0,
        })?;
    let provenance_digest = decode_digest(dec)?;
    let source_generation = decode_generation_id(dec, "edge.source_gen")?;
    let target_generation = decode_generation_id(dec, "edge.target_gen")?;
    Ok(ImpactEdge {
        from,
        to,
        kind,
        evidence_class,
        provenance_digest,
        source_generation,
        target_generation,
    })
}

fn decode_path(dec: &mut Decoder<'_>) -> Result<ImpactEvidencePath, CodecRefusal> {
    let hops = dec.read_scalar::<u32>("path.hops")?;
    let nodes = dec.read_sequence("path.nodes", decode_node_key)?;
    let edges = dec.read_sequence("path.edges", decode_impact_edge)?;
    let superseded_artifacts = dec.read_sequence("path.superseded", |d| {
        let node = decode_node_key(d)?;
        let replacement = decode_digest(d)?;
        Ok((node, replacement))
    })?;
    Ok(ImpactEvidencePath {
        hops,
        nodes,
        edges,
        superseded_artifacts,
    })
}

#[cfg(test)]
mod checkpoint_invariant_tests {
    use super::*;
    use fgit_crypto::{IdentityDomain, internal_algorithm_id};
    use fgit_types::{RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryIncarnationId};

    fn test_digest(byte: u8) -> Digest {
        let alg = DigestAlgorithmId::try_new(2).unwrap();
        let bytes = DigestBytes::try_new(&[byte; 32]).unwrap();
        Digest::new(alg, bytes)
    }

    fn test_repo(tag: u8) -> RepoSnapshotBinding {
        let oid = GitOid::Sha256(GitOidSha256::from_bytes([tag; 32]));
        let d = DigestBytes::try_new(&[tag; 32]).unwrap();
        RepoSnapshotBinding {
            repository_id: RepositoryId::from_bytes([tag; 16]),
            incarnation_id: RepositoryIncarnationId::from_bytes([tag.wrapping_add(1); 16]),
            hash_algorithm: GitHashAlgorithm::Sha256,
            head_oid: oid,
            authority_head_id: RepositoryAuthorityHeadId::from_digest(
                internal_algorithm_id(IdentityDomain::RepositoryAuthorityHead),
                CodecVersion::new(1, 0),
                d,
            ),
            decision_root: RepositoryCommitId::from_digest(
                internal_algorithm_id(IdentityDomain::RepositoryCommitRecord),
                CodecVersion::new(1, 0),
                d,
            ),
            graph_generation_id: GraphGenerationId::from_digest(
                internal_algorithm_id(IdentityDomain::Generation),
                CodecVersion::new(1, 0),
                d,
            ),
            graph_authority_class: GraphAuthorityClass::Exact,
            extraction_profile: BuilderProfileId::try_new(b"test-v1").unwrap(),
            force_push_epoch: 1,
            retained_generation: true,
        }
    }

    #[test]
    fn resume_refuses_crafted_frontier_invariants_after_wire_roundtrip() {
        let org = TenantId::from_bytes([0x11; 16]);
        let principal = PrincipalId::from_bytes([0x22; 16]);
        let p_snap = PrincipalSnapshotId::from_digest(
            internal_algorithm_id(IdentityDomain::PrincipalSnapshot),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[0x33; 32]).unwrap(),
        );
        let r_pub = test_repo(1);
        let r_priv = test_repo(2);
        let c1 = ImpactNodeKey::SourceCommit {
            repo: r_pub.repository_id,
            oid: GitOid::Sha256(GitOidSha256::from_bytes([0x41; 32])),
        };
        let c2 = ImpactNodeKey::SourceCommit {
            repo: r_pub.repository_id,
            oid: GitOid::Sha256(GitOidSha256::from_bytes([0x42; 32])),
        };
        let c_priv = ImpactNodeKey::SourceCommit {
            repo: r_priv.repository_id,
            oid: GitOid::Sha256(GitOidSha256::from_bytes([0x43; 32])),
        };
        let g = r_pub.graph_generation_id;
        let mut repos = BTreeMap::new();
        repos.insert(r_pub.repository_id, r_pub.clone());
        let mut live_repos = BTreeMap::new();
        live_repos.insert(
            r_pub.repository_id,
            super::super::RepoLiveAuthority {
                incarnation_id: r_pub.incarnation_id,
                decision_root: r_pub.decision_root,
                graph_generation_id: r_pub.graph_generation_id,
                force_push_epoch: 1,
                retained_generation: true,
                active_member: true,
            },
        );
        let snap = OrgImpactSnapshot {
            organization: org,
            policy_snapshot: p_snap,
            policy_epoch: PolicyEpoch::FIRST,
            membership_epoch: 1,
            repositories: repos,
            nodes: vec![c1.clone(), c2.clone()],
            edges: vec![ImpactEdge {
                from: c1.clone(),
                to: c2,
                kind: ImpactEdgeKind::DependsOnCommit,
                evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                provenance_digest: test_digest(7),
                source_generation: g,
                target_generation: g,
            }],
        };
        let live = OrgLiveState {
            organization: org,
            policy_snapshot: p_snap,
            policy_epoch: PolicyEpoch::FIRST,
            membership_epoch: 1,
            repositories: live_repos,
        };
        let auth = OrgAuthorizationView {
            principal,
            policy_snapshot: p_snap,
            policy_epoch: PolicyEpoch::FIRST,
            authorized_repos: BTreeSet::from([r_pub.repository_id]),
        };
        let req = OrgImpactRequest {
            seed: c1,
            budget: OrgImpactWorkBudget::default(),
        };
        let mut sess = OrgImpactEngine::begin_query(&snap, &auth, &live, &req).unwrap();
        let OrgImpactStepOutcome::Suspended(valid_cp) = sess.step(&live, 1).unwrap() else {
            panic!("expected suspended checkpoint");
        };

        // 1. Out-of-range next_edge_idx fails closed after wire encode/decode.
        let mut bad_idx = (*valid_cp).clone();
        bad_idx.frontier[0].next_edge_idx = 99;
        let decoded = OrgImpactCheckpoint::decode_bytes(&bad_idx.encode_bytes().unwrap()).unwrap();
        assert!(matches!(
            OrgImpactEngine::resume_checkpoint(&snap, &auth, &live, decoded, 10),
            Err(OrgImpactRefusal::InvalidCheckpoint(_))
        ));

        // 2. Unauthorized node injected into frontier fails closed.
        let mut unauth = (*valid_cp).clone();
        unauth.frontier[0].nodes[1] = c_priv;
        let decoded = OrgImpactCheckpoint::decode_bytes(&unauth.encode_bytes().unwrap()).unwrap();
        assert!(matches!(
            OrgImpactEngine::resume_checkpoint(&snap, &auth, &live, decoded, 10),
            Err(OrgImpactRefusal::InvalidCheckpoint(_))
        ));

        // 3. Frontier node/edge arity mismatch fails closed.
        let mut bad_arity = (*valid_cp).clone();
        bad_arity.frontier[0].edges.clear();
        let decoded =
            OrgImpactCheckpoint::decode_bytes(&bad_arity.encode_bytes().unwrap()).unwrap();
        assert!(matches!(
            OrgImpactEngine::resume_checkpoint(&snap, &auth, &live, decoded, 10),
            Err(OrgImpactRefusal::InvalidCheckpoint(_))
        ));

        // 4. Untouched checkpoint still resumes cleanly.
        let decoded = OrgImpactCheckpoint::decode_bytes(&valid_cp.encode_bytes().unwrap()).unwrap();
        assert!(matches!(
            OrgImpactEngine::resume_checkpoint(&snap, &auth, &live, decoded, 10),
            Ok(OrgImpactStepOutcome::Completed(_))
        ));
    }
}
