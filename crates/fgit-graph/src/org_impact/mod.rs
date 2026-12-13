//! Cross-repository dependency and artifact impact queries at a pinned
//! organization snapshot (`frankengit-9zbb`, Plan §4.2).
//!
//! This module joins provenance and dependency edges across an authorized set
//! of repositories at an explicit, immutable generation vector without
//! inventing a cross-repository transaction. Every participating repository
//! binds its own `RepositoryId`, `RepositoryIncarnationId`, native Git hash
//! domain (`SHA-1` or `SHA-256`), head OID, authority head, decision root,
//! `GraphGenerationId`, `GraphAuthorityClass`, extraction profile, and
//! retention/force-push state.
//!
//! # Security and authority invariants
//!
//! - **Pre-exploration authorization filter:** Repositories outside the
//!   caller's [`OrgAuthorizationView`] — along with every node and cross-repo
//!   edge touching them — are removed strictly before graph assembly,
//!   architecture analysis, traversal, or counting. Unauthorized targets are
//!   byte-for-byte indistinguishable from absent inputs and never leak hidden
//!   cardinality, paths, omissions, or witness bytes.
//! - **Fail-closed invalidation:** Force-pushes, lost retained generations,
//!   membership changes, mixed generations, and policy/revocation epoch
//!   changes invalidate fresh queries and suspended checkpoints alike.
//! - **Advisory-only fence:** Every emitted [`OrgImpactReport`] carries
//!   [`crate::ArchitectureAdvisoryFence::AdvisoryOnly`] and never grants access,
//!   authorizes publication, or mutates repository state.

mod solver;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fgit_codec::{CodecRefusal, Encoder};
use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_digest_value};
use fgit_types::{
    Digest, GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, PrincipalSnapshotId,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId, RepositoryIncarnationId,
    SchemaFamily, SchemaId, TenantId,
};

use crate::{
    ArchitectureRefusal, BuilderProfileId, GraphAuthorityClass, GraphBuilderError,
    GraphGenerationId,
};

pub use solver::{
    ArchitectureGraphShape, OrgArchitectureSummary, OrgImpactCheckpoint, OrgImpactEngine,
    OrgImpactExecutionOutcome, OrgImpactReport, OrgImpactResourceCounters, OrgImpactSession,
    OrgImpactStepOutcome, OrgImpactWitness,
};

pub(crate) const ORG_IMPACT_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static("org-impact-explanation"), 1, 0);

/// Stable tie-break policy recorded in every [`OrgImpactWitness`].
pub const ORG_IMPACT_TIE_BREAK_POLICY: &str = "min-hops-then-canonical-node-edge-lex-v1";

/// Maximum permitted nodes in one authorized cross-repository snapshot.
pub const MAX_ORG_IMPACT_NODES: u32 = 8_192;
/// Maximum permitted edges in one authorized cross-repository snapshot.
pub const MAX_ORG_IMPACT_EDGES: u32 = 32_768;
/// Maximum permitted string label length on artifact/package keys.
pub const MAX_ORG_IMPACT_LABEL_BYTES: usize = 256;

/// Immutable binding for one participating repository inside an organization
/// impact snapshot. Each repository owns its own authority head and graph
/// generation; no cross-repository transaction is assumed or invented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoSnapshotBinding {
    /// Stable repository identity.
    pub repository_id: RepositoryId,
    /// Stable incarnation identity (prevents stale revival across recreation).
    pub incarnation_id: RepositoryIncarnationId,
    /// Native Git hash domain (`SHA-1` or `SHA-256`) for commits in this repo.
    pub hash_algorithm: GitHashAlgorithm,
    /// Pinned head commit OID (must belong to `hash_algorithm`).
    pub head_oid: GitOid,
    /// Pinned repository authority head body identity.
    pub authority_head_id: RepositoryAuthorityHeadId,
    /// Pinned Repository Commit Record (decision root).
    pub decision_root: RepositoryCommitId,
    /// Pinned immutable graph generation identity for this repository.
    pub graph_generation_id: GraphGenerationId,
    /// Authority class of that graph generation (preserved without promotion).
    pub graph_authority_class: GraphAuthorityClass,
    /// Pinned graph extraction profile.
    pub extraction_profile: BuilderProfileId,
    /// Monotone force-push / rewind epoch observed at snapshot time.
    pub force_push_epoch: u64,
    /// Whether the pinned generation is currently retained by GC.
    pub retained_generation: bool,
}

/// Live authority facts for one repository checked at query start and on every
/// checkpoint resume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoLiveAuthority {
    /// Current incarnation identity.
    pub incarnation_id: RepositoryIncarnationId,
    /// Current committed decision root.
    pub decision_root: RepositoryCommitId,
    /// Current graph generation identity.
    pub graph_generation_id: GraphGenerationId,
    /// Current force-push / rewind epoch.
    pub force_push_epoch: u64,
    /// Whether the pinned generation is still retained.
    pub retained_generation: bool,
    /// Whether this repository is still an active member of the organization.
    pub active_member: bool,
}

/// Live organization state consulted to detect force-push, retained generation
/// loss, membership change, or policy revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgLiveState {
    /// Organization tenant identity.
    pub organization: TenantId,
    /// Current policy/principal snapshot identity.
    pub policy_snapshot: PrincipalSnapshotId,
    /// Current monotone policy epoch.
    pub policy_epoch: PolicyEpoch,
    /// Current organization membership epoch.
    pub membership_epoch: u64,
    /// Live per-repository authority observations keyed by `RepositoryId`.
    pub repositories: BTreeMap<RepositoryId, RepoLiveAuthority>,
}

/// Caller authorization view evaluated strictly before graph assembly or
/// exploration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgAuthorizationView {
    /// Authenticated principal executing the read-only query.
    pub principal: PrincipalId,
    /// Immutable policy snapshot that granted this view.
    pub policy_snapshot: PrincipalSnapshotId,
    /// Monotone policy epoch corresponding to `policy_snapshot`.
    pub policy_epoch: PolicyEpoch,
    /// Exact set of repositories this principal is authorized to read.
    pub authorized_repos: BTreeSet<RepositoryId>,
}

/// Lifecycle state of an artifact observed along an evidence path.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ArtifactLifecycle {
    /// Current non-superseded artifact (or non-artifact node).
    Active,
    /// Artifact was replaced by a newer artifact while still referenced.
    Superseded {
        /// Digest of the replacing artifact visible in the authorized view.
        replaced_by: Digest,
    },
}

/// Stable, canonically ordered identity of one cross-repository provenance or
/// dependency node.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ImpactNodeKey {
    /// Native Git source commit in either the SHA-1 or SHA-256 domain.
    SourceCommit { repo: RepositoryId, oid: GitOid },
    /// Build input capsule bound to one repository.
    BuildCapsule { repo: RepositoryId, digest: Digest },
    /// Immutable built artifact produced by one repository.
    Artifact {
        repo: RepositoryId,
        artifact_id: Digest,
        label: String,
    },
    /// Consumer package dependency pinning a specific artifact digest.
    PackageDependency {
        repo: RepositoryId,
        package_name: String,
        artifact_id: Digest,
    },
    /// Release manifest published by one repository.
    ReleaseManifest { repo: RepositoryId, digest: Digest },
}

impl ImpactNodeKey {
    /// The owning repository of this node.
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        match self {
            Self::SourceCommit { repo, .. }
            | Self::BuildCapsule { repo, .. }
            | Self::Artifact { repo, .. }
            | Self::PackageDependency { repo, .. }
            | Self::ReleaseManifest { repo, .. } => *repo,
        }
    }

    /// Discriminant tag used in canonical codec framing.
    #[must_use]
    pub(crate) const fn tag(&self) -> u8 {
        match self {
            Self::SourceCommit { .. } => 0,
            Self::BuildCapsule { .. } => 1,
            Self::Artifact { .. } => 2,
            Self::PackageDependency { .. } => 3,
            Self::ReleaseManifest { .. } => 4,
        }
    }

    /// Stable machine-readable kind label.
    #[must_use]
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::SourceCommit { .. } => "source_commit",
            Self::BuildCapsule { .. } => "build_capsule",
            Self::Artifact { .. } => "artifact",
            Self::PackageDependency { .. } => "package_dependency",
            Self::ReleaseManifest { .. } => "release_manifest",
        }
    }
}

/// Semantic kind of a directed provenance or dependency edge.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ImpactEdgeKind {
    /// Commit or build capsule produces an artifact.
    BuildsArtifact,
    /// Artifact is published into a release manifest.
    PublishesRelease,
    /// Downstream consumer depends on an artifact (possibly superseded).
    ConsumesArtifact,
    /// Newer artifact replaces an older artifact (`old -> new`).
    SupersedesArtifact,
    /// Downstream commit or package directly references an upstream commit.
    DependsOnCommit,
    /// Downstream package depends on another package dependency record.
    DependsOnPackage,
}

impl ImpactEdgeKind {
    #[must_use]
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::BuildsArtifact => 0,
            Self::PublishesRelease => 1,
            Self::ConsumesArtifact => 2,
            Self::SupersedesArtifact => 3,
            Self::DependsOnCommit => 4,
            Self::DependsOnPackage => 5,
        }
    }

    pub(crate) const fn from_tag(tag: u8) -> Result<Self, OrgImpactRefusal> {
        match tag {
            0 => Ok(Self::BuildsArtifact),
            1 => Ok(Self::PublishesRelease),
            2 => Ok(Self::ConsumesArtifact),
            3 => Ok(Self::SupersedesArtifact),
            4 => Ok(Self::DependsOnCommit),
            5 => Ok(Self::DependsOnPackage),
            _ => Err(OrgImpactRefusal::InvalidCheckpoint(
                "unknown impact edge kind tag",
            )),
        }
    }

    /// Stable machine-readable edge-kind label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BuildsArtifact => "builds_artifact",
            Self::PublishesRelease => "publishes_release",
            Self::ConsumesArtifact => "consumes_artifact",
            Self::SupersedesArtifact => "supersedes_artifact",
            Self::DependsOnCommit => "depends_on_commit",
            Self::DependsOnPackage => "depends_on_package",
        }
    }
}

/// Evidence class carried by every cross-repository impact edge (aligned with FG-060).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ImpactEvidenceClass {
    /// E1: Deterministic derivation from canonical inputs.
    E1DeterministicDerivation,
    /// E2: Measured build/runtime accounting receipt.
    E2MeasuredUsage,
    /// E3: Pinned differential oracle comparison.
    E3DifferentialOracle,
    /// E4: Cryptographically signed attestation.
    E4SignedAttestation,
}

impl ImpactEvidenceClass {
    #[must_use]
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::E1DeterministicDerivation => 1,
            Self::E2MeasuredUsage => 2,
            Self::E3DifferentialOracle => 3,
            Self::E4SignedAttestation => 4,
        }
    }

    pub(crate) const fn from_tag(tag: u8) -> Result<Self, OrgImpactRefusal> {
        match tag {
            1 => Ok(Self::E1DeterministicDerivation),
            2 => Ok(Self::E2MeasuredUsage),
            3 => Ok(Self::E3DifferentialOracle),
            4 => Ok(Self::E4SignedAttestation),
            _ => Err(OrgImpactRefusal::InvalidCheckpoint(
                "unknown evidence class tag",
            )),
        }
    }

    /// Stable machine-readable evidence-class label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::E1DeterministicDerivation => "E1_deterministic_derivation",
            Self::E2MeasuredUsage => "E2_measured_usage",
            Self::E3DifferentialOracle => "E3_differential_oracle",
            Self::E4SignedAttestation => "E4_signed_attestation",
        }
    }
}

/// One directed cross-repository or intra-repository provenance/dependency edge
/// stamped with its contributing repository graph generations.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ImpactEdge {
    /// Upstream source node.
    pub from: ImpactNodeKey,
    /// Downstream impacted node.
    pub to: ImpactNodeKey,
    /// Semantic relationship kind.
    pub kind: ImpactEdgeKind,
    /// Evidence class justifying this link.
    pub evidence_class: ImpactEvidenceClass,
    /// Content digest of the provenance receipt or manifest record.
    pub provenance_digest: Digest,
    /// Graph generation of `from.repository_id()` that attested this edge.
    pub source_generation: GraphGenerationId,
    /// Graph generation of `to.repository_id()` that attested this edge.
    pub target_generation: GraphGenerationId,
}

/// Complete pinned organization snapshot supplied to [`OrgImpactEngine`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactSnapshot {
    /// Owning organization tenant identity.
    pub organization: TenantId,
    /// Pinned policy snapshot at query admission.
    pub policy_snapshot: PrincipalSnapshotId,
    /// Monotone policy epoch at query admission.
    pub policy_epoch: PolicyEpoch,
    /// Organization membership epoch at query admission.
    pub membership_epoch: u64,
    /// Explicit per-repository generation vector.
    pub repositories: BTreeMap<RepositoryId, RepoSnapshotBinding>,
    /// Declared nodes (nodes referenced by edges are also admitted if valid).
    pub nodes: Vec<ImpactNodeKey>,
    /// Directed provenance and dependency edges (input order is normalized).
    pub edges: Vec<ImpactEdge>,
}

/// Explicit resource and traversal bounds enforced before and during exploration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrgImpactWorkBudget {
    /// Maximum hop depth explored from the seed node.
    pub max_depth: u32,
    /// Maximum emitted minimal-hop evidence paths.
    pub max_paths: u32,
    /// Maximum total edge inspections across all steps.
    pub max_total_visited_edges: u64,
    /// Maximum serialized output bytes across emitted evidence paths.
    pub max_output_bytes: u64,
    /// Maximum canonical witness bytes permitted.
    pub max_witness_bytes: u64,
    /// Maximum explicit omissions recorded before saturating the list.
    pub max_omissions: u32,
}

impl Default for OrgImpactWorkBudget {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_paths: 1_024,
            max_total_visited_edges: 65_536,
            max_output_bytes: 2 * 1024 * 1024,
            max_witness_bytes: 1024 * 1024,
            max_omissions: 512,
        }
    }
}

/// One read-only cross-repository impact query request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactRequest {
    /// Starting node whose downstream impact should be explained.
    pub seed: ImpactNodeKey,
    /// Fixed work and output bounds.
    pub budget: OrgImpactWorkBudget,
}

/// One ordered minimal-hop provenance path from the seed to an impacted node.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ImpactEvidencePath {
    /// Hop count (`edges.len()`).
    pub hops: u32,
    /// Ordered node sequence from seed (`nodes[0]`) to target (`nodes[hops]`).
    pub nodes: Vec<ImpactNodeKey>,
    /// Ordered directed edges connecting consecutive nodes.
    pub edges: Vec<ImpactEdge>,
    /// Lifecycle annotations for any superseded artifacts along this path.
    pub superseded_artifacts: Vec<(ImpactNodeKey, Digest)>,
}

/// Explicit record of equal-distance competing paths to one target node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImpactTieGroup {
    /// Target node reached by two or more minimal-hop simple paths.
    pub target: ImpactNodeKey,
    /// Shared minimal hop count.
    pub hops: u32,
    /// All tied paths in canonical tie-break order.
    pub tied_paths: Vec<ImpactEvidencePath>,
    /// Tie-break policy naming the deterministic order of `tied_paths`.
    pub tie_break_policy: &'static str,
}

/// Explicit, non-leaking omission reason emitted whenever exploration prunes
/// or stops due to cycles or caller-supplied work bounds.
///
/// Unauthorized repositories and nodes are removed strictly before exploration
/// and NEVER appear as omissions.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ImpactOmission {
    /// A cycle-closing edge pointing to an ancestor on the active path was pruned.
    CycleBackEdgePruned {
        from: ImpactNodeKey,
        to: ImpactNodeKey,
    },
    /// Traversal reached `max_depth` at a node that still has outgoing edges.
    MaxDepthReached { at_node: ImpactNodeKey, depth: u32 },
    /// Traversal stopped emitting paths because `max_paths` was reached.
    MaxPathsReached { limit: u32 },
    /// Traversal stopped inspecting edges because `max_total_visited_edges` was reached.
    MaxVisitedEdgesReached { limit: u64 },
    /// Traversal stopped emitting paths because `max_output_bytes` was reached.
    MaxOutputBytesReached { limit: u64 },
}

/// Specific reason why a pinned snapshot or suspended checkpoint was invalidated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvalidationReason {
    /// An authorized participating repository experienced a force-push / rewind.
    ForcePushDetected {
        repository_id: RepositoryId,
        pinned_epoch: u64,
        observed_epoch: u64,
    },
    /// A pinned graph generation is no longer retained by GC.
    RetainedGenerationLost {
        repository_id: RepositoryId,
        generation_id: GraphGenerationId,
    },
    /// Organization membership changed or a participating repo left the org.
    MembershipChanged {
        pinned_epoch: u64,
        observed_epoch: u64,
    },
    /// Policy snapshot or epoch changed (including principal access revocation).
    PolicySnapshotChanged {
        pinned_epoch: PolicyEpoch,
        observed_epoch: PolicyEpoch,
    },
    /// A participating repository changed incarnation identity.
    IncarnationChanged {
        repository_id: RepositoryId,
        pinned: RepositoryIncarnationId,
        observed: RepositoryIncarnationId,
    },
    /// A participating repository advanced its decision root.
    DecisionRootChanged {
        repository_id: RepositoryId,
        pinned: RepositoryCommitId,
        observed: RepositoryCommitId,
    },
}

/// Typed refusal returned when a cross-repository impact query cannot proceed.
#[derive(Debug)]
pub enum OrgImpactRefusal {
    /// Snapshot vector carried zero repositories.
    EmptySnapshotVector,
    /// Snapshot key did not match `binding.repository_id`.
    RepositoryBindingKeyMismatch {
        key: RepositoryId,
        binding: RepositoryId,
    },
    /// Commit OID did not match its repository's pinned native Git hash domain.
    HashDomainMismatch {
        repository_id: RepositoryId,
        expected: GitHashAlgorithm,
        observed: GitHashAlgorithm,
    },
    /// Mixed graph generations detected inside the pinned snapshot or live view.
    MixedGeneration {
        repository_id: RepositoryId,
        pinned: GraphGenerationId,
        observed: GraphGenerationId,
    },
    /// Organization tenant mismatch between snapshot and live state.
    OrganizationMismatch {
        pinned: TenantId,
        observed: TenantId,
    },
    /// Pinned snapshot or suspended checkpoint was invalidated.
    SnapshotInvalidated(InvalidationReason),
    /// Input or witness exceeded a declared fixed bound.
    ResourceLimit {
        resource: &'static str,
        observed: u64,
        limit: u64,
    },
    /// Node or label failed canonical length/content checks.
    InvalidLabel {
        field: &'static str,
        reason: &'static str,
    },
    /// Checkpoint bytes were malformed or bound to a different snapshot/query.
    InvalidCheckpoint(&'static str),
    /// Underlying `fgit-graph` builder refused the filtered graph.
    GraphBuilder(GraphBuilderError),
    /// Underlying `ArchitectureAnalysis` refused the filtered graph.
    Architecture(ArchitectureRefusal),
    /// Canonical codec framing refused an unrepresentable value.
    Codec(Box<CodecRefusal>),
    /// Bounded integer arithmetic overflowed.
    ArithmeticOverflow,
}

impl From<CodecRefusal> for OrgImpactRefusal {
    fn from(value: CodecRefusal) -> Self {
        Self::Codec(Box::new(value))
    }
}

impl From<GraphBuilderError> for OrgImpactRefusal {
    fn from(value: GraphBuilderError) -> Self {
        Self::GraphBuilder(value)
    }
}

impl From<ArchitectureRefusal> for OrgImpactRefusal {
    fn from(value: ArchitectureRefusal) -> Self {
        Self::Architecture(value)
    }
}

impl fmt::Display for OrgImpactRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySnapshotVector => write!(f, "organization snapshot vector is empty"),
            Self::RepositoryBindingKeyMismatch { key, binding } => write!(
                f,
                "repository binding key {key} mismatches binding repository_id {binding}"
            ),
            Self::HashDomainMismatch {
                repository_id,
                expected,
                observed,
            } => write!(
                f,
                "repository {repository_id} hash domain mismatch: expected {expected:?}, observed {observed:?}"
            ),
            Self::MixedGeneration {
                repository_id,
                pinned,
                observed,
            } => write!(
                f,
                "mixed graph generation for repository {repository_id}: pinned {pinned}, observed {observed}"
            ),
            Self::OrganizationMismatch { pinned, observed } => {
                write!(
                    f,
                    "organization mismatch: pinned {pinned}, observed {observed}"
                )
            }
            Self::SnapshotInvalidated(reason) => write!(f, "snapshot invalidated: {reason:?}"),
            Self::ResourceLimit {
                resource,
                observed,
                limit,
            } => write!(
                f,
                "resource limit exceeded for {resource}: {observed} > {limit}"
            ),
            Self::InvalidLabel { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::InvalidCheckpoint(reason) => write!(f, "invalid checkpoint: {reason}"),
            Self::GraphBuilder(err) => write!(f, "graph builder refused snapshot: {err:?}"),
            Self::Architecture(err) => write!(f, "architecture analysis refused snapshot: {err:?}"),
            Self::Codec(err) => write!(f, "canonical codec refusal: {err:?}"),
            Self::ArithmeticOverflow => write!(f, "bounded arithmetic overflow"),
        }
    }
}

impl std::error::Error for OrgImpactRefusal {}

pub(crate) fn org_impact_digest(label: &[u8], bytes: &[u8]) -> Result<Digest, OrgImpactRefusal> {
    let mut body = Encoder::new();
    body.write_bytes("org_impact_digest.label", label)?;
    body.write_bytes("org_impact_digest.value", bytes)?;
    let digest = internal_digest_value(
        IdentityDomain::MerkleLeaf,
        ORG_IMPACT_SCHEMA,
        body.as_bytes(),
    );
    Ok(Digest::new(
        internal_algorithm_id(IdentityDomain::MerkleLeaf),
        digest,
    ))
}

pub(crate) fn encode_digest(out: &mut Encoder, digest: &Digest) -> Result<(), CodecRefusal> {
    out.write_scalar(digest.algorithm().code_point());
    out.write_bytes("digest.bytes", digest.bytes().as_bytes())
}

pub(crate) fn encode_git_oid(out: &mut Encoder, oid: &GitOid) -> Result<(), CodecRefusal> {
    let alg_tag: u8 = match oid.algorithm() {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    };
    out.write_raw_byte(alg_tag);
    out.write_bytes("git_oid.bytes", oid.as_bytes())
}

pub(crate) fn encode_node_key(out: &mut Encoder, node: &ImpactNodeKey) -> Result<(), CodecRefusal> {
    out.write_raw_byte(node.tag());
    match node {
        ImpactNodeKey::SourceCommit { repo, oid } => {
            out.write_bytes("node.repo", repo.as_bytes())?;
            encode_git_oid(out, oid)
        }
        ImpactNodeKey::BuildCapsule { repo, digest }
        | ImpactNodeKey::ReleaseManifest { repo, digest } => {
            out.write_bytes("node.repo", repo.as_bytes())?;
            encode_digest(out, digest)
        }
        ImpactNodeKey::Artifact {
            repo,
            artifact_id,
            label,
        } => {
            out.write_bytes("node.repo", repo.as_bytes())?;
            encode_digest(out, artifact_id)?;
            out.write_bytes("node.label", label.as_bytes())
        }
        ImpactNodeKey::PackageDependency {
            repo,
            package_name,
            artifact_id,
        } => {
            out.write_bytes("node.repo", repo.as_bytes())?;
            out.write_bytes("node.package", package_name.as_bytes())?;
            encode_digest(out, artifact_id)
        }
    }
}

pub(crate) fn encode_internal_id(
    out: &mut Encoder,
    field: &'static str,
    id: &fgit_types::InternalObjectId,
) -> Result<(), CodecRefusal> {
    out.write_scalar(id.algorithm().code_point());
    out.write_scalar(id.codec_version().major());
    out.write_scalar(id.codec_version().minor());
    out.write_bytes(field, id.digest().as_bytes())
}

pub(crate) fn encode_impact_edge(out: &mut Encoder, edge: &ImpactEdge) -> Result<(), CodecRefusal> {
    encode_node_key(out, &edge.from)?;
    encode_node_key(out, &edge.to)?;
    out.write_raw_byte(edge.kind.tag());
    out.write_raw_byte(edge.evidence_class.tag());
    encode_digest(out, &edge.provenance_digest)?;
    encode_internal_id(
        out,
        "edge.source_gen",
        edge.source_generation.as_internal_object_id(),
    )?;
    encode_internal_id(
        out,
        "edge.target_gen",
        edge.target_generation.as_internal_object_id(),
    )
}

pub(crate) fn encode_path(
    out: &mut Encoder,
    path: &ImpactEvidencePath,
) -> Result<(), CodecRefusal> {
    out.write_scalar(path.hops);
    out.write_sequence("path.nodes", &path.nodes, encode_node_key)?;
    out.write_sequence("path.edges", &path.edges, encode_impact_edge)?;
    out.write_sequence(
        "path.superseded",
        &path.superseded_artifacts,
        |out, (node, replacement)| {
            encode_node_key(out, node)?;
            encode_digest(out, replacement)
        },
    )
}
