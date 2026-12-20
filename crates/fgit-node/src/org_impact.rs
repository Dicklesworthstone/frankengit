//! Live `OneNode`-backed cross-repository dependency and artifact impact query
//! (`frankengit-9zbb`, Plan §4.2).
//!
//! Assembles [`OrgImpactSnapshot`], [`OrgAuthorizationView`], and [`OrgLiveState`]
//! directly from FrankenGit's own canonical storage — never from caller-asserted
//! manifest, live, or authorization files:
//!
//! 1. **Canonical authorization & membership**: reads [`OrganisationSnapshot`],
//!    [`TeamSnapshot`], [`RepositoryOwnershipSnapshot`], [`RepositoryAccessSnapshot`],
//!    and owning [`AccountSnapshot`] from the identity authority repository and
//!    evaluates `evaluate_repository_access_with_org` (including live membership
//!    in an owning `AccountKind::Organisation`) strictly **before** opening any
//!    target repository's [`OneNode`]. Denied repositories are never opened and
//!    contribute zero bytes to `policy_snapshot`, `policy_epoch`, or the output.
//! 2. **Authenticated repository state & `FG-031` retained generation**: opens each
//!    authorized repository in [`crate::CellState::VerifiedReadOnly`], binds its
//!    exact authenticated [`RepositoryAuthorityHeadId`], [`RepositoryIncarnationId`],
//!    latest committed [`RepositoryCommitId`], canonical head [`GitOid`], and
//!    persistent `GRAPH-001` generation status ([`OneNode::graph_ancestry_status_in`]).
//!    On checkpoint resume, detects non-fast-forward force-pushes directly via
//!    [`OneNode::check_is_ancestor_in`].
//! 3. **`FG-060` artifact provenance & canonical dependency manifests**: reads live
//!    canonical releases ([`OneNode::list_releases_in`]) and verifies each
//!    commit -> release asset -> release manifest trail through
//!    [`fgit_object_fabric::provenance::ProvenanceGraph`], emitting
//!    [`ImpactEdgeKind::BuildsArtifact`], [`ImpactEdgeKind::PublishesRelease`],
//!    and [`ImpactEdgeKind::SupersedesArtifact`] when a newer release replaces an
//!    existing asset name with a new digest. Reads committed
//!    `.frankengit/dependencies.json` manifests straight from each authorized
//!    repository's canonical `HEAD` tree through [`VerifiedFabricPackSource`].

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::time::Instant;

use fgit_codec::{CodecRefusal, DecodeLimits, Decoder, Encoder};
use fgit_crypto::{
    DigestHasher, GitObjectKind, IdentityDomain, Sha256Hasher, git_object_id,
    internal_algorithm_id, sha256_digest,
};
use fgit_forge::aggregate::OrganisationNumber;
use fgit_forge::event::account::AccountLifecycleState;
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;
use fgit_forge::event::repository_access::{
    AccessDecision, AccessRequirement, CollaboratorPermission, RepositoryVisibility,
};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body, parse_tree,
};
pub use fgit_graph::org_impact::{
    ArchitectureGraphShape, ArtifactLifecycle, ImpactEdge, ImpactEdgeKind, ImpactEvidenceClass,
    ImpactEvidencePath, ImpactNodeKey, ImpactOmission, ImpactTieGroup, InvalidationReason,
    OrgArchitectureSummary, OrgAuthorizationView, OrgImpactCheckpoint, OrgImpactEngine,
    OrgImpactExecutionOutcome, OrgImpactRefusal, OrgImpactReport, OrgImpactRequest,
    OrgImpactResourceCounters, OrgImpactSnapshot, OrgImpactStepOutcome, OrgImpactWitness,
    OrgImpactWorkBudget, OrgLiveState, RepoLiveAuthority, RepoSnapshotBinding,
};
pub use fgit_graph::{
    ArchitectureAdvisoryFence, BuilderProfileId, GraphAuthorityClass, GraphGenerationId,
    JoinBudgets, JoinEngineMode, JoinTelemetryReceipt, LeapfrogRefusal, ProvenancePolynomial,
    ProvenanceWitnessId, TriePredicateFilter,
};
use fgit_graph::{
    AllowAllPredicate, AnnotatedRow, ConjunctiveQuery, QueryRelation, execute_conjunctive_join,
};
use fgit_object_fabric::ArtifactPayloadKind;
use fgit_object_fabric::provenance::{EvidenceClass, ProvenanceGraph, ProvenanceNode};
use fgit_schema::json::{self, Value};
use fgit_types::{
    CodecVersion, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, GitOidSha1,
    GitOidSha256, PolicyEpoch, PrincipalId, PrincipalSnapshotId, RefName,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::account_records::{evaluate_repository_access_with_org, resolve_owner_organisation};
use crate::ancestry_metadata::persistent::{GraphAncestryQueryOptions, GraphAncestryRefusal};
use crate::releases_attachments::custody::custody_artifact_id;
use crate::{NodeConfig, OneNode, VerifiedFabricPackSource};

const EXTRACTION_PROFILE: &[u8] = b"fg-node-graph001-fg060-v1";
const BUNDLE_MAGIC: &[u8; 8] = b"FG9ZBBN1";
const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEPENDENCY_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_DEPENDENCIES_PER_REPO: usize = 1_024;
const MAX_REPOSITORIES_PER_QUERY: usize = 512;

/// One candidate repository in an organization impact query.
///
/// Only identifies where the repository's canonical `fg` storage lives; every
/// authority head, incarnation, decision root, graph generation, provenance
/// edge, and authorization decision is read from `fg` storage itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgRepoSpec {
    pub repository_id: RepositoryId,
    pub storage_root: PathBuf,
    pub object_format: GitHashAlgorithm,
}

/// Configuration binding a live cross-repository org-impact query to `fg`'s
/// canonical identity authority and repository storage roots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeOrgImpactConfig {
    pub tenant_id: TenantId,
    pub identity_storage_root: PathBuf,
    pub identity_repository_id: RepositoryId,
    pub identity_object_format: GitHashAlgorithm,
    pub organisation_number: OrganisationNumber,
    pub principal: PrincipalId,
    pub repositories: Vec<OrgRepoSpec>,
    /// When `true` (default), repositories without a valid, up-to-date
    /// persistent `GRAPH-001` generation fail closed as `RetainedGenerationLost`.
    pub require_retained_generation: bool,
}

/// Query parameters for one read-only cross-repository impact run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeOrgImpactQuery {
    pub seed: ImpactNodeKey,
    pub budget: OrgImpactWorkBudget,
    /// When `Some(limit)`, runs at most one bounded step of `limit` edge checks
    /// and may return [`NodeOrgImpactOutcome::Paused`] with a tamper-evident
    /// checkpoint bundle suitable for cross-process resumption.
    pub max_edges_per_step: Option<u64>,
}

/// Self-contained tamper-evident checkpoint bundle persisted across processes
/// so `fg graph org-impact --checkpoint-in` can re-validate the exact pinned
/// organization snapshot against fresh live `fg` storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeOrgImpactCheckpointBundle {
    pub pinned_snapshot: OrgImpactSnapshot,
    pub checkpoint: OrgImpactCheckpoint,
}

/// Outcome of executing or resuming an `fg`-backed organization impact query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeOrgImpactOutcome {
    Completed {
        outcome: OrgImpactExecutionOutcome,
        bound_repositories: Vec<RepoSnapshotBinding>,
        elapsed_us: u64,
    },
    Paused {
        bundle: NodeOrgImpactCheckpointBundle,
        bound_repositories: Vec<RepoSnapshotBinding>,
        elapsed_us: u64,
    },
}

/// Typed refusal returned by `fgit-node`'s live org-impact query service.
#[derive(Debug)]
pub enum NodeOrgImpactRefusal {
    /// Requested organisation number does not exist in canonical identity state.
    UnknownOrganisation { number: u64 },
    /// Configuration or input validation failed.
    InvalidInput(String),
    /// Canonical identity or repository authority state could not be authenticated.
    Authority(String),
    /// Canonical committed dependency manifest failed schema/size validation.
    InvalidDependencyManifest {
        repository_id: RepositoryId,
        detail: String,
    },
    /// Tampered, corrupt, or oversized checkpoint bundle.
    InvalidCheckpointBundle(String),
    /// Underlying [`OrgImpactEngine`] refusal (including fail-closed invalidations).
    Engine(OrgImpactRefusal),
    /// Multi-way cyclic dependency join refused (budget exhaustion or cancellation).
    JoinRefused(LeapfrogRefusal),
}

impl fmt::Display for NodeOrgImpactRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOrganisation { number } => {
                write!(f, "unknown canonical organisation #{number}")
            }
            Self::InvalidInput(msg) => write!(f, "invalid org-impact input: {msg}"),
            Self::Authority(msg) => write!(f, "canonical authority read failed: {msg}"),
            Self::InvalidDependencyManifest {
                repository_id,
                detail,
            } => write!(
                f,
                "invalid committed dependency manifest in repo {repository_id}: {detail}"
            ),
            Self::InvalidCheckpointBundle(msg) => {
                write!(f, "invalid org-impact checkpoint bundle: {msg}")
            }
            Self::Engine(err) => write!(f, "{err}"),
            Self::JoinRefused(err) => write!(f, "org-impact cyclic join refused: {err}"),
        }
    }
}

impl std::error::Error for NodeOrgImpactRefusal {}

impl From<OrgImpactRefusal> for NodeOrgImpactRefusal {
    fn from(value: OrgImpactRefusal) -> Self {
        Self::Engine(value)
    }
}

/// Executes a bounded, read-only cross-repository impact query strictly from
/// `fg`'s live canonical storage.
pub fn execute_org_impact_from_storage(
    config: &NodeOrgImpactConfig,
    query: &NodeOrgImpactQuery,
) -> Result<NodeOrgImpactOutcome, NodeOrgImpactRefusal> {
    let started = Instant::now();
    let assembled = assemble_live_org_view(config, None)?;
    let bound_repositories: Vec<RepoSnapshotBinding> =
        assembled.snapshot.repositories.values().cloned().collect();
    let request = OrgImpactRequest {
        seed: query.seed.clone(),
        budget: query.budget,
    };

    if let Some(step_limit) = query.max_edges_per_step {
        let mut session = OrgImpactEngine::begin_query(
            &assembled.snapshot,
            &assembled.auth,
            &assembled.live,
            &request,
        )?;
        match session.step(&assembled.live, step_limit)? {
            OrgImpactStepOutcome::Completed(outcome) => Ok(NodeOrgImpactOutcome::Completed {
                outcome,
                bound_repositories,
                elapsed_us: elapsed_us(started),
            }),
            OrgImpactStepOutcome::Suspended(checkpoint) => Ok(NodeOrgImpactOutcome::Paused {
                bundle: NodeOrgImpactCheckpointBundle {
                    pinned_snapshot: assembled.snapshot,
                    checkpoint: *checkpoint,
                },
                bound_repositories,
                elapsed_us: elapsed_us(started),
            }),
        }
    } else {
        let outcome = OrgImpactEngine::run_query(
            &assembled.snapshot,
            &assembled.auth,
            &assembled.live,
            &request,
        )?;
        Ok(NodeOrgImpactOutcome::Completed {
            outcome,
            bound_repositories,
            elapsed_us: elapsed_us(started),
        })
    }
}

/// Re-validates a previously paused [`NodeOrgImpactCheckpointBundle`] against
/// fresh live `fg` storage (checking revocations, membership changes,
/// force-pushes, retained `GRAPH-001` generations, and authority heads) and
/// executes at most `max_edges_this_step` edge checks.
pub fn resume_org_impact_from_storage(
    config: &NodeOrgImpactConfig,
    bundle_bytes: &[u8],
    max_edges_this_step: u64,
) -> Result<NodeOrgImpactOutcome, NodeOrgImpactRefusal> {
    let started = Instant::now();
    let bundle = NodeOrgImpactCheckpointBundle::decode_bytes(bundle_bytes)?;
    let assembled = assemble_live_org_view(config, Some(&bundle.pinned_snapshot.repositories))?;
    let bound_repositories: Vec<RepoSnapshotBinding> = bundle
        .pinned_snapshot
        .repositories
        .values()
        .cloned()
        .collect();

    match OrgImpactEngine::resume_checkpoint(
        &bundle.pinned_snapshot,
        &assembled.auth,
        &assembled.live,
        bundle.checkpoint,
        max_edges_this_step,
    )? {
        OrgImpactStepOutcome::Completed(outcome) => Ok(NodeOrgImpactOutcome::Completed {
            outcome,
            bound_repositories,
            elapsed_us: elapsed_us(started),
        }),
        OrgImpactStepOutcome::Suspended(checkpoint) => Ok(NodeOrgImpactOutcome::Paused {
            bundle: NodeOrgImpactCheckpointBundle {
                pinned_snapshot: bundle.pinned_snapshot,
                checkpoint: *checkpoint,
            },
            bound_repositories,
            elapsed_us: elapsed_us(started),
        }),
    }
}

struct AssembledLiveView {
    snapshot: OrgImpactSnapshot,
    auth: OrgAuthorizationView,
    live: OrgLiveState,
}

#[derive(Clone, Debug)]
struct ParsedDependencySpec {
    package_name: String,
    blob_oid: GitOid,
    items: Vec<DependencyItem>,
}

#[derive(Clone, Debug)]
enum DependencyItem {
    Artifact {
        upstream_repo: RepositoryId,
        artifact_name: String,
        artifact_sha256: Digest,
    },
    Commit {
        upstream_repo: RepositoryId,
        commit_oid: GitOid,
    },
}

fn assemble_live_org_view(
    config: &NodeOrgImpactConfig,
    pinned_for_resume: Option<&BTreeMap<RepositoryId, RepoSnapshotBinding>>,
) -> Result<AssembledLiveView, NodeOrgImpactRefusal> {
    if config.repositories.is_empty() {
        return Err(NodeOrgImpactRefusal::InvalidInput(
            "at least one repository must be specified".to_owned(),
        ));
    }
    if config.repositories.len() > MAX_REPOSITORIES_PER_QUERY {
        return Err(NodeOrgImpactRefusal::InvalidInput(format!(
            "repository count {} exceeds ceiling {MAX_REPOSITORIES_PER_QUERY}",
            config.repositories.len()
        )));
    }

    let mut unique_specs: BTreeMap<RepositoryId, &OrgRepoSpec> = BTreeMap::new();
    for spec in &config.repositories {
        if unique_specs.insert(spec.repository_id, spec).is_some() {
            return Err(NodeOrgImpactRefusal::InvalidInput(format!(
                "duplicate repository specification {}",
                spec.repository_id
            )));
        }
    }

    // Step 1: Authenticate canonical identity authority and evaluate canonical
    // organisation membership + repository access BEFORE opening any code repo.
    let (auth, membership_epoch) = evaluate_canonical_authorization(config, &unique_specs)?;

    // Step 2: Open ONLY authorized repositories in VerifiedReadOnly mode,
    // binding their authenticated RepositoryAuthorityHead, retained GRAPH-001
    // generation, FG-060 releases/provenance, and committed dependency manifests.
    let mut snapshot_repos: BTreeMap<RepositoryId, RepoSnapshotBinding> = BTreeMap::new();
    let mut live_repos: BTreeMap<RepositoryId, RepoLiveAuthority> = BTreeMap::new();
    let mut nodes: Vec<ImpactNodeKey> = Vec::new();
    let mut edges: Vec<ImpactEdge> = Vec::new();
    let mut pending_deps: Vec<(RepositoryId, GitOid, ParsedDependencySpec)> = Vec::new();

    for &repo_id in &auth.authorized_repos {
        let Some(&spec) = unique_specs.get(&repo_id) else {
            continue;
        };
        let pinned_binding = pinned_for_resume.and_then(|map| map.get(&repo_id));
        let repo_data = inspect_authorized_repository(config, spec, pinned_binding)?;

        snapshot_repos.insert(repo_id, repo_data.binding);
        live_repos.insert(repo_id, repo_data.live);
        nodes.extend(repo_data.nodes);
        edges.extend(repo_data.edges);
        if let Some(dep_spec) = repo_data.dependencies {
            pending_deps.push((repo_id, repo_data.head_oid, dep_spec));
        }
    }

    // Step 3: Materialize cross-repository dependency edges strictly between
    // authorized repositories using their bound graph generations.
    for (consumer_repo, consumer_head_oid, dep_spec) in pending_deps {
        let Some(consumer_binding) = snapshot_repos.get(&consumer_repo) else {
            continue;
        };
        let consumer_gen = consumer_binding.graph_generation_id;
        let consumer_commit_node = ImpactNodeKey::SourceCommit {
            repo: consumer_repo,
            oid: consumer_head_oid,
        };
        nodes.push(consumer_commit_node.clone());

        for item in dep_spec.items {
            match item {
                DependencyItem::Artifact {
                    upstream_repo,
                    artifact_name,
                    artifact_sha256,
                } => {
                    let Some(upstream_binding) = snapshot_repos.get(&upstream_repo) else {
                        // Pre-exploration filter: unauthorized or absent upstream
                        // repositories never enter the graph or leak existence.
                        continue;
                    };
                    let upstream_gen = upstream_binding.graph_generation_id;
                    let artifact_node = ImpactNodeKey::Artifact {
                        repo: upstream_repo,
                        artifact_id: artifact_sha256,
                        label: artifact_name.clone(),
                    };
                    let pkg_node = ImpactNodeKey::PackageDependency {
                        repo: consumer_repo,
                        package_name: dep_spec.package_name.clone(),
                        artifact_id: artifact_sha256,
                    };
                    nodes.push(artifact_node.clone());
                    nodes.push(pkg_node.clone());

                    let consumes_digest = domain_sha256_digest(
                        b"fgit-org-impact-consumes-artifact-v1\0",
                        &[
                            consumer_repo.as_bytes(),
                            consumer_head_oid.as_bytes(),
                            dep_spec.blob_oid.as_bytes(),
                            upstream_repo.as_bytes(),
                            artifact_sha256.bytes().as_bytes(),
                            artifact_name.as_bytes(),
                        ],
                    );
                    edges.push(ImpactEdge {
                        from: artifact_node,
                        to: pkg_node.clone(),
                        kind: ImpactEdgeKind::ConsumesArtifact,
                        evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                        provenance_digest: consumes_digest,
                        source_generation: upstream_gen,
                        target_generation: consumer_gen,
                    });

                    let pkg_to_commit_digest = domain_sha256_digest(
                        b"fgit-org-impact-pkg-commit-v1\0",
                        &[
                            consumer_repo.as_bytes(),
                            consumer_head_oid.as_bytes(),
                            dep_spec.blob_oid.as_bytes(),
                            dep_spec.package_name.as_bytes(),
                            artifact_sha256.bytes().as_bytes(),
                        ],
                    );
                    edges.push(ImpactEdge {
                        from: pkg_node,
                        to: consumer_commit_node.clone(),
                        kind: ImpactEdgeKind::DependsOnPackage,
                        evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                        provenance_digest: pkg_to_commit_digest,
                        source_generation: consumer_gen,
                        target_generation: consumer_gen,
                    });
                }
                DependencyItem::Commit {
                    upstream_repo,
                    commit_oid,
                } => {
                    let Some(upstream_binding) = snapshot_repos.get(&upstream_repo) else {
                        continue;
                    };
                    if commit_oid.algorithm() != upstream_binding.hash_algorithm {
                        return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
                            repository_id: consumer_repo,
                            detail: format!(
                                "commit dependency {commit_oid} hash domain disagrees with upstream repo {upstream_repo}"
                            ),
                        });
                    }
                    let upstream_gen = upstream_binding.graph_generation_id;
                    let upstream_commit = ImpactNodeKey::SourceCommit {
                        repo: upstream_repo,
                        oid: commit_oid,
                    };
                    nodes.push(upstream_commit.clone());

                    let dep_digest = domain_sha256_digest(
                        b"fgit-org-impact-depends-commit-v1\0",
                        &[
                            consumer_repo.as_bytes(),
                            consumer_head_oid.as_bytes(),
                            dep_spec.blob_oid.as_bytes(),
                            upstream_repo.as_bytes(),
                            commit_oid.as_bytes(),
                        ],
                    );
                    edges.push(ImpactEdge {
                        from: upstream_commit,
                        to: consumer_commit_node.clone(),
                        kind: ImpactEdgeKind::DependsOnCommit,
                        evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                        provenance_digest: dep_digest,
                        source_generation: upstream_gen,
                        target_generation: consumer_gen,
                    });
                }
            }
        }
    }

    let snapshot = OrgImpactSnapshot {
        organization: config.tenant_id,
        policy_snapshot: auth.policy_snapshot,
        policy_epoch: auth.policy_epoch,
        membership_epoch,
        repositories: snapshot_repos,
        nodes,
        edges,
    };
    let live = OrgLiveState {
        organization: config.tenant_id,
        policy_snapshot: auth.policy_snapshot,
        policy_epoch: auth.policy_epoch,
        membership_epoch,
        repositories: live_repos,
    };

    Ok(AssembledLiveView {
        snapshot,
        auth,
        live,
    })
}

fn evaluate_canonical_authorization(
    config: &NodeOrgImpactConfig,
    unique_specs: &BTreeMap<RepositoryId, &OrgRepoSpec>,
) -> Result<(OrgAuthorizationView, u64), NodeOrgImpactRefusal> {
    let mut identity_node = OneNode::open_existing(
        NodeConfig::new(
            config.identity_storage_root.clone(),
            config.tenant_id,
            config.identity_repository_id,
        )
        .with_object_format(config.identity_object_format),
    )
    .map_err(|err| NodeOrgImpactRefusal::Authority(format!("open identity node: {err}")))?;

    let result = (|| -> Result<(OrgAuthorizationView, u64), NodeOrgImpactRefusal> {
        identity_node
            .verify_read_only_at_current_head()
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!("verify identity head: {err}"))
            })?;
        let req = identity_node.request_context();
        let basis = identity_node
            .runtime()
            .block_on(identity_node.select_head_basis_in(&req, None))
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!("select identity head basis: {err}"))
            })?;
        let cancelled = || !req.is_live();
        let organisations = identity_node
            .runtime()
            .block_on(fgit_admission::merge::native::organisations::read_all_at(
                &identity_node.authority,
                req.authority(),
                &basis,
                &cancelled,
            ))
            .map_err(|err| NodeOrgImpactRefusal::Authority(format!("read organisations: {err}")))?;
        let teams = identity_node
            .runtime()
            .block_on(fgit_admission::merge::native::teams::read_all_at(
                &identity_node.authority,
                req.authority(),
                &basis,
                &cancelled,
            ))
            .map_err(|err| NodeOrgImpactRefusal::Authority(format!("read teams: {err}")))?;

        let Some(org) = organisations
            .iter()
            .find(|o| o.number == config.organisation_number)
        else {
            return Err(NodeOrgImpactRefusal::UnknownOrganisation {
                number: config.organisation_number.get(),
            });
        };

        let mut membership_epoch = org.version.get();
        for team in teams
            .iter()
            .filter(|t| t.organisation == config.organisation_number)
        {
            membership_epoch = membership_epoch.saturating_add(team.version.get());
        }

        let all_accounts = identity_node
            .runtime()
            .block_on(fgit_admission::merge::native::accounts::read_all_at(
                &identity_node.authority,
                req.authority(),
                &basis,
                &cancelled,
            ))
            .map_err(|err| NodeOrgImpactRefusal::Authority(format!("read accounts: {err}")))?;
        let accounts_by_number: BTreeMap<_, _> = all_accounts
            .iter()
            .map(|account| (account.number, account))
            .collect();
        let principal_lifecycle = identity_node
            .runtime()
            .block_on(
                fgit_admission::merge::native::principal_lifecycle::read_snapshot_at(
                    &identity_node.authority,
                    req.authority(),
                    &basis,
                    config.principal,
                    &cancelled,
                ),
            )
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!("read principal lifecycle: {err}"))
            })?;
        let principal_deprovisioned = principal_lifecycle
            .as_ref()
            .is_some_and(|snap| snap.status == PrincipalLifecycleStatus::Deprovisioned);
        let principal_lifecycle_version = principal_lifecycle
            .as_ref()
            .map_or(0_u64, |snap| snap.version.get());
        let principal_account_allows_read = all_accounts
            .iter()
            .filter(|account| account.principal == config.principal)
            .all(|account| account_lifecycle_allows_read(&account.lifecycle));
        let is_active_org_member = org.members.contains_key(&config.principal)
            && principal_account_allows_read
            && !principal_deprovisioned;

        // Policy snapshot & epoch incorporate ONLY canonical ownership/access
        // records for repositories this principal is authorized to read.
        // Denied repositories contribute ZERO bytes, guaranteeing zero-leak
        // authorization non-interference while still invalidating checkpoints
        // whenever any previously authorized repo is revoked or mutated, or
        // when the requesting principal's account transitions to Closing/Deleted
        // or their canonical lifecycle transitions through Deprovisioned.
        let mut policy_hasher = Sha256Hasher::new();
        DigestHasher::update(
            &mut policy_hasher,
            b"frankengit/org-impact-policy-snapshot/v1\0",
        );
        DigestHasher::update(&mut policy_hasher, config.tenant_id.as_bytes());
        DigestHasher::update(
            &mut policy_hasher,
            &config.organisation_number.get().to_be_bytes(),
        );
        DigestHasher::update(&mut policy_hasher, config.principal.as_bytes());
        DigestHasher::update(&mut policy_hasher, &[u8::from(is_active_org_member)]);
        DigestHasher::update(
            &mut policy_hasher,
            &principal_lifecycle_version.to_be_bytes(),
        );

        let mut policy_epoch_raw: u64 = 1;
        let mut authorized_repos = BTreeSet::new();

        if is_active_org_member {
            for &repo_id in unique_specs.keys() {
                let ownership = identity_node
                    .runtime()
                    .block_on(
                        fgit_admission::merge::native::repository_ownership::read_snapshot_at(
                            &identity_node.authority,
                            req.authority(),
                            &basis,
                            repo_id,
                            &cancelled,
                        ),
                    )
                    .map_err(|err| {
                        NodeOrgImpactRefusal::Authority(format!(
                            "read repository ownership for {repo_id}: {err}"
                        ))
                    })?;
                let access = identity_node
                    .runtime()
                    .block_on(
                        fgit_admission::merge::native::repository_access::read_snapshot_at(
                            &identity_node.authority,
                            req.authority(),
                            &basis,
                            repo_id,
                            &cancelled,
                        ),
                    )
                    .map_err(|err| {
                        NodeOrgImpactRefusal::Authority(format!(
                            "read repository access for {repo_id}: {err}"
                        ))
                    })?;
                let owner_account = ownership
                    .as_ref()
                    .and_then(|own| accounts_by_number.get(&own.owner_account).copied());

                if let Some(account) = owner_account
                    && !account_lifecycle_allows_read(&account.lifecycle)
                {
                    continue;
                }

                let owner_organisation = match owner_account {
                    Some(account) => match resolve_owner_organisation(account, &organisations) {
                        Ok(resolved) => resolved,
                        Err(_) => continue,
                    },
                    None => None,
                };

                let decision = evaluate_repository_access_with_org(
                    ownership.as_ref(),
                    access.as_ref(),
                    owner_organisation,
                    Some(config.principal),
                    AccessRequirement::Read,
                );
                let Some(decision_tag) = admitted_decision_tag(decision) else {
                    continue;
                };

                authorized_repos.insert(repo_id);

                let own_ver = ownership.as_ref().map_or(0, |o| o.version.get());
                let acc_ver = access.as_ref().map_or(0, |a| a.version.get());
                let owner_org_num = owner_organisation.map_or(0, |o| o.number.get());
                let owner_org_ver = owner_organisation.map_or(0, |o| o.version.get());
                let vis_tag: u8 = match access.as_ref().map(|a| a.visibility) {
                    Some(RepositoryVisibility::Private) => 1,
                    Some(RepositoryVisibility::Public) => 2,
                    None => 0,
                };
                policy_epoch_raw = policy_epoch_raw
                    .saturating_add(own_ver)
                    .saturating_add(acc_ver)
                    .saturating_add(owner_org_ver);

                DigestHasher::update(&mut policy_hasher, repo_id.as_bytes());
                DigestHasher::update(&mut policy_hasher, &own_ver.to_be_bytes());
                DigestHasher::update(&mut policy_hasher, &acc_ver.to_be_bytes());
                DigestHasher::update(&mut policy_hasher, &owner_org_num.to_be_bytes());
                DigestHasher::update(&mut policy_hasher, &owner_org_ver.to_be_bytes());
                DigestHasher::update(&mut policy_hasher, &[vis_tag, decision_tag]);
            }
        }

        let policy_bytes = DigestHasher::finish(policy_hasher);
        let policy_snapshot = make_principal_snapshot_id(&policy_bytes)?;
        let policy_epoch = PolicyEpoch::try_new(policy_epoch_raw.max(1))
            .map_err(|_| NodeOrgImpactRefusal::InvalidInput("zero policy epoch".to_owned()))?;

        Ok((
            OrgAuthorizationView {
                principal: config.principal,
                policy_snapshot,
                policy_epoch,
                authorized_repos,
            },
            membership_epoch,
        ))
    })();

    let shutdown_res = identity_node.shutdown();
    let value = result?;
    if let Err(err) = shutdown_res {
        return Err(NodeOrgImpactRefusal::Authority(format!(
            "identity node shutdown: {err}"
        )));
    }
    Ok(value)
}

const fn account_lifecycle_allows_read(state: &AccountLifecycleState) -> bool {
    matches!(
        state,
        AccountLifecycleState::Active | AccountLifecycleState::ReadOnly { .. }
    )
}

const fn admitted_decision_tag(decision: AccessDecision) -> Option<u8> {
    match decision {
        AccessDecision::AllowOwner => Some(1),
        AccessDecision::AllowCollaborator(CollaboratorPermission::Read) => Some(2),
        AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => Some(3),
        AccessDecision::AllowPublicRead => Some(4),
        AccessDecision::Uncontrolled
        | AccessDecision::DenyPrivate
        | AccessDecision::DenyUnauthenticated
        | AccessDecision::DenyInsufficientPermission => None,
    }
}

struct InspectedRepoData {
    binding: RepoSnapshotBinding,
    live: RepoLiveAuthority,
    head_oid: GitOid,
    nodes: Vec<ImpactNodeKey>,
    edges: Vec<ImpactEdge>,
    dependencies: Option<ParsedDependencySpec>,
}

fn inspect_authorized_repository(
    config: &NodeOrgImpactConfig,
    spec: &OrgRepoSpec,
    pinned_binding: Option<&RepoSnapshotBinding>,
) -> Result<InspectedRepoData, NodeOrgImpactRefusal> {
    let mut repo_node = OneNode::open_existing(
        NodeConfig::new(
            spec.storage_root.clone(),
            config.tenant_id,
            spec.repository_id,
        )
        .with_object_format(spec.object_format)
        .with_persistent_graph_ancestry(true),
    )
    .map_err(|err| {
        NodeOrgImpactRefusal::Authority(format!("open repo {}: {err}", spec.repository_id))
    })?;

    let result = (|| -> Result<InspectedRepoData, NodeOrgImpactRefusal> {
        repo_node
            .verify_read_only_at_current_head()
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!(
                    "verify head for repo {}: {err}",
                    spec.repository_id
                ))
            })?;
        let req = repo_node.request_context();
        let materialized = repo_node
            .runtime()
            .block_on(repo_node.materialize_admission_in(&req))
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!(
                    "materialize admission for repo {}: {err}",
                    spec.repository_id
                ))
            })?;

        let authority_head_id = materialized.basis().id();
        let incarnation_id = repo_node.repository_incarnation_id();
        let decision_root = materialized
            .basis()
            .body()
            .latest_committed_rcr_id
            .unwrap_or_else(|| derive_genesis_decision_root(authority_head_id));

        let selected = materialized.selected_closure();
        let closure = selected.closure().objects();
        let max_object_bytes = usize::try_from(repo_node.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let parse_limits = ParseLimits {
            tree_reference_bytes: repo_node.object_format.digest_len(),
            max_object_bytes,
            ..ParseLimits::default()
        };
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &repo_node.fabric,
            object_format: spec.object_format,
            maximum_object_bytes: max_object_bytes,
            database_context: req.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };

        let hidden_refs = &materialized.snapshot().hidden_refs;
        let visible_refs: BTreeMap<RefName, GitOid> = materialized
            .snapshot()
            .refs
            .iter()
            .filter(|(name, _)| !hidden_refs.hides(name.as_bytes()))
            .map(|(name, &oid)| (name.clone(), oid))
            .collect();
        let head_target = materialized
            .snapshot()
            .head_target
            .as_ref()
            .filter(|name| !hidden_refs.hides(name.as_bytes()));

        let head_oid = resolve_primary_head_commit(
            &source,
            spec.object_format,
            head_target,
            &visible_refs,
            closure,
            &parse_limits,
        )?
        .ok_or_else(|| {
            NodeOrgImpactRefusal::Authority(format!(
                "repository {} has no visible canonical branch commit ref",
                spec.repository_id
            ))
        })?;

        let ancestry_status = repo_node
            .runtime()
            .block_on(repo_node.graph_ancestry_status_in(&req))
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!(
                    "read GRAPH-001 status for repo {}: {err}",
                    spec.repository_id
                ))
            })?;
        if ancestry_status.authority_head != authority_head_id {
            return Err(NodeOrgImpactRefusal::Authority(format!(
                "repository {} head advanced concurrently during GRAPH-001 inspection",
                spec.repository_id
            )));
        }

        let index_healthy =
            ancestry_status.index_present && ancestry_status.index_valid && !ancestry_status.stale;
        let retained_generation = if config.require_retained_generation {
            index_healthy
        } else {
            true
        };

        let graph_generation_id = derive_graph_generation_id(
            spec.repository_id,
            authority_head_id,
            ancestry_status.selected_closure_root,
            ancestry_status.index_sha256.as_deref(),
        );

        let mut force_push_epoch = pinned_binding.map_or(0, |p| p.force_push_epoch);
        if let Some(pinned) = pinned_binding
            && pinned.head_oid != head_oid
        {
            let is_fast_forward =
                match repo_node.runtime().block_on(repo_node.check_is_ancestor_in(
                    &req,
                    pinned.head_oid,
                    head_oid,
                    GraphAncestryQueryOptions::default(),
                )) {
                    Ok(report) => {
                        if report.authority_head != authority_head_id {
                            return Err(NodeOrgImpactRefusal::Authority(format!(
                                "repository {} head advanced concurrently during ancestry check",
                                spec.repository_id
                            )));
                        }
                        report.is_ancestor
                    }
                    Err(GraphAncestryRefusal::ObjectInvalid { .. }) => false,
                    Err(err) => {
                        return Err(NodeOrgImpactRefusal::Authority(format!(
                            "ancestry check for force-push detection in repo {}: {err}",
                            spec.repository_id
                        )));
                    }
                };
            if !is_fast_forward {
                force_push_epoch = pinned.force_push_epoch.saturating_add(1);
            }
        }

        let extraction_profile = BuilderProfileId::try_new(EXTRACTION_PROFILE).map_err(|err| {
            NodeOrgImpactRefusal::InvalidInput(format!("bad extraction profile: {err}"))
        })?;

        let binding = RepoSnapshotBinding {
            repository_id: spec.repository_id,
            incarnation_id,
            hash_algorithm: spec.object_format,
            head_oid,
            authority_head_id,
            decision_root,
            graph_generation_id,
            graph_authority_class: GraphAuthorityClass::DeterministicDerived,
            extraction_profile,
            force_push_epoch,
            retained_generation,
        };
        let live = RepoLiveAuthority {
            incarnation_id,
            decision_root,
            graph_generation_id,
            force_push_epoch,
            retained_generation,
            active_member: true,
        };

        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        nodes.push(ImpactNodeKey::SourceCommit {
            repo: spec.repository_id,
            oid: head_oid,
        });

        // Read canonical FG-060 releases & release assets at the EXACT same
        // authenticated `PublicationBasis` as `visible_refs` and `head_oid`.
        let cancelled = || !req.is_live();
        let mut releases: Vec<_> = repo_node
            .runtime()
            .block_on(fgit_admission::merge::native::releases::read_all_at(
                &repo_node.authority,
                req.authority(),
                materialized.basis(),
                &cancelled,
            ))
            .map_err(|err| {
                NodeOrgImpactRefusal::Authority(format!(
                    "list canonical releases for repo {}: {err}",
                    spec.repository_id
                ))
            })?
            .into_iter()
            .filter(|r| r.is_live() && !hidden_refs.hides(r.tag_name.as_bytes()))
            .collect();
        releases.sort_by_key(|r| r.number.get());

        let mut latest_by_asset_name: BTreeMap<String, (Digest, ImpactNodeKey)> = BTreeMap::new();
        for release in &releases {
            let Some(&tag_target) = visible_refs.get(&release.tag_name) else {
                continue;
            };
            let Some(release_commit_oid) = peel_ref_to_commit(
                &source,
                spec.object_format,
                tag_target,
                closure,
                &parse_limits,
            )?
            else {
                continue;
            };

            let commit_node = ImpactNodeKey::SourceCommit {
                repo: spec.repository_id,
                oid: release_commit_oid,
            };
            nodes.push(commit_node.clone());

            let commit_prov_digest = domain_sha256_digest(
                b"fgit-provenance-commit-v1\0",
                &[spec.repository_id.as_bytes(), release_commit_oid.as_bytes()],
            );
            let manifest_digest =
                compute_release_manifest_digest(spec.repository_id, release, release_commit_oid);
            let manifest_node = ImpactNodeKey::ReleaseManifest {
                repo: spec.repository_id,
                digest: manifest_digest,
            };
            nodes.push(manifest_node.clone());

            let mut sorted_assets = release.assets.clone();
            sorted_assets.sort_by(|a, b| a.name.cmp(&b.name).then(a.sha256.cmp(&b.sha256)));

            let mut prov_graph = ProvenanceGraph::new();
            let prov_commit = ProvenanceNode::SourceCommit(commit_prov_digest);
            let prov_manifest = ProvenanceNode::ReleaseManifest(manifest_digest);

            for asset in &sorted_assets {
                let custody_id = custody_artifact_id(asset.sha256, asset.byte_length);
                let prov_artifact = ProvenanceNode::Artifact {
                    artifact_id: custody_id,
                    kind: ArtifactPayloadKind::ReleaseAsset,
                };
                let _ = prov_graph.add_edge(
                    prov_commit.clone(),
                    prov_artifact.clone(),
                    EvidenceClass::E1DeterministicDerivation,
                    format!("release-{} builds {}", release.number.get(), asset.name),
                );
                let _ = prov_graph.add_edge(
                    prov_artifact,
                    prov_manifest.clone(),
                    EvidenceClass::E1DeterministicDerivation,
                    format!("release-{} publishes {}", release.number.get(), asset.name),
                );
            }

            let manifest_receipt_digest = if sorted_assets.is_empty() {
                manifest_digest
            } else {
                prov_graph
                    .verify_provenance_closure(&manifest_digest, &commit_prov_digest)
                    .map_err(|err| {
                        NodeOrgImpactRefusal::Authority(format!(
                            "FG-060 provenance closure failed for repo {} release #{}: {err}",
                            spec.repository_id,
                            release.number.get()
                        ))
                    })?
                    .receipt_digest
            };

            for asset in &sorted_assets {
                let asset_sha256_digest = sha256_bytes_to_digest(asset.sha256);
                let custody_id = custody_artifact_id(asset.sha256, asset.byte_length);
                let artifact_node = ImpactNodeKey::Artifact {
                    repo: spec.repository_id,
                    artifact_id: asset_sha256_digest,
                    label: asset.name.clone(),
                };
                nodes.push(artifact_node.clone());

                edges.push(ImpactEdge {
                    from: commit_node.clone(),
                    to: artifact_node.clone(),
                    kind: ImpactEdgeKind::BuildsArtifact,
                    evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                    provenance_digest: custody_id,
                    source_generation: graph_generation_id,
                    target_generation: graph_generation_id,
                });

                edges.push(ImpactEdge {
                    from: artifact_node.clone(),
                    to: manifest_node.clone(),
                    kind: ImpactEdgeKind::PublishesRelease,
                    evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                    provenance_digest: manifest_receipt_digest,
                    source_generation: graph_generation_id,
                    target_generation: graph_generation_id,
                });

                if let Some((prev_digest, prev_node)) = latest_by_asset_name.get(&asset.name)
                    && *prev_digest != asset_sha256_digest
                {
                    let supersede_digest = domain_sha256_digest(
                        b"fgit-org-impact-supersedes-artifact-v1\0",
                        &[
                            spec.repository_id.as_bytes(),
                            asset.name.as_bytes(),
                            prev_digest.bytes().as_bytes(),
                            asset_sha256_digest.bytes().as_bytes(),
                        ],
                    );
                    edges.push(ImpactEdge {
                        from: prev_node.clone(),
                        to: artifact_node.clone(),
                        kind: ImpactEdgeKind::SupersedesArtifact,
                        evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
                        provenance_digest: supersede_digest,
                        source_generation: graph_generation_id,
                        target_generation: graph_generation_id,
                    });
                }

                latest_by_asset_name
                    .insert(asset.name.clone(), (asset_sha256_digest, artifact_node));
            }
        }

        // Read committed `.frankengit/dependencies.json` from canonical HEAD tree.
        let dependencies = read_committed_dependency_manifest(
            &source,
            spec.repository_id,
            spec.object_format,
            head_oid,
            closure,
            &parse_limits,
        )?;

        Ok(InspectedRepoData {
            binding,
            live,
            head_oid,
            nodes,
            edges,
            dependencies,
        })
    })();

    let shutdown_res = repo_node.shutdown();
    let value = result?;
    if let Err(err) = shutdown_res {
        return Err(NodeOrgImpactRefusal::Authority(format!(
            "repo {} shutdown: {err}",
            spec.repository_id
        )));
    }
    Ok(value)
}

fn resolve_primary_head_commit(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    head_target: Option<&RefName>,
    refs: &BTreeMap<RefName, GitOid>,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<Option<GitOid>, NodeOrgImpactRefusal> {
    if let Some(target_ref) = head_target
        && let Some(&target) = refs.get(target_ref)
        && let Some(commit) = peel_ref_to_commit(source, format, target, closure, parse_limits)?
    {
        return Ok(Some(commit));
    }
    for preferred in ["refs/heads/main", "refs/heads/master"] {
        if let Ok(name) = RefName::try_new(preferred.as_bytes())
            && let Some(&target) = refs.get(&name)
            && let Some(commit) = peel_ref_to_commit(source, format, target, closure, parse_limits)?
        {
            return Ok(Some(commit));
        }
    }
    for (name, &target) in refs {
        if name.as_bytes().starts_with(b"refs/heads/")
            && let Some(commit) = peel_ref_to_commit(source, format, target, closure, parse_limits)?
        {
            return Ok(Some(commit));
        }
    }
    for &target in refs.values() {
        if let Some(commit) = peel_ref_to_commit(source, format, target, closure, parse_limits)? {
            return Ok(Some(commit));
        }
    }
    Ok(None)
}

fn peel_ref_to_commit(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    start: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<Option<GitOid>, NodeOrgImpactRefusal> {
    let mut current = start;
    for _ in 0..16 {
        if !closure.contains(&current) {
            return Ok(None);
        }
        let Ok((kind, body)) = source.read_object(&current) else {
            return Ok(None);
        };
        if git_object_id(format, to_git_kind(kind), &body) != current {
            return Err(NodeOrgImpactRefusal::Authority(format!(
                "canonical object {current} failed native digest verification"
            )));
        }
        match kind {
            ObjectType::Commit => return Ok(Some(current)),
            ObjectType::Tag => {
                let parsed = parse_object_body(
                    ObjectType::Tag,
                    &body,
                    AcceptanceProfile::GitCompatibleImport,
                    parse_limits,
                )
                .map_err(|err| {
                    NodeOrgImpactRefusal::Authority(format!("corrupt tag {current}: {err}"))
                })?;
                let ParsedObject::Tag(tag) = parsed else {
                    return Ok(None);
                };
                let Some(next_hex) = tag
                    .headers()
                    .iter()
                    .find(|h| h.name == b"object")
                    .map(|h| h.value.as_slice())
                else {
                    return Ok(None);
                };
                let next_str = std::str::from_utf8(next_hex).map_err(|_| {
                    NodeOrgImpactRefusal::Authority(format!("non-UTF8 tag target in {current}"))
                })?;
                current = GitOid::from_hex(format, next_str.trim()).map_err(|err| {
                    NodeOrgImpactRefusal::Authority(format!(
                        "invalid tag target OID in {current}: {err}"
                    ))
                })?;
            }
            ObjectType::Blob | ObjectType::Tree => return Ok(None),
        }
    }
    Ok(None)
}

fn read_committed_dependency_manifest(
    source: &VerifiedFabricPackSource<'_>,
    repo_id: RepositoryId,
    format: GitHashAlgorithm,
    head_oid: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<Option<ParsedDependencySpec>, NodeOrgImpactRefusal> {
    let (kind, commit_body) = source.read_object(&head_oid).map_err(|err| {
        NodeOrgImpactRefusal::Authority(format!("read head commit {head_oid}: {err}"))
    })?;
    if kind != ObjectType::Commit
        || git_object_id(format, GitObjectKind::Commit, &commit_body) != head_oid
    {
        return Err(NodeOrgImpactRefusal::Authority(format!(
            "head object {head_oid} is not a verified commit"
        )));
    }
    let ParsedObject::Commit(commit) = parse_object_body(
        ObjectType::Commit,
        &commit_body,
        AcceptanceProfile::GitCompatibleImport,
        parse_limits,
    )
    .map_err(|err| {
        NodeOrgImpactRefusal::Authority(format!("parse head commit {head_oid}: {err}"))
    })?
    else {
        return Ok(None);
    };
    let Some(tree_hex) = commit.tree_reference() else {
        return Ok(None);
    };
    let root_tree_oid = crate::loose_import::graph::parse_commit_oid_hex(format, tree_hex)
        .ok_or_else(|| NodeOrgImpactRefusal::Authority("invalid commit tree OID".to_owned()))?;

    let Some(fg_dir_oid) = find_tree_entry(
        source,
        format,
        root_tree_oid,
        b".frankengit",
        true,
        closure,
        parse_limits,
    )?
    else {
        return Ok(None);
    };
    let Some(dep_blob_oid) = find_tree_entry(
        source,
        format,
        fg_dir_oid,
        b"dependencies.json",
        false,
        closure,
        parse_limits,
    )?
    else {
        return Ok(None);
    };

    if !closure.contains(&dep_blob_oid) {
        return Ok(None);
    }
    let (blob_kind, blob_bytes) = source.read_object(&dep_blob_oid).map_err(|err| {
        NodeOrgImpactRefusal::Authority(format!(
            "read dependency manifest blob {dep_blob_oid}: {err}"
        ))
    })?;
    if blob_kind != ObjectType::Blob
        || git_object_id(format, GitObjectKind::Blob, &blob_bytes) != dep_blob_oid
    {
        return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: format!("blob {dep_blob_oid} failed native digest verification"),
        });
    }
    if blob_bytes.len() > MAX_DEPENDENCY_MANIFEST_BYTES {
        return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: format!(
                "manifest exceeds {MAX_DEPENDENCY_MANIFEST_BYTES} bytes ({})",
                blob_bytes.len()
            ),
        });
    }

    let parsed = parse_dependency_manifest_json(repo_id, dep_blob_oid, &blob_bytes)?;
    Ok(Some(parsed))
}

fn find_tree_entry(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    tree_oid: GitOid,
    target_name: &[u8],
    want_dir: bool,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<Option<GitOid>, NodeOrgImpactRefusal> {
    if !closure.contains(&tree_oid) {
        return Ok(None);
    }
    let (kind, body) = source
        .read_object(&tree_oid)
        .map_err(|err| NodeOrgImpactRefusal::Authority(format!("read tree {tree_oid}: {err}")))?;
    if kind != ObjectType::Tree || git_object_id(format, GitObjectKind::Tree, &body) != tree_oid {
        return Err(NodeOrgImpactRefusal::Authority(format!(
            "tree {tree_oid} failed native digest verification"
        )));
    }
    let entries = parse_tree(&body, AcceptanceProfile::GitCompatibleImport, parse_limits)
        .map_err(|err| NodeOrgImpactRefusal::Authority(format!("parse tree {tree_oid}: {err}")))?;
    for entry in entries {
        if entry.name != target_name {
            continue;
        }
        let is_dir = entry.is_tree();
        if is_dir != want_dir {
            return Ok(None);
        }
        if !want_dir && entry.mode != b"100644" && entry.mode != b"100755" {
            return Ok(None);
        }
        let child_oid = oid_from_raw_bytes(format, &entry.object_id)?;
        return Ok(Some(child_oid));
    }
    Ok(None)
}

fn parse_dependency_manifest_json(
    repo_id: RepositoryId,
    blob_oid: GitOid,
    bytes: &[u8],
) -> Result<ParsedDependencySpec, NodeOrgImpactRefusal> {
    let doc = json::parse_with(
        bytes,
        json::Limits {
            input: MAX_DEPENDENCY_MANIFEST_BYTES,
            depth: 12,
            nodes: 16_384,
            items: 2_048,
            string: 4_096,
        },
    )
    .map_err(|err| NodeOrgImpactRefusal::InvalidDependencyManifest {
        repository_id: repo_id,
        detail: format!("JSON parse failed: {err}"),
    })?;
    let obj = doc
        .object()
        .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: "root must be a JSON object".to_owned(),
        })?;

    let schema_ver = obj
        .get("schema_version")
        .and_then(|v| match v {
            Value::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        })
        .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: "missing numeric schema_version".to_owned(),
        })?;
    if schema_ver != 1 {
        return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: format!("unsupported schema_version {schema_ver} (expected 1)"),
        });
    }

    let package_name = obj
        .get("package")
        .and_then(Value::text)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: "missing non-empty package string".to_owned(),
        })?
        .to_owned();

    let dep_list = match obj.get("dependencies") {
        Some(Value::Array(arr)) => arr,
        _ => {
            return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
                repository_id: repo_id,
                detail: "missing dependencies array".to_owned(),
            });
        }
    };
    if dep_list.len() > MAX_DEPENDENCIES_PER_REPO {
        return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
            repository_id: repo_id,
            detail: format!(
                "dependencies count {} exceeds ceiling {MAX_DEPENDENCIES_PER_REPO}",
                dep_list.len()
            ),
        });
    }

    let mut items = Vec::with_capacity(dep_list.len());
    for entry in dep_list {
        let entry_obj =
            entry
                .object()
                .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
                    repository_id: repo_id,
                    detail: "dependency entry must be an object".to_owned(),
                })?;
        let kind = entry_obj.get("kind").and_then(Value::text).ok_or_else(|| {
            NodeOrgImpactRefusal::InvalidDependencyManifest {
                repository_id: repo_id,
                detail: "dependency entry missing kind".to_owned(),
            }
        })?;
        let upstream_hex = entry_obj
            .get("upstream_repo")
            .and_then(Value::text)
            .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
                repository_id: repo_id,
                detail: "dependency entry missing upstream_repo".to_owned(),
            })?;
        let upstream_repo = RepositoryId::from_hex(upstream_hex).map_err(|_| {
            NodeOrgImpactRefusal::InvalidDependencyManifest {
                repository_id: repo_id,
                detail: format!("invalid upstream_repo '{upstream_hex}'"),
            }
        })?;

        match kind {
            "artifact" => {
                let artifact_name = entry_obj
                    .get("artifact_name")
                    .and_then(Value::text)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
                        repository_id: repo_id,
                        detail: "artifact dependency missing artifact_name".to_owned(),
                    })?
                    .to_owned();
                let sha_hex = entry_obj
                    .get("artifact_sha256")
                    .and_then(Value::text)
                    .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
                        repository_id: repo_id,
                        detail: "artifact dependency missing artifact_sha256".to_owned(),
                    })?;
                let sha_arr = parse_hex_32(sha_hex).map_err(|msg| {
                    NodeOrgImpactRefusal::InvalidDependencyManifest {
                        repository_id: repo_id,
                        detail: msg,
                    }
                })?;
                items.push(DependencyItem::Artifact {
                    upstream_repo,
                    artifact_name,
                    artifact_sha256: sha256_bytes_to_digest(sha_arr),
                });
            }
            "commit" => {
                let oid_hex = entry_obj
                    .get("commit_oid")
                    .and_then(Value::text)
                    .ok_or_else(|| NodeOrgImpactRefusal::InvalidDependencyManifest {
                        repository_id: repo_id,
                        detail: "commit dependency missing commit_oid".to_owned(),
                    })?;
                let commit_oid = parse_git_oid_auto(oid_hex).map_err(|msg| {
                    NodeOrgImpactRefusal::InvalidDependencyManifest {
                        repository_id: repo_id,
                        detail: msg,
                    }
                })?;
                items.push(DependencyItem::Commit {
                    upstream_repo,
                    commit_oid,
                });
            }
            other => {
                return Err(NodeOrgImpactRefusal::InvalidDependencyManifest {
                    repository_id: repo_id,
                    detail: format!("unsupported dependency kind '{other}'"),
                });
            }
        }
    }

    Ok(ParsedDependencySpec {
        package_name,
        blob_oid,
        items,
    })
}

impl NodeOrgImpactCheckpointBundle {
    /// Encodes the pinned organization snapshot + `OrgImpactCheckpoint` into a
    /// SHA-256-verified canonical binary envelope for cross-process resume.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, NodeOrgImpactRefusal> {
        let cp_bytes = self.checkpoint.encode_bytes()?;
        let mut enc = Encoder::new();
        encode_snapshot(&mut enc, &self.pinned_snapshot).map_err(|err| {
            NodeOrgImpactRefusal::InvalidCheckpointBundle(format!("encode snapshot: {err}"))
        })?;
        enc.write_bytes("bundle.checkpoint", &cp_bytes)
            .map_err(|err| {
                NodeOrgImpactRefusal::InvalidCheckpointBundle(format!("encode checkpoint: {err}"))
            })?;

        let payload = enc.as_bytes();
        let mut hasher = Sha256Hasher::new();
        DigestHasher::update(&mut hasher, b"frankengit/org-impact-node-bundle/v1\0");
        DigestHasher::update(&mut hasher, payload);
        let checksum = DigestHasher::finish(hasher);

        let total = BUNDLE_MAGIC.len() + 32 + payload.len();
        if total > MAX_BUNDLE_BYTES {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(format!(
                "checkpoint bundle {total} bytes exceeds {MAX_BUNDLE_BYTES}"
            )));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(BUNDLE_MAGIC);
        out.extend_from_slice(&checksum);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Decodes and integrity-checks a persisted [`NodeOrgImpactCheckpointBundle`].
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, NodeOrgImpactRefusal> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(format!(
                "checkpoint bundle {} bytes exceeds {MAX_BUNDLE_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < BUNDLE_MAGIC.len() + 32 {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
                "truncated checkpoint bundle".to_owned(),
            ));
        }
        if &bytes[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
                "invalid checkpoint bundle magic".to_owned(),
            ));
        }
        let stored_checksum = &bytes[BUNDLE_MAGIC.len()..BUNDLE_MAGIC.len() + 32];
        let payload = &bytes[BUNDLE_MAGIC.len() + 32..];
        let mut hasher = Sha256Hasher::new();
        DigestHasher::update(&mut hasher, b"frankengit/org-impact-node-bundle/v1\0");
        DigestHasher::update(&mut hasher, payload);
        let computed = DigestHasher::finish(hasher);
        if computed.as_slice() != stored_checksum {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
                "checkpoint bundle checksum mismatch".to_owned(),
            ));
        }

        let mut dec = Decoder::new(payload, DecodeLimits::default());
        let pinned_snapshot = decode_snapshot(&mut dec)?;
        let cp_bytes = dec.read_bytes("bundle.checkpoint").map_err(|err| {
            NodeOrgImpactRefusal::InvalidCheckpointBundle(format!("decode checkpoint: {err}"))
        })?;
        if dec.remaining() != 0 {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
                "trailing bundle bytes".to_owned(),
            ));
        }
        let checkpoint = OrgImpactCheckpoint::decode_bytes(cp_bytes)?;
        Ok(Self {
            pinned_snapshot,
            checkpoint,
        })
    }
}

fn encode_snapshot(enc: &mut Encoder, snapshot: &OrgImpactSnapshot) -> Result<(), CodecRefusal> {
    enc.write_bytes("snap.org", snapshot.organization.as_bytes())?;
    enc.write_bytes(
        "snap.policy_snapshot",
        snapshot
            .policy_snapshot
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    )?;
    enc.write_scalar(snapshot.policy_epoch.get());
    enc.write_scalar(snapshot.membership_epoch);

    let repos: Vec<&RepoSnapshotBinding> = snapshot.repositories.values().collect();
    enc.write_sequence("snap.repos", &repos, |out, binding| {
        out.write_bytes("r.id", binding.repository_id.as_bytes())?;
        out.write_bytes("r.inc", binding.incarnation_id.as_bytes())?;
        out.write_raw_byte(match binding.hash_algorithm {
            GitHashAlgorithm::Sha1 => 1_u8,
            GitHashAlgorithm::Sha256 => 2_u8,
        });
        out.write_bytes("r.head", binding.head_oid.as_bytes())?;
        out.write_bytes(
            "r.auth_head",
            binding
                .authority_head_id
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_bytes(
            "r.decision_root",
            binding
                .decision_root
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_bytes(
            "r.graph_gen",
            binding
                .graph_generation_id
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_raw_byte(match binding.graph_authority_class {
            GraphAuthorityClass::Exact => 1_u8,
            GraphAuthorityClass::DeterministicDerived => 2_u8,
            GraphAuthorityClass::Statistical => 3_u8,
        });
        out.write_bytes("r.profile", binding.extraction_profile.as_bytes())?;
        out.write_scalar(binding.force_push_epoch);
        out.write_raw_byte(u8::from(binding.retained_generation));
        Ok(())
    })?;

    enc.write_sequence("snap.nodes", &snapshot.nodes, encode_node_key)?;
    enc.write_sequence("snap.edges", &snapshot.edges, |out, edge| {
        encode_node_key(out, &edge.from)?;
        encode_node_key(out, &edge.to)?;
        out.write_raw_byte(edge_kind_tag(edge.kind));
        out.write_raw_byte(evidence_class_tag(edge.evidence_class));
        out.write_bytes("e.prov", edge.provenance_digest.bytes().as_bytes())?;
        out.write_bytes(
            "e.src_gen",
            edge.source_generation
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        out.write_bytes(
            "e.dst_gen",
            edge.target_generation
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        )?;
        Ok(())
    })?;
    Ok(())
}

fn read_fixed_bytes<const N: usize>(
    dec: &mut Decoder<'_>,
    field: &'static str,
) -> Result<[u8; N], CodecRefusal> {
    let raw = dec.read_bytes(field)?;
    raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
        field,
        observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
        offset: 0,
    })
}

fn decode_snapshot(dec: &mut Decoder<'_>) -> Result<OrgImpactSnapshot, NodeOrgImpactRefusal> {
    let map_err = |e: CodecRefusal| {
        NodeOrgImpactRefusal::InvalidCheckpointBundle(format!("decode snapshot: {e}"))
    };
    let org_bytes: [u8; 16] = read_fixed_bytes(dec, "snap.org").map_err(map_err)?;
    let organization = TenantId::from_bytes(org_bytes);

    let ps_bytes: [u8; 32] = read_fixed_bytes(dec, "snap.policy_snapshot").map_err(map_err)?;
    let policy_snapshot = make_principal_snapshot_id(&ps_bytes)?;

    let policy_epoch = PolicyEpoch::try_new(
        dec.read_scalar::<u64>("snap.policy_epoch")
            .map_err(map_err)?,
    )
    .map_err(|_| NodeOrgImpactRefusal::InvalidCheckpointBundle("zero policy_epoch".to_owned()))?;
    let membership_epoch = dec
        .read_scalar::<u64>("snap.membership_epoch")
        .map_err(map_err)?;

    let repo_vec = dec
        .read_sequence("snap.repos", |d| {
            let repository_id = RepositoryId::from_bytes(read_fixed_bytes::<16>(d, "r.id")?);
            let incarnation_id =
                RepositoryIncarnationId::from_bytes(read_fixed_bytes::<16>(d, "r.inc")?);
            let hash_algorithm = match d.read_raw_byte("r.alg")? {
                1 => GitHashAlgorithm::Sha1,
                2 => GitHashAlgorithm::Sha256,
                observed => {
                    return Err(CodecRefusal::VariantUnknown {
                        field: "r.alg",
                        observed: u32::from(observed),
                        offset: 0,
                    });
                }
            };
            let head_oid = oid_from_raw_bytes_codec(hash_algorithm, d.read_bytes("r.head")?)?;
            let authority_head_id =
                make_authority_head_id_raw(&read_fixed_bytes::<32>(d, "r.auth_head")?);
            let decision_root =
                make_commit_record_id_raw(&read_fixed_bytes::<32>(d, "r.decision_root")?);
            let graph_generation_id =
                make_graph_generation_id_raw(&read_fixed_bytes::<32>(d, "r.graph_gen")?);
            let graph_authority_class = match d.read_raw_byte("r.class")? {
                1 => GraphAuthorityClass::Exact,
                2 => GraphAuthorityClass::DeterministicDerived,
                3 => GraphAuthorityClass::Statistical,
                observed => {
                    return Err(CodecRefusal::VariantUnknown {
                        field: "r.class",
                        observed: u32::from(observed),
                        offset: 0,
                    });
                }
            };
            let raw_profile = d.read_bytes("r.profile")?;
            let extraction_profile = BuilderProfileId::try_new(raw_profile).map_err(|_| {
                CodecRefusal::VariantUnknown {
                    field: "r.profile",
                    observed: u32::try_from(raw_profile.len()).unwrap_or(u32::MAX),
                    offset: 0,
                }
            })?;
            let force_push_epoch = d.read_scalar::<u64>("r.fp_epoch")?;
            let retained_generation = match d.read_raw_byte("r.retained")? {
                0 => false,
                1 => true,
                observed => {
                    return Err(CodecRefusal::BooleanByteInvalid {
                        observed,
                        offset: 0,
                    });
                }
            };
            Ok(RepoSnapshotBinding {
                repository_id,
                incarnation_id,
                hash_algorithm,
                head_oid,
                authority_head_id,
                decision_root,
                graph_generation_id,
                graph_authority_class,
                extraction_profile,
                force_push_epoch,
                retained_generation,
            })
        })
        .map_err(map_err)?;

    if repo_vec.len() > MAX_REPOSITORIES_PER_QUERY {
        return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
            "too many repos in bundle".to_owned(),
        ));
    }
    let mut repositories = BTreeMap::new();
    for binding in repo_vec {
        if repositories
            .insert(binding.repository_id, binding)
            .is_some()
        {
            return Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(
                "duplicate repository binding in bundle".to_owned(),
            ));
        }
    }

    let nodes = dec
        .read_sequence("snap.nodes", decode_node_key_codec)
        .map_err(map_err)?;

    let edges = dec
        .read_sequence("snap.edges", |d| {
            let from = decode_node_key_codec(d)?;
            let to = decode_node_key_codec(d)?;
            let kind = edge_kind_from_tag_codec(d.read_raw_byte("e.kind")?)?;
            let evidence_class = evidence_class_from_tag_codec(d.read_raw_byte("e.ev")?)?;
            let prov_arr = read_fixed_bytes::<32>(d, "e.prov")?;
            let src_arr = read_fixed_bytes::<32>(d, "e.src_gen")?;
            let dst_arr = read_fixed_bytes::<32>(d, "e.dst_gen")?;
            Ok(ImpactEdge {
                from,
                to,
                kind,
                evidence_class,
                provenance_digest: sha256_bytes_to_digest(prov_arr),
                source_generation: make_graph_generation_id_raw(&src_arr),
                target_generation: make_graph_generation_id_raw(&dst_arr),
            })
        })
        .map_err(map_err)?;

    Ok(OrgImpactSnapshot {
        organization,
        policy_snapshot,
        policy_epoch,
        membership_epoch,
        repositories,
        nodes,
        edges,
    })
}

fn encode_node_key(out: &mut Encoder, node: &ImpactNodeKey) -> Result<(), CodecRefusal> {
    match node {
        ImpactNodeKey::SourceCommit { repo, oid } => {
            out.write_raw_byte(1_u8);
            out.write_bytes("n.repo", repo.as_bytes())?;
            out.write_raw_byte(match oid.algorithm() {
                GitHashAlgorithm::Sha1 => 1_u8,
                GitHashAlgorithm::Sha256 => 2_u8,
            });
            out.write_bytes("n.oid", oid.as_bytes())?;
        }
        ImpactNodeKey::BuildCapsule { repo, digest } => {
            out.write_raw_byte(2_u8);
            out.write_bytes("n.repo", repo.as_bytes())?;
            out.write_bytes("n.digest", digest.bytes().as_bytes())?;
        }
        ImpactNodeKey::Artifact {
            repo,
            artifact_id,
            label,
        } => {
            out.write_raw_byte(3_u8);
            out.write_bytes("n.repo", repo.as_bytes())?;
            out.write_bytes("n.artifact_id", artifact_id.bytes().as_bytes())?;
            out.write_bytes("n.label", label.as_bytes())?;
        }
        ImpactNodeKey::PackageDependency {
            repo,
            package_name,
            artifact_id,
        } => {
            out.write_raw_byte(4_u8);
            out.write_bytes("n.repo", repo.as_bytes())?;
            out.write_bytes("n.pkg", package_name.as_bytes())?;
            out.write_bytes("n.artifact_id", artifact_id.bytes().as_bytes())?;
        }
        ImpactNodeKey::ReleaseManifest { repo, digest } => {
            out.write_raw_byte(5_u8);
            out.write_bytes("n.repo", repo.as_bytes())?;
            out.write_bytes("n.digest", digest.bytes().as_bytes())?;
        }
    }
    Ok(())
}

fn decode_node_key_codec(dec: &mut Decoder<'_>) -> Result<ImpactNodeKey, CodecRefusal> {
    let tag = dec.read_raw_byte("n.tag")?;
    let repo = RepositoryId::from_bytes(read_fixed_bytes::<16>(dec, "n.repo")?);
    match tag {
        1 => {
            let alg = match dec.read_raw_byte("n.alg")? {
                1 => GitHashAlgorithm::Sha1,
                2 => GitHashAlgorithm::Sha256,
                observed => {
                    return Err(CodecRefusal::VariantUnknown {
                        field: "n.alg",
                        observed: u32::from(observed),
                        offset: 0,
                    });
                }
            };
            let oid = oid_from_raw_bytes_codec(alg, dec.read_bytes("n.oid")?)?;
            Ok(ImpactNodeKey::SourceCommit { repo, oid })
        }
        2 => Ok(ImpactNodeKey::BuildCapsule {
            repo,
            digest: sha256_bytes_to_digest(read_fixed_bytes::<32>(dec, "n.digest")?),
        }),
        3 => {
            let arr = read_fixed_bytes::<32>(dec, "n.artifact_id")?;
            let label = std::str::from_utf8(dec.read_bytes("n.label")?)
                .map_err(|_| CodecRefusal::TextNotUtf8 {
                    field: "n.label",
                    offset: 0,
                })?
                .to_owned();
            Ok(ImpactNodeKey::Artifact {
                repo,
                artifact_id: sha256_bytes_to_digest(arr),
                label,
            })
        }
        4 => {
            let package_name = std::str::from_utf8(dec.read_bytes("n.pkg")?)
                .map_err(|_| CodecRefusal::TextNotUtf8 {
                    field: "n.pkg",
                    offset: 0,
                })?
                .to_owned();
            let arr = read_fixed_bytes::<32>(dec, "n.artifact_id")?;
            Ok(ImpactNodeKey::PackageDependency {
                repo,
                package_name,
                artifact_id: sha256_bytes_to_digest(arr),
            })
        }
        5 => Ok(ImpactNodeKey::ReleaseManifest {
            repo,
            digest: sha256_bytes_to_digest(read_fixed_bytes::<32>(dec, "n.digest")?),
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "n.tag",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

const fn edge_kind_tag(kind: ImpactEdgeKind) -> u8 {
    match kind {
        ImpactEdgeKind::BuildsArtifact => 0,
        ImpactEdgeKind::PublishesRelease => 1,
        ImpactEdgeKind::ConsumesArtifact => 2,
        ImpactEdgeKind::SupersedesArtifact => 3,
        ImpactEdgeKind::DependsOnCommit => 4,
        ImpactEdgeKind::DependsOnPackage => 5,
    }
}

fn edge_kind_from_tag_codec(tag: u8) -> Result<ImpactEdgeKind, CodecRefusal> {
    match tag {
        0 => Ok(ImpactEdgeKind::BuildsArtifact),
        1 => Ok(ImpactEdgeKind::PublishesRelease),
        2 => Ok(ImpactEdgeKind::ConsumesArtifact),
        3 => Ok(ImpactEdgeKind::SupersedesArtifact),
        4 => Ok(ImpactEdgeKind::DependsOnCommit),
        5 => Ok(ImpactEdgeKind::DependsOnPackage),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "e.kind",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

const fn evidence_class_tag(ev: ImpactEvidenceClass) -> u8 {
    match ev {
        ImpactEvidenceClass::E1DeterministicDerivation => 1,
        ImpactEvidenceClass::E2MeasuredUsage => 2,
        ImpactEvidenceClass::E3DifferentialOracle => 3,
        ImpactEvidenceClass::E4SignedAttestation => 4,
    }
}

fn evidence_class_from_tag_codec(tag: u8) -> Result<ImpactEvidenceClass, CodecRefusal> {
    match tag {
        1 => Ok(ImpactEvidenceClass::E1DeterministicDerivation),
        2 => Ok(ImpactEvidenceClass::E2MeasuredUsage),
        3 => Ok(ImpactEvidenceClass::E3DifferentialOracle),
        4 => Ok(ImpactEvidenceClass::E4SignedAttestation),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "e.ev",
            observed: u32::from(observed),
            offset: 0,
        }),
    }
}

fn compute_release_manifest_digest(
    repo_id: RepositoryId,
    release: &fgit_forge::event::release::ReleaseSnapshot,
    commit_oid: GitOid,
) -> Digest {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"frankengit/release-manifest-v1\0");
    DigestHasher::update(&mut hasher, repo_id.as_bytes());
    DigestHasher::update(&mut hasher, &release.number.get().to_be_bytes());
    DigestHasher::update(&mut hasher, release.tag_name.as_bytes());
    DigestHasher::update(&mut hasher, b"\0");
    DigestHasher::update(&mut hasher, release.name.as_bytes());
    DigestHasher::update(&mut hasher, b"\0");
    DigestHasher::update(&mut hasher, commit_oid.as_bytes());
    let mut assets = release.assets.clone();
    assets.sort_by(|a, b| a.name.cmp(&b.name).then(a.sha256.cmp(&b.sha256)));
    for asset in &assets {
        DigestHasher::update(&mut hasher, asset.name.as_bytes());
        DigestHasher::update(&mut hasher, b"\0");
        DigestHasher::update(&mut hasher, &asset.sha256);
        DigestHasher::update(&mut hasher, &asset.byte_length.to_be_bytes());
    }
    sha256_bytes_to_digest(DigestHasher::finish(hasher))
}

fn derive_graph_generation_id(
    repo_id: RepositoryId,
    authority_head_id: RepositoryAuthorityHeadId,
    selected_closure_root: Digest,
    index_sha256: Option<&str>,
) -> GraphGenerationId {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"frankengit/graph-001-generation/v1\0");
    DigestHasher::update(&mut hasher, repo_id.as_bytes());
    DigestHasher::update(
        &mut hasher,
        authority_head_id
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    DigestHasher::update(&mut hasher, selected_closure_root.bytes().as_bytes());
    if let Some(sha) = index_sha256 {
        DigestHasher::update(&mut hasher, sha.as_bytes());
    }
    let raw = DigestHasher::finish(hasher);
    make_graph_generation_id_raw(&raw)
}

fn derive_genesis_decision_root(
    authority_head_id: RepositoryAuthorityHeadId,
) -> RepositoryCommitId {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"frankengit/genesis-decision-root/v1\0");
    buf.extend_from_slice(
        authority_head_id
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    let raw = sha256_digest(&buf);
    make_commit_record_id_raw(&raw)
}

fn domain_sha256_digest(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, domain);
    for part in parts {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        DigestHasher::update(&mut hasher, &len.to_be_bytes());
        DigestHasher::update(&mut hasher, part);
    }
    sha256_bytes_to_digest(DigestHasher::finish(hasher))
}

fn sha256_bytes_to_digest(raw: [u8; 32]) -> Digest {
    let bytes = DigestBytes::try_new(&raw).expect("32-byte sha256 digest");
    let alg = DigestAlgorithmId::try_new(2).expect("SHA-256 code point 2");
    Digest::new(alg, bytes)
}

fn make_principal_snapshot_id(raw: &[u8; 32]) -> Result<PrincipalSnapshotId, NodeOrgImpactRefusal> {
    let bytes = DigestBytes::try_new(raw).map_err(|_| {
        NodeOrgImpactRefusal::InvalidInput("bad principal snapshot bytes".to_owned())
    })?;
    Ok(PrincipalSnapshotId::from_digest(
        internal_algorithm_id(IdentityDomain::PrincipalSnapshot),
        CodecVersion::new(1, 0),
        bytes,
    ))
}

fn make_authority_head_id_raw(raw: &[u8; 32]) -> RepositoryAuthorityHeadId {
    let bytes = DigestBytes::try_new(raw).expect("32-byte digest");
    RepositoryAuthorityHeadId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryAuthorityHead),
        CodecVersion::new(1, 0),
        bytes,
    )
}

fn make_commit_record_id_raw(raw: &[u8; 32]) -> RepositoryCommitId {
    let bytes = DigestBytes::try_new(raw).expect("32-byte digest");
    RepositoryCommitId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryCommitRecord),
        CodecVersion::new(1, 0),
        bytes,
    )
}

fn make_graph_generation_id_raw(raw: &[u8; 32]) -> GraphGenerationId {
    let bytes = DigestBytes::try_new(raw).expect("32-byte digest");
    GraphGenerationId::from_digest(
        internal_algorithm_id(IdentityDomain::Generation),
        CodecVersion::new(1, 0),
        bytes,
    )
}

fn oid_from_raw_bytes_codec(format: GitHashAlgorithm, raw: &[u8]) -> Result<GitOid, CodecRefusal> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
                field: "oid",
                observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
                offset: 0,
            })?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = raw.try_into().map_err(|_| CodecRefusal::VariantUnknown {
                field: "oid",
                observed: u32::try_from(raw.len()).unwrap_or(u32::MAX),
                offset: 0,
            })?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

const fn to_git_kind(kind: ObjectType) -> GitObjectKind {
    match kind {
        ObjectType::Blob => GitObjectKind::Blob,
        ObjectType::Tree => GitObjectKind::Tree,
        ObjectType::Commit => GitObjectKind::Commit,
        ObjectType::Tag => GitObjectKind::Tag,
    }
}

fn oid_from_raw_bytes(
    format: GitHashAlgorithm,
    raw: &[u8],
) -> Result<GitOid, NodeOrgImpactRefusal> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = raw.try_into().map_err(|_| {
                NodeOrgImpactRefusal::Authority(format!(
                    "expected 20-byte SHA-1 OID, got {}",
                    raw.len()
                ))
            })?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = raw.try_into().map_err(|_| {
                NodeOrgImpactRefusal::Authority(format!(
                    "expected 32-byte SHA-256 OID, got {}",
                    raw.len()
                ))
            })?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

fn parse_git_oid_auto(hex: &str) -> Result<GitOid, String> {
    match hex.len() {
        40 => GitOid::from_hex(GitHashAlgorithm::Sha1, hex).map_err(|e| e.to_string()),
        64 => GitOid::from_hex(GitHashAlgorithm::Sha256, hex).map_err(|e| e.to_string()),
        n => Err(format!("invalid git OID hex length {n}")),
    }
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex chars, got {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!("invalid lowercase hex byte {b}")),
    }
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// One directed 3-way cyclic dependency triangle witnessed across authorized
/// repositories in an [`OrgImpactSnapshot`] (`frankengit-ltnen`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactCycleMatch {
    /// Canonical ordered nodes `[a, b, c]` forming `a -> b -> c -> a`.
    pub nodes: Vec<ImpactNodeKey>,
    /// Commutative why-provenance polynomial binding contributing edge digests,
    /// effective `policy_epoch`, and source graph generation tag.
    pub provenance: ProvenancePolynomial,
}

/// One 4-way diamond fan-out / fan-in dependency hub (`root -> left -> sink`
/// AND `root -> right -> sink` with `left < right`) witnessed across
/// authorized repositories (`frankengit-ltnen`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactDiamondMatch {
    pub root: ImpactNodeKey,
    pub left: ImpactNodeKey,
    pub right: ImpactNodeKey,
    pub sink: ImpactNodeKey,
    pub provenance: ProvenancePolynomial,
}

/// Cyclic dependency & diamond fan-in/fan-out join analysis over a
/// pre-authorized [`OrgImpactSnapshot`] (`frankengit-ltnen`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgImpactCycleReport {
    pub join_engine: JoinEngineMode,
    pub cycles_3way: Vec<OrgImpactCycleMatch>,
    pub diamonds_4way: Vec<OrgImpactDiamondMatch>,
    pub telemetry: JoinTelemetryReceipt,
}

fn org_generation_tag_u64(gen_id: GraphGenerationId) -> u64 {
    let b = gen_id.as_internal_object_id().digest().as_bytes();
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn org_edge_witness_id(from_id: u32, to_id: u32, edge: &ImpactEdge) -> ProvenanceWitnessId {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"fgit-org-impact-edge-v1\0");
    DigestHasher::update(&mut hasher, &from_id.to_be_bytes());
    DigestHasher::update(&mut hasher, &to_id.to_be_bytes());
    DigestHasher::update(&mut hasher, edge.provenance_digest.bytes().as_bytes());
    DigestHasher::update(
        &mut hasher,
        edge.source_generation
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    DigestHasher::update(
        &mut hasher,
        edge.target_generation
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    let b = hasher.finish();
    ProvenanceWitnessId::new(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Runs AGM-optimal Leapfrog Triejoin (or explicit `PairwiseReference` oracle)
/// over an already-assembled [`OrgImpactSnapshot`], strictly enforcing
/// pre-traversal authorization (`auth.authorized_repos`) BEFORE constructing
/// any trie slice so unauthorized repositories NEVER enter a trie iterator,
/// NEVER affect seek counts, and NEVER appear in provenance witnesses.
pub fn analyze_org_impact_cycles_on_snapshot(
    snapshot: &OrgImpactSnapshot,
    auth: &OrgAuthorizationView,
    join_engine: JoinEngineMode,
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<OrgImpactCycleReport, NodeOrgImpactRefusal> {
    // Pre-traversal authorization filter: collect ONLY nodes in `auth.authorized_repos`
    // in deterministic sorted order into dense `u32` IDs.
    let mut authorized_nodes: BTreeSet<ImpactNodeKey> = BTreeSet::new();
    for node in &snapshot.nodes {
        if auth.authorized_repos.contains(&node.repository_id()) {
            authorized_nodes.insert(node.clone());
        }
    }
    for edge in &snapshot.edges {
        if auth.authorized_repos.contains(&edge.from.repository_id())
            && auth.authorized_repos.contains(&edge.to.repository_id())
        {
            authorized_nodes.insert(edge.from.clone());
            authorized_nodes.insert(edge.to.clone());
        }
    }

    let id_to_node: Vec<ImpactNodeKey> = authorized_nodes.into_iter().collect();
    let mut node_to_id: BTreeMap<&ImpactNodeKey, u32> = BTreeMap::new();
    for (idx, key) in id_to_node.iter().enumerate() {
        let dense = u32::try_from(idx).map_err(|_| {
            NodeOrgImpactRefusal::InvalidInput("org-impact node count exceeds u32".to_owned())
        })?;
        node_to_id.insert(key, dense);
    }

    let policy_epoch = auth.policy_epoch.get();
    let mut edge_rows: Vec<AnnotatedRow> = Vec::new();
    for edge in &snapshot.edges {
        if !auth.authorized_repos.contains(&edge.from.repository_id())
            || !auth.authorized_repos.contains(&edge.to.repository_id())
        {
            continue;
        }
        let (Some(&u), Some(&v)) = (node_to_id.get(&edge.from), node_to_id.get(&edge.to)) else {
            continue;
        };
        let wid = org_edge_witness_id(u, v, edge);
        let gen_tag = org_generation_tag_u64(edge.source_generation);
        let prov = ProvenancePolynomial::singleton(wid, policy_epoch, gen_tag);
        edge_rows.push(AnnotatedRow::new(vec![u, v], prov));
    }

    // 1. Canonical 3-way cyclic dependency triangles: E(a, b) ⋈ E(b, c) ⋈ E(c, a)
    let tri_query = ConjunctiveQuery {
        num_variables: 3,
        output_variables: vec![0, 1, 2],
        relations: vec![
            QueryRelation {
                name: "dep_ab".to_owned(),
                var_columns: vec![0, 1],
                rows: edge_rows.clone(),
            },
            QueryRelation {
                name: "dep_bc".to_owned(),
                var_columns: vec![1, 2],
                rows: edge_rows.clone(),
            },
            QueryRelation {
                name: "dep_ca".to_owned(),
                var_columns: vec![2, 0],
                rows: edge_rows.clone(),
            },
        ],
    };

    struct CanonicalOrgTriangleFilter<'a> {
        inner: &'a dyn TriePredicateFilter,
    }
    impl TriePredicateFilter for CanonicalOrgTriangleFilter<'_> {
        fn permits_tuple(&self, values: &[u32], provenance: &ProvenancePolynomial) -> bool {
            values.len() == 3
                && values[0] < values[1]
                && values[0] < values[2]
                && values[1] != values[2]
                && self.inner.permits_tuple(values, provenance)
        }
    }

    let tri_filter = CanonicalOrgTriangleFilter {
        inner: residual_filter,
    };
    let tri_res = execute_conjunctive_join(
        &tri_query,
        join_engine,
        budgets,
        &AllowAllPredicate,
        &tri_filter,
        is_cancelled,
    )
    .map_err(NodeOrgImpactRefusal::JoinRefused)?;

    // 2. Canonical 4-way diamond fan-out / fan-in hubs:
    //    E(root, left) ⋈ E(root, right) ⋈ E(left, sink) ⋈ E(right, sink) with left < right.
    let diamond_budgets = JoinBudgets {
        max_seeks: budgets.max_seeks.saturating_sub(tri_res.telemetry.seeks),
        max_output_tuples: budgets
            .max_output_tuples
            .saturating_sub(tri_res.tuples.len()),
        ..budgets
    };
    let diamond_query = ConjunctiveQuery {
        num_variables: 4,
        output_variables: vec![0, 1, 2, 3],
        relations: vec![
            QueryRelation {
                name: "fanout_left".to_owned(),
                var_columns: vec![0, 1],
                rows: edge_rows.clone(),
            },
            QueryRelation {
                name: "fanout_right".to_owned(),
                var_columns: vec![0, 2],
                rows: edge_rows.clone(),
            },
            QueryRelation {
                name: "fanin_left".to_owned(),
                var_columns: vec![1, 3],
                rows: edge_rows.clone(),
            },
            QueryRelation {
                name: "fanin_right".to_owned(),
                var_columns: vec![2, 3],
                rows: edge_rows,
            },
        ],
    };

    struct CanonicalDiamondFilter<'a> {
        inner: &'a dyn TriePredicateFilter,
    }
    impl TriePredicateFilter for CanonicalDiamondFilter<'_> {
        fn permits_tuple(&self, values: &[u32], provenance: &ProvenancePolynomial) -> bool {
            values.len() == 4
                && values[1] < values[2]
                && values[0] != values[1]
                && values[0] != values[2]
                && values[0] != values[3]
                && values[1] != values[3]
                && values[2] != values[3]
                && self.inner.permits_tuple(values, provenance)
        }
    }

    let diamond_filter = CanonicalDiamondFilter {
        inner: residual_filter,
    };
    let diamond_res = execute_conjunctive_join(
        &diamond_query,
        join_engine,
        diamond_budgets,
        &AllowAllPredicate,
        &diamond_filter,
        is_cancelled,
    )
    .map_err(NodeOrgImpactRefusal::JoinRefused)?;

    let cycles_3way: Vec<OrgImpactCycleMatch> = tri_res
        .tuples
        .into_iter()
        .map(|(vals, provenance)| OrgImpactCycleMatch {
            nodes: vals
                .into_iter()
                .map(|id| id_to_node[id as usize].clone())
                .collect(),
            provenance,
        })
        .collect();

    let diamonds_4way: Vec<OrgImpactDiamondMatch> = diamond_res
        .tuples
        .into_iter()
        .map(|(vals, provenance)| OrgImpactDiamondMatch {
            root: id_to_node[vals[0] as usize].clone(),
            left: id_to_node[vals[1] as usize].clone(),
            right: id_to_node[vals[2] as usize].clone(),
            sink: id_to_node[vals[3] as usize].clone(),
            provenance,
        })
        .collect();

    let output_tuples = cycles_3way.len().saturating_add(diamonds_4way.len());
    let why_witness_count = cycles_3way
        .iter()
        .map(|c| c.provenance.distinct_witness_count())
        .sum::<usize>()
        .saturating_add(
            diamonds_4way
                .iter()
                .map(|d| d.provenance.distinct_witness_count())
                .sum::<usize>(),
        );
    let telemetry = JoinTelemetryReceipt {
        join_engine,
        seeks: tri_res
            .telemetry
            .seeks
            .saturating_add(diamond_res.telemetry.seeks),
        output_tuples,
        why_witness_count,
        elapsed_us: tri_res
            .telemetry
            .elapsed_us
            .saturating_add(diamond_res.telemetry.elapsed_us),
        variable_order: diamond_res.telemetry.variable_order,
        fallback_activated: tri_res.telemetry.fallback_activated
            || diamond_res.telemetry.fallback_activated,
    };

    Ok(OrgImpactCycleReport {
        join_engine,
        cycles_3way,
        diamonds_4way,
        telemetry,
    })
}

/// Assembles the authenticated live organization snapshot from storage and
/// executes AGM-optimal Leapfrog (or `PairwiseReference`) cyclic dependency &
/// diamond impact analysis (`frankengit-ltnen`).
pub fn analyze_org_impact_cycles_from_storage(
    config: &NodeOrgImpactConfig,
    join_engine: JoinEngineMode,
    budgets: JoinBudgets,
    residual_filter: &dyn TriePredicateFilter,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<OrgImpactCycleReport, NodeOrgImpactRefusal> {
    let assembled = assemble_live_org_view(config, None)?;
    analyze_org_impact_cycles_on_snapshot(
        &assembled.snapshot,
        &assembled.auth,
        join_engine,
        budgets,
        residual_filter,
        is_cancelled,
    )
}

/// Executes both the standard [`OrgImpactEngine`] traversal and the
/// Leapfrog / PairwiseReference cyclic dependency & diamond join analysis over
/// the exact same authenticated live snapshot in one pass (`frankengit-ltnen`).
pub fn execute_org_impact_from_storage_with_join_engine(
    config: &NodeOrgImpactConfig,
    query: &NodeOrgImpactQuery,
    join_engine: JoinEngineMode,
    budgets: JoinBudgets,
) -> Result<(NodeOrgImpactOutcome, OrgImpactCycleReport), NodeOrgImpactRefusal> {
    let started = Instant::now();
    let assembled = assemble_live_org_view(config, None)?;
    let cycle_report = analyze_org_impact_cycles_on_snapshot(
        &assembled.snapshot,
        &assembled.auth,
        join_engine,
        budgets,
        &AllowAllPredicate,
        &|| false,
    )?;
    let bound_repositories: Vec<RepoSnapshotBinding> =
        assembled.snapshot.repositories.values().cloned().collect();
    let request = OrgImpactRequest {
        seed: query.seed.clone(),
        budget: query.budget,
    };

    let outcome = if let Some(step_limit) = query.max_edges_per_step {
        let mut session = OrgImpactEngine::begin_query(
            &assembled.snapshot,
            &assembled.auth,
            &assembled.live,
            &request,
        )?;
        match session.step(&assembled.live, step_limit)? {
            OrgImpactStepOutcome::Completed(outcome) => NodeOrgImpactOutcome::Completed {
                outcome,
                bound_repositories,
                elapsed_us: elapsed_us(started),
            },
            OrgImpactStepOutcome::Suspended(checkpoint) => NodeOrgImpactOutcome::Paused {
                bundle: NodeOrgImpactCheckpointBundle {
                    pinned_snapshot: assembled.snapshot,
                    checkpoint: *checkpoint,
                },
                bound_repositories,
                elapsed_us: elapsed_us(started),
            },
        }
    } else {
        let outcome = OrgImpactEngine::run_query(
            &assembled.snapshot,
            &assembled.auth,
            &assembled.live,
            &request,
        )?;
        NodeOrgImpactOutcome::Completed {
            outcome,
            bound_repositories,
            elapsed_us: elapsed_us(started),
        }
    };

    Ok((outcome, cycle_report))
}
