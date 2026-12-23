//! Persistent, source-bound derived `GRAPH-001` commit ancestry index.
//!
//! This index is a **deterministic-derived accelerator**, never canonical
//! authority (`AGENTS.md` §5.1, §8; `registries/graph_views.tsv` `GRAPH-001`).
//! Deleting its on-disk file changes query timing only: admission and `OneNode`
//! fall back seamlessly to the exact canonical object walk and produce identical
//! outcomes and RCR receipts.
//!
//! Security and integrity invariants:
//! - Bound explicitly to `(tenant_id, repository_id, incarnation_id,
//!   object_format, authority_head_id, selected_closure_root)`.
//! - Protected by a trailing SHA-256 digest over the entire canonical frame.
//! - On load, persisted generation numbers are **never trusted**:
//!   [`CommitAncestryIndex::from_verified_parts`] re-proves strict identity
//!   order, duplicate-parent absence, acyclicity, and exact topological
//!   generations (`gen(root) = 1`, `gen(v) = 1 + max(gen(parent))`) in `O(V+E)`.
//! - `refs/replace/*` and Git graft files (`info/grafts`) are explicitly refused
//!   with typed errors rather than indexing altered ancestry.
//! - Any detected disagreement between the indexed answer and the canonical
//!   object walk fails closed to the canonical walk, invalidates the cached
//!   index, and increments `disagreement_count`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_diff::{
    AncestryQueryScratch, AncestryQueryWork, CommitAncestryIndex, CommitGraph, MergeBaseError,
    MergeBaseLimits, MergeBaseResult, ParentSet, frontier_merge_bases_all,
};
use fgit_forge::preparation::MergeSourceError;
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body,
};
use fgit_graph::{GraphAuthorityClass, GraphViewId};
use fgit_pack::{PackError, PackWriteError};
use fgit_types::{
    Digest, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, RepositoryAuthorityHeadId,
    RepositoryId, RepositoryIncarnationId, TenantId,
};

use super::index::{CachedAncestry, IndexedAncestryLimits, ReadCost};
use super::{AncestryMetadataAccess, Scope, VerifiedCommitMetadata};
use crate::{
    AuthoritySelectedClosure, MaterializedAdmission, NodeRequestContext, OneNode,
    VerifiedFabricPackSource,
};

const FILE_MAGIC: [u8; 8] = *b"FGGRAPH1";
// V1 could record parent headers outside Git's leading parent block.
// Its checksum and topological generations cannot detect this difference.
const FILE_VERSION: u16 = 2;
const DERIVED_DIR_NAME: &str = "derived-index-generations";
const MAX_PERSISTENT_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_INDEX_COMMITS: usize = 500_000;
const MAX_INDEX_EDGES: usize = 2_000_000;
const HEADER_FIXED_BYTES: usize = 8 + 2 + 1 + 16 + 16 + 16 + 32 + 32 + 4 + 4 + 4;
const TRAILER_SHA256_BYTES: usize = 32;
const INDEX_RETAINED_OVERHEAD: usize = 1024;

/// Typed refusal returned by `GRAPH-001` persistent ancestry operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphAncestryRefusal {
    /// Repository contains `refs/replace/*` refs, which alter commit ancestry.
    ReplaceRefsRefused { ref_name: String },
    /// Source repository contains a Git graft file (`info/grafts`).
    GraftsRefused { path: PathBuf },
    /// Authority head or closure could not be authenticated.
    AuthorityUnavailable(String),
    /// A referenced object is missing, corrupt, or not a valid commit.
    ObjectInvalid { oid: GitOid, detail: String },
    /// Commit graph validation failed (cycle, duplicate parent, closure break).
    GraphFailure(String),
    /// Derived storage I/O error.
    StorageIo {
        operation: &'static str,
        detail: String,
    },
    /// Resource or parse budget exceeded.
    BudgetExceeded { detail: String },
    /// Cooperative cancellation or deadline reached.
    Cancelled,
}

impl fmt::Display for GraphAncestryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplaceRefsRefused { ref_name } => write!(
                f,
                "GRAPH-001 ancestry indexing refuses replace ref `{ref_name}`"
            ),
            Self::GraftsRefused { path } => write!(
                f,
                "GRAPH-001 ancestry indexing refuses Git grafts file `{}`",
                path.display()
            ),
            Self::AuthorityUnavailable(detail) => {
                write!(f, "GRAPH-001 authority state unavailable: {detail}")
            }
            Self::ObjectInvalid { oid, detail } => {
                write!(f, "GRAPH-001 invalid commit object {oid}: {detail}")
            }
            Self::GraphFailure(detail) => write!(f, "GRAPH-001 graph failure: {detail}"),
            Self::StorageIo { operation, detail } => {
                write!(
                    f,
                    "GRAPH-001 storage I/O error during {operation}: {detail}"
                )
            }
            Self::BudgetExceeded { detail } => {
                write!(f, "GRAPH-001 resource budget exceeded: {detail}")
            }
            Self::Cancelled => write!(f, "GRAPH-001 operation cancelled"),
        }
    }
}

impl std::error::Error for GraphAncestryRefusal {}

/// Execution path taken by a `GRAPH-001` ancestry query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphAncestryPath {
    /// Answered from the verified persistent/in-memory `GRAPH-001` index.
    Graph001Index,
    /// Answered by walking canonical Git commit objects directly.
    CanonicalWalk,
    /// Disagreement detected against the canonical oracle; failed closed to the walk.
    CanonicalWalkFallbackAfterDisagreement,
}

impl GraphAncestryPath {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Graph001Index => "graph_001_index",
            Self::CanonicalWalk => "canonical_walk",
            Self::CanonicalWalkFallbackAfterDisagreement => {
                "canonical_walk_fallback_after_disagreement"
            }
        }
    }
}

/// Options controlling a `GRAPH-001` ancestry or merge-base query.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GraphAncestryQueryOptions {
    /// Bypass the derived index and run the baseline canonical object walk.
    pub skip_index: bool,
    /// Cross-check the indexed answer against the canonical object walk oracle.
    pub verify_oracle: bool,
    /// Fault-injection hook for audit/tests: simulates a disagreeing indexed
    /// answer before oracle verification to prove fail-closed fallback.
    #[doc(hidden)]
    pub planted_index_disagreement: bool,
}

/// Receipt emitted after building and persisting a `GRAPH-001` generation file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphAncestryBuildReport {
    pub view_id: String,
    pub authority_class: GraphAuthorityClass,
    pub authority_head: RepositoryAuthorityHeadId,
    pub selected_closure_root: Digest,
    pub object_format: GitHashAlgorithm,
    pub ref_count: usize,
    pub commit_count: usize,
    pub edge_count: usize,
    pub max_generation: usize,
    pub index_bytes: usize,
    pub index_sha256: String,
    pub index_path: PathBuf,
    pub elapsed_us: u64,
}

/// Read-only status of the derived `GRAPH-001` index at the current authority head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphAncestryStatusReport {
    pub view_id: String,
    pub authority_head: RepositoryAuthorityHeadId,
    pub selected_closure_root: Digest,
    pub object_format: GitHashAlgorithm,
    pub index_present: bool,
    pub index_valid: bool,
    pub stale: bool,
    pub index_path: PathBuf,
    pub commit_count: usize,
    pub edge_count: usize,
    pub max_generation: usize,
    pub index_bytes: usize,
    pub index_sha256: Option<String>,
    pub invalid_reason: Option<String>,
    pub persistent_loads: u64,
    pub persistent_index_hits: u64,
    pub canonical_walk_fallbacks: u64,
    pub disagreement_count: u64,
}

/// Result of a `GRAPH-001` `is_ancestor` query with work and provenance metrics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphAncestorCheckReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub ancestor: GitOid,
    pub tip: GitOid,
    pub is_ancestor: bool,
    pub path_used: GraphAncestryPath,
    pub oracle_verified: bool,
    pub disagreement_detected: bool,
    pub visited_commits: usize,
    pub examined_edges: usize,
    pub elapsed_us: u64,
}

/// Result of a `GRAPH-001` `merge_bases_all` query with work and provenance metrics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphMergeBaseReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub left: GitOid,
    pub right: GitOid,
    pub bases: Vec<GitOid>,
    pub path_used: GraphAncestryPath,
    pub oracle_verified: bool,
    pub disagreement_detected: bool,
    pub visited_commits: usize,
    pub examined_edges: usize,
    pub elapsed_us: u64,
}

/// Result of verifying the persisted `GRAPH-001` index against canonical objects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphAncestryVerifyReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub selected_closure_root: Digest,
    pub index_valid: bool,
    pub commit_count: usize,
    pub edge_count: usize,
    pub max_generation: usize,
    pub pairs_checked: usize,
    pub disagreements: usize,
    pub index_sha256: String,
    pub elapsed_us: u64,
}

#[derive(Clone, Copy, Debug)]
struct PersistentCommitRow {
    id: GitOid,
    tree: GitOid,
    date: Option<i64>,
    cost: ReadCost,
}

struct LoadedPersistentGraph {
    index: CommitAncestryIndex<GitOid>,
    costs: Vec<ReadCost>,
    file_bytes: usize,
    sha256_hex: String,
}

fn git_oid_from_bytes(format: GitHashAlgorithm, raw: &[u8]) -> Result<GitOid, String> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = raw
                .try_into()
                .map_err(|_| "expected 20-byte SHA-1 oid".to_owned())?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| "expected 32-byte SHA-256 oid".to_owned())?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

const fn format_tag(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    }
}

const fn format_from_tag(tag: u8) -> Option<GitHashAlgorithm> {
    match tag {
        1 => Some(GitHashAlgorithm::Sha1),
        2 => Some(GitHashAlgorithm::Sha256),
        _ => None,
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

fn graph_view_id_string() -> String {
    let view = GraphViewId::try_new(b"graph-001").expect("valid graph-001 view id");
    String::from_utf8_lossy(view.as_bytes()).into_owned()
}

/// Canonical derived path for the `GRAPH-001` file bound to one authority head.
///
/// The filename binds this cache to an exact `authority_head`. `fg gc` reclaims
/// superseded generations through the owning-store protocol in
/// `OneNode::sweep_superseded_ancestry_generations_in` while retaining the
/// current head and every unknown or foreign file fail-closed.
pub(crate) fn persistent_index_path(
    storage_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    format: GitHashAlgorithm,
    authority_head: RepositoryAuthorityHeadId,
) -> PathBuf {
    let head_hex = hex_encode(authority_head.as_internal_object_id().digest().as_bytes());
    let prefix = repo_file_prefix(tenant, repository, incarnation, format);
    storage_root
        .join(DERIVED_DIR_NAME)
        .join(format!("{prefix}-{head_hex}.fggraph1"))
}

fn repo_file_prefix(
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    format: GitHashAlgorithm,
) -> String {
    format!(
        "graph-001-{}-{}-{}-{}",
        hex_encode(tenant.as_bytes()),
        hex_encode(repository.as_bytes()),
        hex_encode(incarnation.as_bytes()),
        format.as_str(),
    )
}

/// Returns `true` if any `GRAPH-001` file for this repository already exists
/// under `<storage_root>/derived-index-generations/`.
pub(crate) fn has_any_repo_persistent_index(
    storage_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    format: GitHashAlgorithm,
) -> bool {
    let dir = storage_root.join(DERIVED_DIR_NAME);
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let prefix = repo_file_prefix(tenant, repository, incarnation, format);
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let text = name.to_string_lossy();
        text.starts_with(&prefix) && text.ends_with(".fggraph1")
    })
}

fn check_no_replace_refs(materialized: &MaterializedAdmission) -> Result<(), GraphAncestryRefusal> {
    for ref_name in materialized.snapshot().refs.keys() {
        let bytes = ref_name.as_bytes();
        if bytes.starts_with(b"refs/replace/") || bytes == b"refs/replace" {
            return Err(GraphAncestryRefusal::ReplaceRefsRefused {
                ref_name: String::from_utf8_lossy(bytes).into_owned(),
            });
        }
    }
    Ok(())
}

fn check_no_source_grafts(source_git_dir: &Path) -> Result<(), GraphAncestryRefusal> {
    let candidates = [
        source_git_dir.join("info/grafts"),
        source_git_dir.join(".git/info/grafts"),
    ];
    for candidate in candidates {
        if candidate.exists() {
            return Err(GraphAncestryRefusal::GraftsRefused { path: candidate });
        }
    }
    Ok(())
}

struct PersistentGraphHeader {
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    format: GitHashAlgorithm,
    authority_head: RepositoryAuthorityHeadId,
    selected_closure_root: Digest,
    ref_count: usize,
}

fn encode_persistent_graph(
    header: &PersistentGraphHeader,
    index: &CommitAncestryIndex<GitOid>,
    rows: &[PersistentCommitRow],
) -> Result<Vec<u8>, GraphAncestryRefusal> {
    let oid_len = header.format.digest_len();
    let commit_count = index.commit_count();
    let edge_count = index.edge_count();
    if rows.len() != commit_count {
        return Err(GraphAncestryRefusal::GraphFailure(
            "row table length mismatch during GRAPH-001 encoding".into(),
        ));
    }
    let commit_count_u32 =
        u32::try_from(commit_count).map_err(|_| GraphAncestryRefusal::BudgetExceeded {
            detail: "commit count exceeds u32".into(),
        })?;
    let edge_count_u32 =
        u32::try_from(edge_count).map_err(|_| GraphAncestryRefusal::BudgetExceeded {
            detail: "edge count exceeds u32".into(),
        })?;
    let ref_count_u32 = u32::try_from(header.ref_count).unwrap_or(u32::MAX);

    let per_commit = oid_len * 2 + 1 + 8 + 8 + 4 + 4 + 4 + 4;
    let total_est = HEADER_FIXED_BYTES
        .checked_add(commit_count.saturating_mul(per_commit))
        .and_then(|n| n.checked_add(edge_count.saturating_mul(4)))
        .and_then(|n| n.checked_add(TRAILER_SHA256_BYTES))
        .ok_or_else(|| GraphAncestryRefusal::BudgetExceeded {
            detail: "persistent GRAPH-001 size overflow".into(),
        })?;
    if total_est > MAX_PERSISTENT_FILE_BYTES {
        return Err(GraphAncestryRefusal::BudgetExceeded {
            detail: format!(
                "encoded GRAPH-001 ({total_est} bytes) exceeds {MAX_PERSISTENT_FILE_BYTES}-byte cap"
            ),
        });
    }

    let mut out = Vec::with_capacity(total_est);
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&FILE_VERSION.to_be_bytes());
    out.push(format_tag(header.format));
    out.extend_from_slice(header.tenant.as_bytes());
    out.extend_from_slice(header.repository.as_bytes());
    out.extend_from_slice(header.incarnation.as_bytes());
    out.extend_from_slice(
        header
            .authority_head
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    out.extend_from_slice(header.selected_closure_root.bytes().as_bytes());
    out.extend_from_slice(&ref_count_u32.to_be_bytes());
    out.extend_from_slice(&commit_count_u32.to_be_bytes());
    out.extend_from_slice(&edge_count_u32.to_be_bytes());

    let generations = index.generations();
    for (ordinal, row) in rows.iter().enumerate() {
        out.extend_from_slice(row.id.as_bytes());
        out.extend_from_slice(row.tree.as_bytes());
        match row.date {
            Some(secs) => {
                out.push(1);
                out.extend_from_slice(&secs.to_be_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0_i64.to_be_bytes());
            }
        }
        let body_u64 = u64::try_from(row.cost.body_bytes).unwrap_or(u64::MAX);
        let headers_u32 = u32::try_from(row.cost.header_lines).unwrap_or(u32::MAX);
        let max_line_u32 = u32::try_from(row.cost.maximum_header_line_bytes).unwrap_or(u32::MAX);
        out.extend_from_slice(&body_u64.to_be_bytes());
        out.extend_from_slice(&headers_u32.to_be_bytes());
        out.extend_from_slice(&max_line_u32.to_be_bytes());
        let gen_u32 = u32::try_from(generations[ordinal]).map_err(|_| {
            GraphAncestryRefusal::BudgetExceeded {
                detail: "generation exceeds u32".into(),
            }
        })?;
        out.extend_from_slice(&gen_u32.to_be_bytes());
        let parents = index.parent_ordinals(ordinal);
        let p_count =
            u32::try_from(parents.len()).map_err(|_| GraphAncestryRefusal::BudgetExceeded {
                detail: "parent count exceeds u32".into(),
            })?;
        out.extend_from_slice(&p_count.to_be_bytes());
        for &parent_ord in parents {
            let p_u32 =
                u32::try_from(parent_ord).map_err(|_| GraphAncestryRefusal::BudgetExceeded {
                    detail: "parent ordinal exceeds u32".into(),
                })?;
            out.extend_from_slice(&p_u32.to_be_bytes());
        }
    }

    let digest = sha256_digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn decode_and_verify_persistent_graph(
    bytes: &[u8],
    expected_scope: Scope<'_>,
    expected_head: RepositoryAuthorityHeadId,
    expected_closure_root: Digest,
) -> Result<LoadedPersistentGraph, String> {
    if bytes.len() > MAX_PERSISTENT_FILE_BYTES {
        return Err("persistent GRAPH-001 exceeds maximum allowed byte budget".into());
    }
    if bytes.len() < HEADER_FIXED_BYTES + TRAILER_SHA256_BYTES {
        return Err("persistent GRAPH-001 truncated below header+trailer".into());
    }
    let split = bytes.len() - TRAILER_SHA256_BYTES;
    let payload = &bytes[..split];
    let trailer = &bytes[split..];
    let actual_digest = sha256_digest(payload);
    if actual_digest.as_slice() != trailer {
        return Err("persistent GRAPH-001 SHA-256 integrity checksum mismatch".into());
    }

    let mut cursor = 0_usize;
    let take = |cursor: &mut usize, n: usize| -> Result<&[u8], String> {
        let end = cursor
            .checked_add(n)
            .ok_or_else(|| "cursor overflow".to_owned())?;
        if end > payload.len() {
            return Err("unexpected EOF decoding persistent GRAPH-001".into());
        }
        let slice = &payload[*cursor..end];
        *cursor = end;
        Ok(slice)
    };

    if take(&mut cursor, 8)? != FILE_MAGIC {
        return Err("invalid GRAPH-001 magic header".into());
    }
    let version = u16::from_be_bytes(take(&mut cursor, 2)?.try_into().map_err(|_| "version")?);
    if version != FILE_VERSION {
        return Err(format!("unsupported GRAPH-001 version {version}"));
    }
    let format = format_from_tag(take(&mut cursor, 1)?[0])
        .ok_or_else(|| "invalid object format tag".to_owned())?;
    if format != expected_scope.format {
        return Err("object format mismatch".into());
    }
    let tenant_bytes = take(&mut cursor, 16)?;
    let repo_bytes = take(&mut cursor, 16)?;
    let inc_bytes = take(&mut cursor, 16)?;
    let head_bytes: [u8; 32] = take(&mut cursor, 32)?.try_into().map_err(|_| "head")?;
    let closure_bytes: [u8; 32] = take(&mut cursor, 32)?.try_into().map_err(|_| "closure")?;
    let _ref_count = u32::from_be_bytes(take(&mut cursor, 4)?.try_into().map_err(|_| "refs")?);
    let commit_count = usize::try_from(u32::from_be_bytes(
        take(&mut cursor, 4)?.try_into().map_err(|_| "commits")?,
    ))
    .map_err(|_| "commit count overflow")?;
    let edge_count = usize::try_from(u32::from_be_bytes(
        take(&mut cursor, 4)?.try_into().map_err(|_| "edges")?,
    ))
    .map_err(|_| "edge count overflow")?;

    if tenant_bytes != expected_scope.tenant.as_bytes()
        || repo_bytes != expected_scope.repository.as_bytes()
        || inc_bytes != expected_scope.incarnation.as_bytes()
    {
        return Err("repository scope mismatch".into());
    }
    if head_bytes.as_slice() != expected_head.as_internal_object_id().digest().as_bytes() {
        return Err("authority head mismatch (stale generation)".into());
    }
    if closure_bytes.as_slice() != expected_closure_root.bytes().as_bytes() {
        return Err("selected closure root mismatch".into());
    }
    if commit_count > MAX_INDEX_COMMITS || edge_count > MAX_INDEX_EDGES {
        return Err("persisted commit or edge count exceeds bounds".into());
    }

    let oid_len = format.digest_len();
    let mut identities = Vec::new();
    identities
        .try_reserve_exact(commit_count)
        .map_err(|_| "allocation failed for identities".to_owned())?;
    let mut offsets = Vec::new();
    offsets
        .try_reserve_exact(commit_count.saturating_add(1))
        .map_err(|_| "allocation failed for offsets".to_owned())?;
    let mut parents = Vec::new();
    parents
        .try_reserve_exact(edge_count)
        .map_err(|_| "allocation failed for parents".to_owned())?;
    let mut generations = Vec::new();
    generations
        .try_reserve_exact(commit_count)
        .map_err(|_| "allocation failed for generations".to_owned())?;
    let mut costs = Vec::new();
    costs
        .try_reserve_exact(commit_count)
        .map_err(|_| "allocation failed for costs".to_owned())?;

    offsets.push(0);
    for _ in 0..commit_count {
        let oid = git_oid_from_bytes(format, take(&mut cursor, oid_len)?)?;
        let _tree = git_oid_from_bytes(format, take(&mut cursor, oid_len)?)?;
        let has_date = take(&mut cursor, 1)?[0];
        if has_date > 1 {
            return Err("invalid date tag".into());
        }
        let _date = i64::from_be_bytes(take(&mut cursor, 8)?.try_into().map_err(|_| "date")?);
        let body_bytes =
            u64::from_be_bytes(take(&mut cursor, 8)?.try_into().map_err(|_| "body_bytes")?);
        let header_lines =
            u32::from_be_bytes(take(&mut cursor, 4)?.try_into().map_err(|_| "headers")?);
        let max_header_line =
            u32::from_be_bytes(take(&mut cursor, 4)?.try_into().map_err(|_| "max_header")?);
        let generation =
            u32::from_be_bytes(take(&mut cursor, 4)?.try_into().map_err(|_| "generation")?);
        let parent_count = usize::try_from(u32::from_be_bytes(
            take(&mut cursor, 4)?.try_into().map_err(|_| "pcount")?,
        ))
        .map_err(|_| "parent count overflow")?;

        if parents.len().saturating_add(parent_count) > edge_count {
            return Err("parent edge overflow relative to header edge_count".into());
        }
        for _ in 0..parent_count {
            let parent_ord = usize::try_from(u32::from_be_bytes(
                take(&mut cursor, 4)?.try_into().map_err(|_| "parent_ord")?,
            ))
            .map_err(|_| "parent ordinal overflow")?;
            parents.push(parent_ord);
        }
        identities.push(oid);
        offsets.push(parents.len());
        generations.push(usize::try_from(generation).map_err(|_| "generation overflow")?);
        costs.push(ReadCost {
            body_bytes: usize::try_from(body_bytes).unwrap_or(usize::MAX),
            header_lines: usize::try_from(header_lines).unwrap_or(usize::MAX),
            maximum_header_line_bytes: usize::try_from(max_header_line).unwrap_or(usize::MAX),
        });
    }

    if cursor != payload.len() {
        return Err("trailing garbage bytes inside GRAPH-001 payload".into());
    }
    if parents.len() != edge_count {
        return Err("edge count mismatch in GRAPH-001 payload".into());
    }

    let index =
        CommitAncestryIndex::from_verified_parts(identities, offsets, parents, generations, || {
            Ok::<(), ()>(())
        })
        .map_err(|error| format!("GRAPH-001 generation/DAG invariant failed: {error:?}"))?;

    Ok(LoadedPersistentGraph {
        index,
        costs,
        file_bytes: bytes.len(),
        sha256_hex: hex_encode(&actual_digest),
    })
}

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<(), GraphAncestryRefusal> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| GraphAncestryRefusal::StorageIo {
            operation: "create_dir_all",
            detail: err.to_string(),
        })?;
    }
    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let suffix = hex_encode(&sha256_digest(bytes)[..8]);
    let tmp_path = path.with_extension(format!("fggraph1.tmp.{pid}.{seq}.{suffix}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| GraphAncestryRefusal::StorageIo {
            operation: "create_temp",
            detail: err.to_string(),
        })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(GraphAncestryRefusal::StorageIo {
            operation: "write_temp",
            detail: err.to_string(),
        });
    }
    drop(file);
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        GraphAncestryRefusal::StorageIo {
            operation: "rename",
            detail: err.to_string(),
        }
    })?;
    if let Some(parent) = path.parent() {
        // Rebuildable derived ancestry cache: count and log once per class
        // without disclosing private store paths (petfr Deliver 2).
        let _ = crate::durable_fs::sync_dir_rebuildable(
            parent,
            "persist_ancestry_metadata",
            "rebuildable_ancestry_metadata",
        );
    }
    Ok(())
}

/// Read and verify a persisted `GRAPH-001` file on disk for the exact current
/// `(scope, authority_head, selected_closure)`. Never returns an unverified or
/// mismatched index.
pub(super) fn load_verified_cached_ancestry(
    storage_root: &Path,
    scope: Scope<'_>,
    authority_head: RepositoryAuthorityHeadId,
    selected: &AuthoritySelectedClosure,
) -> Option<Arc<CachedAncestry>> {
    let path = persistent_index_path(
        storage_root,
        scope.tenant,
        scope.repository,
        scope.incarnation,
        scope.format,
        authority_head,
    );
    let bytes = crate::bounded_file::read_regular_bytes(
        &path,
        MAX_PERSISTENT_FILE_BYTES,
        "persistent ancestry index",
    )
    .ok()?;
    let loaded = decode_and_verify_persistent_graph(
        bytes.as_slice(),
        scope,
        authority_head,
        selected.root(),
    )
    .ok()?;
    let retained_bytes = loaded
        .index
        .allocation_bytes()
        .and_then(|b| {
            loaded
                .costs
                .capacity()
                .checked_mul(std::mem::size_of::<ReadCost>())?
                .checked_add(b)?
                .checked_add(INDEX_RETAINED_OVERHEAD)
        })
        .unwrap_or(INDEX_RETAINED_OVERHEAD);
    Some(Arc::new(CachedAncestry::from_persistent(
        authority_head,
        selected.root(),
        &selected.source(),
        loaded.index,
        loaded.costs,
        retained_bytes,
    )))
}

type CommitRowCache = BTreeMap<GitOid, (PersistentCommitRow, Vec<GitOid>)>;

struct CanonicalCommitReader<'a> {
    source: &'a VerifiedFabricPackSource<'a>,
    format: GitHashAlgorithm,
    closure: &'a BTreeSet<GitOid>,
    parse_limits: &'a ParseLimits,
    rows: Cell<Option<CommitRowCache>>,
}

impl<'a> CanonicalCommitReader<'a> {
    const fn new(
        source: &'a VerifiedFabricPackSource<'a>,
        format: GitHashAlgorithm,
        closure: &'a BTreeSet<GitOid>,
        parse_limits: &'a ParseLimits,
    ) -> Self {
        Self {
            source,
            format,
            closure,
            parse_limits,
            rows: Cell::new(Some(BTreeMap::new())),
        }
    }

    fn take_rows(&self) -> BTreeMap<GitOid, (PersistentCommitRow, Vec<GitOid>)> {
        self.rows.take().unwrap_or_default()
    }

    // Read canonical bytes even when an index or a cached row exists. This is
    // also the sole commit reader for the independent breadth-first walk.
    fn read_verified(
        &self,
        id: &GitOid,
    ) -> Result<(PersistentCommitRow, Vec<GitOid>), GraphAncestryRefusal> {
        if id.algorithm() != self.format {
            return Err(GraphAncestryRefusal::ObjectInvalid {
                oid: *id,
                detail: "commit object format mismatch".into(),
            });
        }
        if !self.closure.contains(id) {
            return Err(GraphAncestryRefusal::ObjectInvalid {
                oid: *id,
                detail: "commit outside authority-selected closure".into(),
            });
        }
        if self.source.session_checkpoint().is_err() || !self.source.database_read_is_live() {
            return Err(GraphAncestryRefusal::Cancelled);
        }
        let (kind, body) = self.source.read_object(id).map_err(|err| match err {
            PackWriteError::Pack(
                PackError::ObjectSizeLimit { .. } | PackError::AllocationFailed { .. },
            ) => GraphAncestryRefusal::BudgetExceeded {
                detail: format!("object {id} exceeds size limit"),
            },
            other => GraphAncestryRefusal::ObjectInvalid {
                oid: *id,
                detail: other.to_string(),
            },
        })?;
        if kind != ObjectType::Commit {
            return Err(GraphAncestryRefusal::ObjectInvalid {
                oid: *id,
                detail: "expected commit object".into(),
            });
        }
        // This verifies the native digest and *all* headers before any
        // parent can answer a query. A failed parse must remain a refusal.
        let verified = VerifiedCommitMetadata::parse(*id, &body, self.parse_limits).map_err(
            |err| match err {
                MergeSourceError::BudgetExceeded => GraphAncestryRefusal::BudgetExceeded {
                    detail: format!("commit {id} exceeds parser limits"),
                },
                _ => GraphAncestryRefusal::ObjectInvalid {
                    oid: *id,
                    detail: "invalid native commit identity or graph headers".into(),
                },
            },
        )?;
        let cost = ReadCost::from_metadata(&verified);
        let (input, date) = verified.into_commit();
        let row = PersistentCommitRow {
            id: *id,
            tree: input.tree,
            date,
            cost,
        };
        // The dense index has one edge per distinct parent. Retain the
        // original order of first occurrences, including mixed-case twins.
        let mut parents = input.parents;
        if parents.len() > 1 {
            let mut seen = BTreeSet::new();
            parents.retain(|parent| seen.insert(*parent));
        }
        Ok((row, parents))
    }

    fn read_commit(&self, id: &GitOid) -> Result<Vec<GitOid>, GraphAncestryRefusal> {
        let map = self.rows.take().unwrap_or_default();
        if let Some((_, parents)) = map.get(id) {
            let cloned = parents.clone();
            self.rows.set(Some(map));
            return Ok(cloned);
        }
        self.rows.set(Some(map));

        let (row, parents) = self.read_verified(id)?;
        let mut map = self.rows.take().unwrap_or_default();
        map.insert(*id, (row, parents.clone()));
        self.rows.set(Some(map));
        Ok(parents)
    }
}

impl CommitGraph for CanonicalCommitReader<'_> {
    type CommitId = GitOid;
    type Error = GraphAncestryRefusal;

    fn parents_of(&self, commit: &GitOid) -> Result<ParentSet<GitOid>, GraphAncestryRefusal> {
        Ok(ParentSet::Complete(self.read_commit(commit)?))
    }

    fn parents_with_order_hint(
        &self,
        commit: &GitOid,
    ) -> Result<(ParentSet<GitOid>, i64), GraphAncestryRefusal> {
        let parents = self.read_commit(commit)?;
        let map = self.rows.take().unwrap_or_default();
        let hint = map
            .get(commit)
            .and_then(|(row, _)| row.date)
            .unwrap_or(i64::MIN);
        self.rows.set(Some(map));
        Ok((ParentSet::Complete(parents), hint))
    }
}

/// Independent canonical object-walk oracle for `is_ancestor`, reading commit
/// bodies directly from `VerifiedFabricPackSource` with zero index reuse.
fn canonical_walk_is_ancestor(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    ancestor: GitOid,
    tip: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<(bool, AncestryQueryWork), GraphAncestryRefusal> {
    if !closure.contains(&ancestor) {
        return Err(GraphAncestryRefusal::ObjectInvalid {
            oid: ancestor,
            detail: "ancestor outside authority-selected closure".into(),
        });
    }
    if !closure.contains(&tip) {
        return Err(GraphAncestryRefusal::ObjectInvalid {
            oid: tip,
            detail: "tip outside authority-selected closure".into(),
        });
    }
    let reader = CanonicalCommitReader::new(source, format, closure, parse_limits);
    let mut work = AncestryQueryWork::default();
    if ancestor == tip {
        reader.read_verified(&tip)?;
        work.visited_commits = 1;
        return Ok((true, work));
    }
    let mut queue = VecDeque::from([tip]);
    let mut visited = BTreeSet::from([tip]);
    while let Some(id) = queue.pop_front() {
        work.visited_commits = work.visited_commits.saturating_add(1);
        if work.visited_commits > MAX_INDEX_COMMITS {
            return Err(GraphAncestryRefusal::BudgetExceeded {
                detail: "canonical walk commit limit exceeded".into(),
            });
        }
        let (_, parents) = reader.read_verified(&id)?;
        for parent_oid in parents {
            if work.examined_edges >= MAX_INDEX_EDGES {
                return Err(GraphAncestryRefusal::BudgetExceeded {
                    detail: "canonical walk edge limit exceeded".into(),
                });
            }
            work.examined_edges = work.examined_edges.saturating_add(1);
            if !closure.contains(&parent_oid) {
                return Err(GraphAncestryRefusal::ObjectInvalid {
                    oid: parent_oid,
                    detail: "parent commit outside authority-selected closure".into(),
                });
            }
            if !visited.contains(&parent_oid) && visited.len() >= MAX_INDEX_COMMITS {
                return Err(GraphAncestryRefusal::BudgetExceeded {
                    detail: "canonical walk commit limit exceeded".into(),
                });
            }
            if parent_oid == ancestor {
                reader.read_verified(&parent_oid)?;
                work.visited_commits = work.visited_commits.saturating_add(1);
                return Ok((true, work));
            }
            if visited.insert(parent_oid) {
                queue.push_back(parent_oid);
            }
        }
    }
    Ok((false, work))
}

/// Independent canonical object-walk oracle for `merge_bases_all`.
fn canonical_walk_merge_bases(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    left: GitOid,
    right: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<(Vec<GitOid>, AncestryQueryWork), GraphAncestryRefusal> {
    let reader = CanonicalCommitReader::new(source, format, closure, parse_limits);
    let limits = MergeBaseLimits {
        max_commits: MAX_INDEX_COMMITS,
        max_edges: MAX_INDEX_EDGES,
    };
    let mut work = AncestryQueryWork::default();
    let result = frontier_merge_bases_all(&reader, left, right, limits, &mut work, || {
        if source.session_checkpoint().is_err() || !source.database_read_is_live() {
            Err(GraphAncestryRefusal::Cancelled)
        } else {
            Ok(())
        }
    })
    .map_err(|err| match err {
        MergeBaseError::Source(inner) => inner,
        MergeBaseError::CommitLimitExceeded { limit } => GraphAncestryRefusal::BudgetExceeded {
            detail: format!("commit limit {limit} exceeded"),
        },
        MergeBaseError::EdgeLimitExceeded { limit } => GraphAncestryRefusal::BudgetExceeded {
            detail: format!("edge limit {limit} exceeded"),
        },
        other => GraphAncestryRefusal::GraphFailure(format!("{other:?}")),
    })?;
    let bases = match result {
        MergeBaseResult::Bases(bases) => bases,
        MergeBaseResult::NoCommonAncestor => Vec::new(),
    };
    Ok((bases, work))
}

fn peel_ref_to_commit(
    source: &VerifiedFabricPackSource<'_>,
    format: GitHashAlgorithm,
    start: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
) -> Result<Option<GitOid>, GraphAncestryRefusal> {
    let mut current = start;
    for _ in 0..16 {
        if !closure.contains(&current) {
            return Ok(None);
        }
        let Ok((kind, body)) = source.read_object(&current) else {
            return Ok(None);
        };
        if git_object_id(format, to_git_kind(kind), &body) != current {
            return Err(GraphAncestryRefusal::ObjectInvalid {
                oid: current,
                detail: "native Git object digest mismatch".into(),
            });
        }
        match kind {
            ObjectType::Commit => return Ok(Some(current)),
            ObjectType::Tag => {
                let ParsedObject::Tag(tag) = parse_object_body(
                    ObjectType::Tag,
                    &body,
                    AcceptanceProfile::GitCompatibleImport,
                    parse_limits,
                )
                .map_err(|err| GraphAncestryRefusal::ObjectInvalid {
                    oid: current,
                    detail: format!("tag parse failed: {err:?}"),
                })?
                else {
                    return Ok(None);
                };
                let raw_target = tag
                    .headers()
                    .iter()
                    .find(|header| header.name == b"object")
                    .map(|header| header.value.as_slice())
                    .ok_or_else(|| GraphAncestryRefusal::ObjectInvalid {
                        oid: current,
                        detail: "missing tag object header".into(),
                    })?;
                let target_hex = std::str::from_utf8(raw_target).map_err(|_| {
                    GraphAncestryRefusal::ObjectInvalid {
                        oid: current,
                        detail: "invalid tag target".into(),
                    }
                })?;
                current =
                    GitOid::from_hex(format, &target_hex.to_ascii_lowercase()).map_err(|_| {
                        GraphAncestryRefusal::ObjectInvalid {
                            oid: current,
                            detail: "invalid tag target oid".into(),
                        }
                    })?;
            }
            ObjectType::Blob | ObjectType::Tree => return Ok(None),
        }
    }
    Ok(None)
}

impl OneNode {
    fn graph_parse_limits(&self) -> (usize, ParseLimits) {
        let max_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let parse_limits = ParseLimits {
            tree_reference_bytes: self.object_format.digest_len(),
            max_object_bytes,
            ..ParseLimits::default()
        };
        (max_object_bytes, parse_limits)
    }

    /// Build and atomically persist the `GRAPH-001` commit ancestry index at
    /// the current authenticated `RepositoryAuthorityHead`.
    pub async fn build_graph_ancestry_index_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<GraphAncestryBuildReport, GraphAncestryRefusal> {
        self.build_graph_ancestry_index_with_graft_check_in(request, None)
            .await
    }

    /// Build and atomically persist `GRAPH-001`, additionally refusing a
    /// caller-supplied source Git directory if it carries `info/grafts`.
    pub async fn build_graph_ancestry_index_with_graft_check_in(
        &self,
        request: &NodeRequestContext,
        source_git_dir: Option<&Path>,
    ) -> Result<GraphAncestryBuildReport, GraphAncestryRefusal> {
        let started = Instant::now();
        if let Some(dir) = source_git_dir {
            check_no_source_grafts(dir)?;
        }
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| GraphAncestryRefusal::AuthorityUnavailable(err.to_string()))?;
        check_no_replace_refs(&materialized)?;

        let authority_head = materialized.basis().id();
        let selected = materialized.selected_closure();
        let closure = selected.closure().objects();
        let (max_object_bytes, parse_limits) = self.graph_parse_limits();
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };

        let mut commit_tips = BTreeSet::new();
        for &target in materialized.snapshot().refs.values() {
            if let Some(commit) =
                peel_ref_to_commit(&source, self.object_format, target, closure, &parse_limits)?
            {
                commit_tips.insert(commit);
            }
        }

        let reader =
            CanonicalCommitReader::new(&source, self.object_format, closure, &parse_limits);
        let limits = MergeBaseLimits {
            max_commits: MAX_INDEX_COMMITS,
            max_edges: MAX_INDEX_EDGES,
        };
        let index =
            CommitAncestryIndex::build_with_checkpoints(&reader, commit_tips, limits, || {
                if source.session_checkpoint().is_err() || !source.database_read_is_live() {
                    Err(GraphAncestryRefusal::Cancelled)
                } else {
                    Ok(())
                }
            })
            .map_err(|err| match err {
                MergeBaseError::Source(inner) => inner,
                MergeBaseError::CommitLimitExceeded { limit } => {
                    GraphAncestryRefusal::BudgetExceeded {
                        detail: format!("commit limit {limit} exceeded"),
                    }
                }
                MergeBaseError::EdgeLimitExceeded { limit } => {
                    GraphAncestryRefusal::BudgetExceeded {
                        detail: format!("edge limit {limit} exceeded"),
                    }
                }
                other => GraphAncestryRefusal::GraphFailure(format!("{other:?}")),
            })?;

        let rows_map = reader.take_rows();
        let mut ordered_rows = Vec::with_capacity(index.commit_count());
        let mut costs = Vec::with_capacity(index.commit_count());
        for oid in index.identities() {
            let Some((row, _)) = rows_map.get(oid) else {
                return Err(GraphAncestryRefusal::GraphFailure(format!(
                    "missing verified metadata row for indexed commit {oid}"
                )));
            };
            ordered_rows.push(*row);
            costs.push(row.cost);
        }

        let ref_count = materialized.snapshot().refs.len();
        let encoded = encode_persistent_graph(
            &PersistentGraphHeader {
                tenant: self.tenant_id,
                repository: self.repository_id,
                incarnation: self.repository_incarnation_id,
                format: self.object_format,
                authority_head,
                selected_closure_root: selected.root(),
                ref_count,
            },
            &index,
            &ordered_rows,
        )?;
        let index_path = persistent_index_path(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            self.object_format,
            authority_head,
        );
        write_atomic_file(&index_path, &encoded)?;

        let payload_len = encoded.len() - TRAILER_SHA256_BYTES;
        let index_sha256 = hex_encode(&encoded[payload_len..]);
        let commit_count = index.commit_count();
        let edge_count = index.edge_count();
        let max_generation = index.max_generation();
        let index_bytes = encoded.len();

        // Install immediately in memory if cache is enabled.
        let access = AncestryMetadataAccess::for_node(self);
        let retained_bytes = index
            .allocation_bytes()
            .and_then(|b| {
                costs
                    .capacity()
                    .checked_mul(std::mem::size_of::<ReadCost>())?
                    .checked_add(b)?
                    .checked_add(INDEX_RETAINED_OVERHEAD)
            })
            .unwrap_or(INDEX_RETAINED_OVERHEAD);
        let cached = Arc::new(CachedAncestry::from_persistent(
            authority_head,
            selected.root(),
            &selected.source(),
            index,
            costs,
            retained_bytes,
        ));
        access.install_persistent_index(cached);

        Ok(GraphAncestryBuildReport {
            view_id: graph_view_id_string(),
            authority_class: GraphAuthorityClass::Exact,
            authority_head,
            selected_closure_root: selected.root(),
            object_format: self.object_format,
            ref_count,
            commit_count,
            edge_count,
            max_generation,
            index_bytes,
            index_sha256,
            index_path,
            elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        })
    }

    /// Best-effort maintenance of the derived `GRAPH-001` index after a
    /// canonical ref publication commits. Never fails or rolls back authority.
    pub(crate) async fn refresh_graph_ancestry_index_best_effort_in(
        &self,
        request: &NodeRequestContext,
    ) {
        if self.ancestry_metadata_cache().max_bytes() == 0 {
            return;
        }
        let enabled = self.service_config.persistent_graph_ancestry()
            || has_any_repo_persistent_index(
                &self.storage_root,
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                self.object_format,
            );
        if !enabled {
            return;
        }
        let _ = self.build_graph_ancestry_index_in(request).await;
    }

    /// Inspect the current derived `GRAPH-001` index status against the live
    /// authenticated `RepositoryAuthorityHead`.
    pub async fn graph_ancestry_status_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<GraphAncestryStatusReport, GraphAncestryRefusal> {
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| GraphAncestryRefusal::AuthorityUnavailable(err.to_string()))?;
        let authority_head = materialized.basis().id();
        let selected = materialized.selected_closure();
        let index_path = persistent_index_path(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            self.object_format,
            authority_head,
        );
        let cache = self.ancestry_metadata_cache();
        let scope = Scope {
            store_root: self.fabric.root(),
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id,
            format: self.object_format,
        };
        let (
            index_present,
            index_valid,
            stale,
            commit_count,
            edge_count,
            max_generation,
            index_bytes,
            index_sha256,
            invalid_reason,
        ) = match crate::bounded_file::read_regular_bytes_if_present(
            &index_path,
            MAX_PERSISTENT_FILE_BYTES,
            "persistent ancestry index",
        ) {
            Ok(Some(bytes)) => match decode_and_verify_persistent_graph(
                &bytes,
                scope,
                authority_head,
                selected.root(),
            ) {
                Ok(loaded) => (
                    true,
                    true,
                    false,
                    loaded.index.commit_count(),
                    loaded.index.edge_count(),
                    loaded.index.max_generation(),
                    loaded.file_bytes,
                    Some(loaded.sha256_hex),
                    None,
                ),
                Err(reason) => (
                    true,
                    false,
                    reason.contains("stale"),
                    0,
                    0,
                    0,
                    bytes.len(),
                    None,
                    Some(reason),
                ),
            },
            Err(err) => (true, false, false, 0, 0, 0, 0, None, Some(err)),
            Ok(None) => {
                let any_old = has_any_repo_persistent_index(
                    &self.storage_root,
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    self.object_format,
                );
                (false, false, any_old, 0, 0, 0, 0, None, None)
            }
        };

        Ok(GraphAncestryStatusReport {
            view_id: graph_view_id_string(),
            authority_head,
            selected_closure_root: selected.root(),
            object_format: self.object_format,
            index_present,
            index_valid,
            stale,
            index_path,
            commit_count,
            edge_count,
            max_generation,
            index_bytes,
            index_sha256,
            invalid_reason,
            persistent_loads: cache.persistent_loads.load(Ordering::Relaxed),
            persistent_index_hits: cache.persistent_index_hits.load(Ordering::Relaxed),
            canonical_walk_fallbacks: cache.canonical_walk_fallbacks.load(Ordering::Relaxed),
            disagreement_count: cache.disagreement_count.load(Ordering::Relaxed),
        })
    }

    /// Evaluate `is_ancestor(ancestor, tip)` using `GRAPH-001` when available,
    /// falling back transparently to the canonical walk whenever absent/stale/
    /// corrupt or if an oracle cross-check detects a disagreement.
    pub async fn check_is_ancestor_in(
        &self,
        request: &NodeRequestContext,
        ancestor: GitOid,
        tip: GitOid,
        options: GraphAncestryQueryOptions,
    ) -> Result<GraphAncestorCheckReport, GraphAncestryRefusal> {
        let started = Instant::now();
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| GraphAncestryRefusal::AuthorityUnavailable(err.to_string()))?;
        let authority_head = materialized.basis().id();
        let selected = materialized.selected_closure();
        let closure = selected.closure().objects();
        let (max_object_bytes, parse_limits) = self.graph_parse_limits();
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };
        let cache = self.ancestry_metadata_cache();

        let indexed = if options.skip_index {
            None
        } else {
            let access = AncestryMetadataAccess::for_node_at_head(self, authority_head);
            let bounds = IndexedAncestryLimits {
                limits: MergeBaseLimits {
                    max_commits: MAX_INDEX_COMMITS,
                    max_edges: MAX_INDEX_EDGES,
                },
                parser: &parse_limits,
                object_limit: source.buffered_object_limit(),
            };
            access.indexed_is_ancestor_with_work(selected, ancestor, tip, &bounds, || {
                if source.session_checkpoint().is_err() || !source.database_read_is_live() {
                    Err(GraphAncestryRefusal::Cancelled)
                } else {
                    Ok(())
                }
            })?
        };

        match indexed {
            Some((mut answer, work)) => {
                if options.planted_index_disagreement {
                    answer = !answer;
                }
                if options.verify_oracle || options.planted_index_disagreement {
                    let (oracle_answer, oracle_work) = canonical_walk_is_ancestor(
                        &source,
                        self.object_format,
                        ancestor,
                        tip,
                        closure,
                        &parse_limits,
                    )?;
                    if oracle_answer != answer {
                        cache.record_disagreement();
                        return Ok(GraphAncestorCheckReport {
                            authority_head,
                            ancestor,
                            tip,
                            is_ancestor: oracle_answer,
                            path_used: GraphAncestryPath::CanonicalWalkFallbackAfterDisagreement,
                            oracle_verified: true,
                            disagreement_detected: true,
                            visited_commits: oracle_work.visited_commits,
                            examined_edges: oracle_work.examined_edges,
                            elapsed_us: u64::try_from(started.elapsed().as_micros())
                                .unwrap_or(u64::MAX),
                        });
                    }
                    return Ok(GraphAncestorCheckReport {
                        authority_head,
                        ancestor,
                        tip,
                        is_ancestor: answer,
                        path_used: GraphAncestryPath::Graph001Index,
                        oracle_verified: true,
                        disagreement_detected: false,
                        visited_commits: work.visited_commits,
                        examined_edges: work.examined_edges,
                        elapsed_us: u64::try_from(started.elapsed().as_micros())
                            .unwrap_or(u64::MAX),
                    });
                }
                Ok(GraphAncestorCheckReport {
                    authority_head,
                    ancestor,
                    tip,
                    is_ancestor: answer,
                    path_used: GraphAncestryPath::Graph001Index,
                    oracle_verified: false,
                    disagreement_detected: false,
                    visited_commits: work.visited_commits,
                    examined_edges: work.examined_edges,
                    elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                })
            }
            None => {
                if !options.skip_index {
                    cache
                        .canonical_walk_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                }
                let (answer, work) = canonical_walk_is_ancestor(
                    &source,
                    self.object_format,
                    ancestor,
                    tip,
                    closure,
                    &parse_limits,
                )?;
                Ok(GraphAncestorCheckReport {
                    authority_head,
                    ancestor,
                    tip,
                    is_ancestor: answer,
                    path_used: GraphAncestryPath::CanonicalWalk,
                    oracle_verified: options.verify_oracle,
                    disagreement_detected: false,
                    visited_commits: work.visited_commits,
                    examined_edges: work.examined_edges,
                    elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    /// Evaluate all best `merge_bases(left, right)` using `GRAPH-001` when
    /// available, falling back transparently to the canonical object walk
    /// whenever absent/stale/corrupt or on oracle disagreement.
    pub async fn compute_merge_bases_in(
        &self,
        request: &NodeRequestContext,
        left: GitOid,
        right: GitOid,
        options: GraphAncestryQueryOptions,
    ) -> Result<GraphMergeBaseReport, GraphAncestryRefusal> {
        let started = Instant::now();
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| GraphAncestryRefusal::AuthorityUnavailable(err.to_string()))?;
        let authority_head = materialized.basis().id();
        let selected = materialized.selected_closure();
        let closure = selected.closure().objects();
        let (max_object_bytes, parse_limits) = self.graph_parse_limits();
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };
        let cache = self.ancestry_metadata_cache();

        let indexed = if options.skip_index {
            None
        } else {
            let access = AncestryMetadataAccess::for_node_at_head(self, authority_head);
            let bounds = IndexedAncestryLimits {
                limits: MergeBaseLimits {
                    max_commits: MAX_INDEX_COMMITS,
                    max_edges: MAX_INDEX_EDGES,
                },
                parser: &parse_limits,
                object_limit: source.buffered_object_limit(),
            };
            access.indexed_merge_bases_with_work(selected, left, right, &bounds, || {
                if source.session_checkpoint().is_err() || !source.database_read_is_live() {
                    Err(GraphAncestryRefusal::Cancelled)
                } else {
                    Ok(())
                }
            })?
        };

        match indexed {
            Some((mut bases, work)) => {
                if options.planted_index_disagreement {
                    bases = if bases.is_empty() {
                        vec![left]
                    } else {
                        Vec::new()
                    };
                }
                if options.verify_oracle || options.planted_index_disagreement {
                    let (oracle_bases, oracle_work) = canonical_walk_merge_bases(
                        &source,
                        self.object_format,
                        left,
                        right,
                        closure,
                        &parse_limits,
                    )?;
                    if oracle_bases != bases {
                        cache.record_disagreement();
                        return Ok(GraphMergeBaseReport {
                            authority_head,
                            left,
                            right,
                            bases: oracle_bases,
                            path_used: GraphAncestryPath::CanonicalWalkFallbackAfterDisagreement,
                            oracle_verified: true,
                            disagreement_detected: true,
                            visited_commits: oracle_work.visited_commits,
                            examined_edges: oracle_work.examined_edges,
                            elapsed_us: u64::try_from(started.elapsed().as_micros())
                                .unwrap_or(u64::MAX),
                        });
                    }
                    return Ok(GraphMergeBaseReport {
                        authority_head,
                        left,
                        right,
                        bases,
                        path_used: GraphAncestryPath::Graph001Index,
                        oracle_verified: true,
                        disagreement_detected: false,
                        visited_commits: work.visited_commits,
                        examined_edges: work.examined_edges,
                        elapsed_us: u64::try_from(started.elapsed().as_micros())
                            .unwrap_or(u64::MAX),
                    });
                }
                Ok(GraphMergeBaseReport {
                    authority_head,
                    left,
                    right,
                    bases,
                    path_used: GraphAncestryPath::Graph001Index,
                    oracle_verified: false,
                    disagreement_detected: false,
                    visited_commits: work.visited_commits,
                    examined_edges: work.examined_edges,
                    elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                })
            }
            None => {
                if !options.skip_index {
                    cache
                        .canonical_walk_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                }
                let (bases, work) = canonical_walk_merge_bases(
                    &source,
                    self.object_format,
                    left,
                    right,
                    closure,
                    &parse_limits,
                )?;
                Ok(GraphMergeBaseReport {
                    authority_head,
                    left,
                    right,
                    bases,
                    path_used: GraphAncestryPath::CanonicalWalk,
                    oracle_verified: options.verify_oracle,
                    disagreement_detected: false,
                    visited_commits: work.visited_commits,
                    examined_edges: work.examined_edges,
                    elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    /// Verify the persisted `GRAPH-001` file on disk (integrity, scope,
    /// generation/DAG proof) and cross-check every distinct ref commit-tip pair
    /// against the independent canonical object walk oracle.
    pub async fn verify_graph_ancestry_index_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<GraphAncestryVerifyReport, GraphAncestryRefusal> {
        let started = Instant::now();
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| GraphAncestryRefusal::AuthorityUnavailable(err.to_string()))?;
        let authority_head = materialized.basis().id();
        let selected = materialized.selected_closure();
        let closure = selected.closure().objects();
        let index_path = persistent_index_path(
            &self.storage_root,
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            self.object_format,
            authority_head,
        );
        let bytes = crate::bounded_file::read_regular_bytes(
            &index_path,
            MAX_PERSISTENT_FILE_BYTES,
            "persistent ancestry index",
        )
        .map_err(|detail| GraphAncestryRefusal::StorageIo {
            operation: "read_persistent_index",
            detail,
        })?;
        let scope = Scope {
            store_root: self.fabric.root(),
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id,
            format: self.object_format,
        };
        let loaded =
            decode_and_verify_persistent_graph(&bytes, scope, authority_head, selected.root())
                .map_err(GraphAncestryRefusal::GraphFailure)?;

        let (max_object_bytes, parse_limits) = self.graph_parse_limits();
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };

        let mut tips = Vec::new();
        for &target in materialized.snapshot().refs.values() {
            if let Some(commit) =
                peel_ref_to_commit(&source, self.object_format, target, closure, &parse_limits)?
                && !tips.contains(&commit)
            {
                tips.push(commit);
            }
        }
        // Bound pair verification cleanly so huge ref counts stay bounded.
        tips.truncate(32);

        let limits = MergeBaseLimits {
            max_commits: MAX_INDEX_COMMITS,
            max_edges: MAX_INDEX_EDGES,
        };
        let mut scratch = AncestryQueryScratch::default();
        let mut pairs_checked = 0_usize;
        let mut disagreements = 0_usize;
        for (i, &left) in tips.iter().enumerate() {
            for &right in &tips[i..] {
                pairs_checked += 1;
                let idx_anc = loaded
                    .index
                    .is_ancestor(&left, &right, &mut scratch, limits, || {
                        Ok::<(), GraphAncestryRefusal>(())
                    })
                    .map_err(|err| GraphAncestryRefusal::GraphFailure(format!("{err:?}")))?;
                let (walk_anc, _) = canonical_walk_is_ancestor(
                    &source,
                    self.object_format,
                    left,
                    right,
                    closure,
                    &parse_limits,
                )?;
                if idx_anc != walk_anc {
                    disagreements += 1;
                    self.ancestry_metadata_cache().record_disagreement();
                }

                let idx_mb = match loaded
                    .index
                    .merge_bases_all(&left, &right, &mut scratch, limits, || {
                        Ok::<(), GraphAncestryRefusal>(())
                    })
                    .map_err(|err| GraphAncestryRefusal::GraphFailure(format!("{err:?}")))?
                {
                    MergeBaseResult::Bases(b) => b,
                    MergeBaseResult::NoCommonAncestor => Vec::new(),
                };
                let (walk_mb, _) = canonical_walk_merge_bases(
                    &source,
                    self.object_format,
                    left,
                    right,
                    closure,
                    &parse_limits,
                )?;
                if idx_mb != walk_mb {
                    disagreements += 1;
                    self.ancestry_metadata_cache().record_disagreement();
                }
            }
        }

        Ok(GraphAncestryVerifyReport {
            authority_head,
            selected_closure_root: selected.root(),
            index_valid: disagreements == 0,
            commit_count: loaded.index.commit_count(),
            edge_count: loaded.index.edge_count(),
            max_generation: loaded.index.max_generation(),
            pairs_checked,
            disagreements,
            index_sha256: loaded.sha256_hex,
            elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        })
    }

    /// Ownership-aware reclamation of superseded `GRAPH-001` ancestry
    /// generation files under `<storage_root>/derived-index-generations/`.
    ///
    /// Retains the freshly authenticated current `RepositoryAuthorityHead`
    /// generation file, every foreign/unknown filename, every symlink or
    /// subdirectory, every in-flight `.tmp.` file, and every file belonging to
    /// a different tenant/repository/incarnation/object-format. Revalidates
    /// current authority asynchronously before unlinking when `apply` is true.
    pub(crate) async fn sweep_superseded_ancestry_generations_in(
        &self,
        request: &NodeRequestContext,
        apply: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<AncestryGcSummary, crate::storage_maintenance::StorageMaintenanceRefusal> {
        use crate::storage_maintenance::StorageMaintenanceRefusal;

        const MAX_ANCESTRY_GC_SCAN: usize = 65_536;

        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let dir = self.storage_root.join(DERIVED_DIR_NAME);
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AncestryGcSummary::default());
            }
            Err(err) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "stat_ancestry_generations_dir",
                    detail: err.to_string(),
                });
            }
        };
        if !dir_meta.file_type().is_dir() {
            return Ok(AncestryGcSummary::default());
        }

        let initial_head = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?
            .basis()
            .id();
        let initial_head_hex = hex_encode(initial_head.as_internal_object_id().digest().as_bytes());
        let prefix = format!(
            "{}-",
            repo_file_prefix(
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id(),
                self.object_format,
            )
        );

        let entries = fs::read_dir(&dir).map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "read_ancestry_generations_dir",
            detail: err.to_string(),
        })?;
        let mut candidates: Vec<(PathBuf, String, u64)> = Vec::new();
        let mut scanned = 0_usize;
        for entry in entries {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let entry = entry.map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "read_ancestry_generations_entry",
                detail: err.to_string(),
            })?;
            scanned = scanned.saturating_add(1);
            if scanned > MAX_ANCESTRY_GC_SCAN {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "ancestry generation GC scan bound exceeded",
                ));
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(rest) = name.strip_prefix(&prefix) else {
                continue;
            };
            let Some(head_hex) = rest.strip_suffix(".fggraph1") else {
                continue;
            };
            if head_hex.len() != 64
                || !head_hex
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                continue;
            }
            if head_hex == initial_head_hex {
                continue;
            }
            candidates.push((path, head_hex.to_owned(), meta.len()));
        }

        if candidates.is_empty() {
            return Ok(AncestryGcSummary::default());
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut summary = AncestryGcSummary {
            superseded_entries: candidates.len(),
            reclaimable_bytes: candidates
                .iter()
                .fold(0_u64, |acc, (_, _, len)| acc.saturating_add(*len)),
            freed_bytes: 0,
        };
        if !apply {
            return Ok(summary);
        }

        // Authority head IDs are cryptographically monotonic: once a head is
        // superseded (`head_hex != initial_head_hex`), it can never become the
        // current head again, and deleting a derived `.fggraph1` file never
        // touches canonical Git objects. Revalidate current authority
        // asynchronously without taking the canonical object-publication
        // exclusive fence so concurrent durable writers are never blocked
        // (frankengit-i4ot).
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let fresh_head = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?
            .basis()
            .id();
        let fresh_head_hex = hex_encode(fresh_head.as_internal_object_id().digest().as_bytes());
        if !fs::symlink_metadata(&dir).is_ok_and(|meta| meta.file_type().is_dir()) {
            return Ok(AncestryGcSummary::default());
        }
        let mut deleted = 0_usize;
        let mut reclaimable = 0_u64;
        for (path, head_hex, len) in candidates {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if head_hex == fresh_head_hex {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    deleted = deleted.saturating_add(1);
                    reclaimable = reclaimable.saturating_add(len);
                    summary.freed_bytes = summary.freed_bytes.saturating_add(len);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "remove_superseded_ancestry_generation",
                        detail: err.to_string(),
                    });
                }
            }
        }
        summary.superseded_entries = deleted;
        summary.reclaimable_bytes = reclaimable;
        Ok(summary)
    }
}

/// Summary of ownership-aware `GRAPH-001` ancestry generation reclamation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AncestryGcSummary {
    pub superseded_entries: usize,
    pub reclaimable_bytes: u64,
    pub freed_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_parent_headers_cannot_answer_a_walk_or_enter_an_index_row() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let root = std::env::temp_dir().join(format!(
                "fgit-graph-legacy-{}-{format:?}",
                std::process::id()
            ));
            fs::create_dir(&root).expect("private graph fixture");
            let config = crate::NodeConfig::new(
                root.clone(),
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
            )
            .with_object_format(format)
            .with_worker_threads(2);
            let (node, _) = OneNode::init(config).expect("init");
            let put = |kind, body: String| {
                node.put_git_object(kind, body.into_bytes())
                    .expect("native placement")
                    .identity()
            };
            // Use the real object fabric without trying to publish malformed
            // commits through today's stricter importer.
            let tree = put(ObjectType::Tree, String::new());
            let parent = put(ObjectType::Commit, format!("tree {tree}\n\nroot"));
            let edge = format!("parent {}", parent.to_string().to_ascii_uppercase());
            let database_context = crate::FsqliteCx::new();
            let exhaustion = Cell::new(None);
            let (maximum_object_bytes, limits) = node.graph_parse_limits();
            let mut source = VerifiedFabricPackSource {
                fabric: &node.fabric,
                object_format: format,
                maximum_object_bytes,
                database_context: &database_context,
                database_exhaustion: &exhaustion,
                session_is_live: None,
            };
            for suffix in [
                format!("extra x\n{edge}\n\nlate"),
                format!("{edge}\nextra x\n{edge}\n\nsplit"),
                format!("{edge}\n continued\n\nfolded"),
                edge.clone(),
                format!("{edge}\n"),
            ] {
                let tip = put(ObjectType::Commit, format!("tree {tree}\n{suffix}"));
                let closure = BTreeSet::from([tip, tree, parent]);
                let reader = CanonicalCommitReader::new(&source, format, &closure, &limits);
                assert!(matches!(
                    reader.read_commit(&tip),
                    Err(GraphAncestryRefusal::ObjectInvalid { oid, .. }) if oid == tip
                ));
                assert!(reader.take_rows().is_empty());
                assert!(matches!(
                    canonical_walk_is_ancestor(&source, format, parent, tip, &closure, &limits),
                    Err(GraphAncestryRefusal::ObjectInvalid { oid, .. }) if oid == tip
                ));
            }

            let tip = put(
                ObjectType::Commit,
                format!("tree {tree}\n{edge}\n\nparent {tree}"),
            );
            let closure = BTreeSet::from([tip, tree, parent]);
            let walk = |source: &VerifiedFabricPackSource<'_>| {
                canonical_walk_is_ancestor(source, format, parent, tip, &closure, &limits)
            };
            assert!(walk(&source).expect("leading parent").0);
            source.session_is_live = Some(&|| false);
            assert!(matches!(
                walk(&source),
                Err(GraphAncestryRefusal::Cancelled)
            ));
            source.session_is_live = None;
            assert!(walk(&source).expect("retry").0);
            node.shutdown().expect("shutdown");
            fs::remove_dir_all(root).expect("remove private graph fixture");
        }
    }
}
