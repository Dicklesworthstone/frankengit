//! Whole-source native graph validation before local-import staging.
//!
//! The shared edge reader also serves receive quarantine. It grants no object
//! access: callers own source selection, native identity checks and budgets.
use std::collections::{BTreeMap, BTreeSet};

use fgit_git_object::{
    AcceptanceProfile, Commit, LooseObject, MAX_GRAPH_EDGES, ObjectError, ObjectType, ParseLimits,
    ParsedObject, TagTargetType, parse_annotated_tag, parse_object_body,
};
use fgit_pack::Deadline;
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, RefusalCode};

use fgit_crypto::IdentifiedGitObject;

use super::control::ImportControl;
use super::{LooseGitImportRefusal, MAX_IMPORT_OBJECTS};

/// What a graph loader read. A loose file is unverified, and the graph hashes
/// it. An object read back from private disk custody arrives with the
/// identity that read computed from its bytes, so the graph compares that
/// identity instead of hashing again (frankengit-fhh5).
pub(super) enum SourceObject {
    Unverified(LooseObject),
    Identified(IdentifiedGitObject),
}

/// Maximum native bytes retained by one verified reachable-source closure.
/// This is independent of the tighter eager pack-decoder/cache envelope: a
/// large loose source must not inherit a limit intended for hydrated packs.
/// The import request reserves this SAME ceiling before any source I/O.
pub(super) const MAX_REACHABLE_OBJECT_BYTES: u64 = 512 * 1024 * 1024;
/// The most expanded bytes that any import can be allowed to read: 1 TiB, as
/// for a backup, so that an archive or bundle of this size can come back. It
/// bounds an explicit option of a disk-backed import and is neither a default
/// nor a memory allocation.
pub(super) const MAX_EXPLICIT_OBJECT_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub(super) objects: usize,
    pub(super) edges: usize,
    pub(super) bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            objects: MAX_IMPORT_OBJECTS,
            edges: MAX_GRAPH_EDGES,
            bytes: MAX_REACHABLE_OBJECT_BYTES,
        }
    }
}

/// Private proof: no partially validated map can reach the staging loop.
#[derive(Debug)]
pub(super) struct ValidatedImport<T = LooseObject> {
    pub(super) objects: BTreeMap<GitOid, T>,
    pub(super) total_bytes: u64,
}

/// Read each selected object once, then check every local edge's required kind.
/// Bodies are retained under the existing aggregate byte bound so subsequent
/// source-file changes cannot replace bytes between validation and placement.
/// No fabric write occurs here, even when a late dependency is unavailable.
#[cfg(test)]
pub(super) fn validate(
    roots: impl IntoIterator<Item = GitOid>,
    format: GitHashAlgorithm,
    parse_limits: &ParseLimits,
    limits: Limits,
    load: impl FnMut(GitOid) -> Result<LooseObject, LooseGitImportRefusal>,
) -> Result<ValidatedImport, LooseGitImportRefusal> {
    let mut live = || true;
    let control = ImportControl::new(&mut live);
    validate_controlled(roots, format, parse_limits, limits, load, &control)
}

/// Unconstrained graph roots are used only by graph/control unit tests. Real
/// repository import must retain the namespace constraint of every direct ref.
#[cfg(test)]
pub(super) fn validate_controlled(
    roots: impl IntoIterator<Item = GitOid>,
    format: GitHashAlgorithm,
    parse_limits: &ParseLimits,
    limits: Limits,
    load: impl FnMut(GitOid) -> Result<LooseObject, LooseGitImportRefusal>,
    control: &ImportControl<'_>,
) -> Result<ValidatedImport, LooseGitImportRefusal> {
    validate_typed_controlled(
        roots.into_iter().map(|id| (id, None)),
        format,
        parse_limits,
        limits,
        load,
        control,
    )
}

#[cfg(test)]
pub(super) fn validate_typed_controlled(
    roots: impl IntoIterator<Item = (GitOid, Option<ObjectType>)>,
    format: GitHashAlgorithm,
    parse_limits: &ParseLimits,
    limits: Limits,
    load: impl FnMut(GitOid) -> Result<LooseObject, LooseGitImportRefusal>,
    control: &ImportControl<'_>,
) -> Result<ValidatedImport, LooseGitImportRefusal> {
    let mut load = load;
    validate_typed_with_custody(
        roots,
        format,
        parse_limits,
        limits,
        |identity| load(identity).map(SourceObject::Unverified),
        |_, object| Ok(object),
        control,
    )
}

/// The one graph validator owns identity, type, completeness and resource checks.
/// Custody may retain bytes in memory (the test oracle) or in an owned private
/// spool (production). No custody handle is a publication capability.
pub(super) fn validate_typed_with_custody<T>(
    roots: impl IntoIterator<Item = (GitOid, Option<ObjectType>)>,
    format: GitHashAlgorithm,
    parse_limits: &ParseLimits,
    limits: Limits,
    mut load: impl FnMut(GitOid) -> Result<SourceObject, LooseGitImportRefusal>,
    mut retain: impl FnMut(GitOid, LooseObject) -> Result<T, LooseGitImportRefusal>,
    control: &ImportControl<'_>,
) -> Result<ValidatedImport<T>, LooseGitImportRefusal> {
    control.checkpoint()?;
    let maximum = Limits::default();
    if limits.bytes > MAX_EXPLICIT_OBJECT_BYTES {
        return Err(LooseGitImportRefusal::TotalObjectBytesExceeded {
            limit: MAX_EXPLICIT_OBJECT_BYTES,
            observed: limits.bytes,
        });
    }
    if limits.objects > maximum.objects || limits.edges > maximum.edges {
        return Err(LooseGitImportRefusal::ObjectLimitExceeded {
            limit: maximum.objects,
        });
    }
    let mut required = BTreeMap::new();
    let mut pending = BTreeSet::new();
    let mut objects = BTreeMap::<GitOid, T>::new();
    let mut kinds = BTreeMap::<GitOid, ObjectType>::new();
    for (root, kind) in roots {
        control.checkpoint()?;
        enqueue(
            root,
            kind,
            format,
            limits.objects,
            &mut required,
            &mut pending,
        )?;
    }
    let mut total_bytes = 0_u64;
    let mut edges_left = limits.edges;
    while let Some(identity) = pending.pop_first() {
        control.checkpoint()?;
        let loaded = load(identity);
        let (observed, object) = match control.after(loaded, |error| error)? {
            SourceObject::Unverified(object) => (
                fgit_crypto::screened_git_object_id(format, object.object_type, &object.body)
                    .map_err(|error| {
                        let evidence = match error {
                            fgit_crypto::CollisionDefenseError::Suspected(evidence) => evidence,
                            fgit_crypto::CollisionDefenseError::DetectorUnavailable => {
                                fgit_crypto::CollisionEvidence {
                                    block_index: 0,
                                    disturbance_vector: None,
                                    detail: "SHA-1 collision detector unavailable",
                                }
                            }
                        };
                        LooseGitImportRefusal::ObjectStructure(Box::new(
                            fgit_git_object::ObjectError::CollisionAttackDetected(evidence),
                        ))
                    })?,
                object,
            ),
            SourceObject::Identified(identified) => (
                identified.identity(),
                LooseObject {
                    object_type: identified.kind(),
                    declared_size: identified.body().len(),
                    body: identified.into_body(),
                },
            ),
        };
        control.checkpoint()?;
        if observed != identity {
            return Err(LooseGitImportRefusal::ObjectIdentityMismatch {
                expected: identity,
                observed,
            });
        }
        if let Some(Some(expected)) = required.get(&identity) {
            require_kind(identity, *expected, object.object_type)?;
        }
        total_bytes =
            total_bytes.saturating_add(u64::try_from(object.body.len()).unwrap_or(u64::MAX));
        if total_bytes > limits.bytes {
            return Err(LooseGitImportRefusal::TotalObjectBytesExceeded {
                limit: limits.bytes,
                observed: total_bytes,
            });
        }
        // Blobs are opaque leaves. Their native identity and required kind were
        // checked above; the parser adds only a size check and an owned copy.
        // Preserve that exact refusal without allocating a second entire body.
        if object.object_type == ObjectType::Blob {
            if object.body.len() > parse_limits.max_object_bytes {
                return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
                    fgit_git_object::ObjectError::ObjectTooLarge {
                        limit: parse_limits.max_object_bytes,
                    },
                )));
            }
            control.checkpoint()?;
            kinds.insert(identity, object.object_type);
            objects.insert(identity, retain(identity, object)?);
            continue;
        }
        let parsed = parse_object_body(
            object.object_type,
            &object.body,
            AcceptanceProfile::GitCompatibleImport,
            parse_limits,
        )
        .map_err(|error| LooseGitImportRefusal::ObjectStructure(Box::new(error)))?;
        control.checkpoint()?;
        // Retain the established import refusal vocabulary for these cases.
        match &parsed {
            ParsedObject::Commit(commit) if commit.tree_reference().is_none() => {
                return Err(LooseGitImportRefusal::CommitTreeMissing(identity));
            }
            ParsedObject::Tag(tag)
                if tag.headers().iter().filter(|h| h.name == b"object").count() != 1 =>
            {
                return Err(LooseGitImportRefusal::TagObjectMissing(identity));
            }
            _ => {}
        }
        let edges = references(
            format,
            &parsed,
            &object.body,
            parse_limits,
            &mut edges_left,
            &mut || control.is_live(),
        );
        let edges = control.after(edges, |code| LooseGitImportRefusal::ObjectGraph {
            identity,
            code,
        })?;
        // Discard parsed copies before retaining the exact original body.
        drop(parsed);
        kinds.insert(identity, object.object_type);
        objects.insert(identity, retain(identity, object)?);
        for (child, kind) in edges {
            control.checkpoint()?;
            // Even a previously read root or child must satisfy this new edge.
            // In particular, a root's unconstrained kind cannot hide a later
            // commit/tree/tag requirement.
            if let Some(known) = kinds.get(&child) {
                require_kind(child, kind, *known)?;
            }
            enqueue(
                child,
                Some(kind),
                format,
                limits.objects,
                &mut required,
                &mut pending,
            )?;
        }
    }
    control.checkpoint()?;
    Ok(ValidatedImport {
        objects,
        total_bytes,
    })
}

fn enqueue(
    id: GitOid,
    kind: Option<ObjectType>,
    format: GitHashAlgorithm,
    limit: usize,
    required: &mut BTreeMap<GitOid, Option<ObjectType>>,
    pending: &mut BTreeSet<GitOid>,
) -> Result<(), LooseGitImportRefusal> {
    if id.is_zero() || id.algorithm() != format {
        return Err(LooseGitImportRefusal::ObjectGraph {
            identity: id,
            code: RefusalCode::ObjectHeaderInvalid,
        });
    }
    if let Some(previous) = required.get_mut(&id) {
        if let (Some(first), Some(next)) = (*previous, kind) {
            require_kind(id, first, next)?;
        }
        if previous.is_none() {
            *previous = kind;
        }
        return Ok(());
    }
    // Charge at enqueue: a large frontier cannot allocate beyond the object
    // limit merely because those objects have not yet been read.
    if required.len() >= limit {
        return Err(LooseGitImportRefusal::ObjectLimitExceeded { limit });
    }
    required.insert(id, kind);
    pending.insert(id);
    Ok(())
}

fn require_kind(
    id: GitOid,
    expected: ObjectType,
    actual: ObjectType,
) -> Result<(), LooseGitImportRefusal> {
    if expected == actual {
        Ok(())
    } else {
        Err(LooseGitImportRefusal::ObjectGraph {
            identity: id,
            code: RefusalCode::EvidenceInvalid,
        })
    }
}

/// One shared native-edge vocabulary for local import and receive quarantine.
/// The original parser and typed annotated-tag view own all byte decoding.
/// A caller must supply the parsed view of the same native-verified `body`.
pub fn references(
    format: GitHashAlgorithm,
    parsed: &ParsedObject,
    body: &[u8],
    limits: &ParseLimits,
    edges_left: &mut usize,
    deadline: &mut impl Deadline,
) -> Result<Vec<(GitOid, ObjectType)>, RefusalCode> {
    let mut edges = Vec::new();
    checkpoint(deadline)?;
    match parsed {
        ParsedObject::Blob(_) => {}
        ParsedObject::Tree(entries) => {
            for entry in entries {
                checkpoint(deadline)?;
                charge_edge(edges_left)?;
                let mode = std::str::from_utf8(&entry.mode)
                    .ok()
                    .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                    .ok_or(RefusalCode::ObjectHeaderInvalid)?;
                let kind = match mode & 0o170_000 {
                    0o040_000 => ObjectType::Tree,
                    0o100_000 | 0o120_000 => ObjectType::Blob,
                    // Type bits, not spelling: import-tolerated padded gitlink
                    // modes still name another repository and cause no read.
                    0o160_000 => continue,
                    _ => return Err(RefusalCode::ObjectHeaderInvalid),
                };
                let id = match format {
                    GitHashAlgorithm::Sha1 => GitOid::from(GitOidSha1::from_bytes(
                        entry
                            .object_id
                            .as_slice()
                            .try_into()
                            .map_err(|_| RefusalCode::ObjectHeaderInvalid)?,
                    )),
                    GitHashAlgorithm::Sha256 => GitOid::from(GitOidSha256::from_bytes(
                        entry
                            .object_id
                            .as_slice()
                            .try_into()
                            .map_err(|_| RefusalCode::ObjectHeaderInvalid)?,
                    )),
                };
                push(&mut edges, id, kind)?;
            }
        }
        ParsedObject::Commit(commit) => visit_commit_edges(
            format,
            commit,
            |edge| {
                checkpoint(deadline)?;
                if edge.is_some() {
                    charge_edge(edges_left)?;
                }
                Ok(())
            },
            |id, kind| push(&mut edges, id, kind),
            |_| RefusalCode::ObjectHeaderInvalid,
        )?,
        ParsedObject::Tag(_) => {
            let tag =
                parse_annotated_tag(body, format, AcceptanceProfile::GitCompatibleImport, limits)
                    .map_err(|_| RefusalCode::ObjectHeaderInvalid)?;
            checkpoint(deadline)?;
            let target = tag.target();
            let kind = match target.object_type {
                TagTargetType::Blob => ObjectType::Blob,
                TagTargetType::Tree => ObjectType::Tree,
                TagTargetType::Commit => ObjectType::Commit,
                TagTargetType::Tag => ObjectType::Tag,
            };
            charge_edge(edges_left)?;
            push(&mut edges, target.oid, kind)?;
        }
    }
    checkpoint(deadline)?;
    Ok(edges)
}

/// Git walks only the parent block immediately following a leading tree.
/// A raw import parse also preserves arbitrary metadata and continuations.
/// Check every header, including those *after* that block, before the caller
/// uses any collected edges. Only accumulate private results in `visit`.
/// `checkpoint` charges work before decoding an edge, including duplicates.
pub(crate) fn visit_commit_edges<E>(
    format: GitHashAlgorithm,
    commit: &Commit,
    mut checkpoint: impl FnMut(Option<ObjectType>) -> Result<(), E>,
    mut visit: impl FnMut(GitOid, ObjectType) -> Result<(), E>,
    invalid: impl Fn(ObjectError) -> E,
) -> Result<(), E> {
    let mut metadata = false;
    for (index, header) in commit.headers().iter().enumerate() {
        let kind = match header.name.as_slice() {
            b"tree" if index == 0 => ObjectType::Tree,
            b"tree" => return Err(invalid(ObjectError::MissingOrDuplicateCommitTree)),
            b"parent" if index != 0 && !metadata => ObjectType::Commit,
            b"parent" => return Err(invalid(ObjectError::StrictCommitHeaderOrder)),
            _ if index == 0 => return Err(invalid(ObjectError::MissingOrDuplicateCommitTree)),
            _ => {
                checkpoint(None)?;
                metadata = true;
                continue;
            }
        };
        if !header.continuations.is_empty() {
            return Err(invalid(ObjectError::MalformedObjectReference));
        }
        checkpoint(Some(kind))?;
        let id = parse_commit_oid_hex(format, &header.value)
            .filter(|id| !id.is_zero())
            .ok_or_else(|| invalid(ObjectError::MalformedObjectReference))?;
        visit(id, kind)?;
    }
    if commit.headers().is_empty() {
        return Err(invalid(ObjectError::MissingOrDuplicateCommitTree));
    }
    // Git can ignore a final parent at EOF or reject it with just one LF.
    // A following metadata header suffices even without a message separator.
    if !metadata && commit.message().is_empty() && !commit.as_bytes().ends_with(b"\n\n") {
        return Err(invalid(ObjectError::MalformedObjectReference));
    }
    Ok(())
}

/// Parse a raw Git commit `tree` or `parent` hexadecimal object ID accepting
/// lowercase, uppercase, or mixed-case ASCII hex (matching pinned Git 2.54.0)
/// while enforcing exact width, rejecting non-hex/whitespace, and returning a
/// canonical [`GitOid`] without mutating the original commit bytes.
pub fn parse_commit_oid_hex(format: GitHashAlgorithm, raw: &[u8]) -> Option<GitOid> {
    let hex_len = format.digest_len() * 2;
    let mut lower = [0_u8; 64];
    if hex_len > lower.len() || raw.len() != hex_len {
        return None;
    }
    for (dst, &src) in lower[..hex_len].iter_mut().zip(raw.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let text = std::str::from_utf8(&lower[..hex_len]).ok()?;
    GitOid::from_hex(format, text).ok()
}

fn checkpoint(deadline: &mut impl Deadline) -> Result<(), RefusalCode> {
    if deadline.checkpoint() {
        Ok(())
    } else {
        Err(RefusalCode::CancellationInProgress)
    }
}
fn charge_edge(remaining: &mut usize) -> Result<(), RefusalCode> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or(RefusalCode::ResourceBudgetExceeded)?;
    Ok(())
}
fn push(
    edges: &mut Vec<(GitOid, ObjectType)>,
    id: GitOid,
    kind: ObjectType,
) -> Result<(), RefusalCode> {
    if id.is_zero() {
        return Err(RefusalCode::ObjectHeaderInvalid);
    }
    edges
        .try_reserve(1)
        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
    edges.push((id, kind));
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod byte_budget_tests;
