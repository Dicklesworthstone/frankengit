//! Exact local-fetch selection and native commit-parent proofs.
//!
//! Selection is a request, never a publication capability. The importer calls
//! this only after its selected object graph has verified and supplies objects
//! from the same private spool. Current destination authorization and expected
//! old values are independently enforced by ordinary atomic admission.

use std::collections::{BTreeMap, BTreeSet};

use fgit_git_object::{AcceptanceProfile, LooseObject, ObjectType, ParseLimits, parse_commit};
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RefusalCode};

const MAX_MAPPING_BYTES: usize = 1024 * 1024;
pub(super) const MAX_ANCESTRY_WORK: usize = 4_000_000;

/// Local source-selection policy for explicitly mapped fetches. This never
/// overrides destination authorization, protection, or expected-old checks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LocalGitFetchUpdatePolicy {
    /// Require branch ancestry and preserve existing tag identities.
    #[default]
    FastForwardOnly,
    /// Permit deliberately requested rewrites of the exact mapped destinations.
    /// Every mapping still carries its independently observed expected old tip.
    AllowRewrites,
    /// Fast-forward present sources. Remove an explicitly mapped tracking ref
    /// only for an absent source branch and an exact destination old ID.
    PruneMissingTrackingRefs,
    /// Allow present mapped refs to be rewritten and prune missing tracking
    /// refs under the same exact leases in one atomic decision.
    AllowRewritesAndPrune,
}

impl LocalGitFetchUpdatePolicy {
    pub(super) const fn permits_rewrites(self) -> bool {
        matches!(self, Self::AllowRewrites | Self::AllowRewritesAndPrune)
    }

    const fn permits_prune(self) -> bool {
        matches!(
            self,
            Self::PruneMissingTrackingRefs | Self::AllowRewritesAndPrune
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    MappingCount,
    MappingBytes,
    SourceName,
    DestinationNamespace,
    DuplicateDestination,
    Format,
    SourceMissing,
    InvalidPrune,
    TargetKind,
    TagChanged,
    NonFastForward,
    ObjectIdentity,
    ObjectStructure,
    IncompleteSelection,
    Cancelled,
    WorkLimit,
}

impl Refusal {
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::MappingCount => "mapping count",
            Self::MappingBytes => "mapping bytes",
            Self::SourceName => "source must be HEAD or a complete refs/ name",
            Self::DestinationNamespace => {
                "destination must be a branch, remote-tracking ref or tag"
            }
            Self::DuplicateDestination => "duplicate destination",
            Self::Format => "native object format or zero identity",
            Self::InvalidPrune => {
                "pruning requires an absent refs/heads/ source, a refs/remotes/ destination and an exact old object ID"
            }
            Self::SourceMissing => "source reference is absent",
            Self::TargetKind => "branch or remote-tracking target is not a commit",
            Self::TagChanged => "existing tag cannot be changed",
            Self::NonFastForward => "expected old commit is not an ancestor of the selected tip",
            Self::ObjectIdentity => "ancestry object does not match its native identity",
            Self::ObjectStructure => "ancestry object has invalid commit structure",
            Self::IncompleteSelection => "selected destination is absent",
            Self::Cancelled => "request interrupted",
            Self::WorkLimit => "aggregate commit-parent work exhausted",
        }
    }

    pub(super) const fn code(self) -> RefusalCode {
        match self {
            Self::MappingCount | Self::MappingBytes | Self::WorkLimit => {
                RefusalCode::ResourceBudgetExceeded
            }
            Self::SourceName
            | Self::DestinationNamespace
            | Self::DuplicateDestination
            | Self::InvalidPrune => RefusalCode::RefNameInvalid,
            Self::TagChanged | Self::NonFastForward => RefusalCode::NonFastForwardRefused,
            Self::Cancelled => RefusalCode::CancellationInProgress,
            Self::ObjectStructure => RefusalCode::ObjectHeaderInvalid,
            Self::SourceMissing | Self::IncompleteSelection => RefusalCode::ObjectClosureIncomplete,
            Self::Format | Self::TargetKind | Self::ObjectIdentity => RefusalCode::EvidenceInvalid,
        }
    }
}

pub(super) fn validate(
    mappings: &[BundleRefMapping],
    format: GitHashAlgorithm,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(), Refusal> {
    checkpoint(live)?;
    if mappings.is_empty() || mappings.len() > maximum {
        return Err(Refusal::MappingCount);
    }
    let mut destinations = BTreeSet::new();
    let mut bytes = 0usize;
    for mapping in mappings {
        checkpoint(live)?;
        bytes = bytes
            .checked_add(mapping.source.as_bytes().len())
            .and_then(|n| n.checked_add(mapping.destination.as_bytes().len()))
            .filter(|n| *n <= MAX_MAPPING_BYTES)
            .ok_or(Refusal::MappingBytes)?;
        if mapping.source.as_bytes() != b"HEAD" && !mapping.source.as_bytes().starts_with(b"refs/")
        {
            return Err(Refusal::SourceName);
        }
        if !is_branch(&mapping.destination)
            && !mapping.destination.as_bytes().starts_with(b"refs/tags/")
        {
            return Err(Refusal::DestinationNamespace);
        }
        if !destinations.insert(&mapping.destination) {
            return Err(Refusal::DuplicateDestination);
        }
        if mapping
            .expected_old
            .is_some_and(|id| id.is_zero() || id.algorithm() != format)
        {
            return Err(Refusal::Format);
        }
    }
    checkpoint(live)
}

pub(super) struct Selection {
    pub(super) pruned: BTreeSet<RefName>,
    pub(super) refs: BTreeMap<RefName, GitOid>,
    pub(super) roots: Vec<(GitOid, Option<ObjectType>)>,
}

#[cfg(test)]
pub(super) fn select(
    source: &BTreeMap<RefName, GitOid>,
    mappings: &[BundleRefMapping],
    format: GitHashAlgorithm,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Selection, Refusal> {
    select_with_policy(
        |name| source.get(name).copied(),
        mappings,
        format,
        maximum,
        LocalGitFetchUpdatePolicy::FastForwardOnly,
        live,
    )
}

pub(super) fn select_with_policy(
    lookup: impl Fn(&RefName) -> Option<GitOid>,
    mappings: &[BundleRefMapping],
    format: GitHashAlgorithm,
    maximum: usize,
    policy: LocalGitFetchUpdatePolicy,
    live: &mut impl FnMut() -> bool,
) -> Result<Selection, Refusal> {
    validate(mappings, format, maximum, live)?;
    let mut refs = BTreeMap::new();
    let mut roots = Vec::with_capacity(mappings.len());
    let mut pruned = BTreeSet::new();
    for mapping in mappings {
        checkpoint(live)?;
        let Some(target) = lookup(&mapping.source) else {
            if !policy.permits_prune() {
                return Err(Refusal::SourceMissing);
            }
            if !mapping.source.as_bytes().starts_with(b"refs/heads/")
                || !mapping.destination.as_bytes().starts_with(b"refs/remotes/")
                || mapping.expected_old.is_none()
            {
                return Err(Refusal::InvalidPrune);
            }
            pruned.insert(mapping.destination.clone());
            continue;
        };
        if target.is_zero() || target.algorithm() != format {
            return Err(Refusal::Format);
        }
        if mapping.destination.as_bytes().starts_with(b"refs/tags/")
            && mapping.expected_old.is_some_and(|old| old != target)
            && !policy.permits_rewrites()
        {
            return Err(Refusal::TagChanged);
        }
        // Retain the source namespace's required kind as well as the stricter
        // remote-tracking destination rule. A tag cannot smuggle a blob into a
        // branch, nor can an invalid source branch become valid by mapping it
        // to a tag.
        let kind = if is_branch(&mapping.destination) || mapping.source.as_bytes() == b"HEAD" {
            Some(ObjectType::Commit)
        } else {
            fgit_git_object::required_ref_target_kind(mapping.source.as_bytes())
        };
        roots.push((target, kind));
        refs.insert(mapping.destination.clone(), target);
    }
    checkpoint(live)?;
    Ok(Selection {
        pruned,
        refs,
        roots,
    })
}

#[derive(Debug)]
pub(super) enum AncestryFailure<E> {
    Refused(Refusal),
    Source(E),
}

impl<E> From<Refusal> for AncestryFailure<E> {
    fn from(value: Refusal) -> Self {
        Self::Refused(value)
    }
}

/// Prove each independently supplied old branch tip is in the selected new
/// tip's actual commit-parent ancestry. Mere object membership, tree links and
/// tag targets are never ancestry. One work allowance covers every mapping.
/// The loader must use the graph-verified private source, never destination
/// storage or a fresh reread of mutable source paths.
#[cfg(test)]
pub(super) fn require_fast_forwards<E>(
    mappings: &[BundleRefMapping],
    selected: &BTreeMap<RefName, GitOid>,
    parse_limits: &ParseLimits,
    maximum_work: usize,
    load: impl FnMut(GitOid) -> Result<LooseObject, E>,
    live: &mut impl FnMut() -> bool,
) -> Result<(), AncestryFailure<E>> {
    require_updates(
        mappings,
        selected,
        parse_limits,
        maximum_work,
        LocalGitFetchUpdatePolicy::FastForwardOnly,
        load,
        live,
    )
}

/// Apply the selected update policy after full closure validation. Allowing a
/// rewrite only removes the local ancestry/tag-preservation restriction. The
/// target still has to be a native commit for branch/tracking destinations,
/// and ordinary admission still checks the original destination lease.
pub(super) fn require_updates<'m, E>(
    mappings: impl IntoIterator<Item = &'m BundleRefMapping>,
    selected: &BTreeMap<RefName, GitOid>,
    parse_limits: &ParseLimits,
    maximum_work: usize,
    policy: LocalGitFetchUpdatePolicy,
    mut load: impl FnMut(GitOid) -> Result<LooseObject, E>,
    live: &mut impl FnMut() -> bool,
) -> Result<(), AncestryFailure<E>> {
    let mut work = maximum_work.min(MAX_ANCESTRY_WORK);
    let mut proved = BTreeSet::new();
    for mapping in mappings {
        checkpoint(live)?;
        let target = *selected
            .get(&mapping.destination)
            .ok_or(Refusal::IncompleteSelection)?;
        if !is_branch(&mapping.destination) {
            if !mapping.destination.as_bytes().starts_with(b"refs/tags/") {
                return Err(Refusal::DestinationNamespace.into());
            }
            if mapping.expected_old.is_some_and(|old| old != target) && !policy.permits_rewrites() {
                return Err(Refusal::TagChanged.into());
            }
            continue;
        }
        // The spool and update policy are fixed for this request. A successful
        // walk proves the same native tip/old pair for any branch destination.
        // Keep the per-mapping work charge even when no spool read is needed.
        let pair = (target, mapping.expected_old);
        if proved.contains(&pair) {
            charge(&mut work)?;
            continue;
        }
        let mut pending = BTreeSet::from([target]);
        let mut seen = BTreeSet::new();
        let mut found = false;
        while let Some(identity) = pending.pop_first() {
            checkpoint(live)?;
            charge(&mut work)?;
            if !seen.insert(identity) {
                continue;
            }
            let object = load(identity).map_err(AncestryFailure::Source)?;
            checkpoint(live)?;
            if fgit_crypto::screened_git_object_id(
                identity.algorithm(),
                object.object_type,
                &object.body,
            ) != Ok(identity)
            {
                return Err(Refusal::ObjectIdentity.into());
            }
            if object.object_type != ObjectType::Commit {
                return Err(Refusal::TargetKind.into());
            }
            // Validate the root kind even on create and equal-tip reassertion.
            if mapping.expected_old.is_none()
                || mapping.expected_old == Some(identity)
                || policy.permits_rewrites()
            {
                found = true;
                break;
            }
            let commit = parse_commit(
                &object.body,
                AcceptanceProfile::GitCompatibleImport,
                parse_limits,
            )
            .map_err(|_| Refusal::ObjectStructure)?;
            for parent in commit.parent_references() {
                checkpoint(live)?;
                charge(&mut work)?;
                let parent = std::str::from_utf8(parent)
                    .ok()
                    .and_then(|text| {
                        GitOid::from_hex(identity.algorithm(), &text.to_ascii_lowercase()).ok()
                    })
                    .filter(|id| !id.is_zero())
                    .ok_or(Refusal::ObjectStructure)?;
                if !seen.contains(&parent) {
                    pending.insert(parent);
                }
            }
        }
        if !found {
            return Err(Refusal::NonFastForward.into());
        }
        proved.insert(pair);
    }
    checkpoint(live)?;
    Ok(())
}

fn is_branch(reference: &RefName) -> bool {
    reference.as_bytes().starts_with(b"refs/heads/")
        || reference.as_bytes().starts_with(b"refs/remotes/")
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), Refusal> {
    if live() {
        Ok(())
    } else {
        Err(Refusal::Cancelled)
    }
}

fn charge(work: &mut usize) -> Result<(), Refusal> {
    *work = work.checked_sub(1).ok_or(Refusal::WorkLimit)?;
    Ok(())
}

#[cfg(test)]
#[path = "fetch/tests.rs"]
mod tests;
