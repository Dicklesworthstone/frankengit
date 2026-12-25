//! Replay one selected commit's change, or its inverse, onto an exact target.
//! The path merge planner remains the only tree/content merge implementation.
//! A selected commit must be reachable from the caller's visible source tip;
//! no caller-selected merge base or invented commit graph is used.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid};

use super::resolution::{
    ConflictResolution, ResolutionError, ResolvedPath, resolve_discovered_conflicts,
    validate_resolutions,
};
use super::{
    CommitInput, LEGACY_MAX_TEXT_BYTES, MergeConflict, MergeEntry, MergeMetadata,
    MergeObjectSource, MergeSourceError, PlannedMergeObject, Planner, PreparationError,
    PreparationLimits, attributes, renames,
};

/// Explicit tree-construction semantics shared by commit replay and linear
/// rebase. The same attribute budget covers the complete series and resolutions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReplayProfile {
    #[default]
    BuiltinAttributesV1,
    PathMergeV1,
    ExactRenamesV1,
}

impl ReplayProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltinAttributesV1 => "builtin-attributes-v1",
            Self::PathMergeV1 => "path-merge-v1",
            Self::ExactRenamesV1 => "exact-renames-v1",
        }
    }

    /// The largest text of one file, all versions together, that this profile
    /// merges. A request for more is refused, not reduced in silence.
    #[must_use]
    pub const fn max_text_bytes(self) -> usize {
        match self {
            Self::BuiltinAttributesV1 | Self::PathMergeV1 | Self::ExactRenamesV1 => {
                LEGACY_MAX_TEXT_BYTES
            }
        }
    }

    #[must_use]
    pub fn from_wire(value: Option<&str>) -> Option<Self> {
        match value {
            None => Some(Self::default()),
            Some("builtin-attributes-v1") => Some(Self::BuiltinAttributesV1),
            Some("path-merge-v1") => Some(Self::PathMergeV1),
            Some("exact-renames-v1") => Some(Self::ExactRenamesV1),
            Some(_) => None,
        }
    }

    pub(super) fn attributes(self) -> attributes::Context {
        match self {
            Self::BuiltinAttributesV1 => attributes::Context::builtin(),
            Self::PathMergeV1 | Self::ExactRenamesV1 => attributes::Context::legacy(false),
        }
    }

    pub(super) fn merge_trees<S: MergeObjectSource>(
        self,
        planner: &mut Planner<'_, S>,
        base: Option<GitOid>,
        target: GitOid,
        applied: GitOid,
        attributes: &attributes::Context,
        retained: &BTreeSet<GitOid>,
    ) -> Result<ReplayTreeMerge, PreparationError> {
        if self == Self::ExactRenamesV1
            && let Some(base) = base
        {
            let merged =
                renames::merge_retaining_with_comparison(planner, base, target, applied, retained)?;
            let [base, target, applied] = merged.comparison.unwrap_or([base, target, applied]);
            return Ok(ReplayTreeMerge {
                tree: merged.tree,
                base: Some(base),
                target,
                applied,
                aligned: merged.comparison.is_some(),
                attributes: attributes.clone(),
            });
        }
        // A root cherry-pick has no original path correspondence to infer.
        Ok(ReplayTreeMerge {
            tree: planner.directory_context(base, target, applied, &[], 0, attributes)?,
            attributes: attributes.clone(),
            base,
            target,
            applied,
            aligned: false,
        })
    }
}

/// Carries the same comparison through discovery and explicit resolution.
/// Original commit identities are never rebound to the aligned tree bytes.
pub(super) struct ReplayTreeMerge {
    pub(super) tree: Option<GitOid>,
    base: Option<GitOid>,
    target: GitOid,
    applied: GitOid,
    aligned: bool,
    attributes: attributes::Context,
}

impl ReplayTreeMerge {
    pub(super) fn resolve<S: MergeObjectSource>(
        self,
        planner: &mut Planner<'_, S>,
        choices: &[ConflictResolution],
        retained: &BTreeSet<GitOid>,
    ) -> Result<(GitOid, Vec<ResolvedPath>), ResolutionError> {
        let result = resolve_discovered_conflicts(
            planner,
            self.base,
            self.target,
            self.applied,
            &self.attributes,
            choices,
        )?;
        if self.aligned {
            renames::retain_candidate_objects(planner, result.0, retained)?;
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayDirection {
    CherryPick,
    Revert,
}

/// Exact immutable inputs. `source_tip` authorizes historical selection, not
/// the change being applied: later source commits are deliberately excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayRequest {
    pub direction: ReplayDirection,
    pub target: GitOid,
    pub source_tip: GitOid,
    pub selected_commit: GitOid,
    /// One-based stored parent position, required for a merge commit. A root
    /// has no mainline; a single-parent commit defaults to position one.
    pub mainline: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayCoordinates {
    pub request: ReplayRequest,
    pub selected_parent: Option<GitOid>,
    pub selected_mainline: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedReplay {
    pub coordinates: ReplayCoordinates,
    pub tree: GitOid,
    pub commit: GitOid,
    /// Constructed objects only. A bundle writer MUST also include borrowed
    /// source objects absent from the TARGET closure: the replayed commit is
    /// not a parent and cannot supply a bundle prerequisite implicitly.
    pub objects: Vec<PlannedMergeObject>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayPreparation {
    Clean(PreparedReplay),
    Conflicted {
        coordinates: ReplayCoordinates,
        conflicts: Vec<MergeConflict>,
    },
    /// The resulting tree equals the current target tree. This is a content
    /// observation, not proof that this patch previously appeared in history.
    NoChange {
        coordinates: ReplayCoordinates,
    },
}

/// The result of replay with explicit conflict choices. Successful resolution
/// returns Clean or NoChange, never Conflicted; incomplete choices are errors.
/// Choosing the target for every conflict can legitimately produce no change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedReplay {
    pub outcome: ReplayPreparation,
    pub resolutions: Vec<ResolvedPath>,
}

#[derive(Debug)]
pub enum ReplayError {
    Resolution(Box<ResolutionError>),
    Preparation(PreparationError),
    MainlineRequired { parents: usize },
    InvalidMainline { requested: u16, parents: usize },
    CommitOutsideSourceHistory,
}
impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native commit replay refused: {self:?}")
    }
}
impl std::error::Error for ReplayError {}
impl From<ResolutionError> for ReplayError {
    fn from(error: ResolutionError) -> Self {
        Self::Resolution(Box::new(error))
    }
}
impl From<PreparationError> for ReplayError {
    fn from(error: PreparationError) -> Self {
        Self::Preparation(error)
    }
}
impl From<MergeSourceError> for ReplayError {
    fn from(error: MergeSourceError) -> Self {
        Self::Preparation(error.into())
    }
}

/// Construct one single-parent commit without staging objects or moving refs.
/// Cherry-pick merges `(parent, target, selected)` trees; revert merges
/// `(selected, target, parent)` trees. Root commits compare with the real
/// canonical empty tree. Unrelated target histories are permitted, but source
/// selection is always proven by a bounded walk from `source_tip`.
///
/// Merge commits require an explicit mainline. Conflicts carry actual base /
/// target / applied-side entries and no partial commit. No-op trees create no
/// empty commit. Stable in-tree attribute rules select the built-in driver.
/// No filter or external program participates.
pub fn prepare_replay<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    request: ReplayRequest,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
) -> Result<ReplayPreparation, ReplayError> {
    prepare_replay_with_profile(
        source,
        format,
        request,
        metadata,
        limits,
        ReplayProfile::default(),
    )
}

/// Replay with an explicit tree construction profile.
/// Unique regular-file moves carry opposite-side edits to their destinations.
/// Ambiguity, divergent moves, rename/delete and attribute-dependent moves keep
/// the existing rename planner's typed refusals; no similarity is inferred.
pub fn prepare_replay_with_profile<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    request: ReplayRequest,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
    profile: ReplayProfile,
) -> Result<ReplayPreparation, ReplayError> {
    prepare_replay_inner(source, format, request, metadata, limits, None, profile)
        .map(|result| result.outcome)
}

/// Resolve a cherry-pick or revert using every and only reproduced conflicts.
/// Base/Ours/Theirs refer to the actual replay triple, not merge-branch names:
/// for revert, Base is the selected commit and Theirs is its mainline parent.
/// Explicit deletion is required when the chosen side is absent. No source
/// commit is grafted into the resulting history; the target is its only parent.
pub fn prepare_resolved_replay<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    request: ReplayRequest,
    resolutions: &[ConflictResolution],
    metadata: &MergeMetadata,
    limits: PreparationLimits,
) -> Result<ResolvedReplay, ReplayError> {
    prepare_resolved_replay_with_profile(
        source,
        format,
        request,
        resolutions,
        metadata,
        limits,
        ReplayProfile::default(),
    )
}

/// Resolve the conflicts produced by the explicitly selected replay profile.
/// Choices name the discovered comparison paths. Exact rename alignment is
/// retained through reconstruction and its temporary objects are discarded;
/// rename-correspondence refusals cannot be overridden by a file choice.
pub fn prepare_resolved_replay_with_profile<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    request: ReplayRequest,
    resolutions: &[ConflictResolution],
    metadata: &MergeMetadata,
    limits: PreparationLimits,
    profile: ReplayProfile,
) -> Result<ResolvedReplay, ReplayError> {
    prepare_replay_inner(
        source,
        format,
        request,
        metadata,
        limits,
        Some(resolutions),
        profile,
    )
}

fn prepare_replay_inner<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    request: ReplayRequest,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
    resolutions: Option<&[ConflictResolution]>,
    profile: ReplayProfile,
) -> Result<ResolvedReplay, ReplayError> {
    limits.validate()?;
    metadata.validate()?;
    if let Some(choices) = resolutions {
        validate_resolutions(choices, limits)?;
    }
    if [request.target, request.source_tip, request.selected_commit]
        .iter()
        .any(|id| id.is_zero() || id.algorithm() != format)
    {
        return Err(PreparationError::ObjectFormat.into());
    }
    if request.mainline == Some(0) {
        return Err(ReplayError::InvalidMainline {
            requested: 0,
            parents: 0,
        });
    }
    source.checkpoint()?;
    let mut history = History {
        source,
        format,
        limits,
        commits: BTreeMap::new(),
        edges: 0,
    };
    // Never read an arbitrary supplied commit before finding its identity in
    // the selected visible history. The target is not an alternative authority
    // for discovering a commit outside that history.
    let selected = history.find(request.source_tip, request.selected_commit)?;
    let (parent, mainline) = select_parent(&selected, request.mainline)?;
    let parent_tree = parent
        .map(|id| history.read(id).map(|commit| commit.tree))
        .transpose()?;
    let target_tree = history.read(request.target)?.tree;
    let coordinates = ReplayCoordinates {
        request,
        selected_parent: parent,
        selected_mainline: mainline,
    };
    let empty = git_object_id(format, GitObjectKind::Tree, &[]);
    let source = EmptyTreeSource { source, empty };
    let mut planner = Planner::new(&source, format, limits);
    let (base, applied) = match request.direction {
        ReplayDirection::CherryPick => (parent_tree, selected.tree),
        ReplayDirection::Revert => (Some(selected.tree), parent_tree.unwrap_or(empty)),
    };
    let retained = BTreeSet::new();
    let merged = profile.merge_trees(
        &mut planner,
        base,
        target_tree,
        applied,
        &profile.attributes(),
        &retained,
    )?;
    source.checkpoint()?;
    let (tree, receipts) = if let Some(choices) = resolutions {
        merged.resolve(&mut planner, choices, &retained)?
    } else {
        if !planner.conflicts.is_empty() {
            planner.conflicts.sort_by(|a, b| a.path.cmp(&b.path));
            return Ok(ResolvedReplay {
                outcome: ReplayPreparation::Conflicted {
                    coordinates,
                    conflicts: planner.conflicts,
                },
                resolutions: Vec::new(),
            });
        }
        (
            merged.tree.ok_or(PreparationError::InvalidTree)?,
            Vec::new(),
        )
    };
    source.checkpoint()?;
    if tree == target_tree {
        return Ok(ResolvedReplay {
            outcome: ReplayPreparation::NoChange { coordinates },
            resolutions: receipts,
        });
    }
    if tree == empty {
        planner.emit(GitObjectKind::Tree, Vec::new())?;
    }
    let mut body = format!(
        "tree {tree}\nparent {}\nauthor {} {} +0000\ncommitter {} {} +0000\n\n",
        request.target, metadata.author, metadata.timestamp, metadata.committer, metadata.timestamp
    )
    .into_bytes();
    if body
        .len()
        .checked_add(metadata.message.len())
        .is_none_or(|size| size > limits.max_output_bytes)
    {
        return Err(PreparationError::Budget("commit bytes").into());
    }
    body.extend_from_slice(&metadata.message);
    let commit = planner.emit(GitObjectKind::Commit, body)?;
    source.checkpoint()?;
    Ok(ResolvedReplay {
        outcome: ReplayPreparation::Clean(PreparedReplay {
            coordinates,
            tree,
            commit,
            objects: planner.objects.into_values().collect(),
        }),
        resolutions: receipts,
    })
}

fn select_parent(
    commit: &CommitInput,
    mainline: Option<u16>,
) -> Result<(Option<GitOid>, Option<u16>), ReplayError> {
    let count = commit.parents.len();
    match (count, mainline) {
        (0, None) => Ok((None, None)),
        (1, None) => Ok((Some(commit.parents[0]), Some(1))),
        (_, Some(position)) if position > 0 && usize::from(position) <= count => Ok((
            Some(commit.parents[usize::from(position) - 1]),
            Some(position),
        )),
        (_, Some(requested)) => Err(ReplayError::InvalidMainline {
            requested,
            parents: count,
        }),
        (_, None) => Err(ReplayError::MainlineRequired { parents: count }),
    }
}

/// The empty tree is constructed data with its actual Git identity, not a
/// fabricated source commit or a lookup that grants access to other objects.
struct EmptyTreeSource<'a, S> {
    source: &'a S,
    empty: GitOid,
}
impl<S: MergeObjectSource> MergeObjectSource for EmptyTreeSource<'_, S> {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        self.source.checkpoint()
    }
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.source.commit(id)
    }
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.checkpoint()?;
        if id == self.empty {
            Ok(Vec::new())
        } else {
            self.source.tree(id)
        }
    }
    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.source.blob(id)
    }
    fn commit_with_date(&self, id: GitOid) -> Result<(CommitInput, Option<i64>), MergeSourceError> {
        self.source.commit_with_date(id)
    }
}

struct History<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    limits: PreparationLimits,
    commits: BTreeMap<GitOid, CommitInput>,
    edges: usize,
}
impl<S: MergeObjectSource> History<'_, S> {
    fn read(&mut self, id: GitOid) -> Result<CommitInput, ReplayError> {
        self.source.checkpoint()?;
        if let Some(commit) = self.commits.get(&id) {
            return Ok(commit.clone());
        }
        if id.is_zero() || id.algorithm() != self.format {
            return Err(PreparationError::ObjectFormat.into());
        }
        if self.commits.len() >= self.limits.max_commits {
            return Err(PreparationError::Budget("history commits").into());
        }
        let commit = self.source.commit(id)?;
        self.source.checkpoint()?;
        if commit.tree.is_zero()
            || commit.tree.algorithm() != self.format
            || commit.parents.iter().any(|parent| {
                parent.is_zero() || parent.algorithm() != self.format || *parent == id
            })
        {
            return Err(MergeSourceError::InvalidObject(id).into());
        }
        self.edges = self
            .edges
            .checked_add(commit.parents.len())
            .filter(|n| *n <= self.limits.max_edges)
            .ok_or(PreparationError::Budget("history edges"))?;
        self.commits.insert(id, commit.clone());
        Ok(commit)
    }
    fn find(&mut self, tip: GitOid, selected: GitOid) -> Result<CommitInput, ReplayError> {
        let mut seen = BTreeSet::from([tip]);
        let mut pending = VecDeque::from([tip]);
        while let Some(id) = pending.pop_front() {
            let commit = self.read(id)?;
            if id == selected {
                return Ok(commit);
            }
            // read() has validated the entire header and charged every edge.
            // A selected parent is now proved reachable: read it before
            // scheduling unrelated siblings, under the same shared bounds.
            for parent in &commit.parents {
                self.source.checkpoint()?;
                if *parent == selected {
                    if seen.len() >= self.limits.max_commits && !seen.contains(parent) {
                        return Err(PreparationError::Budget("history frontier").into());
                    }
                    seen.insert(*parent);
                    return self.read(*parent);
                }
            }
            // Breadth-first discovery visits nearby merged branches before an
            // unrelated first-parent tail; stored parent order breaks ties.
            for parent in &commit.parents {
                self.source.checkpoint()?;
                if seen.len() >= self.limits.max_commits && !seen.contains(parent) {
                    return Err(PreparationError::Budget("history frontier").into());
                }
                if seen.insert(*parent) {
                    pending.push_back(*parent);
                }
            }
        }
        Err(ReplayError::CommitOutsideSourceHistory)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod resolution_tests;
