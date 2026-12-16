//! Authoritative Git tree-delta verification for `ApprovalSurvivalRule::UnchangedDiff`.
//!
//! Only this verifier may construct [`VerifiedApprovalDiffs`] from verified
//! canonical Git objects under finite object/byte/edge/depth/cancellation
//! budgets. Caller-supplied diffs, patch summaries, or projections cannot
//! substitute for exact tree-delta equality.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fgit_authority::AsyncAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::NativeMerge;
use fgit_forge::event::protection::ApprovalSurvivalRule;
use fgit_forge::event::review::{CandidateBinding, ReviewDecision, ReviewSubject};
use fgit_forge::{AggregateId, ExpectedVersion, ForgeEventPayload};
use fgit_git_object::{AcceptanceProfile, ObjectError, ObjectType, ParseLimits, ParsedObject};
use fgit_pack::{CanonicalObjectSource, PackError, PackWriteError, verify_native_object};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefusalCode};

use super::path_reviews::{
    MAX_MERGE_CHANGED_PATH_BYTES, MAX_MERGE_CHANGED_PATHS, MAX_MERGE_PATH_BYTES,
    MAX_MERGE_PATH_DEPTH,
};
use super::{infrastructure, live, storage};
use crate::ProjectionFailure;
use crate::merge::native::objects::{
    MAX_REBASE_MERGE_COMMIT_BYTES, MAX_REBASE_MERGE_COMMITS, MAX_REUSED_BLOB_BYTES,
    MergeObjectLimits,
};
use crate::merge::native::{NativeMergeIntent, NativeMergeMethod};

/// One earlier-version canonical `Approve` eligible for diff-unchanged check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalSurvivalCandidate {
    reviewer: PrincipalId,
    subject: ReviewSubject,
    candidate: CandidateBinding,
}

/// Opaque witness constructed only after verifying exact canonical Git tree
/// deltas against the authoritative object store for one exact merge intent.
#[derive(Debug)]
pub struct VerifiedApprovalDiffs {
    merge: NativeMerge,
    method: NativeMergeMethod,
    surviving: BTreeMap<PrincipalId, (ReviewSubject, CandidateBinding)>,
}

impl VerifiedApprovalDiffs {
    #[must_use]
    pub const fn merge(&self) -> &NativeMerge {
        &self.merge
    }

    #[must_use]
    pub const fn method(&self) -> NativeMergeMethod {
        self.method
    }

    #[must_use]
    pub(crate) fn permits(
        &self,
        reviewer: PrincipalId,
        subject: &ReviewSubject,
        candidate: CandidateBinding,
    ) -> bool {
        self.surviving
            .get(&reviewer)
            .is_some_and(|(s, c)| s == subject && *c == candidate)
    }
}

/// Inspect the exact authenticated policy and reviewer frontiers at `basis` to
/// collect any earlier-version approvals that should be verified against the
/// authoritative Git object store when `ApprovalSurvivalRule::UnchangedDiff` is
/// active on the target branch.
///
/// Returns an empty vector whenever the target branch uses the default
/// `ExactCandidate` rule or has no earlier-version approvals, keeping zero
/// object-read overhead on the default path.
pub async fn collect_candidates_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    intent: &NativeMergeIntent,
    cancelled: &C,
) -> Result<Vec<ApprovalSurvivalCandidate>, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled).map_err(infrastructure)?;
    let selected = super::read_at(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    let merge = intent.merge().map_err(infrastructure)?;
    let Some(rule) = selected
        .protection()
        .and_then(|policy| policy.branch(&merge.target_ref))
    else {
        return Ok(Vec::new());
    };
    if rule.approval_survival != ApprovalSurvivalRule::UnchangedDiff {
        return Ok(Vec::new());
    }
    let ExpectedVersion::Exactly(current_version) = intent.expected_version() else {
        return Ok(Vec::new());
    };
    let AggregateId::PullRequest(number) = intent.event().aggregate else {
        return Ok(Vec::new());
    };
    let mut reviewers = BTreeSet::new();
    for reviewer in &rule.reviewers {
        reviewers.insert(*reviewer);
    }
    for path_rule in &rule.path_reviews {
        for reviewer in &path_rule.reviewers {
            reviewers.insert(*reviewer);
        }
    }
    if reviewers.is_empty() {
        return Ok(Vec::new());
    }
    let positions = storage::load_forge_positions_in(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    let mut candidates = Vec::new();
    for reviewer in reviewers {
        live(cancelled).map_err(infrastructure)?;
        let Some(event) = super::super::pull_request::reviews::review_frontier(
            store,
            cx,
            &positions,
            AggregateId::PullRequestReview {
                pull_request: number,
                reviewer,
            },
        )
        .await
        .map_err(infrastructure)?
        else {
            continue;
        };
        let ForgeEventPayload::PullRequestReviewedNative(review) = event.payload else {
            return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
        };
        if review.validate().is_err() || review.reviewer != reviewer {
            return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
        }
        let Some(binding) = review.candidate else {
            continue;
        };
        if review.decision != ReviewDecision::Approve
            || review.subject.pull_request != number
            || review.subject.source_ref != merge.source_ref
            || review.subject.target_ref != merge.target_ref
            || review.subject.policy_epoch != selected.policy_epoch
            || review.subject.pull_request_version >= current_version
        {
            continue;
        }
        candidates.push(ApprovalSurvivalCandidate {
            reviewer,
            subject: review.subject,
            candidate: binding,
        });
    }
    live(cancelled).map_err(infrastructure)?;
    Ok(candidates)
}

/// Verify which earlier-version approvals have an exact unchanged canonical Git
/// tree delta compared to `merge`.
///
/// For each candidate approval `(prev_subject, prev_binding)`, survival holds
/// ONLY when ALL of the following are cryptographically proven from verified
/// Git objects:
/// 1. `prev_subject.target_tip`, `prev_subject.source_tip`, and
///    `prev_binding.merge_base` belong to the authority-selected closure.
/// 2. `prev_subject.target_tip` is an ancestor of `merge.target_tip_before`
///    (the target moved forward cleanly, never rolled back or switched lines).
/// 3. The reviewed clean PR delta `delta(prev_binding.merge_base, prev_subject.source_tip)`
///    had zero overlap with `prev_subject.target_tip` at review time (every
///    changed path's pre-image in `prev_subject.target_tip` equals its
///    pre-image in `prev_binding.merge_base`).
/// 4. The current merge delta `delta(merge.target_tip_before, merge.merge_commit)`
///    equals the reviewed clean PR delta entry-for-entry (exact path bytes,
///    file mode, old OID, and new OID).
/// 5. For empty deltas, `prev_subject.source_tip == merge.source_tip`.
/// 6. No unreviewed intermediate commits enter target history:
///    - `Squash`: only `merge.merge_commit` enters target history.
///    - `MergeCommit`: either `prev_subject.source_tip == merge.source_tip`
///      (identical reviewed source history) or the linear per-commit tree-delta
///      sequence `merge.base_tip..merge.source_tip` equals
///      `prev_binding.merge_base..prev_subject.source_tip`.
///    - `FastForwardOnly`: either `prev_subject.source_tip == merge.source_tip`
///      or the linear per-commit tree-delta sequence
///      `merge.target_tip_before..merge.merge_commit` equals
///      `prev_binding.merge_base..prev_subject.source_tip`.
///    - `Rebase`: the linear per-commit tree-delta sequence
///      `merge.target_tip_before..merge.merge_commit` equals
///      `prev_binding.merge_base..prev_subject.source_tip`.
///
/// Local survival-budget exhaustion (for example, a giant diff or a single
/// stale candidate with deep ancestry) fails closed by withholding survival
/// rather than aborting the merge, so exact current-candidate approvals in a
/// quorum can still succeed. Cancellation and storage/read failures still
/// propagate immediately.
pub fn verify_surviving_approvals(
    source: &impl CanonicalObjectSource,
    selected_objects: &BTreeSet<GitOid>,
    merge: &NativeMerge,
    method: NativeMergeMethod,
    candidates: &[ApprovalSurvivalCandidate],
    limits: MergeObjectLimits,
    live: &mut impl FnMut() -> bool,
) -> Result<VerifiedApprovalDiffs, ProjectionFailure> {
    checkpoint(live)?;
    merge.validate().map_err(|_| invalid())?;
    validate_limits(limits)?;
    let mut surviving = BTreeMap::new();
    if candidates.is_empty() {
        return Ok(VerifiedApprovalDiffs {
            merge: merge.clone(),
            method,
            surviving,
        });
    }

    let format = merge.merge_commit.algorithm();
    let curr_delta = {
        let mut walk = DeltaWalk::new(source, live, format, limits);
        let result = (|| {
            let curr_before_tree = walk.commit_tree(merge.target_tip_before)?;
            let curr_after_tree = walk.commit_tree(merge.merge_commit)?;
            walk.tree_delta(curr_before_tree, curr_after_tree)
        })();
        match result {
            Ok(delta) => delta,
            Err(err) if is_non_fatal_survival_refusal(&err) => {
                return Ok(VerifiedApprovalDiffs {
                    merge: merge.clone(),
                    method,
                    surviving,
                });
            }
            Err(err) => return Err(err),
        }
    };

    for candidate in candidates {
        checkpoint(live)?;
        let prev_subject = &candidate.subject;
        let prev_binding = candidate.candidate;
        if prev_subject.source_ref != merge.source_ref
            || prev_subject.target_ref != merge.target_ref
            || !selected_objects.contains(&prev_subject.target_tip)
            || !selected_objects.contains(&prev_subject.source_tip)
            || !selected_objects.contains(&prev_binding.merge_base)
        {
            continue;
        }
        let mut walk = DeltaWalk::new(source, live, format, limits);
        let matched = verify_single_candidate(
            &mut walk,
            merge,
            method,
            &curr_delta,
            prev_subject,
            prev_binding,
        );
        match matched {
            Ok(true) => {
                surviving.insert(candidate.reviewer, (prev_subject.clone(), prev_binding));
            }
            Ok(false) => {}
            Err(err) if is_non_fatal_survival_refusal(&err) => {}
            Err(err) => return Err(err),
        }
    }

    checkpoint(live)?;
    Ok(VerifiedApprovalDiffs {
        merge: merge.clone(),
        method,
        surviving,
    })
}

const fn is_non_fatal_survival_refusal(error: &ProjectionFailure) -> bool {
    matches!(
        error,
        ProjectionFailure::Unavailable(RefusalCode::ResourceBudgetExceeded)
            | ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid)
    )
}

fn verify_single_candidate<S: CanonicalObjectSource, L: FnMut() -> bool>(
    walk: &mut DeltaWalk<'_, S, L>,
    merge: &NativeMerge,
    method: NativeMergeMethod,
    curr_delta: &BTreeMap<Vec<u8>, EntryChange>,
    prev_subject: &ReviewSubject,
    prev_binding: CandidateBinding,
) -> Result<bool, ProjectionFailure> {
    if !walk.is_ancestor(prev_subject.target_tip, merge.target_tip_before)? {
        return Ok(false);
    }
    let prev_base_tree = walk.commit_tree(prev_binding.merge_base)?;
    let prev_source_tree = walk.commit_tree(prev_subject.source_tip)?;
    let prev_delta = walk.tree_delta(prev_base_tree, prev_source_tree)?;
    if prev_delta != *curr_delta {
        return Ok(false);
    }
    if prev_delta.is_empty() && prev_subject.source_tip != merge.source_tip {
        return Ok(false);
    }
    let prev_target_tree = walk.commit_tree(prev_subject.target_tip)?;
    let prev_target_drift = walk.tree_delta(prev_base_tree, prev_target_tree)?;
    if !deltas_disjoint(&prev_delta, &prev_target_drift) {
        return Ok(false);
    }
    match method {
        NativeMergeMethod::Squash => Ok(true),
        NativeMergeMethod::MergeCommit => {
            if prev_subject.source_tip == merge.source_tip {
                Ok(true)
            } else {
                step_deltas_match(
                    walk,
                    prev_binding.merge_base,
                    prev_subject.source_tip,
                    merge.base_tip,
                    merge.source_tip,
                )
            }
        }
        NativeMergeMethod::FastForwardOnly => {
            if prev_subject.source_tip == merge.source_tip {
                Ok(true)
            } else {
                step_deltas_match(
                    walk,
                    prev_binding.merge_base,
                    prev_subject.source_tip,
                    merge.target_tip_before,
                    merge.merge_commit,
                )
            }
        }
        NativeMergeMethod::Rebase => step_deltas_match(
            walk,
            prev_binding.merge_base,
            prev_subject.source_tip,
            merge.target_tip_before,
            merge.merge_commit,
        ),
    }
}

fn step_deltas_match<S: CanonicalObjectSource, L: FnMut() -> bool>(
    walk: &mut DeltaWalk<'_, S, L>,
    prev_base: GitOid,
    prev_tip: GitOid,
    curr_base: GitOid,
    curr_tip: GitOid,
) -> Result<bool, ProjectionFailure> {
    let Some(prev_steps) = walk.linear_step_deltas(prev_base, prev_tip)? else {
        return Ok(false);
    };
    let Some(curr_steps) = walk.linear_step_deltas(curr_base, curr_tip)? else {
        return Ok(false);
    };
    Ok(!prev_steps.is_empty() && prev_steps == curr_steps)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    mode: u32,
    id: GitOid,
}

impl Entry {
    const fn tree(self) -> Option<GitOid> {
        if self.mode & 0o170_000 == 0o040_000 {
            Some(self.id)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EntryChange {
    before: Option<Entry>,
    after: Option<Entry>,
}

struct PendingTrees {
    path: Vec<u8>,
    depth: usize,
    before: Option<GitOid>,
    after: Option<GitOid>,
    record_empty_directory: bool,
}

struct DeltaWalk<'a, S, L> {
    source: &'a S,
    live: &'a mut L,
    format: GitHashAlgorithm,
    limits: MergeObjectLimits,
    objects: usize,
    bytes: usize,
    entries: usize,
    commit_cache: BTreeMap<GitOid, (GitOid, Vec<GitOid>)>,
    tree_cache: BTreeMap<GitOid, BTreeMap<Vec<u8>, Entry>>,
}

type TreeDelta = BTreeMap<Vec<u8>, EntryChange>;

impl<'a, S: CanonicalObjectSource, L: FnMut() -> bool> DeltaWalk<'a, S, L> {
    const fn new(
        source: &'a S,
        live: &'a mut L,
        format: GitHashAlgorithm,
        limits: MergeObjectLimits,
    ) -> Self {
        Self {
            source,
            live,
            format,
            limits,
            objects: 0,
            bytes: 0,
            entries: 0,
            commit_cache: BTreeMap::new(),
            tree_cache: BTreeMap::new(),
        }
    }

    fn read_object(
        &mut self,
        id: GitOid,
        kind: ObjectType,
        profile: AcceptanceProfile,
    ) -> Result<ParsedObject, ProjectionFailure> {
        checkpoint(self.live)?;
        self.objects = self
            .objects
            .checked_add(1)
            .filter(|count| *count <= self.limits.max_objects)
            .ok_or_else(budget)?;
        let object = self.source.load(&id).map_err(source_failure)?;
        checkpoint(self.live)?;
        if object.id() != id || object.object_type() != kind || id.algorithm() != self.format {
            return Err(invalid());
        }
        if object.body().len() > self.limits.max_object_bytes {
            return Err(budget());
        }
        self.bytes = self
            .bytes
            .checked_add(object.body().len())
            .filter(|bytes| *bytes <= self.limits.max_total_bytes)
            .ok_or_else(budget)?;
        let parsed = verify_native_object(
            self.format,
            kind,
            object.body(),
            &id,
            profile,
            &ParseLimits {
                max_object_bytes: self.limits.max_object_bytes,
                max_tree_entries: self.limits.max_edges - self.entries,
                tree_reference_bytes: self.format.digest_len(),
                ..ParseLimits::default()
            },
        )
        .map_err(native_failure)?;
        checkpoint(self.live)?;
        Ok(parsed)
    }

    fn commit_info(&mut self, id: GitOid) -> Result<(GitOid, Vec<GitOid>), ProjectionFailure> {
        if let Some(cached) = self.commit_cache.get(&id) {
            return Ok(cached.clone());
        }
        let ParsedObject::Commit(commit) = self.read_object(
            id,
            ObjectType::Commit,
            AcceptanceProfile::GitCompatibleImport,
        )?
        else {
            return Err(invalid());
        };
        if commit
            .headers()
            .iter()
            .filter(|header| header.name == b"tree")
            .count()
            != 1
            || commit
                .headers()
                .iter()
                .any(|header| header.name == b"tree" && !header.continuations.is_empty())
        {
            return Err(invalid());
        }
        let tree_str = std::str::from_utf8(commit.tree_reference().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let tree =
            GitOid::from_hex(self.format, &tree_str.to_ascii_lowercase()).map_err(|_| invalid())?;
        if tree.is_zero() {
            return Err(invalid());
        }
        let mut parents = Vec::new();
        for parent in commit.parent_references() {
            let parent_str = std::str::from_utf8(parent).map_err(|_| invalid())?;
            let oid = GitOid::from_hex(self.format, &parent_str.to_ascii_lowercase())
                .map_err(|_| invalid())?;
            if oid.is_zero() {
                return Err(invalid());
            }
            parents.push(oid);
        }
        self.commit_cache.insert(id, (tree, parents.clone()));
        Ok((tree, parents))
    }

    fn commit_tree(&mut self, id: GitOid) -> Result<GitOid, ProjectionFailure> {
        Ok(self.commit_info(id)?.0)
    }

    fn is_ancestor(
        &mut self,
        ancestor: GitOid,
        descendant: GitOid,
    ) -> Result<bool, ProjectionFailure> {
        if ancestor == descendant {
            return Ok(true);
        }
        let mut queue = VecDeque::new();
        let mut seen = BTreeSet::new();
        queue.push_back(descendant);
        seen.insert(descendant);
        while let Some(current) = queue.pop_front() {
            checkpoint(self.live)?;
            let (_, parents) = self.commit_info(current)?;
            for parent in parents {
                self.entries = self
                    .entries
                    .checked_add(1)
                    .filter(|edges| *edges <= self.limits.max_edges)
                    .ok_or_else(budget)?;
                if parent == ancestor {
                    return Ok(true);
                }
                if seen.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
        Ok(false)
    }

    fn load_tree(&mut self, id: GitOid) -> Result<BTreeMap<Vec<u8>, Entry>, ProjectionFailure> {
        if let Some(cached) = self.tree_cache.get(&id) {
            return Ok(cached.clone());
        }
        let ParsedObject::Tree(entries) =
            self.read_object(id, ObjectType::Tree, AcceptanceProfile::GitCompatibleImport)?
        else {
            return Err(invalid());
        };
        let mut result = BTreeMap::new();
        for entry in entries {
            checkpoint(self.live)?;
            self.entries = self
                .entries
                .checked_add(1)
                .filter(|count| *count <= self.limits.max_edges)
                .ok_or_else(budget)?;
            if entry.name.is_empty()
                || entry.name == b"."
                || entry.name == b".."
                || entry.name.contains(&b'/')
            {
                return Err(invalid());
            }
            if entry.name.len() > MAX_MERGE_PATH_BYTES {
                return Err(budget());
            }
            let mode = std::str::from_utf8(&entry.mode)
                .ok()
                .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                .ok_or_else(invalid)?;
            if !matches!(
                mode & 0o170_000,
                0o040_000 | 0o100_000 | 0o120_000 | 0o160_000
            ) {
                return Err(invalid());
            }
            let mut hex = String::new();
            hex.try_reserve(self.format.digest_len() * 2)
                .map_err(|_| budget())?;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for byte in entry.object_id {
                hex.push(char::from(HEX[usize::from(byte >> 4)]));
                hex.push(char::from(HEX[usize::from(byte & 15)]));
            }
            let oid = GitOid::from_hex(self.format, &hex).map_err(|_| invalid())?;
            if oid.is_zero() || result.insert(entry.name, Entry { mode, id: oid }).is_some() {
                return Err(invalid());
            }
        }
        self.tree_cache.insert(id, result.clone());
        Ok(result)
    }

    fn tree_delta(
        &mut self,
        before: GitOid,
        after: GitOid,
    ) -> Result<BTreeMap<Vec<u8>, EntryChange>, ProjectionFailure> {
        let mut delta: BTreeMap<Vec<u8>, EntryChange> = BTreeMap::new();
        let mut changed_bytes = 0usize;
        let mut pending = vec![PendingTrees {
            path: Vec::new(),
            depth: 0,
            before: Some(before),
            after: Some(after),
            record_empty_directory: false,
        }];
        let mut pending_bytes = 0usize;

        while let Some(trees) = pending.pop() {
            pending_bytes = pending_bytes.saturating_sub(trees.path.len());
            checkpoint(self.live)?;
            if trees.before == trees.after {
                continue;
            }
            let before_map = match trees.before {
                Some(id) => self.load_tree(id)?,
                None => BTreeMap::new(),
            };
            let mut after_map = match trees.after {
                Some(id) => self.load_tree(id)?,
                None => BTreeMap::new(),
            };
            if trees.record_empty_directory && before_map.is_empty() && after_map.is_empty() {
                let change = EntryChange {
                    before: trees.before.map(|id| Entry {
                        mode: 0o040_000,
                        id,
                    }),
                    after: trees.after.map(|id| Entry {
                        mode: 0o040_000,
                        id,
                    }),
                };
                record_delta(&mut delta, &mut changed_bytes, &trees.path, change)?;
            }
            for (name, old_entry) in before_map {
                checkpoint(self.live)?;
                let new_entry = after_map.remove(&name);
                Self::visit_entry(
                    &trees,
                    &name,
                    Some(old_entry),
                    new_entry,
                    &mut delta,
                    &mut changed_bytes,
                    &mut pending,
                    &mut pending_bytes,
                )?;
            }
            for (name, new_entry) in after_map {
                checkpoint(self.live)?;
                Self::visit_entry(
                    &trees,
                    &name,
                    None,
                    Some(new_entry),
                    &mut delta,
                    &mut changed_bytes,
                    &mut pending,
                    &mut pending_bytes,
                )?;
            }
        }
        Ok(delta)
    }

    fn visit_entry(
        trees: &PendingTrees,
        name: &[u8],
        before: Option<Entry>,
        after: Option<Entry>,
        delta: &mut BTreeMap<Vec<u8>, EntryChange>,
        changed_bytes: &mut usize,
        pending: &mut Vec<PendingTrees>,
        pending_bytes: &mut usize,
    ) -> Result<(), ProjectionFailure> {
        if before == after {
            return Ok(());
        }
        let depth = trees
            .depth
            .checked_add(1)
            .filter(|n| *n <= MAX_MERGE_PATH_DEPTH)
            .ok_or_else(budget)?;
        let length = trees
            .path
            .len()
            .checked_add(usize::from(!trees.path.is_empty()))
            .and_then(|n| n.checked_add(name.len()))
            .filter(|n| *n <= MAX_MERGE_PATH_BYTES)
            .ok_or_else(budget)?;
        let mut path = Vec::new();
        path.try_reserve_exact(length).map_err(|_| budget())?;
        path.extend_from_slice(&trees.path);
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(name);

        let old_tree = before.and_then(Entry::tree);
        let new_tree = after.and_then(Entry::tree);
        let both_dirs = old_tree.is_some()
            && new_tree.is_some()
            && before.map(|entry| entry.mode) == after.map(|entry| entry.mode);
        let pure_dir_add_or_remove = matches!(
            (before, after),
            (
                None,
                Some(Entry {
                    mode: 0o040_000,
                    ..
                })
            ) | (
                Some(Entry {
                    mode: 0o040_000,
                    ..
                }),
                None
            )
        );
        if !both_dirs && !pure_dir_add_or_remove {
            // For a file<->directory replacement, record only the non-tree side
            // at this path while descending the directory side into its leaves.
            let recorded = EntryChange {
                before: before.filter(|entry| entry.tree().is_none()),
                after: after.filter(|entry| entry.tree().is_none()),
            };
            if recorded.before != recorded.after {
                record_delta(delta, changed_bytes, &path, recorded)?;
            }
        }
        if old_tree != new_tree {
            if pending.len() == MAX_MERGE_CHANGED_PATHS {
                return Err(budget());
            }
            *pending_bytes = pending_bytes
                .checked_add(path.len())
                .filter(|n| *n <= MAX_MERGE_CHANGED_PATH_BYTES)
                .ok_or_else(budget)?;
            pending.try_reserve(1).map_err(|_| budget())?;
            pending.push(PendingTrees {
                path,
                depth,
                before: old_tree,
                after: new_tree,
                record_empty_directory: pure_dir_add_or_remove,
            });
        }
        Ok(())
    }

    fn linear_step_deltas(
        &mut self,
        base: GitOid,
        tip: GitOid,
    ) -> Result<Option<Vec<TreeDelta>>, ProjectionFailure> {
        let mut cursor = tip;
        let mut seen = BTreeSet::new();
        let mut commit_bytes = 0usize;
        let mut trees_rev = Vec::new();
        while cursor != base {
            checkpoint(self.live)?;
            if seen.len() == MAX_REBASE_MERGE_COMMITS || !seen.insert(cursor) {
                return Ok(None);
            }
            let previous_bytes = self.bytes;
            let (tree, parents) = self.commit_info(cursor)?;
            commit_bytes = commit_bytes.saturating_add(self.bytes.saturating_sub(previous_bytes));
            if commit_bytes > MAX_REBASE_MERGE_COMMIT_BYTES || parents.len() != 1 {
                return Ok(None);
            }
            trees_rev.push(tree);
            cursor = parents[0];
        }
        let base_tree = self.commit_tree(base)?;
        trees_rev.push(base_tree);
        trees_rev.reverse();
        let mut steps = Vec::with_capacity(trees_rev.len().saturating_sub(1));
        for pair in trees_rev.windows(2) {
            checkpoint(self.live)?;
            steps.push(self.tree_delta(pair[0], pair[1])?);
        }
        Ok(Some(steps))
    }
}

fn deltas_disjoint(
    left: &BTreeMap<Vec<u8>, EntryChange>,
    right: &BTreeMap<Vec<u8>, EntryChange>,
) -> bool {
    if left.is_empty() || right.is_empty() {
        return true;
    }
    let has_collision = |paths: &BTreeMap<Vec<u8>, EntryChange>,
                         other: &BTreeMap<Vec<u8>, EntryChange>| {
        paths.keys().any(|path| {
            if other.contains_key(path) {
                return true;
            }
            path.iter()
                .enumerate()
                .filter_map(|(index, byte)| (*byte == b'/').then_some(index))
                .any(|slash| other.contains_key(&path[..slash]))
        })
    };
    !has_collision(left, right) && !has_collision(right, left)
}

fn record_delta(
    delta: &mut BTreeMap<Vec<u8>, EntryChange>,
    changed_bytes: &mut usize,
    path: &[u8],
    change: EntryChange,
) -> Result<(), ProjectionFailure> {
    if delta.len() == MAX_MERGE_CHANGED_PATHS {
        return Err(budget());
    }
    *changed_bytes = changed_bytes
        .checked_add(path.len())
        .filter(|n| *n <= MAX_MERGE_CHANGED_PATH_BYTES)
        .ok_or_else(budget)?;
    delta.insert(path.to_vec(), change);
    Ok(())
}

fn validate_limits(limits: MergeObjectLimits) -> Result<(), ProjectionFailure> {
    let maximum = MergeObjectLimits::default();
    if limits.max_objects == 0
        || limits.max_objects > maximum.max_objects
        || limits.max_edges == 0
        || limits.max_edges > maximum.max_edges
        || limits.max_object_bytes == 0
        || limits.max_object_bytes > maximum.max_object_bytes
        || limits.max_total_bytes == 0
        || limits.max_total_bytes > maximum.max_total_bytes
        || limits.max_reused_blob_bytes == 0
        || u64::try_from(limits.max_reused_blob_bytes).unwrap_or(u64::MAX) > MAX_REUSED_BLOB_BYTES
    {
        return Err(budget());
    }
    Ok(())
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), ProjectionFailure> {
    if live() {
        Ok(())
    } else {
        Err(ProjectionFailure::Unavailable(
            RefusalCode::CancellationInProgress,
        ))
    }
}

const fn invalid() -> ProjectionFailure {
    ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid)
}

const fn budget() -> ProjectionFailure {
    ProjectionFailure::Unavailable(RefusalCode::ResourceBudgetExceeded)
}

const fn native_failure(error: PackError) -> ProjectionFailure {
    match error {
        PackError::ObjectParse(
            ObjectError::ObjectTooLarge { .. }
            | ObjectError::TooManyTreeEntries { .. }
            | ObjectError::HeaderLimitExceeded { .. }
            | ObjectError::AllocationFailure,
        ) => budget(),
        _ => invalid(),
    }
}

const fn source_failure(error: PackWriteError) -> ProjectionFailure {
    ProjectionFailure::from_object_read(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_forge::{AggregateVersion, PullRequestNumber};
    use fgit_pack::CanonicalPackObject;
    use fgit_types::{PolicyEpoch, RefName};

    struct MapSource(BTreeMap<GitOid, CanonicalPackObject>);

    impl MapSource {
        fn insert(
            &mut self,
            kind: GitObjectKind,
            object_type: ObjectType,
            body: Vec<u8>,
        ) -> GitOid {
            let id = git_object_id(GitHashAlgorithm::Sha1, kind, &body);
            self.0.insert(
                id,
                CanonicalPackObject::new(id, object_type, body, Vec::new(), 0, 0),
            );
            id
        }
    }

    impl CanonicalObjectSource for MapSource {
        fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
            self.0
                .get(id)
                .cloned()
                .ok_or(PackWriteError::MissingCanonicalObject(*id))
        }
    }

    fn tree(entries: &[(&str, GitOid)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, id) in entries {
            out.extend_from_slice(format!("100644 {name}\0").as_bytes());
            out.extend_from_slice(id.as_bytes());
        }
        out
    }

    fn commit(tree_id: GitOid, parents: &[GitOid], msg: &str) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut body = format!("tree {tree_id}\n");
        for parent in parents {
            let _ = writeln!(body, "parent {parent}");
        }
        body.push_str(
            "author Fixture <t@example.invalid> 1 +0000\ncommitter Fixture <t@example.invalid> 1 +0000\n\n",
        );
        body.push_str(msg);
        body.into_bytes()
    }

    #[test]
    fn budget_exhaustion_withholds_survival_and_cancellation_still_fails_closed() {
        let mut source = MapSource(BTreeMap::new());
        let a0 = source.insert(GitObjectKind::Blob, ObjectType::Blob, b"a0\n".to_vec());
        let a1 = source.insert(GitObjectKind::Blob, ObjectType::Blob, b"a1\n".to_vec());
        let b0 = source.insert(GitObjectKind::Blob, ObjectType::Blob, b"b0\n".to_vec());
        let b1 = source.insert(GitObjectKind::Blob, ObjectType::Blob, b"b1\n".to_vec());
        let t_base = source.insert(
            GitObjectKind::Tree,
            ObjectType::Tree,
            tree(&[("a.txt", a0), ("b.txt", b0)]),
        );
        let t_main = source.insert(
            GitObjectKind::Tree,
            ObjectType::Tree,
            tree(&[("a.txt", a1), ("b.txt", b0)]),
        );
        let t_pr = source.insert(
            GitObjectKind::Tree,
            ObjectType::Tree,
            tree(&[("a.txt", a0), ("b.txt", b1)]),
        );
        let t_merged = source.insert(
            GitObjectKind::Tree,
            ObjectType::Tree,
            tree(&[("a.txt", a1), ("b.txt", b1)]),
        );
        let m0 = source.insert(
            GitObjectKind::Commit,
            ObjectType::Commit,
            commit(t_base, &[], "m0\n"),
        );
        let m1 = source.insert(
            GitObjectKind::Commit,
            ObjectType::Commit,
            commit(t_main, &[m0], "m1\n"),
        );
        let pr = source.insert(
            GitObjectKind::Commit,
            ObjectType::Commit,
            commit(t_pr, &[m0], "pr\n"),
        );
        let squash_old = source.insert(
            GitObjectKind::Commit,
            ObjectType::Commit,
            commit(t_pr, &[m0], "squash old\n"),
        );
        let squash_new = source.insert(
            GitObjectKind::Commit,
            ObjectType::Commit,
            commit(t_merged, &[m1], "squash new\n"),
        );
        let selected: BTreeSet<_> = source.0.keys().copied().collect();
        let source_ref = RefName::try_new(b"refs/heads/topic").unwrap();
        let target_ref = RefName::try_new(b"refs/heads/main").unwrap();
        let reviewer = PrincipalId::from_bytes([7; 16]);
        let prev_subject = ReviewSubject {
            pull_request: PullRequestNumber::FIRST,
            pull_request_version: AggregateVersion::FIRST,
            source_ref: source_ref.clone(),
            target_ref: target_ref.clone(),
            source_tip: pr,
            target_tip: m0,
            policy_epoch: PolicyEpoch::FIRST,
        };
        let prev_binding = CandidateBinding {
            merge_base: m0,
            commit: squash_old,
        };
        let candidates = [ApprovalSurvivalCandidate {
            reviewer,
            subject: prev_subject.clone(),
            candidate: prev_binding,
        }];
        let merge = NativeMerge {
            source_ref,
            source_tip: pr,
            base_tip: m0,
            target_ref,
            target_tip_before: m1,
            merge_commit: squash_new,
        };

        // Permitted twin: with full default limits, survival succeeds.
        let full = verify_surviving_approvals(
            &source,
            &selected,
            &merge,
            NativeMergeMethod::Squash,
            &candidates,
            MergeObjectLimits::default(),
            &mut || true,
        )
        .unwrap();
        assert!(full.permits(reviewer, &prev_subject, prev_binding));

        // Tiny budget exhausting curr_delta (max_objects = 1): withholds survival instead of erroring.
        let tiny_curr = MergeObjectLimits {
            max_objects: 1,
            ..MergeObjectLimits::default()
        };
        let withheld_curr = verify_surviving_approvals(
            &source,
            &selected,
            &merge,
            NativeMergeMethod::Squash,
            &candidates,
            tiny_curr,
            &mut || true,
        )
        .unwrap();
        assert!(!withheld_curr.permits(reviewer, &prev_subject, prev_binding));

        // Tiny budget passing curr_delta (4 objects) but exhausting candidate walk: withholds cleanly.
        let tiny_cand = MergeObjectLimits {
            max_objects: 4,
            ..MergeObjectLimits::default()
        };
        let withheld_cand = verify_surviving_approvals(
            &source,
            &selected,
            &merge,
            NativeMergeMethod::Squash,
            &candidates,
            tiny_cand,
            &mut || true,
        )
        .unwrap();
        assert!(!withheld_cand.permits(reviewer, &prev_subject, prev_binding));

        // Cancellation MUST still propagate immediately instead of being swallowed.
        let cancelled = verify_surviving_approvals(
            &source,
            &selected,
            &merge,
            NativeMergeMethod::Squash,
            &candidates,
            MergeObjectLimits::default(),
            &mut || false,
        );
        assert!(matches!(
            cancelled,
            Err(ProjectionFailure::Unavailable(
                RefusalCode::CancellationInProgress
            ))
        ));
    }
}
