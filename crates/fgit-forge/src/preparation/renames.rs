//! Exact-identity rename alignment for the existing native path merge planner.
//!
//! Virtual trees are derived preparation objects with their own native IDs.
//! Original tree/commit IDs are never rebound to different bytes. Only objects
//! reachable from the final candidate escape; no virtual base is published.
//! This is not Git ort equivalence, similarity matching or directory inference.

use super::{
    GitObjectKind, GitOid, MergeEntry, MergeObjectSource, Planner, PreparationError, attributes,
    git_object_id,
};
use fgit_diff::similarity::{
    DEFAULT_SIMILARITY_THRESHOLD_PERCENT, SimilarityBoundReached, SimilarityError, SimilarityFile,
    SimilarityRenameLimits, detect_similarity_renames,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Fixed additional ceilings for ExactRenamesV1. Existing caller limits may
/// narrow these further; they never authorize more reads, objects or output.
pub const MAX_RENAMES: usize = 1024;
pub const MAX_PATH_STORAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenameSide {
    Target,
    Source,
}

/// A refusal carries no partial tree or candidate. Paths are raw Git bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenameRefusal {
    AmbiguousIdentity {
        side: RenameSide,
        oid: GitOid,
    },
    Divergent {
        from: Vec<u8>,
        target: Vec<u8>,
        source: Vec<u8>,
    },
    RenameDelete {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    DestinationOccupied {
        path: Vec<u8>,
    },
    /// A rename destination collides with an existing or newly added path on
    /// the other side (or an ancestor/descendant file-vs-directory collision).
    RenameOntoExisting {
        from: Vec<u8>,
        to: Vec<u8>,
        occupied: Vec<u8>,
    },
    /// One side emptied and moved a directory (`old_dir -> new_dir`), while
    /// the other side added a new file (`added_path`) under `old_dir`.
    DirectoryRenameAddedFile {
        old_dir: Vec<u8>,
        new_dir: Vec<u8>,
        added_path: Vec<u8>,
    },
    UnsupportedEntry {
        path: Vec<u8>,
    },
    AttributesRequireDriver {
        path: Vec<u8>,
    },
}
impl From<RenameRefusal> for PreparationError {
    fn from(error: RenameRefusal) -> Self {
        Self::Rename(error)
    }
}

type Flat = BTreeMap<Vec<u8>, MergeEntry>;
type Moves = BTreeMap<Vec<u8>, Vec<u8>>;

struct PathBudget {
    used: usize,
    maximum: usize,
}
impl PathBudget {
    fn charge(&mut self, bytes: usize) -> Result<(), PreparationError> {
        self.used = self
            .used
            .checked_add(bytes)
            .filter(|count| *count <= self.maximum)
            .ok_or(PreparationError::Budget("rename path storage"))?;
        Ok(())
    }
}
const fn regular(entry: &MergeEntry) -> bool {
    matches!(entry.mode, 0o100644 | 0o100755)
}
fn parent(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(&[], |i| &path[..i])
}
fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}
fn charge_entry<S>(planner: &mut Planner<'_, S>) -> Result<(), PreparationError> {
    planner.entries = planner
        .entries
        .checked_add(1)
        .filter(|count| *count <= planner.limits.max_tree_entries)
        .ok_or(PreparationError::Budget("tree entries"))?;
    Ok(())
}

pub(super) fn merge<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    base: GitOid,
    ours: GitOid,
    theirs: GitOid,
) -> Result<Option<GitOid>, PreparationError> {
    merge_retaining(planner, base, ours, theirs, &BTreeSet::new())
}

pub(super) fn merge_similarity<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    base: GitOid,
    ours: GitOid,
    theirs: GitOid,
) -> Result<Option<GitOid>, PreparationError> {
    merge_similarity_retaining(planner, base, ours, theirs, &BTreeSet::new())
}

pub(super) fn merge_similarity_retaining<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    base: GitOid,
    ours: GitOid,
    theirs: GitOid,
    retained: &BTreeSet<GitOid>,
) -> Result<Option<GitOid>, PreparationError> {
    let builtin_attrs = attributes::Context::builtin();
    if ours == theirs || base == ours || base == theirs {
        return planner.directory_context(Some(base), ours, theirs, &[], 0, &builtin_attrs);
    }
    let mut budget = PathBudget {
        used: 0,
        maximum: MAX_PATH_STORAGE_BYTES.min(planner.limits.max_output_bytes),
    };
    let mut original_trees = BTreeSet::new();
    let mut b = Flat::new();
    let mut o = Flat::new();
    let mut t = Flat::new();
    flatten(
        planner,
        base,
        &[],
        0,
        &mut b,
        &mut original_trees,
        &mut budget,
    )?;
    flatten(
        planner,
        ours,
        &[],
        0,
        &mut o,
        &mut original_trees,
        &mut budget,
    )?;
    flatten(
        planner,
        theirs,
        &[],
        0,
        &mut t,
        &mut original_trees,
        &mut budget,
    )?;
    let left = detect_similarity(planner, &b, &o, &mut budget)?;
    let right = detect_similarity(planner, &b, &t, &mut budget)?;
    check_directory_rename_conflicts(planner, &b, &o, &t, &left, &right)?;
    if left.is_empty() && right.is_empty() {
        return planner.directory_context(Some(base), ours, theirs, &[], 0, &builtin_attrs);
    }
    let moves = join_similarity(planner, &b, &o, &t, &left, &right, &mut budget)?;
    align(planner, &mut b, &moves, &Moves::new(), &mut budget)?;
    align(planner, &mut o, &moves, &left, &mut budget)?;
    align(planner, &mut t, &moves, &right, &mut budget)?;
    let b = rebuild(planner, b, &original_trees, &mut budget)?;
    let o = rebuild(planner, o, &original_trees, &mut budget)?;
    let t = rebuild(planner, t, &original_trees, &mut budget)?;
    let tree = planner.directory_context(Some(b), o, t, &[], 0, &builtin_attrs)?;
    if let Some(root) = tree {
        if planner.emitted_objects == planner.limits.max_objects {
            return Err(PreparationError::Budget("objects"));
        }
        retain_candidate_objects(planner, root, retained)?;
    }
    planner.source.checkpoint()?;
    Ok(tree)
}

fn detect_similarity<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    side: &Flat,
    budget: &mut PathBudget,
) -> Result<Moves, PreparationError> {
    // Match Git merge-ort: empty blobs (such as .gitkeep / __init__.py) are
    // never paired as renames during 3-way merge construction.
    let empty_blob = git_object_id(planner.format, GitObjectKind::Blob, b"");
    let mut deleted = Vec::new();
    let mut added = Vec::new();
    for (path, entry) in base {
        planner.source.checkpoint()?;
        if regular(entry) && entry.oid != empty_blob && !side.contains_key(path) {
            deleted.push(SimilarityFile {
                path: path.clone(),
                object: entry.oid,
            });
        }
    }
    for (path, entry) in side {
        planner.source.checkpoint()?;
        if regular(entry) && entry.oid != empty_blob && !base.contains_key(path) {
            added.push(SimilarityFile {
                path: path.clone(),
                object: entry.oid,
            });
        }
    }
    if deleted.is_empty() || added.is_empty() {
        return Ok(Moves::new());
    }

    let limits = SimilarityRenameLimits {
        minimum_similarity_percent: DEFAULT_SIMILARITY_THRESHOLD_PERCENT,
        max_renames: MAX_RENAMES,
        max_blob_bytes: planner.content_profile_limits().max_text_bytes,
        ..SimilarityRenameLimits::default()
    };
    let stopped: RefCell<Option<PreparationError>> = RefCell::new(None);
    let report = detect_similarity_renames(
        &deleted,
        &added,
        limits,
        |oid| planner.blob(*oid),
        || {
            let mut slot = stopped.borrow_mut();
            if slot.is_some() {
                return false;
            }
            match planner.source.checkpoint() {
                Ok(()) => true,
                Err(error) => {
                    *slot = Some(PreparationError::Source(error));
                    false
                }
            }
        },
    );
    if let Some(error) = stopped.into_inner() {
        return Err(error);
    }
    let report = match report {
        Ok(report) => report,
        Err(SimilarityError::Cancelled) => {
            planner.source.checkpoint()?;
            return Err(PreparationError::Source(super::MergeSourceError::Cancelled));
        }
        Err(SimilarityError::Blob(error)) => return Err(error),
        Err(SimilarityError::BlobTooLarge { .. }) => {
            return Err(PreparationError::Budget("rename blob bytes"));
        }
        Err(SimilarityError::InvalidThreshold { .. }) => {
            return Err(PreparationError::InvalidLimits);
        }
    };
    if let Some(bound) = report.bound_reached {
        return Err(match bound {
            SimilarityBoundReached::MaxRenames { .. } => PreparationError::Budget("renames"),
            SimilarityBoundReached::MaxCandidatePairs { .. } => {
                PreparationError::Budget("rename candidate pairs")
            }
            SimilarityBoundReached::MaxIndexProbes { .. } => {
                PreparationError::Budget("rename index probes")
            }
        });
    }
    let mut moves = Moves::new();
    for matched in report.matches {
        planner.source.checkpoint()?;
        budget.charge(matched.before.path.len() + matched.after.path.len())?;
        moves.insert(matched.before.path, matched.after.path);
    }
    Ok(moves)
}

fn directory_is_absent(flat: &Flat, dir: &[u8]) -> bool {
    if flat.contains_key(dir) {
        return false;
    }
    let mut prefix = Vec::with_capacity(dir.len() + 1);
    prefix.extend_from_slice(dir);
    prefix.push(b'/');
    !flat
        .range(prefix.clone()..)
        .next()
        .is_some_and(|(path, _)| path.starts_with(&prefix))
}

fn check_directory_rename_conflicts<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    ours: &Flat,
    theirs: &Flat,
    left: &Moves,
    right: &Moves,
) -> Result<(), PreparationError> {
    check_side_directory_renames(planner, base, ours, theirs, left)?;
    check_side_directory_renames(planner, base, theirs, ours, right)?;
    Ok(())
}

fn check_side_directory_renames<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    renamer: &Flat,
    other: &Flat,
    renamer_moves: &Moves,
) -> Result<(), PreparationError> {
    if renamer_moves.is_empty() {
        return Ok(());
    }
    // Map each emptied old_dir -> { new_dir -> move count }.
    let mut dir_votes: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, usize>> = BTreeMap::new();
    for (from, to) in renamer_moves {
        planner.source.checkpoint()?;
        let mut old_dir = parent(from);
        let mut new_dir = parent(to);
        if !old_dir.is_empty() && old_dir != new_dir && directory_is_absent(renamer, old_dir) {
            *dir_votes
                .entry(old_dir.to_vec())
                .or_default()
                .entry(new_dir.to_vec())
                .or_insert(0) += 1;
        }
        // Walk up shared trailing directory names (e.g. old/sub/a -> new/sub/a
        // implies old -> new when old/ is completely absent in renamer).
        while !old_dir.is_empty() && !new_dir.is_empty() && basename(old_dir) == basename(new_dir) {
            old_dir = parent(old_dir);
            new_dir = parent(new_dir);
            if !old_dir.is_empty() && old_dir != new_dir && directory_is_absent(renamer, old_dir) {
                *dir_votes
                    .entry(old_dir.to_vec())
                    .or_default()
                    .entry(new_dir.to_vec())
                    .or_insert(0) += 1;
            }
        }
    }
    if dir_votes.is_empty() {
        return Ok(());
    }
    // Choose a deterministic representative destination per emptied directory:
    // highest vote count, tie-breaking by lexicographic path bytes ASC.
    let mut renamed_dirs: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (old_dir, targets) in dir_votes {
        if let Some((best_new, _)) = targets
            .into_iter()
            .max_by(|(p1, c1), (p2, c2)| c1.cmp(c2).then_with(|| p2.cmp(p1)))
        {
            renamed_dirs.insert(old_dir, best_new);
        }
    }

    for (path, entry) in other {
        planner.source.checkpoint()?;
        if entry.mode == 0o040000 || base.contains_key(path) {
            continue;
        }
        let mut anc = parent(path);
        while !anc.is_empty() {
            if let Some(new_dir) = renamed_dirs.get(anc) {
                return Err(RenameRefusal::DirectoryRenameAddedFile {
                    old_dir: anc.to_vec(),
                    new_dir: new_dir.clone(),
                    added_path: path.clone(),
                }
                .into());
            }
            anc = parent(anc);
        }
    }
    Ok(())
}

fn join_similarity<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    ours: &Flat,
    theirs: &Flat,
    left: &Moves,
    right: &Moves,
    budget: &mut PathBudget,
) -> Result<Moves, PreparationError> {
    let mut moves = Moves::new();
    let mut destinations: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (from, to) in left.iter().chain(right) {
        planner.source.checkpoint()?;
        if moves.contains_key(from) {
            continue;
        }
        if moves.len() == MAX_RENAMES {
            return Err(PreparationError::Budget("renames"));
        }
        if let (Some(l), Some(r)) = (left.get(from), right.get(from))
            && l != r
        {
            return Err(RenameRefusal::Divergent {
                from: from.clone(),
                target: l.clone(),
                source: r.clone(),
            }
            .into());
        }
        if destinations.insert(to.clone(), from.clone()).is_some() {
            return Err(RenameRefusal::RenameOntoExisting {
                from: from.clone(),
                to: to.clone(),
                occupied: to.clone(),
            }
            .into());
        }
        for (flat, detected) in [(ours, left), (theirs, right)] {
            planner.source.checkpoint()?;
            if !detected.contains_key(from) {
                let Some(entry) = flat.get(from) else {
                    return Err(RenameRefusal::RenameDelete {
                        from: from.clone(),
                        to: to.clone(),
                    }
                    .into());
                };
                if !regular(entry) {
                    return Err(RenameRefusal::UnsupportedEntry { path: from.clone() }.into());
                }
                if flat.contains_key(to) {
                    return Err(RenameRefusal::RenameOntoExisting {
                        from: from.clone(),
                        to: to.clone(),
                        occupied: to.clone(),
                    }
                    .into());
                }
            }
        }
        for flat in [base, ours, theirs] {
            let mut ancestor = parent(to);
            while !ancestor.is_empty() {
                planner.source.checkpoint()?;
                if flat
                    .get(ancestor)
                    .is_some_and(|entry| entry.mode != 0o040000)
                {
                    return Err(RenameRefusal::RenameOntoExisting {
                        from: from.clone(),
                        to: to.clone(),
                        occupied: ancestor.to_vec(),
                    }
                    .into());
                }
                ancestor = parent(ancestor);
            }
        }
        budget.charge(2 * (from.len() + to.len()))?;
        moves.insert(from.clone(), to.clone());
    }
    for (to, from) in &destinations {
        let mut ancestor = parent(to);
        while !ancestor.is_empty() {
            planner.source.checkpoint()?;
            if destinations.contains_key(ancestor) {
                return Err(RenameRefusal::RenameOntoExisting {
                    from: from.clone(),
                    to: to.clone(),
                    occupied: ancestor.to_vec(),
                }
                .into());
            }
            ancestor = parent(ancestor);
        }
    }
    Ok(moves)
}

/// Sequence construction retains earlier immutable candidates as parents.
/// Only their identities are copied; their object bodies stay in the planner.
/// Ordinary single-merge preparation supplies an empty retained set.
pub(super) fn merge_retaining<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    base: GitOid,
    ours: GitOid,
    theirs: GitOid,
    retained: &BTreeSet<GitOid>,
) -> Result<Option<GitOid>, PreparationError> {
    merge_retaining_with_comparison(planner, base, ours, theirs, retained).map(|result| result.tree)
}

/// The exact comparison that discovered a conflict. Resolution must replay
/// these immutable trees, rather than applying its choices to the original
/// paths after rename alignment. Clean results keep the existing pruning path.
pub(super) struct RenameMerge {
    pub(super) tree: Option<GitOid>,
    pub(super) comparison: Option<[GitOid; 3]>,
}

pub(super) fn merge_retaining_with_comparison<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    base: GitOid,
    ours: GitOid,
    theirs: GitOid,
    retained: &BTreeSet<GitOid>,
) -> Result<RenameMerge, PreparationError> {
    // Trivial equality needs no inferred correspondence or extra inventory.
    if ours == theirs || base == ours || base == theirs {
        return Ok(RenameMerge {
            tree: planner.directory(Some(base), ours, theirs, &[], 0, false)?,
            comparison: None,
        });
    }
    let mut budget = PathBudget {
        used: 0,
        maximum: MAX_PATH_STORAGE_BYTES.min(planner.limits.max_output_bytes),
    };
    let mut original_trees = BTreeSet::new();
    let mut b = Flat::new();
    let mut o = Flat::new();
    let mut t = Flat::new();
    flatten(
        planner,
        base,
        &[],
        0,
        &mut b,
        &mut original_trees,
        &mut budget,
    )?;
    flatten(
        planner,
        ours,
        &[],
        0,
        &mut o,
        &mut original_trees,
        &mut budget,
    )?;
    flatten(
        planner,
        theirs,
        &[],
        0,
        &mut t,
        &mut original_trees,
        &mut budget,
    )?;
    let left = detect(planner, &b, &o, RenameSide::Target, &mut budget)?;
    let right = detect(planner, &b, &t, RenameSide::Source, &mut budget)?;
    if left.is_empty() && right.is_empty() {
        return Ok(RenameMerge {
            tree: planner.directory(Some(base), ours, theirs, &[], 0, false)?,
            comparison: None,
        });
    }
    let moves = join(planner, &b, &o, &t, &left, &right, &mut budget)?;
    // Complete preflight before rewriting any comparison tree. The maps below
    // are disposable metadata, never a catalog or a second authority source.
    align(planner, &mut b, &moves, &Moves::new(), &mut budget)?;
    align(planner, &mut o, &moves, &left, &mut budget)?;
    align(planner, &mut t, &moves, &right, &mut budget)?;
    let b = rebuild(planner, b, &original_trees, &mut budget)?;
    let o = rebuild(planner, o, &original_trees, &mut budget)?;
    let t = rebuild(planner, t, &original_trees, &mut budget)?;
    let tree = planner.directory(Some(b), o, t, &[], 0, false)?;
    if let Some(root) = tree {
        if planner.emitted_objects == planner.limits.max_objects {
            return Err(PreparationError::Budget("objects"));
        }
        retain_candidate_objects(planner, root, retained)?;
    }
    planner.source.checkpoint()?;
    Ok(RenameMerge {
        tree,
        comparison: Some([b, o, t]),
    })
}

fn flatten<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    root: GitOid,
    prefix: &[u8],
    depth: usize,
    flat: &mut Flat,
    originals: &mut BTreeSet<GitOid>,
    budget: &mut PathBudget,
) -> Result<(), PreparationError> {
    planner.source.checkpoint()?;
    if depth > planner.limits.max_depth {
        return Err(PreparationError::Budget("tree depth"));
    }
    let entries = planner.entries(Some(root))?;
    originals.insert(root);
    for entry in entries.values() {
        planner.source.checkpoint()?;
        let count = prefix
            .len()
            .checked_add(usize::from(!prefix.is_empty()))
            .and_then(|n| n.checked_add(entry.name.len()))
            .filter(|n| *n <= planner.limits.max_path_bytes)
            .ok_or(PreparationError::Budget("path bytes"))?;
        budget.charge(count)?;
        let mut path = Vec::new();
        path.try_reserve_exact(count)
            .map_err(|_| PreparationError::Budget("rename allocation"))?;
        path.extend_from_slice(prefix);
        if !prefix.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        if entry.mode == 0o040000 {
            flatten(
                planner,
                entry.oid,
                &path,
                depth + 1,
                flat,
                originals,
                budget,
            )?;
        }
        if flat.insert(path, entry.clone()).is_some() {
            return Err(PreparationError::InvalidTree);
        }
    }
    Ok(())
}

fn detect<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    side: &Flat,
    which: RenameSide,
    budget: &mut PathBudget,
) -> Result<Moves, PreparationError> {
    let mut deleted: BTreeMap<GitOid, Vec<&[u8]>> = BTreeMap::new();
    let mut added: BTreeMap<GitOid, Vec<&[u8]>> = BTreeMap::new();
    for (path, entry) in base {
        planner.source.checkpoint()?;
        if regular(entry) && !side.contains_key(path) {
            deleted.entry(entry.oid).or_default().push(path);
        }
    }
    for (path, entry) in side {
        planner.source.checkpoint()?;
        if regular(entry) && !base.contains_key(path) {
            added.entry(entry.oid).or_default().push(path);
        }
    }
    let mut moves = Moves::new();
    for (oid, old) in deleted {
        planner.source.checkpoint()?;
        let Some(new) = added.get(&oid) else {
            continue;
        };
        // Never choose a duplicate by path order, traversal order or score.
        if old.len() != 1 || new.len() != 1 {
            return Err(RenameRefusal::AmbiguousIdentity { side: which, oid }.into());
        }
        if moves.len() == MAX_RENAMES {
            return Err(PreparationError::Budget("renames"));
        }
        budget.charge(old[0].len() + new[0].len())?;
        moves.insert(old[0].to_vec(), new[0].to_vec());
    }
    Ok(moves)
}

fn join<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    base: &Flat,
    ours: &Flat,
    theirs: &Flat,
    left: &Moves,
    right: &Moves,
    budget: &mut PathBudget,
) -> Result<Moves, PreparationError> {
    let mut moves = Moves::new();
    let mut destinations = BTreeMap::new();
    for (from, to) in left.iter().chain(right) {
        planner.source.checkpoint()?;
        if moves.contains_key(from) {
            continue;
        }
        if moves.len() == MAX_RENAMES {
            return Err(PreparationError::Budget("renames"));
        }
        if let (Some(l), Some(r)) = (left.get(from), right.get(from))
            && l != r
        {
            return Err(RenameRefusal::Divergent {
                from: from.clone(),
                target: l.clone(),
                source: r.clone(),
            }
            .into());
        }
        if destinations.insert(to.clone(), from.clone()).is_some() {
            return Err(RenameRefusal::DestinationOccupied { path: to.clone() }.into());
        }
        for (flat, detected) in [(ours, left), (theirs, right)] {
            planner.source.checkpoint()?;
            if !detected.contains_key(from) {
                let Some(entry) = flat.get(from) else {
                    return Err(RenameRefusal::RenameDelete {
                        from: from.clone(),
                        to: to.clone(),
                    }
                    .into());
                };
                if !regular(entry) {
                    return Err(RenameRefusal::UnsupportedEntry { path: from.clone() }.into());
                }
                if flat.contains_key(to) {
                    return Err(RenameRefusal::DestinationOccupied { path: to.clone() }.into());
                }
            }
        }
        for flat in [base, ours, theirs] {
            let mut ancestor = parent(to);
            while !ancestor.is_empty() {
                planner.source.checkpoint()?;
                if flat
                    .get(ancestor)
                    .is_some_and(|entry| entry.mode != 0o040000)
                {
                    return Err(RenameRefusal::DestinationOccupied {
                        path: ancestor.to_vec(),
                    }
                    .into());
                }
                ancestor = parent(ancestor);
            }
            for path in [from.as_slice(), to.as_slice()] {
                if attributes(flat, path) {
                    return Err(RenameRefusal::AttributesRequireDriver {
                        path: path.to_vec(),
                    }
                    .into());
                }
            }
        }
        budget.charge(2 * (from.len() + to.len()))?;
        moves.insert(from.clone(), to.clone());
    }
    for to in destinations.keys() {
        let mut ancestor = parent(to);
        while !ancestor.is_empty() {
            planner.source.checkpoint()?;
            if destinations.contains_key(ancestor) {
                return Err(RenameRefusal::DestinationOccupied {
                    path: ancestor.to_vec(),
                }
                .into());
            }
            ancestor = parent(ancestor);
        }
    }
    Ok(moves)
}

fn attributes(flat: &Flat, path: &[u8]) -> bool {
    if basename(path) == b".gitattributes" {
        return true;
    }
    let mut directory = parent(path);
    loop {
        let mut key = directory.to_vec();
        if !key.is_empty() {
            key.push(b'/');
        }
        key.extend_from_slice(b".gitattributes");
        if flat.contains_key(&key) {
            return true;
        }
        if directory.is_empty() {
            return false;
        }
        directory = parent(directory);
    }
}

fn align<S: MergeObjectSource>(
    planner: &Planner<'_, S>,
    flat: &mut Flat,
    moves: &Moves,
    already: &Moves,
    budget: &mut PathBudget,
) -> Result<(), PreparationError> {
    for (from, to) in moves {
        planner.source.checkpoint()?;
        if already.contains_key(from) {
            continue;
        }
        let mut entry = flat.remove(from).ok_or(PreparationError::InvalidTree)?;
        if flat.contains_key(to) {
            return Err(RenameRefusal::DestinationOccupied { path: to.clone() }.into());
        }
        budget.charge(to.len() + basename(to).len())?;
        entry.name = basename(to).to_vec();
        flat.insert(to.clone(), entry);
    }
    // Remove only ancestors emptied by our moves. Unrelated explicit empty
    // trees survive, and another branch's new files keep their original paths.
    for from in moves.keys() {
        if already.contains_key(from) {
            continue;
        }
        let mut directory = parent(from);
        while !directory.is_empty() {
            planner.source.checkpoint()?;
            let mut prefix = directory.to_vec();
            prefix.push(b'/');
            let has_child = flat
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(path, _)| path.starts_with(&prefix));
            if has_child {
                break;
            }
            flat.remove(directory);
            directory = parent(directory);
        }
    }
    Ok(())
}

type Directories = BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, MergeEntry>>;
fn ensure_directory<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    directories: &mut Directories,
    path: &[u8],
    budget: &mut PathBudget,
) -> Result<(), PreparationError> {
    let depth = if path.is_empty() {
        0
    } else {
        path.split(|b| *b == b'/').count()
    };
    if depth > planner.limits.max_depth {
        return Err(PreparationError::Budget("tree depth"));
    }
    let mut path = path;
    loop {
        planner.source.checkpoint()?;
        if !directories.contains_key(path) {
            charge_entry(planner)?;
            budget.charge(path.len())?;
            directories.insert(path.to_vec(), BTreeMap::new());
        }
        if path.is_empty() {
            return Ok(());
        }
        path = parent(path);
    }
}

fn rebuild<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    flat: Flat,
    originals: &BTreeSet<GitOid>,
    budget: &mut PathBudget,
) -> Result<GitOid, PreparationError> {
    let mut directories = Directories::new();
    ensure_directory(planner, &mut directories, &[], budget)?;
    for (path, entry) in flat {
        planner.source.checkpoint()?;
        if entry.mode == 0o040000 {
            ensure_directory(planner, &mut directories, &path, budget)?;
        } else {
            ensure_directory(planner, &mut directories, parent(&path), budget)?;
            charge_entry(planner)?;
            budget.charge(entry.name.len())?;
            let children = directories
                .get_mut(parent(&path))
                .ok_or(PreparationError::InvalidTree)?;
            if children.insert(entry.name.clone(), entry).is_some() {
                return Err(PreparationError::InvalidTree);
            }
        }
    }
    // A prefix sorts before every descendant, so pop_last builds children
    // before parents without recursive allocation or platform path semantics.
    while let Some((path, children)) = directories.pop_last() {
        planner.source.checkpoint()?;
        let mut entries: Vec<_> = children.into_values().collect();
        entries.sort_by(|a, b| {
            a.name
                .iter()
                .copied()
                .chain(std::iter::once(if a.mode == 0o040000 { b'/' } else { 0 }))
                .cmp(
                    b.name
                        .iter()
                        .copied()
                        .chain(std::iter::once(if b.mode == 0o040000 { b'/' } else { 0 })),
                )
        });
        let mut body = Vec::new();
        for entry in &entries {
            planner.source.checkpoint()?;
            let mode = format!("{:o} ", entry.mode);
            let count = mode.len() + entry.name.len() + 1 + entry.oid.as_bytes().len();
            if body
                .len()
                .checked_add(count)
                .is_none_or(|n| n > planner.limits.max_output_bytes)
            {
                return Err(PreparationError::Budget("tree bytes"));
            }
            body.try_reserve(count)
                .map_err(|_| PreparationError::Budget("tree allocation"))?;
            body.extend_from_slice(mode.as_bytes());
            body.extend_from_slice(&entry.name);
            body.push(0);
            body.extend_from_slice(entry.oid.as_bytes());
        }
        let id = git_object_id(planner.format, GitObjectKind::Tree, &body);
        if !originals.contains(&id) {
            planner.emit(GitObjectKind::Tree, body)?;
            planner.remember_tree(id, entries)?;
        }
        if path.is_empty() {
            return Ok(id);
        }
        let children = directories
            .get_mut(parent(&path))
            .ok_or(PreparationError::InvalidTree)?;
        let entry = MergeEntry {
            name: basename(&path).to_vec(),
            mode: 0o040000,
            oid: id,
        };
        if children.insert(entry.name.clone(), entry).is_some() {
            return Err(RenameRefusal::DestinationOccupied { path }.into());
        }
    }
    Err(PreparationError::InvalidTree)
}

pub(super) fn retain_candidate_objects<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    root: GitOid,
    retained: &BTreeSet<GitOid>,
) -> Result<(), PreparationError> {
    let mut pending = vec![root];
    let mut keep = BTreeSet::new();
    while let Some(id) = pending.pop() {
        planner.source.checkpoint()?;
        if retained.contains(&id) || !planner.objects.contains_key(&id) || !keep.insert(id) {
            continue;
        }
        if planner.objects[&id].kind == GitObjectKind::Tree {
            let entries = planner
                .trees
                .get(&id)
                .ok_or(PreparationError::InvalidTree)?;
            planner.entries = planner
                .entries
                .checked_add(entries.len())
                .filter(|count| *count <= planner.limits.max_tree_entries)
                .ok_or(PreparationError::Budget("tree entries"))?;
            for entry in entries.values() {
                planner.source.checkpoint()?;
                pending.push(entry.oid);
            }
        }
    }
    planner
        .objects
        .retain(|id, _| retained.contains(id) || keep.contains(id));
    // Deliberately do not refund construction bytes or object/tree work.
    Ok(())
}

#[cfg(test)]
mod tests;
