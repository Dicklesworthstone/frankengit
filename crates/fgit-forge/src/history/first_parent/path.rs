//! Recent exact-path changes without reading the complete ancestor graph.
//!
//! Offsets count evaluated first-parent positions, including nonmatching
//! commits. Every request re-walks its authenticated tip; a cursor never grants
//! an object read. The first parent needed to compare the last evaluated
//! commit is a charged lookahead, not a claim that the root was evaluated.

use super::super::{
    HistoryCommit, HistoryError, HistoryLimits, HistorySource, LogOptions, charge, check_oid,
    path::Paths, valid_path,
};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId};
use std::collections::BTreeSet;

mod cursor;

/// Includes hex expansion of the maximum 4,096-byte path and 1,024-byte ref.
pub const MAX_FIRST_PARENT_PATH_CURSOR_BYTES: usize = 12 * 1024;

/// Exact selection preconditions. The node separately authenticates the head,
/// reference and visible tip before traversal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentPathCursor {
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub tip: GitOid,
    pub path: Vec<u8>,
    /// Number of already evaluated first-parent positions, not path matches.
    pub after: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentPathOptions {
    pub path: Vec<u8>,
    pub cursor: Option<FirstParentPathCursor>,
    pub limit: usize,
    pub limits: HistoryLimits,
}

impl Default for FirstParentPathOptions {
    fn default() -> Self {
        Self {
            path: Vec::new(),
            cursor: None,
            limit: 50,
            limits: HistoryLimits::default(),
        }
    }
}

impl FirstParentPathOptions {
    pub fn validate(&self) -> Result<(), HistoryError> {
        self.log_options().validate()?;
        if !valid_path(&self.path)
            || self.cursor.as_ref().is_some_and(|cursor| {
                cursor.after == 0 || cursor.tip.is_zero() || cursor.path != self.path
            })
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }

    #[must_use]
    pub fn log_options(&self) -> LogOptions {
        LogOptions {
            after: self.cursor.as_ref().map_or(0, |cursor| cursor.after),
            limit: self.limit,
            limits: self.limits,
        }
    }
}

/// A complete requested page of matching commits, or all remaining matches
/// when the root was evaluated. No total-history count is inferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirstParentPathPage {
    pub tip: GitOid,
    pub path: Vec<u8>,
    pub after: usize,
    pub next_after: Option<usize>,
    pub root_reached: bool,
    pub commits: Vec<HistoryCommit>,
    /// Skipped prefix, evaluated positions, and any one parent lookahead.
    pub visited_commits: usize,
    /// Every parent header in every visited commit, including side parents.
    pub visited_parent_edges: usize,
    pub metadata_bytes: usize,
    /// Evaluated positions after `after`, including nonmatches.
    pub scanned_commits: usize,
    pub tree_entries: usize,
    /// Logical payload retained by the shared exact-path selection cache.
    pub cached_bytes: usize,
}

impl FirstParentPathPage {
    #[must_use]
    pub fn continuation(
        &self,
        source_head: RepositoryAuthorityHeadId,
        reference: &RefName,
    ) -> Option<FirstParentPathCursor> {
        self.next_after.map(|after| FirstParentPathCursor {
            source_head,
            reference: reference.clone(),
            tip: self.tip,
            path: self.path.clone(),
            after,
        })
    }

    /// Defensive response validation shared by native interface adapters.
    /// Object selection and first-parent membership still belong to the
    /// authenticated traversal; response fields are not ancestry authority.
    pub fn validate(&self, options: &FirstParentPathOptions) -> Result<(), HistoryError> {
        options.validate()?;
        let format = self.tip.algorithm();
        check_oid(format, self.tip)?;
        let end = self
            .after
            .checked_add(self.scanned_commits)
            .ok_or(HistoryError::InvalidOptions)?;
        let visited = end
            .checked_add(usize::from(!self.root_reached))
            .ok_or(HistoryError::InvalidOptions)?;
        let limits = options.limits;
        if self.path != options.path
            || self.after != options.log_options().after
            || options
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.tip != self.tip)
            || self.visited_commits != visited
            || self.visited_commits == 0
            || self.visited_commits > limits.max_commits
            || self.visited_parent_edges > limits.max_edges
            || self.visited_parent_edges < self.visited_commits - 1
            || self.metadata_bytes == 0
            || self.metadata_bytes > limits.max_metadata_bytes
            || self.tree_entries > limits.max_tree_entries
            || self.cached_bytes > limits.max_cached_bytes
            || self.commits.len() > options.limit
            || self.commits.len() > self.scanned_commits
            || (!self.root_reached && self.commits.len() != options.limit)
            || self.next_after != (!self.root_reached).then_some(end)
            || (self.scanned_commits == 0 && (!self.root_reached || self.after == 0))
            || (self.scanned_commits > 0 && self.cached_bytes == 0)
        {
            return Err(HistoryError::InvalidOptions);
        }
        let mut seen = BTreeSet::new();
        let mut bytes = 0;
        let mut edges = 0;
        for commit in &self.commits {
            check_oid(format, commit.id)?;
            check_oid(format, commit.tree)?;
            if commit.body.len() > 64 * 1024
                || !seen.insert(commit.id)
                || git_object_id(format, GitObjectKind::Commit, &commit.body) != commit.id
            {
                return Err(HistoryError::InvalidObject(commit.id));
            }
            charge(
                &mut bytes,
                commit.body.len(),
                self.metadata_bytes,
                "metadata bytes",
            )?;
            charge(
                &mut edges,
                commit.parents.len(),
                self.visited_parent_edges,
                "commit edges",
            )?;
            for parent in &commit.parents {
                check_oid(format, *parent)?;
            }
            // Matches may be separated by omitted commits, but a first parent
            // can never point backwards to this or an earlier returned row.
            if commit
                .parents
                .first()
                .is_some_and(|parent| seen.contains(parent))
            {
                return Err(HistoryError::CyclicHistory);
            }
            if commit.parents.is_empty()
                && (!self.root_reached
                    || self.commits.last().map(|last| last.id) != Some(commit.id))
            {
                return Err(HistoryError::InvalidOptions);
            }
        }
        if self.after == 0
            && self.commits.len() == self.scanned_commits
            && self.commits.first().map(|commit| commit.id) != Some(self.tip)
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

struct Walk<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    limits: HistoryLimits,
    seen: BTreeSet<GitOid>,
    edges: usize,
    bytes: usize,
}

impl<S: HistorySource> Walk<'_, S> {
    fn read(&mut self, id: GitOid) -> Result<HistoryCommit, HistoryError> {
        self.source.checkpoint()?;
        check_oid(self.format, id)?;
        if self.seen.contains(&id) {
            return Err(HistoryError::CyclicHistory);
        }
        if self.seen.len() >= self.limits.max_commits {
            return Err(HistoryError::Budget("commits"));
        }
        // The source owner bounds allocation and authenticates the selected
        // native commit before returning either representation.
        let body = self.source.commit_body(id)?;
        self.source.checkpoint()?;
        if body.len() > 64 * 1024 {
            return Err(HistoryError::Budget("commit metadata"));
        }
        charge(
            &mut self.bytes,
            body.len(),
            self.limits.max_metadata_bytes,
            "metadata bytes",
        )?;
        if git_object_id(self.format, GitObjectKind::Commit, &body) != id {
            return Err(HistoryError::InvalidObject(id));
        }
        let commit = self.source.commit(id)?;
        self.source.checkpoint()?;
        check_oid(self.format, commit.tree)?;
        charge(
            &mut self.edges,
            commit.parents.len(),
            self.limits.max_edges,
            "commit edges",
        )?;
        for parent in &commit.parents {
            self.source.checkpoint()?;
            check_oid(self.format, *parent)?;
        }
        self.seen.insert(id);
        if commit
            .parents
            .first()
            .is_some_and(|parent| self.seen.contains(parent))
        {
            return Err(HistoryError::CyclicHistory);
        }
        Ok(HistoryCommit {
            id,
            tree: commit.tree,
            parents: commit.parents,
            body,
        })
    }
}

/// Compare exact `(mode, native object ID)` entries against only the stored
/// first parent. A root matches iff its path exists. Directories compare their
/// subtree IDs; symlinks and gitlinks stay opaque, with no blob reads.
///
/// The skipped prefix and parent lookahead share all per-call budgets with the
/// page. A sparse path or a deep cursor can exhaust those budgets; no successful
/// partial page, fabricated no-match result, or total count is returned.
pub fn first_parent_path_history(
    source: &impl HistorySource,
    format: GitHashAlgorithm,
    tip: GitOid,
    options: &FirstParentPathOptions,
) -> Result<FirstParentPathPage, HistoryError> {
    options.validate()?;
    check_oid(format, tip)?;
    if options
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.tip != tip)
    {
        return Err(HistoryError::InvalidOptions);
    }
    let after = options.log_options().after;
    let mut walk = Walk {
        source,
        format,
        limits: options.limits,
        seen: BTreeSet::new(),
        edges: 0,
        bytes: 0,
    };
    let mut next = Some(tip);
    for _ in 0..after {
        let id = next.ok_or(HistoryError::LineRange)?;
        next = walk.read(id)?.parents.first().copied();
    }
    let mut current = next.map(|id| walk.read(id)).transpose()?;
    let mut paths = Paths::new(source, format, &options.path, options.limits);
    let mut commits = Vec::with_capacity(options.limit);
    let mut scanned = 0;
    let root_reached;
    loop {
        source.checkpoint()?;
        let Some(commit) = current else {
            root_reached = true;
            break;
        };
        let selected = paths.select(commit.tree)?;
        let parent = commit
            .parents
            .first()
            .copied()
            .map(|id| walk.read(id))
            .transpose()?;
        let changed = if let Some(parent) = &parent {
            selected != paths.select(parent.tree)?
        } else {
            selected.is_some()
        };
        scanned += 1;
        if changed {
            commits.push(commit);
        }
        if commits.len() == options.limit {
            root_reached = parent.is_none();
            break;
        }
        current = parent;
    }
    source.checkpoint()?;
    let page = FirstParentPathPage {
        tip,
        path: options.path.clone(),
        after,
        next_after: (!root_reached).then_some(after + scanned),
        root_reached,
        commits,
        visited_commits: walk.seen.len(),
        visited_parent_edges: walk.edges,
        metadata_bytes: walk.bytes,
        scanned_commits: scanned,
        tree_entries: paths.tree_entries(),
        cached_bytes: paths.cached_bytes(),
    };
    page.validate(options)?;
    source.checkpoint()?;
    Ok(page)
}

#[cfg(test)]
mod tests;
