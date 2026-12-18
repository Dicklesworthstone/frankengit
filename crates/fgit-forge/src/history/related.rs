//! Deterministic, advisory file relationships from exact first-parent changes.
//!
//! A commit contributes once when at least one seed leaf changes. Its other
//! changed leaves are candidates only if they are regular files at the selected
//! tip. Root commits compare against an empty tree. No rename, copy, semantic,
//! authorship or causal inference is made, and no blob body is read.
//!
//! The source owner must authorize the selected history and verify native
//! object identities before returning metadata. These results cannot grant
//! access, select another source generation or authorize a repository effect.

use super::{HistoryError, HistoryLimits, HistorySource, charge, check_oid, valid_path};
use crate::preparation::CommitInput;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::sync::Arc;

mod trees;
use trees::{Candidate, Changes, Tree};

pub const PROFILE: &str = "source-first-parent-cochange-v1";
pub const MAX_SEEDS: usize = 16;
pub const MAX_COMMITS: usize = 100;
pub const MAX_RESULTS: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelatedOptions {
    /// Exact raw leaf paths, not prefixes. Missing/deleted seeds are permitted
    /// for historical discovery; directory-only changes do not match a seed.
    /// At most 16 input paths, each at most 4,096 bytes; duplicates normalize.
    pub seed_paths: Vec<Vec<u8>>,
    /// Analyzed commits, newest first. The oldest comparison may additionally
    /// read its first parent, charged to the original history limits.
    pub max_commits: usize,
    pub max_results: usize,
    pub limits: HistoryLimits,
}

impl Default for RelatedOptions {
    fn default() -> Self {
        Self {
            seed_paths: Vec::new(),
            max_commits: 64,
            max_results: 10,
            limits: HistoryLimits::default(),
        }
    }
}

impl RelatedOptions {
    pub fn validate(&self) -> Result<(), HistoryError> {
        self.limits.validate()?;
        if self.seed_paths.is_empty()
            || self.seed_paths.len() > MAX_SEEDS
            || self.seed_paths.iter().any(|path| !valid_path(path))
            || !(1..=MAX_COMMITS).contains(&self.max_commits)
            || !(1..=MAX_RESULTS).contains(&self.max_results)
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelatedFile {
    pub path: Vec<u8>,
    /// Exact regular/executable file identity and mode at the selected tip.
    pub blob: GitOid,
    pub mode: u32,
    /// Count of contributing commits, not seed matches or causal relevance.
    pub shared_commits: usize,
    /// Complete supporting IDs, newest-to-oldest in the analyzed first-parent
    /// order. There is exactly one ID per counted commit, never a capped sample.
    pub witness_commits: Vec<GitOid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelatedReport {
    pub tip: GitOid,
    pub tree: GitOid,
    pub seed_paths: Vec<Vec<u8>>,
    /// Descending shared-commit count, then ascending raw path.
    pub files: Vec<RelatedFile>,
    /// Current qualifying files before selecting the max_results prefix.
    pub total_related_files: usize,
    pub analyzed_commits: usize,
    pub visited_commits: usize,
    /// Distinct tree metadata loads; cached lookups still consume work units.
    pub visited_trees: usize,
    pub visited_tree_entries: usize,
    /// Commit, header, tree-entry, path, comparison and ranking operations.
    /// Bounded by HistoryLimits::max_diff_work, not an elapsed-time measure.
    pub work_units: usize,
    /// True only when the analyzed window includes the root commit. Result
    /// truncation is separate: files.len() can be below total_related_files.
    pub history_complete: bool,
}

struct Walker<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    limits: HistoryLimits,
    commits: BTreeMap<GitOid, CommitInput>,
    trees: BTreeMap<GitOid, Arc<Tree>>,
    tree_entries: usize,
    parent_edges: usize,
    metadata_bytes: usize,
    cached_bytes: usize,
    work_units: usize,
}

impl<S: HistorySource> Walker<'_, S> {
    fn step(&mut self) -> Result<(), HistoryError> {
        self.source.checkpoint()?;
        charge(
            &mut self.work_units,
            1,
            self.limits.max_diff_work,
            "related work",
        )
    }

    fn retain(&mut self, bytes: usize) -> Result<(), HistoryError> {
        charge(
            &mut self.cached_bytes,
            bytes,
            self.limits.max_cached_bytes,
            "related metadata",
        )
    }

    fn commit(&mut self, id: GitOid) -> Result<CommitInput, HistoryError> {
        self.step()?;
        check_oid(self.format, id)?;
        if let Some(commit) = self.commits.get(&id) {
            return Ok(commit.clone());
        }
        if self.commits.len() >= self.limits.max_commits {
            return Err(HistoryError::Budget("commits"));
        }
        // The selected source must enforce this per-body bound before reading,
        // independently of the larger tree metadata read bound.
        let body = self.source.commit_body(id)?;
        self.source.checkpoint()?;
        if body.len() > 64 * 1024 {
            return Err(HistoryError::Budget("commit metadata"));
        }
        charge(
            &mut self.metadata_bytes,
            body.len(),
            self.limits.max_metadata_bytes,
            "metadata bytes",
        )?;
        if git_object_id(self.format, GitObjectKind::Commit, &body) != id {
            return Err(HistoryError::InvalidObject(id));
        }
        let commit = self.source.commit(id)?;
        self.step()?;
        check_oid(self.format, commit.tree)?;
        charge(
            &mut self.parent_edges,
            commit.parents.len(),
            self.limits.max_edges,
            "commit edges",
        )?;
        for parent in &commit.parents {
            self.step()?;
            check_oid(self.format, *parent)?;
        }
        // The two adapter methods must describe the SAME original object.
        // This cross-check is not a substitute for the source's full parser.
        self.match_headers(id, &body, &commit)?;
        let bytes = commit
            .parents
            .len()
            .checked_mul(size_of::<GitOid>())
            .and_then(|n| n.checked_add(size_of::<(GitOid, CommitInput)>()))
            .ok_or(HistoryError::Budget("related metadata"))?;
        self.retain(bytes)?;
        self.commits.insert(id, commit.clone());
        Ok(commit)
    }

    fn match_headers(
        &mut self,
        id: GitOid,
        body: &[u8],
        commit: &CommitInput,
    ) -> Result<(), HistoryError> {
        let mut tree = None;
        let mut parent = 0;
        let mut reference_header = false;
        for line in body
            .split(|byte| *byte == b'\n')
            .take_while(|line| !line.is_empty())
        {
            self.step()?;
            if line.starts_with(b" ") {
                if reference_header {
                    return Err(HistoryError::InvalidObject(id));
                }
                continue;
            }
            reference_header = false;
            let oid = |bytes: &[u8]| {
                let hex_len = self.format.digest_len() * 2;
                let mut lower = [0_u8; 64];
                if hex_len > lower.len() || bytes.len() != hex_len {
                    return Err(HistoryError::InvalidObject(id));
                }
                for (dst, &src) in lower[..hex_len].iter_mut().zip(bytes.iter()) {
                    *dst = src.to_ascii_lowercase();
                }
                std::str::from_utf8(&lower[..hex_len])
                    .ok()
                    .and_then(|value| GitOid::from_hex(self.format, value).ok())
                    .ok_or(HistoryError::InvalidObject(id))
            };
            if let Some(value) = line.strip_prefix(b"tree ") {
                if tree.replace(oid(value)?).is_some() {
                    return Err(HistoryError::InvalidObject(id));
                }
                reference_header = true;
            } else if let Some(value) = line.strip_prefix(b"parent ") {
                if commit.parents.get(parent).copied() != Some(oid(value)?) {
                    return Err(HistoryError::InvalidObject(id));
                }
                parent += 1;
                reference_header = true;
            }
        }
        if tree != Some(commit.tree) || parent != commit.parents.len() {
            return Err(HistoryError::InvalidObject(id));
        }
        Ok(())
    }
}

/// Find exact co-changed current files in a bounded recent first-parent window.
/// The current source, all comparisons, and all witnesses share one original
/// budget. An exhausted/cancelled/malformed read returns no partial report.
pub fn related_source(
    source: &impl HistorySource,
    format: GitHashAlgorithm,
    tip: GitOid,
    options: &RelatedOptions,
) -> Result<RelatedReport, HistoryError> {
    options.validate()?;
    source.checkpoint()?;
    check_oid(format, tip)?;
    let mut walker = Walker {
        source,
        format,
        limits: options.limits,
        commits: BTreeMap::new(),
        trees: BTreeMap::new(),
        tree_entries: 0,
        parent_edges: 0,
        metadata_bytes: 0,
        cached_bytes: 0,
        work_units: 0,
    };
    let seed_bytes = options.seed_paths.iter().try_fold(0usize, |total, path| {
        total
            .checked_add(path.len() + size_of::<Vec<u8>>())
            .ok_or(HistoryError::Budget("related metadata"))
    })?;
    walker.retain(seed_bytes)?;
    let seeds: BTreeSet<_> = options.seed_paths.iter().cloned().collect();
    let tree = walker.commit(tip)?.tree;
    let mut current = Some(tip);
    let mut seen = BTreeSet::new();
    let mut candidates = BTreeMap::<Vec<u8>, Candidate>::new();
    let mut analyzed = 0;
    while analyzed < options.max_commits {
        let Some(id) = current else { break };
        walker.step()?;
        charge(
            &mut analyzed,
            1,
            options.limits.max_comparisons,
            "comparisons",
        )?;
        if !seen.insert(id) {
            return Err(HistoryError::CyclicHistory);
        }
        let commit = walker.commit(id)?;
        let parent = commit.parents.first().copied();
        if parent.is_some_and(|parent| seen.contains(&parent)) {
            return Err(HistoryError::CyclicHistory);
        }
        let before = parent
            .map(|parent| walker.commit(parent).map(|value| value.tree))
            .transpose()?;
        if walker.seeds_changed(before, commit.tree, &seeds)? {
            let mut changes = Changes::new(tree, id, &seeds, &mut candidates);
            walker.changed(before, Some(commit.tree), &[], &mut changes)?;
        }
        current = parent;
    }
    let total_related_files = candidates.len();
    walker.retain(options.max_results * size_of::<RelatedFile>())?;
    let mut files: Vec<RelatedFile> = Vec::with_capacity(options.max_results);
    for (path, candidate) in candidates {
        let file = RelatedFile {
            path,
            blob: candidate.entry.oid,
            mode: candidate.entry.mode,
            shared_commits: candidate.witnesses.len(),
            witness_commits: candidate.witnesses,
        };
        let mut at = 0;
        while let Some(other) = files.get(at) {
            walker.step()?;
            if file.shared_commits > other.shared_commits
                || (file.shared_commits == other.shared_commits && file.path < other.path)
            {
                break;
            }
            at += 1;
        }
        if at < options.max_results {
            if files.len() == options.max_results {
                files.pop();
            }
            files.insert(at, file);
        }
    }
    walker.step()?;
    Ok(RelatedReport {
        tip,
        tree,
        seed_paths: seeds.into_iter().collect(),
        files,
        total_related_files,
        analyzed_commits: analyzed,
        visited_commits: walker.commits.len(),
        visited_trees: walker.trees.len(),
        visited_tree_entries: walker.tree_entries,
        work_units: walker.work_units,
        history_complete: current.is_none(),
    })
}

#[cfg(test)]
mod tests;
