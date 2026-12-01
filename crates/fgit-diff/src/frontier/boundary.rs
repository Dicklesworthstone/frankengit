//! Incomparability proofs using only parent identities already read.
use std::collections::{BTreeMap, btree_map::Entry};

use super::{CANDIDATE, CommitGraph, DOMINATED, Frontier, MergeBaseError};

impl<G: CommitGraph> Frontier<'_, G> {
    /// A read commit already authenticates its parent identities, even when
    /// their bodies have not been discovered. Summarize those known edges
    /// once, sharing repeated ancestry between every surviving candidate.
    /// Equal summaries prove equal unexplored boundaries. Different summary
    /// shapes may still denote the same set; the bounded original walk can
    /// prove those cases without making summary equality a requirement.
    pub(super) fn shared_boundary<F>(
        &self,
        candidates: &[usize],
        graph_size: usize,
        checkpoint: &mut F,
    ) -> Result<bool, MergeBaseError<G::CommitId, G::Error>>
    where
        F: FnMut() -> Result<(), G::Error>,
    {
        if self.summarized_boundary(candidates, checkpoint)? {
            return Ok(true);
        }
        self.walked_boundary(candidates, graph_size, checkpoint)
    }

    /// A summary is an interned expression denoting a set of unread parent
    /// identities: zero is empty, an unread identity is a distinct leaf, and
    /// an expanded expression is the union of its distinct nonempty children.
    /// Equal expressions always denote equal sets; associatively different
    /// expressions may conservatively miss the proof. No hash or order hint
    /// participates in equality.
    ///
    /// The iterative postorder visits each admitted commit and parent edge at
    /// most twice, independently of the number of candidates. Interned union
    /// children and unread-identity entries total at most the admitted edges.
    /// Ordered maps and per-node sorting add logarithmic comparison work;
    /// storage and cancellation probes remain linear in the admitted graph.
    fn summarized_boundary<F>(
        &self,
        candidates: &[usize],
        checkpoint: &mut F,
    ) -> Result<bool, MergeBaseError<G::CommitId, G::Error>>
    where
        F: FnMut() -> Result<(), G::Error>,
    {
        let mut summaries = vec![None; self.identities.len()];
        let mut visiting = vec![false; self.identities.len()];
        let mut unread = BTreeMap::new();
        let mut unions = BTreeMap::new();
        let mut next_summary = 1_usize;
        let mut first = None;
        let mut stack = Vec::new();
        for &start in candidates {
            checkpoint().map_err(MergeBaseError::Source)?;
            if self.marks[start] & DOMINATED != 0 {
                continue;
            }
            visiting[start] = true;
            stack.push((start, 0));
            while let Some((node, next_parent)) = stack.pop() {
                checkpoint().map_err(MergeBaseError::Source)?;
                if let Some(parent) = self.parents[node].get(next_parent) {
                    stack.push((node, next_parent + 1));
                    if let Some(&ordinal) = self.ordinals.get(parent) {
                        // A known path to another surviving candidate, or a
                        // cycle in these edges, cannot justify early return.
                        if self.marks[ordinal] & (CANDIDATE | DOMINATED) == CANDIDATE
                            || visiting[ordinal]
                        {
                            return Ok(false);
                        }
                        if summaries[ordinal].is_none() {
                            visiting[ordinal] = true;
                            stack.push((ordinal, 0));
                        }
                    } else if let Entry::Vacant(entry) = unread.entry(parent) {
                        entry.insert(next_summary);
                        next_summary += 1;
                    }
                    continue;
                }
                let mut children = Vec::with_capacity(self.parents[node].len());
                for parent in &self.parents[node] {
                    checkpoint().map_err(MergeBaseError::Source)?;
                    let summary = if let Some(&ordinal) = self.ordinals.get(parent) {
                        summaries[ordinal]
                    } else {
                        unread.get(parent).copied()
                    }
                    .ok_or(MergeBaseError::GraphClosureViolation)?;
                    if summary != 0 {
                        children.push(summary);
                    }
                }
                children.sort_unstable();
                children.dedup();
                let summary = match children.as_slice() {
                    [] => 0,
                    [only] => *only,
                    _ => match unions.entry(children) {
                        Entry::Occupied(entry) => *entry.get(),
                        Entry::Vacant(entry) => {
                            entry.insert(next_summary);
                            next_summary += 1;
                            next_summary - 1
                        }
                    },
                };
                summaries[node] = Some(summary);
                visiting[node] = false;
            }
            let summary = summaries[start].ok_or(MergeBaseError::GraphClosureViolation)?;
            if *first.get_or_insert(summary) != summary {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Walk from each surviving candidate to its first unexpanded ancestors.
    /// If another candidate is reachable along known edges the proof fails.
    /// Otherwise any path to another candidate must cross an unexpanded node.
    /// When each candidate has exactly the same set of such nodes, every one
    /// of them is already its strict ancestor. A path back would be a cycle.
    /// The caller separately checks the expanded graph for cycles.
    fn walked_boundary<F>(
        &self,
        candidates: &[usize],
        graph_size: usize,
        checkpoint: &mut F,
    ) -> Result<bool, MergeBaseError<G::CommitId, G::Error>>
    where
        F: FnMut() -> Result<(), G::Error>,
    {
        let mut visited_from = vec![None; self.identities.len()];
        let mut first_boundary = vec![false; self.identities.len()];
        let mut first_count = None;
        let mut stack = Vec::new();
        // Two full walks always fit. More candidates can often be checked
        // within the same allowance, particularly when their bases are recent.
        let mut remaining = graph_size.saturating_mul(2);
        for &start in candidates {
            checkpoint().map_err(MergeBaseError::Source)?;
            if self.marks[start] & DOMINATED != 0 {
                continue;
            }
            let mut count = 0_usize;
            visited_from[start] = Some(start);
            stack.push(start);
            while let Some(node) = stack.pop() {
                checkpoint().map_err(MergeBaseError::Source)?;
                let parents = self.expanded[node].then_some(&self.parents[node]);
                let cost = 1 + parents.map_or(0, Vec::len);
                let Some(left) = remaining.checked_sub(cost) else {
                    return Ok(false);
                };
                remaining = left;
                if node != start && self.marks[node] & (CANDIDATE | DOMINATED) == CANDIDATE {
                    return Ok(false);
                }
                if let Some(parents) = parents {
                    for parent in parents {
                        checkpoint().map_err(MergeBaseError::Source)?;
                        let ordinal = self.ordinals[parent];
                        if visited_from[ordinal] != Some(start) {
                            visited_from[ordinal] = Some(start);
                            stack.push(ordinal);
                        }
                    }
                } else {
                    if first_count.is_some() && !first_boundary[node] {
                        return Ok(false);
                    }
                    first_boundary[node] = true;
                    count += 1;
                }
            }
            if *first_count.get_or_insert(count) != count {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
