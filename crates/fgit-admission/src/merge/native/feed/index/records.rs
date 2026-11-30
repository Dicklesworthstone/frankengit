//! Immutable event coordinates with bounded append work.
//!
//! Full blocks form a binary-counter forest: every tree has a power-of-two
//! number of blocks, and its children have equal size. Appending shares those
//! blocks and copies only the incomplete tail and logarithmically many roots.
//! The balanced shape also bounds recursive destruction; there is no chain of
//! one Arc node per publication. No event payload or authority lives here.

use std::sync::Arc;

use super::{AdmissionError, PageRecord, RefusalCode, checkpoint, history, unavailable};

const BLOCK_ROWS: usize = 256;
const STACK_CAPACITY: usize = usize::BITS as usize;
// In addition to the owned values, charge a conservative allowance for each
// allocation's bookkeeping/alignment and each Arc's reference-count header.
// This is a cache-custody bound, not a claim about total allocator/process RSS.
const ALLOCATION_ALLOWANCE: usize = 64;

#[derive(Debug)]
enum Contents {
    Leaf(Box<[PageRecord]>),
    Branch { left: Arc<Tree>, right: Arc<Tree> },
}

#[derive(Debug)]
struct Tree {
    rows: usize,
    last_sequence: u64,
    contents: Contents,
}

/// Forest roots are chronological and decrease in size; the tail has fewer
/// than BLOCK_ROWS rows. Boxes make retained capacity independent of how many
/// catch-up calls constructed the same sequence of coordinates.
#[derive(Debug, Default)]
pub(super) struct RecordIndex {
    forest: Box<[Arc<Tree>]>,
    tail: Box<[PageRecord]>,
    len: usize,
}

impl RecordIndex {
    pub(super) const fn len(&self) -> usize {
        self.len
    }

    /// Includes every allocation reachable from one view, even when a prior
    /// view shares it. Full forests contain 2*blocks-popcount(blocks) nodes.
    pub(super) fn bytes_for_rows(rows: usize) -> Result<usize, AdmissionError> {
        if rows > history::Limits::DEFAULT.records {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        let blocks = rows / BLOCK_ROWS;
        let roots = blocks.count_ones() as usize;
        let nodes = blocks
            .checked_mul(2)
            .and_then(|twice| twice.checked_sub(roots))
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let mut bytes = 0;
        charge(&mut bytes, rows, std::mem::size_of::<PageRecord>())?;
        charge(
            &mut bytes,
            nodes,
            std::mem::size_of::<Tree>() + ALLOCATION_ALLOWANCE,
        )?;
        charge(&mut bytes, blocks, ALLOCATION_ALLOWANCE)?;
        charge(&mut bytes, roots, std::mem::size_of::<Arc<Tree>>())?;
        charge(&mut bytes, usize::from(roots != 0), ALLOCATION_ALLOWANCE)?;
        charge(
            &mut bytes,
            usize::from(!rows.is_multiple_of(BLOCK_ROWS)),
            ALLOCATION_ALLOWANCE,
        )?;
        Ok(bytes)
    }

    pub(super) fn retained_bytes(&self) -> usize {
        // Constructors enforce the record ceiling and this exact arithmetic.
        // Should an internal invariant ever fail, the host cannot retain the
        // index under a finite cache budget.
        Self::bytes_for_rows(self.len).unwrap_or(usize::MAX)
    }

    /// Only admission's verified, strictly increasing nonempty-event rows enter
    /// this private constructor. A refusal/cancellation leaves the prefix intact.
    pub(super) fn append<C, I>(
        prefix: Option<&Self>,
        additional: I,
        additional_count: usize,
        cancelled: &C,
    ) -> Result<Self, AdmissionError>
    where
        C: Fn() -> bool,
        I: Iterator<Item = PageRecord>,
    {
        checkpoint(cancelled)?;
        let len = prefix
            .map_or(0, Self::len)
            .checked_add(additional_count)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        Self::bytes_for_rows(len)?;
        let blocks = len / BLOCK_ROWS;
        // During a binary carry, intermediate root counts may exceed the
        // final popcount. This finite logarithmic capacity covers all of them.
        let root_capacity = (usize::BITS - blocks.leading_zeros()) as usize;
        let mut forest = Vec::new();
        forest
            .try_reserve_exact(root_capacity)
            .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let mut tail = Vec::new();
        let prefix_tail = prefix.map_or(&[][..], |index| index.tail.as_ref());
        tail.try_reserve_exact(BLOCK_ROWS.min(prefix_tail.len() + additional_count))
            .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        if let Some(prefix) = prefix {
            for root in &prefix.forest {
                checkpoint(cancelled)?;
                forest.push(Arc::clone(root));
            }
            for record in &prefix.tail {
                checkpoint(cancelled)?;
                tail.push(*record);
            }
        }
        let mut last_sequence = tail
            .last()
            .map(|record| record.sequence)
            .or_else(|| forest.last().map(|root| root.last_sequence));
        let mut appended = 0;
        for record in additional {
            checkpoint(cancelled)?;
            if appended == additional_count
                || record.sequence == 0
                || last_sequence.is_some_and(|last| last >= record.sequence)
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            if tail.capacity() == 0 {
                tail.try_reserve_exact(BLOCK_ROWS.min(additional_count - appended))
                    .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            }
            last_sequence = Some(record.sequence);
            tail.push(record);
            appended += 1;
            if tail.len() == BLOCK_ROWS {
                let mut root = Arc::new(Tree {
                    rows: BLOCK_ROWS,
                    last_sequence: record.sequence,
                    contents: Contents::Leaf(std::mem::take(&mut tail).into_boxed_slice()),
                });
                while forest.last().is_some_and(|last| last.rows == root.rows) {
                    checkpoint(cancelled)?;
                    let left = forest
                        .pop()
                        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
                    root = Arc::new(Tree {
                        rows: left.rows + root.rows,
                        last_sequence: root.last_sequence,
                        contents: Contents::Branch { left, right: root },
                    });
                }
                forest.push(root);
            }
        }
        if appended != additional_count {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        checkpoint(cancelled)?;
        Ok(Self {
            forest: forest.into_boxed_slice(),
            tail: tail.into_boxed_slice(),
            len,
        })
    }

    /// Seek an exact committed sequence, never a lower-bound approximation:
    /// empty-event commits create gaps which cannot name a valid event cursor.
    pub(super) fn iter_from(&self, sequence: Option<u64>) -> Result<Records<'_>, AdmissionError> {
        let mut records = Records {
            roots: self.forest.iter(),
            pending: [None; STACK_CAPACITY],
            depth: 0,
            leaf: [].iter(),
            tail: Some(&self.tail),
        };
        let Some(sequence) = sequence else {
            return Ok(records);
        };
        let root = self
            .forest
            .partition_point(|tree| tree.last_sequence < sequence);
        if let Some(tree) = self.forest.get(root) {
            records.roots = self.forest[root + 1..].iter();
            let mut tree = tree.as_ref();
            loop {
                match &tree.contents {
                    Contents::Leaf(rows) => {
                        let start = exact_position(rows, sequence)?;
                        records.leaf = rows[start..].iter();
                        break;
                    }
                    Contents::Branch { left, right } => {
                        if sequence <= left.last_sequence {
                            records.push_right(right);
                            tree = left;
                        } else {
                            tree = right;
                        }
                    }
                }
            }
        } else {
            let start = exact_position(&self.tail, sequence)?;
            records.roots = [].iter();
            records.leaf = self.tail[start..].iter();
            records.tail = None;
        }
        Ok(records)
    }
}

fn charge(bytes: &mut usize, count: usize, size: usize) -> Result<(), AdmissionError> {
    *bytes = count
        .checked_mul(size)
        .and_then(|cost| bytes.checked_add(cost))
        .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
    Ok(())
}

fn exact_position(rows: &[PageRecord], sequence: u64) -> Result<usize, AdmissionError> {
    rows.binary_search_by_key(&sequence, |row| row.sequence)
        .map_err(|_| unavailable(RefusalCode::EvidenceStale))
}

/// Bounded traversal without allocating or cloning an Arc per yielded row.
/// Equal-size branches imply depth < usize::BITS even without the stricter
/// history ceiling; the fixed stack cannot grow with publication count.
pub(super) struct Records<'a> {
    roots: std::slice::Iter<'a, Arc<Tree>>,
    pending: [Option<&'a Tree>; STACK_CAPACITY],
    depth: usize,
    leaf: std::slice::Iter<'a, PageRecord>,
    tail: Option<&'a [PageRecord]>,
}

impl<'a> Records<'a> {
    fn push_right(&mut self, tree: &'a Tree) {
        self.pending[self.depth] = Some(tree);
        self.depth += 1;
    }

    fn leftmost(&mut self, mut tree: &'a Tree) {
        loop {
            match &tree.contents {
                Contents::Leaf(rows) => {
                    self.leaf = rows.iter();
                    break;
                }
                Contents::Branch { left, right } => {
                    self.push_right(right);
                    tree = left;
                }
            }
        }
    }
}

impl Iterator for Records<'_> {
    type Item = PageRecord;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(row) = self.leaf.next() {
                return Some(*row);
            }
            if self.depth != 0 {
                self.depth -= 1;
                if let Some(tree) = self.pending[self.depth].take() {
                    self.leftmost(tree);
                }
            } else if let Some(tree) = self.roots.next() {
                self.leftmost(tree);
            } else if let Some(tail) = self.tail.take() {
                self.leaf = tail.iter();
            } else {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
