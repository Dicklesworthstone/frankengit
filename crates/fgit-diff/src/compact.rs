//! Minimal edit scripts with only reachable Myers diagonals in the trace.
//!
//! At distance d, reachable diagonals are -d, -d+2, ..., d. Row entry j
//! therefore represents diagonal -d+2j. Its insertion predecessor is entry j
//! in row d-1; its deletion predecessor is j-1. This is exactly the legacy
//! frontier recurrence, including the deletion branch on equal endpoints.
//! Retaining rows through D requires (D+1)(D+2)/2 cells, rather than one
//! full input-width frontier per distance. Cells use 4-byte signed indices
//! (`i32`), so 8,000,000 cells fit in 32,000,000 bytes (~30.5 MiB) instead of
//! 64,000,000 bytes with pointer-width cells. The row descriptors add O(D) space.
//!
//! Work is charged before each row allocation and at every matched token.
//! The same finite allowance includes any attempted trace and its fallback;
//! exhausting the trace-cell allowance does not replenish work. The last row
//! reserves and charges its complete width even if the target is found early.

use super::{
    AtomicEdit, DiffAlgorithm, DiffError, DiffLimits, TokenStream, WorkBudget, hirschberg_atoms,
};

/// Exact byte width of one compact Myers trace cell.
pub const COMPACT_TRACE_CELL_BYTES: usize = std::mem::size_of::<i32>();

pub fn minimal_atoms(
    old: &TokenStream<'_>,
    old_start: usize,
    old_end: usize,
    new: &TokenStream<'_>,
    new_start: usize,
    new_end: usize,
    limits: &DiffLimits,
    budget: &mut WorkBudget<'_>,
) -> Result<(Vec<AtomicEdit>, DiffAlgorithm), DiffError> {
    match trace_atoms(
        old, old_start, old_end, new, new_start, new_end, limits, budget,
    )? {
        Some(atoms) => Ok((atoms, DiffAlgorithm::MyersCompactTrace)),
        None => {
            // trace_atoms has dropped every retained row before refinement.
            let mut atoms = Vec::new();
            hirschberg_atoms(
                old, old_start, old_end, new, new_start, new_end, budget, &mut atoms,
            )?;
            Ok((atoms, DiffAlgorithm::MyersLinearRefinement))
        }
    }
}

/// Strip maximal common prefix and suffix tokens before running the bounded
/// compact Myers trace on the narrowed changed middle.
///
/// Stripping the common prefix always preserves the exact Myers edit script.
/// Stripping the common suffix always preserves the minimal edit distance `D`
/// and exact output reconstruction, while anchoring identical trailing tokens
/// (which can shift tie-breaks on repetitive suffix boundaries such as
/// `[A, B, C, B, A]` vs `[B, A]`). This behavior is therefore versioned under
/// `DiffProfile::MyersCompactTrimmed` rather than altering `MyersCompact`.
pub fn minimal_atoms_trimmed(
    old: &TokenStream<'_>,
    old_start: usize,
    old_end: usize,
    new: &TokenStream<'_>,
    new_start: usize,
    new_end: usize,
    limits: &DiffLimits,
    budget: &mut WorkBudget<'_>,
) -> Result<(Vec<AtomicEdit>, DiffAlgorithm), DiffError> {
    let mut prefix = 0_usize;
    while old_start + prefix < old_end
        && new_start + prefix < new_end
        && old.equal(old_start + prefix, new, new_start + prefix)
    {
        budget.consume(1)?;
        prefix += 1;
    }

    let mid_old_start = old_start + prefix;
    let mid_new_start = new_start + prefix;
    let mut mid_old_end = old_end;
    let mut mid_new_end = new_end;
    while mid_old_end > mid_old_start
        && mid_new_end > mid_new_start
        && old.equal(mid_old_end - 1, new, mid_new_end - 1)
    {
        budget.consume(1)?;
        mid_old_end -= 1;
        mid_new_end -= 1;
    }
    let suffix = old_end - mid_old_end;

    if mid_old_start == mid_old_end && mid_new_start == mid_new_end {
        let total = prefix
            .checked_add(suffix)
            .ok_or(DiffError::ArithmeticOverflow)?;
        let mut atoms = reserve(total)?;
        for offset in 0..prefix {
            budget.checkpoint()?;
            atoms.push(AtomicEdit::Equal {
                old: old_start + offset,
                new: new_start + offset,
            });
        }
        for offset in 0..suffix {
            budget.checkpoint()?;
            atoms.push(AtomicEdit::Equal {
                old: mid_old_end + offset,
                new: mid_new_end + offset,
            });
        }
        return Ok((atoms, DiffAlgorithm::MyersCompactTrimmedTrace));
    }

    let (middle, algorithm) = match trace_atoms(
        old,
        mid_old_start,
        mid_old_end,
        new,
        mid_new_start,
        mid_new_end,
        limits,
        budget,
    )? {
        Some(atoms) => (atoms, DiffAlgorithm::MyersCompactTrimmedTrace),
        None => {
            let mut atoms = Vec::new();
            hirschberg_atoms(
                old,
                mid_old_start,
                mid_old_end,
                new,
                mid_new_start,
                mid_new_end,
                budget,
                &mut atoms,
            )?;
            (atoms, DiffAlgorithm::MyersLinearRefinement)
        }
    };

    if prefix == 0 && suffix == 0 {
        return Ok((middle, algorithm));
    }
    let total = prefix
        .checked_add(middle.len())
        .and_then(|value| value.checked_add(suffix))
        .ok_or(DiffError::ArithmeticOverflow)?;
    let mut atoms = reserve(total)?;
    for offset in 0..prefix {
        budget.checkpoint()?;
        atoms.push(AtomicEdit::Equal {
            old: old_start + offset,
            new: new_start + offset,
        });
    }
    atoms.extend(middle);
    for offset in 0..suffix {
        budget.checkpoint()?;
        atoms.push(AtomicEdit::Equal {
            old: mid_old_end + offset,
            new: mid_new_end + offset,
        });
    }
    Ok((atoms, algorithm))
}

fn trace_atoms(
    old: &TokenStream<'_>,
    old_start: usize,
    old_end: usize,
    new: &TokenStream<'_>,
    new_start: usize,
    new_end: usize,
    limits: &DiffLimits,
    budget: &mut WorkBudget<'_>,
) -> Result<Option<Vec<AtomicEdit>>, DiffError> {
    let old_len = old_end - old_start;
    let new_len = new_end - new_start;
    let maximum = old_len
        .checked_add(new_len)
        .ok_or(DiffError::ArithmeticOverflow)?;
    let old_limit = signed(old_len)?;
    let new_limit = signed(new_len)?;
    signed(maximum)?;
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut cells = 0_usize;

    for distance in 0..=maximum {
        budget.checkpoint()?;
        let width = distance
            .checked_add(1)
            .ok_or(DiffError::ArithmeticOverflow)?;
        let next_cells = cells
            .checked_add(width)
            .ok_or(DiffError::ArithmeticOverflow)?;
        if next_cells > limits.max_trace_cells {
            return Ok(None);
        }
        // Preserve the existing trace's deterministic per-distance work
        // charge, even though only the reachable parity cells are stored.
        let work = distance
            .checked_mul(2)
            .and_then(|count| count.checked_add(1))
            .ok_or(DiffError::ArithmeticOverflow)?;
        budget.consume(work)?;
        trace
            .try_reserve(1)
            .map_err(|_| DiffError::AllocationFailed { requested: width })?;
        let mut row = reserve(width)?;
        let depth = signed(distance)?;
        for position in 0..width {
            budget.checkpoint()?;
            let signed_pos = signed(position)?;
            // `position - depth <= 0` so `(position - depth) + position` stays
            // in `[-depth, +depth]` without overflowing `i32` on large distances.
            let diagonal = signed_pos
                .checked_sub(depth)
                .and_then(|value| value.checked_add(signed_pos))
                .ok_or(DiffError::ArithmeticOverflow)?;
            let mut x = if distance == 0 {
                0
            } else {
                let previous = &trace[distance - 1];
                if position == 0
                    || (position != distance && previous[position - 1] < previous[position])
                {
                    previous[position]
                } else {
                    previous[position - 1]
                        .checked_add(1)
                        .ok_or(DiffError::ArithmeticOverflow)?
                }
            };
            let mut y = x
                .checked_sub(diagonal)
                .ok_or(DiffError::ArithmeticOverflow)?;
            while x < old_limit
                && y < new_limit
                && old.equal(old_start + unsigned(x)?, new, new_start + unsigned(y)?)
            {
                budget.consume(1)?;
                x += 1;
                y += 1;
            }
            row.push(x);
            if x == old_limit && y == new_limit {
                trace.push(row);
                return backtrack(
                    &trace, distance, old_start, new_start, old_len, new_len, budget,
                )
                .map(Some);
            }
        }
        cells = next_cells;
        trace.push(row);
    }
    Err(DiffError::ArithmeticOverflow)
}

fn backtrack(
    trace: &[Vec<i32>],
    distance: usize,
    old_start: usize,
    new_start: usize,
    old_len: usize,
    new_len: usize,
    budget: &WorkBudget<'_>,
) -> Result<Vec<AtomicEdit>, DiffError> {
    budget.checkpoint()?;
    let total = old_len
        .checked_add(new_len)
        .ok_or(DiffError::ArithmeticOverflow)?;
    let equal = total
        .checked_sub(distance)
        .ok_or(DiffError::ArithmeticOverflow)?
        / 2;
    let count = equal
        .checked_add(distance)
        .ok_or(DiffError::ArithmeticOverflow)?;
    let mut reversed = reserve(count)?;
    let mut x = signed(old_len)?;
    let mut y = signed(new_len)?;
    for depth in (1..=distance).rev() {
        budget.checkpoint()?;
        let previous = &trace[depth - 1];
        let diagonal = x.checked_sub(y).ok_or(DiffError::ArithmeticOverflow)?;
        let signed_depth = signed(depth)?;
        let sum = i64::from(diagonal)
            .checked_add(i64::from(signed_depth))
            .ok_or(DiffError::ArithmeticOverflow)?;
        let position = usize::try_from(sum / 2).map_err(|_| DiffError::ArithmeticOverflow)?;
        let insertion =
            position == 0 || (position != depth && previous[position - 1] < previous[position]);
        let previous_position = if insertion { position } else { position - 1 };
        let previous_x = previous[previous_position];
        let previous_diagonal = if insertion {
            diagonal + 1
        } else {
            diagonal - 1
        };
        let previous_y = previous_x
            .checked_sub(previous_diagonal)
            .ok_or(DiffError::ArithmeticOverflow)?;
        while x > previous_x && y > previous_y {
            budget.checkpoint()?;
            x -= 1;
            y -= 1;
            reversed.push(AtomicEdit::Equal {
                old: old_start + unsigned(x)?,
                new: new_start + unsigned(y)?,
            });
        }
        if insertion {
            y -= 1;
            reversed.push(AtomicEdit::Insert {
                new: new_start + unsigned(y)?,
            });
        } else {
            x -= 1;
            reversed.push(AtomicEdit::Delete {
                old: old_start + unsigned(x)?,
            });
        }
    }
    while x > 0 && y > 0 {
        budget.checkpoint()?;
        x -= 1;
        y -= 1;
        reversed.push(AtomicEdit::Equal {
            old: old_start + unsigned(x)?,
            new: new_start + unsigned(y)?,
        });
    }
    while x > 0 {
        budget.checkpoint()?;
        x -= 1;
        reversed.push(AtomicEdit::Delete {
            old: old_start + unsigned(x)?,
        });
    }
    while y > 0 {
        budget.checkpoint()?;
        y -= 1;
        reversed.push(AtomicEdit::Insert {
            new: new_start + unsigned(y)?,
        });
    }
    reversed.reverse();
    budget.checkpoint()?;
    Ok(reversed)
}

pub(crate) fn reserve<T>(count: usize) -> Result<Vec<T>, DiffError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| DiffError::AllocationFailed { requested: count })?;
    Ok(values)
}

fn signed(value: usize) -> Result<i32, DiffError> {
    i32::try_from(value).map_err(|_| DiffError::ArithmeticOverflow)
}

fn unsigned(value: i32) -> Result<usize, DiffError> {
    usize::try_from(value).map_err(|_| DiffError::ArithmeticOverflow)
}
