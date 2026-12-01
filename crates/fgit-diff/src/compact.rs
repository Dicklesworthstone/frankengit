//! Minimal edit scripts with only reachable Myers diagonals in the trace.
//!
//! At distance d, reachable diagonals are -d, -d+2, ..., d. Row entry j
//! therefore represents diagonal -d+2j. Its insertion predecessor is entry j
//! in row d-1; its deletion predecessor is j-1. This is exactly the legacy
//! frontier recurrence, including the deletion branch on equal endpoints.
//! Retaining rows through D requires (D+1)(D+2)/2 cells, rather than one
//! full input-width frontier per distance. The row descriptors add O(D) space.
//!
//! Work is charged before each row allocation and at every matched token.
//! The same finite allowance includes any attempted trace and its fallback;
//! exhausting the trace-cell allowance does not replenish work. The last row
//! reserves and charges its complete width even if the target is found early.

use super::{
    AtomicEdit, DiffAlgorithm, DiffError, DiffLimits, TokenStream, WorkBudget, hirschberg_atoms,
};

pub(super) fn minimal_atoms(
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
    let mut trace: Vec<Vec<isize>> = Vec::new();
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
            let diagonal = signed(position)?
                .checked_mul(2)
                .and_then(|value| value.checked_sub(depth))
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
    trace: &[Vec<isize>],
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
        let position = unsigned(
            diagonal
                .checked_add(signed_depth)
                .ok_or(DiffError::ArithmeticOverflow)?
                / 2,
        )?;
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

fn reserve<T>(count: usize) -> Result<Vec<T>, DiffError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| DiffError::AllocationFailed { requested: count })?;
    Ok(values)
}

fn signed(value: usize) -> Result<isize, DiffError> {
    isize::try_from(value).map_err(|_| DiffError::ArithmeticOverflow)
}

fn unsigned(value: isize) -> Result<usize, DiffError> {
    usize::try_from(value).map_err(|_| DiffError::ArithmeticOverflow)
}
