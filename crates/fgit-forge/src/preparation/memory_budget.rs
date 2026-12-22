//! Process-wide shared working-memory budget for concurrent native content merges.
//!
//! Queue, browser, HTTP, CLI, and MCP candidate preparations all share this
//! single admission budget through `Planner`. Small files reserve only a few
//! KiB and proceed without contention; full-size 16 MiB / 8M-cell merges
//! reserve their bounded working footprint (text + tokens + 4-byte compact
//! trace) so concurrent large merges wait cooperatively rather than multiplying
//! memory consumption or starving ordinary Git clones.
//!
//! Waiting polls the caller's cooperative cancellation checkpoint in short
//! slices without holding the internal mutex across caller callbacks, so
//! cancellation stops promptly and releases no leaked reservation.

use std::cell::RefCell;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{MergeSourceError, PreparationError};

/// Process-wide ceiling for simultaneous in-flight native content merge memory.
///
/// One worst-case `BuiltinAttributesCompactV2` file uses at most:
/// - 16 MiB across `base + ours + theirs` input slices,
/// - 6.4 MiB for `400,000` line tokens (`Token` = 16 bytes), and
/// - 32,000,000 bytes (~30.5 MiB) for `8,000,000` 4-byte `i32` compact trace
///   cells (dropped before the <= 16 MiB merged output is materialized).
/// Peak simultaneous working memory per file is therefore ~54 MiB, allowing two
/// maximum-size merges to run concurrently inside 128 MiB while additional
/// concurrent merges wait cooperatively.
pub const DEFAULT_SHARED_MEMORY_BUDGET_BYTES: usize = 128 * 1024 * 1024;

/// Maximum cooperative wait before refusing an overloaded merge.
pub const DEFAULT_SHARED_MEMORY_WAIT: Duration = Duration::from_secs(30);

const WAIT_SLICE: Duration = Duration::from_millis(10);

#[derive(Debug, Default)]
struct BudgetState {
    active_bytes: usize,
    peak_bytes: usize,
}

/// Shared memory budget enforcing a hard concurrent working-memory ceiling.
#[derive(Debug)]
pub struct MergeMemoryBudget {
    limit_bytes: usize,
    wait_timeout: Duration,
    state: Mutex<BudgetState>,
    available: Condvar,
}

impl MergeMemoryBudget {
    /// Create a bounded memory budget with an explicit ceiling and wait timeout.
    #[must_use]
    pub const fn new(limit_bytes: usize, wait_timeout: Duration) -> Self {
        Self {
            limit_bytes,
            wait_timeout,
            state: Mutex::new(BudgetState {
                active_bytes: 0,
                peak_bytes: 0,
            }),
            available: Condvar::new(),
        }
    }

    /// Process-wide shared merge memory budget used by every native surface.
    #[must_use]
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<MergeMemoryBudget> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            Self::new(
                DEFAULT_SHARED_MEMORY_BUDGET_BYTES,
                DEFAULT_SHARED_MEMORY_WAIT,
            )
        })
    }

    /// Configured concurrent working-memory ceiling in bytes.
    #[must_use]
    pub const fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }

    /// Currently reserved bytes across all active content merges.
    #[must_use]
    pub fn active_bytes(&self) -> usize {
        self.lock_state().active_bytes
    }

    /// High-water mark of simultaneously reserved bytes observed on this budget.
    #[must_use]
    pub fn peak_bytes(&self) -> usize {
        self.lock_state().peak_bytes
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BudgetState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Reserve `requested_bytes` from this budget, waiting cooperatively while
    /// honoring `checkpoint` cancellation until space becomes available or
    /// `wait_timeout` elapses.
    pub fn acquire<'a>(
        &'a self,
        requested_bytes: usize,
        path: &[u8],
        checkpoint: &mut dyn FnMut() -> Result<(), MergeSourceError>,
    ) -> Result<MergeMemoryReservation<'a>, PreparationError> {
        checkpoint()?;
        if requested_bytes == 0 {
            return Ok(MergeMemoryReservation {
                budget: self,
                bytes: 0,
            });
        }
        if requested_bytes > self.limit_bytes {
            let active_bytes = self.active_bytes();
            return Err(PreparationError::SharedMemoryBudgetExhausted {
                path: path.to_vec(),
                requested_bytes,
                limit_bytes: self.limit_bytes,
                active_bytes,
            });
        }

        let deadline = Instant::now().checked_add(self.wait_timeout);
        loop {
            checkpoint()?;
            let mut guard = self.lock_state();
            if guard
                .active_bytes
                .checked_add(requested_bytes)
                .is_some_and(|next| next <= self.limit_bytes)
            {
                guard.active_bytes += requested_bytes;
                if guard.active_bytes > guard.peak_bytes {
                    guard.peak_bytes = guard.active_bytes;
                }
                return Ok(MergeMemoryReservation {
                    budget: self,
                    bytes: requested_bytes,
                });
            }
            let now = Instant::now();
            let remaining = match deadline {
                Some(end) if now >= end => {
                    let active_bytes = guard.active_bytes;
                    return Err(PreparationError::SharedMemoryBudgetExhausted {
                        path: path.to_vec(),
                        requested_bytes,
                        limit_bytes: self.limit_bytes,
                        active_bytes,
                    });
                }
                Some(end) => end.saturating_duration_since(now),
                None => WAIT_SLICE,
            };
            let slice = remaining.min(WAIT_SLICE);
            let wait_result = self.available.wait_timeout(guard, slice);
            let guard = match wait_result {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
            // Drop the lock before running caller checkpoints on the next pass.
            drop(guard);
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut guard = self.lock_state();
        guard.active_bytes = guard.active_bytes.saturating_sub(bytes);
        drop(guard);
        self.available.notify_all();
    }
}

/// RAII reservation returning bytes to its owning `MergeMemoryBudget` on drop.
#[derive(Debug)]
pub struct MergeMemoryReservation<'a> {
    budget: &'a MergeMemoryBudget,
    bytes: usize,
}

impl MergeMemoryReservation<'_> {
    /// Bytes held by this reservation.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for MergeMemoryReservation<'_> {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

thread_local! {
    static SCOPED_BUDGET: RefCell<Option<Arc<MergeMemoryBudget>>> = const { RefCell::new(None) };
}

struct ScopeReset(Option<Arc<MergeMemoryBudget>>);

impl Drop for ScopeReset {
    fn drop(&mut self) {
        SCOPED_BUDGET.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

/// Run `f` with an explicit shared `MergeMemoryBudget` bound on the current
/// thread. Restores the prior budget on normal return or unwind.
pub fn with_shared_memory_budget<T>(budget: &Arc<MergeMemoryBudget>, f: impl FnOnce() -> T) -> T {
    let previous = SCOPED_BUDGET.with(|slot| slot.borrow_mut().replace(Arc::clone(budget)));
    let _reset = ScopeReset(previous);
    f()
}

pub(super) enum ActiveBudget {
    Global(&'static MergeMemoryBudget),
    Scoped(Arc<MergeMemoryBudget>),
}

impl ActiveBudget {
    pub(super) fn current() -> Self {
        SCOPED_BUDGET.with(|slot| match slot.borrow().as_ref() {
            Some(budget) => Self::Scoped(Arc::clone(budget)),
            None => Self::Global(MergeMemoryBudget::global()),
        })
    }

    pub(super) fn as_budget(&self) -> &MergeMemoryBudget {
        match self {
            Self::Global(budget) => budget,
            Self::Scoped(budget) => budget,
        }
    }
}

const TOKEN_STRUCT_BYTES: usize = 2 * std::mem::size_of::<usize>();

/// Deterministic upper bound on simultaneous working memory for one three-way
/// line merge (`base + ours + theirs` text, line tokens, and the larger of the
/// Myers trace or materialized merged output — which are not live together).
#[must_use]
pub(super) fn estimate_content_merge_bytes(
    base_bytes: usize,
    ours_bytes: usize,
    theirs_bytes: usize,
    base_lines: usize,
    ours_lines: usize,
    theirs_lines: usize,
    max_trace_cells: usize,
    compact_trace: bool,
) -> usize {
    let text_bytes = base_bytes
        .saturating_add(ours_bytes)
        .saturating_add(theirs_bytes);
    let max_pair_lines = base_lines.saturating_add(ours_lines.max(theirs_lines));
    let token_bytes = max_pair_lines.saturating_mul(TOKEN_STRUCT_BYTES);
    let possible_cells = if compact_trace {
        let n = max_pair_lines.saturating_add(1);
        let n_plus_one = n.saturating_add(1);
        // (n * (n + 1)) / 2 without intermediate overflow.
        if n.is_multiple_of(2) {
            (n / 2).saturating_mul(n_plus_one)
        } else {
            n.saturating_mul(n_plus_one / 2)
        }
    } else {
        max_pair_lines
            .saturating_mul(2)
            .saturating_add(3)
            .saturating_mul(max_pair_lines.saturating_add(1))
    };
    let cell_bytes = if compact_trace {
        fgit_diff::COMPACT_TRACE_CELL_BYTES
    } else {
        std::mem::size_of::<isize>()
    };
    let trace_bytes = possible_cells
        .min(max_trace_cells)
        .saturating_mul(cell_bytes);
    let output_bytes = base_bytes
        .max(ours_bytes)
        .max(theirs_bytes)
        .saturating_mul(2)
        .min(text_bytes);
    text_bytes
        .saturating_add(token_bytes)
        .saturating_add(trace_bytes.max(output_bytes))
}

#[must_use]
pub(super) fn line_count(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&byte| byte == b'\n').count();
    newlines + usize::from(bytes.last() != Some(&b'\n'))
}
