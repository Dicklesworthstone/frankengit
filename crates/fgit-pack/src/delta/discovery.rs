//! Dependency-driven discovery with the ascending scan's successful order.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use fgit_crypto::IdentifiedGitObject;

use super::{
    CacheSpill, CachedResolver, Deadline, DeltaBase, ExternalBaseLookup, HashMap, ObjectId,
    PackError, ResidentCache, ResolutionBudget, checkpoint, index_with_capacity,
};
use crate::ObjectFormat;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum MissingBase {
    Offset(u64),
    Identity(ObjectId),
}

impl From<DeltaBase> for MissingBase {
    fn from(base: DeltaBase) -> Self {
        match base {
            DeltaBase::Ofs(offset) => Self::Offset(offset),
            DeltaBase::Ref(id) => Self::Identity(id),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EntryState {
    FirstAttempt,
    Waiting,
    Awakened,
    Complete,
}

struct VerifiedEntry {
    position: usize,
    round: usize,
    offset: u64,
    id: ObjectId,
}

/// A bounded native-identity walk of one immutable resolver input.
///
/// Every entry is attempted in ascending pack-offset order initially. A
/// missing dependency parks that entry until the same resolver establishes
/// the dependency's exact native identity. The retry priority is the logical
/// pass and offset position of the original repeated ascending scan, so
/// successful object order is preserved. Reconstruction and cache use retain
/// the resolver's existing resource limits and accounting.
///
/// The cursor exclusively borrows its resolver: callers cannot insert wake
/// hints, change its selected pack or mix another resolver's identities into
/// this walk. Keep its external bases at one authenticated immutable snapshot,
/// and pass the same operation-wide budget to every call. Returned objects
/// still require the caller's structural, authorization and placement checks.
///
/// Queue entries, parked positions and state bytes are each bounded by the
/// selected entry count. Each position is attempted at most twice. A verified
/// dependency discharges the actual missing lookup even through mixed OFS/REF
/// ancestry; a second missing result is terminal, never an unbounded requeue.
pub struct IdentifiedPackEntries<'resolver, 'objects, 'lookup, L, S = ResidentCache> {
    resolver: &'resolver mut CachedResolver<'objects, 'lookup, L, S>,
    format: ObjectFormat,
    ready: BinaryHeap<Reverse<(usize, usize)>>,
    next_initial: usize,
    waiting: HashMap<MissingBase, Vec<usize>>,
    states: Vec<EntryState>,
    completed: usize,
    pending: Option<VerifiedEntry>,
    failure: Option<PackError>,
    #[cfg(test)]
    attempts: usize,
}

impl<'objects, 'lookup, L, S> CachedResolver<'objects, 'lookup, L, S>
where
    L: ExternalBaseLookup,
    S: CacheSpill,
{
    /// Walks all selected entries without repeatedly scanning unresolved ones.
    ///
    /// Construction and queue work charge the caller's existing budget. An
    /// optional ascending OFS restoration policy must be prepared before this
    /// borrow; all-OFS inputs retain that single ascending pass unchanged.
    pub fn identified_entries(
        &mut self,
        format: ObjectFormat,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<IdentifiedPackEntries<'_, 'objects, 'lookup, L, S>, PackError> {
        checkpoint(deadline)?;
        let count = self.scalar.by_offset.len();
        budget.charge_work(count, self.scalar.limits)?;
        let mut states = index_with_capacity(count)?;
        for _ in 0..count {
            checkpoint(deadline)?;
            states.push(EntryState::FirstAttempt);
        }
        Ok(IdentifiedPackEntries {
            resolver: self,
            format,
            ready: BinaryHeap::new(),
            next_initial: 0,
            waiting: HashMap::new(),
            states,
            completed: 0,
            pending: None,
            failure: None,
            #[cfg(test)]
            attempts: 0,
        })
    }
}

impl<L: ExternalBaseLookup, S: CacheSpill> IdentifiedPackEntries<'_, '_, '_, L, S> {
    /// Returns the next exact native object, or `None` only after every
    /// selected entry has been returned once. Unresolved dependencies retain
    /// `MissingDeltaBase`; every other resolver refusal propagates unchanged.
    ///
    /// A refusal is terminal for this cursor. Starting a fresh cursor does not
    /// reset a caller-owned budget. Dependency wake work occurs only on the
    /// next call, after the consumer has checked the previous returned object.
    pub fn next_with_budget(
        &mut self,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<Option<(u64, IdentifiedGitObject)>, PackError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = self.next_entry(budget, deadline);
        if let Err(error) = &result {
            self.failure = Some(error.clone());
        }
        result
    }

    fn next_entry(
        &mut self,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<Option<(u64, IdentifiedGitObject)>, PackError> {
        checkpoint(deadline)?;
        if self.completed == self.states.len() {
            self.pending = None;
            return Ok(None);
        }
        self.wake_verified(budget, deadline)?;
        loop {
            checkpoint(deadline)?;
            let (round, position) = if self.next_initial < self.states.len() {
                // A waiter from this first ascending pass is necessarily at
                // or before the current position, so its wake belongs to a
                // later pass. No heap entry precedes the unseen initial suffix.
                budget.charge_work(1, self.resolver.scalar.limits)?;
                let position = self.next_initial;
                self.next_initial += 1;
                (0, position)
            } else {
                budget.charge_work(self.resolver.scalar.probe_cost, self.resolver.scalar.limits)?;
                let Some(Reverse(next)) = self.ready.pop() else {
                    return Err(PackError::MissingDeltaBase);
                };
                next
            };
            let retry = self.states[position] == EntryState::Awakened;
            let offset = self.resolver.scalar.by_offset[position].offset();
            #[cfg(test)]
            {
                self.attempts += 1;
            }
            match self.resolver.resolve_offset_identified_with_budget(
                offset,
                self.format,
                budget,
                deadline,
            ) {
                Ok(identified) => {
                    self.states[position] = EntryState::Complete;
                    self.completed += 1;
                    self.pending = Some(VerifiedEntry {
                        position,
                        round,
                        offset,
                        id: identified.identity(),
                    });
                    return Ok(Some((offset, identified)));
                }
                Err(PackError::MissingDeltaBase) if !retry => {
                    let Some(base) = self.resolver.missing_base.take() else {
                        // Internal/cache failures without an actual missing
                        // wire dependency are never converted into wake hints.
                        return Err(PackError::MissingDeltaBase);
                    };
                    self.park(position, base.into(), budget, deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn park(
        &mut self,
        position: usize,
        base: MissingBase,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<(), PackError> {
        checkpoint(deadline)?;
        budget.charge_work(2, self.resolver.scalar.limits)?;
        self.waiting
            .try_reserve(1)
            .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
        let positions = self.waiting.entry(base).or_default();
        positions
            .try_reserve(1)
            .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
        positions.push(position);
        self.states[position] = EntryState::Waiting;
        Ok(())
    }

    fn wake_verified(
        &mut self,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<(), PackError> {
        let Some(verified) = self.pending.take() else {
            return Ok(());
        };
        for base in [
            MissingBase::Identity(verified.id),
            MissingBase::Offset(verified.offset),
        ] {
            checkpoint(deadline)?;
            budget.charge_work(1, self.resolver.scalar.limits)?;
            let Some(positions) = self.waiting.remove(&base) else {
                continue;
            };
            for position in positions {
                checkpoint(deadline)?;
                budget.charge_work(1, self.resolver.scalar.limits)?;
                if self.states[position] != EntryState::Waiting {
                    continue;
                }
                let next_pass = position <= verified.position;
                if next_pass && verified.round == self.resolver.scalar.limits.max_delta_depth {
                    // The former scan stopped after this final logical pass.
                    // Do not turn its unresolved-base refusal into another
                    // attempted chain beyond the configured discovery bound.
                    continue;
                }
                let round = verified.round.checked_add(usize::from(next_pass)).ok_or(
                    PackError::IntegerOverflow {
                        context: "delta discovery pass",
                    },
                )?;
                budget.charge_work(self.resolver.scalar.probe_cost, self.resolver.scalar.limits)?;
                // A parked position has no other queue entry. There are at
                // most as many reservations as selected input positions.
                self.ready
                    .try_reserve(1)
                    .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
                self.ready.push(Reverse((round, position)));
                self.states[position] = EntryState::Awakened;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;
