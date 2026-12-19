//! Native identity discovery for an immutable quarantined pack.
//!
//! A wire pack does not carry each entry's object ID. Keep the IDs established
//! from exact typed reconstructions beside the existing offset index, so one
//! resolver can discover REF chains without rebuilding its indexes or dropping
//! its bounded byte cache after each pass.

use fgit_crypto::{IdentifiedGitObject, Sha1CollisionDetector};

use super::{
    Accounting, CacheSpill, CachedResolver, Deadline, ExternalBaseLookup, HashMap, ObjectId,
    PackError, PackObject, ResolutionBudget, TypedResolution, checkpoint,
};
use crate::ObjectFormat;
use crate::verify::map_collision_defense_to_pack;

/// Metadata only: one native ID and borrowed input entry per discovered
/// offset, bounded by the selected pack's already-validated entry count.
/// Object bodies remain exclusively in the ordinary bounded cache.
pub(super) struct DiscoveredIdentities<'objects> {
    pub(super) format: ObjectFormat,
    pub(super) by_id: HashMap<ObjectId, &'objects PackObject>,
    pub(super) by_offset: HashMap<u64, ObjectId>,
}

impl<'objects, L, S> CachedResolver<'objects, '_, L, S>
where
    L: ExternalBaseLookup,
    S: CacheSpill,
{
    /// Resolves and natively identifies one entry, making that exact identity
    /// available to subsequent typed REF lookups on this resolver.
    ///
    /// The first call binds discovery to one object format. No caller can
    /// register an unchecked ID or attach a hint from another pack. Metadata
    /// contains at most one entry per selected input offset, uses fallible
    /// reservation and charges its lookups and insertion to `budget`. The
    /// existing cache policy still bounds all retained reconstructed bytes.
    ///
    /// Explicit input IDs keep their usual precedence. Authenticated external
    /// bases precede newly discovered hints, preserving a thin pack's original
    /// base even if a later local entry has the same native ID. Discovery fills
    /// only a previously missing typed base; it grants no repository authority.
    ///
    /// The result proves the native type/body identity. A caller must still
    /// parse the object under its acceptance profile and establish its current
    /// authorization and canonical placement before publication.
    pub fn resolve_offset_identified_with_budget(
        &mut self,
        offset: u64,
        format: ObjectFormat,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
    ) -> Result<IdentifiedGitObject, PackError> {
        checkpoint(deadline)?;
        if let Some(discovered) = &self.discovered {
            if discovered.format != format {
                return Err(PackError::ObjectFormatMismatch {
                    expected: discovered.format,
                    actual: format,
                });
            }
        } else {
            self.discovered = Some(DiscoveredIdentities {
                format,
                by_id: HashMap::new(),
                by_offset: HashMap::new(),
            });
        }

        let (kind, body) = self.resolve_offset_typed_with_budget(offset, budget, deadline)?;
        checkpoint(deadline)?;
        let identified = IdentifiedGitObject::identify_screened(format, kind, body)
            .map_err(map_collision_defense_to_pack)?;
        checkpoint(deadline)?;
        let id = identified.identity();
        budget.accounting.add_work(1, self.scalar.limits)?;
        if self
            .discovered
            .as_ref()
            .and_then(|index| index.by_offset.get(&offset))
            .is_some_and(|previous| *previous != id)
        {
            return Err(PackError::NativeObjectIdMismatch);
        }
        let object = self
            .scalar
            .find_by_offset(offset, &mut budget.accounting, deadline)?
            .ok_or(PackError::MissingDeltaBase)?;
        if object.id().is_some_and(|claimed| *claimed != id) {
            return Err(PackError::NativeObjectIdMismatch);
        }
        if let Some(previous) = self.find_typed_by_id(&id, &mut budget.accounting, deadline)?
            && previous.offset() != offset
        {
            return Err(PackError::DuplicateObjectId);
        }

        budget.accounting.add_work(1, self.scalar.limits)?;
        let discovered = self
            .discovered
            .as_mut()
            .ok_or(PackError::MissingDeltaBase)?;
        if !discovered.by_id.contains_key(&id) {
            // Only a uniquely selected input offset reaches this insertion.
            // Both directions are immutable after publication. A changed
            // spill/external result cannot accumulate new IDs for one offset.
            budget.accounting.add_work(2, self.scalar.limits)?;
            discovered
                .by_id
                .try_reserve(1)
                .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
            discovered
                .by_offset
                .try_reserve(1)
                .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
            checkpoint(deadline)?;
            discovered.by_id.insert(id, object);
            discovered.by_offset.insert(offset, id);
        }
        Ok(identified)
    }

    /// Resolves and natively identifies one entry using an explicit SHA-1
    /// collision detector (SHA-256 bypasses the detector completely).
    pub fn resolve_offset_identified_with_detector(
        &mut self,
        offset: u64,
        format: ObjectFormat,
        budget: &mut ResolutionBudget,
        deadline: &mut impl Deadline,
        detector: &mut dyn Sha1CollisionDetector,
    ) -> Result<IdentifiedGitObject, PackError> {
        checkpoint(deadline)?;
        if let Some(discovered) = &self.discovered {
            if discovered.format != format {
                return Err(PackError::ObjectFormatMismatch {
                    expected: discovered.format,
                    actual: format,
                });
            }
        } else {
            self.discovered = Some(DiscoveredIdentities {
                format,
                by_id: HashMap::new(),
                by_offset: HashMap::new(),
            });
        }

        let (kind, body) = self.resolve_offset_typed_with_budget(offset, budget, deadline)?;
        checkpoint(deadline)?;
        let identified = IdentifiedGitObject::identify_with_detector(format, kind, body, detector)
            .map_err(map_collision_defense_to_pack)?;
        checkpoint(deadline)?;
        let id = identified.identity();
        budget.accounting.add_work(1, self.scalar.limits)?;
        if self
            .discovered
            .as_ref()
            .and_then(|index| index.by_offset.get(&offset))
            .is_some_and(|previous| *previous != id)
        {
            return Err(PackError::NativeObjectIdMismatch);
        }
        let object = self
            .scalar
            .find_by_offset(offset, &mut budget.accounting, deadline)?
            .ok_or(PackError::MissingDeltaBase)?;
        if object.id().is_some_and(|claimed| *claimed != id) {
            return Err(PackError::NativeObjectIdMismatch);
        }
        if let Some(previous) = self.find_typed_by_id(&id, &mut budget.accounting, deadline)?
            && previous.offset() != offset
        {
            return Err(PackError::DuplicateObjectId);
        }

        budget.accounting.add_work(1, self.scalar.limits)?;
        let discovered = self
            .discovered
            .as_mut()
            .ok_or(PackError::MissingDeltaBase)?;
        if !discovered.by_id.contains_key(&id) {
            budget.accounting.add_work(2, self.scalar.limits)?;
            discovered
                .by_id
                .try_reserve(1)
                .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
            discovered
                .by_offset
                .try_reserve(1)
                .map_err(|_| PackError::AllocationFailed { requested: 1 })?;
            checkpoint(deadline)?;
            discovered.by_id.insert(id, object);
            discovered.by_offset.insert(offset, id);
        }
        Ok(identified)
    }

    /// A learned ID selects an immutable input entry, not authoritative bytes.
    /// Recheck its current typed reconstruction before it can root a delta;
    /// in particular, damaged caller-owned spill bytes cannot inherit the ID.
    pub(super) fn verify_discovered(
        &self,
        id: &ObjectId,
        resolved: &TypedResolution,
        accounting: &mut Accounting,
        deadline: &mut impl Deadline,
    ) -> Result<(), PackError> {
        let Some(discovered) = &self.discovered else {
            return Ok(());
        };
        checkpoint(deadline)?;
        accounting.add_work(1, self.scalar.limits)?;
        if !discovered.by_id.contains_key(id) {
            return Ok(());
        }
        checkpoint(deadline)?;
        let actual = fgit_crypto::screened_git_object_id(
            discovered.format,
            resolved.object_type,
            &resolved.bytes,
        )
        .map_err(map_collision_defense_to_pack)?;
        checkpoint(deadline)?;
        if actual != *id {
            return Err(PackError::NativeObjectIdMismatch);
        }
        Ok(())
    }

    pub(super) fn find_discovered(
        &self,
        id: &ObjectId,
        accounting: &mut Accounting,
        deadline: &mut impl Deadline,
    ) -> Result<Option<&'objects PackObject>, PackError> {
        let Some(discovered) = &self.discovered else {
            return Ok(None);
        };
        checkpoint(deadline)?;
        accounting.add_work(1, self.scalar.limits)?;
        Ok(discovered.by_id.get(id).copied())
    }

    pub(super) fn find_typed_by_id(
        &self,
        id: &ObjectId,
        accounting: &mut Accounting,
        deadline: &mut impl Deadline,
    ) -> Result<Option<&'objects PackObject>, PackError> {
        let supplied = self.scalar.find_by_id(id, accounting, deadline)?;
        let discovered = self.find_discovered(id, accounting, deadline)?;
        if let (Some(supplied), Some(discovered)) = (supplied, discovered)
            && supplied.offset() != discovered.offset()
        {
            return Err(PackError::DuplicateObjectId);
        }
        Ok(supplied.or(discovered))
    }
}
