//! Complete preflight with compact custody witnesses, followed by bounded reloads.

use std::mem::size_of;

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_object_fabric::fabric::ManifestEntry;

use super::custody::BundleStamp;
use super::*;

pub(super) const MAX_PAGE_TARGETS: usize = 512;
pub(super) const MAX_PAGE_TARGET_BYTES: usize = 8 * 1024 * 1024;
const MAX_SELECTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// No manifest, symbol, or source body survives preflight in this descriptor.
#[derive(Debug)]
pub(super) struct SelectedTarget {
    inventory_index: usize,
    stamp: BundleStamp,
    bundle_digest: [u8; 32],
    bundle_bytes: usize,
    target_bytes: usize,
}

pub(super) fn selection_bytes(targets: &Vec<SelectedTarget>) -> usize {
    targets.capacity() * size_of::<SelectedTarget>()
}

pub(super) fn inventory_digest(
    inventory: Option<&ProtectedInventory>,
    selected: &[SelectedTarget],
    live: &mut impl FnMut() -> bool,
) -> Result<[u8; 32], StorageMaintenanceRefusal> {
    check_live(live)?;
    let mut digest = Sha256Hasher::new();
    digest.update(b"fgit.raptorq.repair-selection.v1\0");
    let entries = inventory.map_or(&[][..], ProtectedInventory::entries);
    digest.update(&(entries.len() as u64).to_be_bytes());
    digest.update(&(selected.len() as u64).to_be_bytes());
    let mut selected_index = 0;
    for (index, (_, name)) in entries.iter().enumerate() {
        check_live(live)?;
        digest.update(&(name.len() as u16).to_be_bytes());
        digest.update(name.as_bytes());
        if let Some(target) = selected.get(selected_index)
            && target.inventory_index == index
        {
            digest.update(&[1]);
            digest.update(&(target.bundle_bytes as u64).to_be_bytes());
            digest.update(&target.bundle_digest);
            selected_index += 1;
        } else {
            digest.update(&[0]);
        }
    }
    // File stamps and memory charges deliberately stay out of this identity:
    // identical content remains resumable after restart, recopy, or migration
    // between supported architectures. New calls still obtain fresh stamps.
    Ok(digest.finish())
}

pub(super) fn resume_position(
    inventory: Option<&ProtectedInventory>,
    selected: &[SelectedTarget],
    digest: [u8; 32],
    cursor: Option<&NodeRepairCursor>,
) -> Result<usize, StorageMaintenanceRefusal> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let invalid = || {
        StorageMaintenanceRefusal::InvalidQuery(
            "repair cursor does not match the complete selected inventory",
        )
    };
    if cursor.inventory_digest() != digest
        || cursor.skipped() == 0
        || cursor.skipped() >= selected.len()
    {
        return Err(invalid());
    }
    let inventory = inventory.ok_or_else(invalid)?;
    let previous = &selected[cursor.skipped() - 1];
    if inventory.entries()[previous.inventory_index].0 != cursor.after() {
        return Err(invalid());
    }
    Ok(cursor.skipped())
}

pub(super) fn read_manifest(
    node: &OneNode,
    identity: SegmentManifestId,
) -> Result<SegmentManifest, StorageMaintenanceRefusal> {
    // Even a malicious manifest cannot allocate according to the node's much
    // larger general object limit. Every real microsegment has fewer records
    // than source bytes, and its protection writer admits at most 256 placements.
    let limits = ManifestLimits {
        max_namespace_bytes: 256,
        max_entries: MicrosegmentRaptorProfile::MAX_SOURCE_BYTES as u32,
        max_placements: 256,
    };
    Ok(node
        .fabric
        .read_manifest_bounded(identity, MAX_MANIFEST_BYTES, &limits)?)
}

pub(super) fn preflight(
    node: &OneNode,
    inventory: &ProtectedInventory,
    retained: &BTreeSet<GitOid>,
    basis: RepositoryAuthorityHeadId,
    drop_source_symbols: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Vec<SelectedTarget>, StorageMaintenanceRefusal> {
    let capacity = inventory.entries().len();
    if capacity > MAX_SELECTION_BYTES / size_of::<SelectedTarget>() {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "repair selection exceeds metadata budget",
        ));
    }
    let mut selected = Vec::new();
    selected.try_reserve_exact(capacity).map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("cannot reserve bounded repair selection")
    })?;
    if selection_bytes(&selected) > MAX_SELECTION_BYTES {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "repair selection exceeds metadata budget",
        ));
    }
    for (inventory_index, (identity, name)) in inventory.entries().iter().enumerate() {
        check_live(live)?;
        // A missing or malformed later manifest must fail before any earlier
        // target is repaired. An authenticated unretained manifest is excluded.
        let manifest = read_manifest(node, *identity)?;
        if manifest
            .entries()
            .iter()
            .any(|entry| !retained.contains(&entry.object_identity()))
        {
            continue;
        }
        let (target, descriptor) = read_target(
            inventory,
            inventory_index,
            name,
            manifest,
            basis,
            drop_source_symbols,
            live,
        )?;
        drop(target);
        selected.push(descriptor);
    }
    inventory.verify_unchanged(live)?;
    verify_selected(inventory, &selected, live)?;
    Ok(selected)
}

fn read_target(
    inventory: &ProtectedInventory,
    inventory_index: usize,
    name: &str,
    manifest: SegmentManifest,
    basis: RepositoryAuthorityHeadId,
    drop_source_symbols: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(AuthenticatedScrubTarget, SelectedTarget), StorageMaintenanceRefusal> {
    check_live(live)?;
    let (bytes, stamp) = inventory.read_bundle_stamped(name, live)?;
    let bundle_digest = sha256_digest(&bytes);
    let protected = unwrap_protected_bundle(&bytes)?;
    let scope = protected.scope();
    if manifest.entries().len() != scope.record_count() as usize
        || manifest.entries().iter().any(|entry| {
            entry
                .record_offset()
                .checked_add(u64::from(entry.record_length()))
                .is_none_or(|end| end > scope.source_len())
                || entry.payload_length() > scope.source_len()
        })
    {
        return Err(ScrubRefusal::ManifestScopeMismatch.into());
    }
    // Bound retained decoded storage, not just the smaller encoded symbol frame.
    // Struct sizes include inline handles; each symbol's namespace and payload
    // are separate allocations. Allocator/Arc headers are not an RSS promise.
    let target_bytes = size_of::<AuthenticatedScrubTarget>()
        + scope.namespace().len()
        + manifest.namespace().len()
        + manifest.entries().len() * size_of::<ManifestEntry>()
        + manifest.placements().len() * size_of::<PlacementReceipt>()
        + protected.symbols().len() * size_of::<ScopedSymbol>()
        + protected
            .symbols()
            .iter()
            .map(|symbol| symbol.scope().namespace().len() + symbol.symbol().len())
            .sum::<usize>();
    if target_bytes > MAX_PAGE_TARGET_BYTES {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "repair target exceeds page storage budget",
        ));
    }
    let descriptor = SelectedTarget {
        inventory_index,
        stamp,
        bundle_digest,
        bundle_bytes: bytes.len(),
        target_bytes,
    };
    let (scope, mut symbols) = protected.into_parts();
    if drop_source_symbols != 0 {
        let mut dropped = 0;
        symbols.retain(|symbol| {
            if symbol.symbol().kind().is_source() && dropped < drop_source_symbols {
                dropped += 1;
                false
            } else {
                true
            }
        });
    }
    let target = AuthenticatedScrubTarget::new(scope, manifest, basis, symbols)?;
    check_live(live)?;
    Ok((target, descriptor))
}

fn verify_selected(
    inventory: &ProtectedInventory,
    selected: &[SelectedTarget],
    live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    for target in selected {
        let (_, name) = &inventory.entries()[target.inventory_index];
        inventory.verify_bundle_unchanged(name, &target.stamp, live)?;
    }
    inventory.verify_unchanged(live)
}

impl<F: FnMut()> NodeScrubSource<'_, F> {
    pub(super) fn verify_custody(&self) -> Result<(), StorageMaintenanceRefusal> {
        let mut live = || (self.live)();
        check_live(&mut live)?;
        if let Some(inventory) = &self.inventory {
            verify_selected(inventory, &self.selected, &mut live)?;
        }
        Ok(())
    }

    pub(super) fn load_page(
        &self,
        after: Option<SegmentManifestId>,
        limit: u16,
    ) -> Result<AuthenticatedScrubBatch, StorageMaintenanceRefusal> {
        let mut live = || (self.live)();
        check_live(&mut live)?;
        if limit == 0 {
            return Err(ScrubRefusal::ZeroTargetLimit.into());
        }
        let inventory = self
            .inventory
            .as_ref()
            .ok_or(ScrubRefusal::ManifestIdentityUnavailable)?;
        inventory.verify_unchanged(&mut live)?;
        let start = self.selected.partition_point(|target| {
            after.is_some_and(|cursor| inventory.entries()[target.inventory_index].0 <= cursor)
        });
        let maximum_end = start
            .saturating_add(usize::from(limit).min(MAX_PAGE_TARGETS))
            .min(self.selected.len());
        let mut end = start;
        let mut target_bytes = 0;
        let mut bundle_bytes = 0;
        // Choose the endpoint from authenticated preflight metadata before
        // allocating a page or reading any of its symbol payloads.
        while end < maximum_end {
            let target = &self.selected[end];
            if target_bytes + target.target_bytes > MAX_PAGE_TARGET_BYTES {
                break;
            }
            target_bytes += target.target_bytes;
            bundle_bytes += target.bundle_bytes;
            end += 1;
        }
        if start < self.selected.len() && start == end {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "repair target exceeds page storage budget",
            ));
        }
        let mut targets = Vec::new();
        targets.try_reserve_exact(end - start).map_err(|_| {
            StorageMaintenanceRefusal::InvalidQuery("cannot reserve bounded repair page")
        })?;
        for expected in &self.selected[start..end] {
            check_live(&mut live)?;
            let (identity, name) = &inventory.entries()[expected.inventory_index];
            inventory.verify_bundle_unchanged(name, &expected.stamp, &mut live)?;
            let manifest = read_manifest(self.node, *identity)?;
            let (target, observed) = read_target(
                inventory,
                expected.inventory_index,
                name,
                manifest,
                self.authority_basis,
                self.drop_source_symbols_for_drill,
                &mut live,
            )?;
            if observed.stamp != expected.stamp
                || observed.bundle_digest != expected.bundle_digest
                || observed.bundle_bytes != expected.bundle_bytes
                || observed.target_bytes != expected.target_bytes
            {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "reload_raptorq_bundle",
                    detail: "repair bundle changed after preflight; retry the complete walk".into(),
                });
            }
            targets.push(target);
        }
        inventory.verify_unchanged(&mut live)?;
        self.peak_loaded_targets
            .set(self.peak_loaded_targets.get().max(targets.len()));
        self.peak_loaded_bundle_bytes
            .set(self.peak_loaded_bundle_bytes.get().max(bundle_bytes));
        self.peak_loaded_target_bytes
            .set(self.peak_loaded_target_bytes.get().max(target_bytes));
        Ok(AuthenticatedScrubBatch::new(
            self.authority_basis,
            self.schedule_sequence,
            u32::try_from(self.selected.len() - end).expect("bounded inventory fits u32"),
            targets,
        )?)
    }
}

fn check_live(live: &mut impl FnMut() -> bool) -> Result<(), StorageMaintenanceRefusal> {
    if live() {
        Ok(())
    } else {
        Err(StorageMaintenanceRefusal::Cancelled)
    }
}
