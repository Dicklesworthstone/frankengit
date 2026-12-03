//! Disposable, verified lexical material. Authority reads are deliberately
//! outside this cache: only their freshly selected immutable generation can
//! name an entry. Cache custody is bounded separately from request budgets.

use super::{
    Digest, GraphGenerationId, GraphViewId, IndexError, LexicalIndexStore, LexicalNamespace,
    LexicalReadLimits, LexicalSegment, LexicalSelection, Manifest, RefName, SegmentRef,
    StoreInstanceId, before_read, bounded_add, check, omissions,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub const DEFAULT_LEXICAL_CACHE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_SCOPE_BYTES: usize = 4096;
// Covers the bounded deque's spare slots, synchronization and allocation
// headers even after eviction. Per-entry allowances include Arc bookkeeping.
const STATE_BYTES: usize = MAX_ENTRIES * 2 * std::mem::size_of::<Arc<Entry>>() + 1024;
const ENTRY_BYTES: usize = 4096;

/// A bounded FIFO of immutable metadata and decoded postings, never query
/// answers or an authority selection. Zero disables retention. Contention or
/// a poisoned lock means a cold, fully verified read, never a stale fallback.
///
/// The byte allowance conservatively charges decoded allocations and keys,
/// not merely compressed/encoded payload lengths. Requests can hold an Arc
/// after eviction; the allowance bounds cache custody, not total process RSS.
#[derive(Debug)]
pub struct LexicalReadCache {
    max_bytes: usize,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    entries: VecDeque<Arc<Entry>>,
    bytes: usize,
}

#[derive(Debug)]
struct Entry {
    key: Key,
    value: Value,
    bytes: usize,
}

#[derive(Debug)]
struct Key {
    store: StoreInstanceId,
    scope: Vec<u8>,
    namespace: LexicalNamespace,
    reference: RefName,
    view: GraphViewId,
    generation: GraphGenerationId,
    segment: Option<Digest>,
}

#[derive(Clone, Copy)]
struct Lookup<'a> {
    store: StoreInstanceId,
    scope: &'a [u8],
    namespace: LexicalNamespace,
    reference: &'a RefName,
    view: GraphViewId,
    generation: GraphGenerationId,
    segment: Option<Digest>,
}

impl Key {
    fn matches(&self, key: &Lookup<'_>) -> bool {
        self.store == key.store
            && self.scope == key.scope
            && self.namespace == key.namespace
            && self.reference == *key.reference
            && self.view == key.view
            && self.generation == key.generation
            && self.segment == key.segment
    }
}

#[derive(Debug)]
enum Value {
    Metadata(Manifest, Vec<usize>),
    Segment(Arc<LexicalSegment>),
}

pub(super) struct Binding<'a> {
    pub cache: Arc<LexicalReadCache>,
    pub scope: &'a [u8],
}

impl LexicalReadCache {
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new(State::default()),
        }
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[cfg(test)]
    pub(super) fn custody(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap();
        (
            state.entries.len(),
            if state.entries.is_empty() {
                0
            } else {
                state.bytes + STATE_BYTES
            },
        )
    }

    fn get(&self, key: &Lookup<'_>) -> Option<Arc<Entry>> {
        let state = self.state.try_lock().ok()?;
        state
            .entries
            .iter()
            .find(|entry| entry.key.matches(key))
            .cloned()
    }

    fn fits(&self, bytes: usize) -> bool {
        bytes
            .checked_add(STATE_BYTES)
            .is_some_and(|total| total <= self.max_bytes)
    }

    fn insert(&self, key: &Lookup<'_>, value: Value, bytes: usize) {
        if !self.fits(bytes) {
            return;
        }
        let Ok(mut state) = self.state.try_lock() else {
            return;
        };
        if state.entries.iter().any(|entry| entry.key.matches(key)) {
            return;
        }
        while state.entries.len() == MAX_ENTRIES
            || state
                .bytes
                .checked_add(bytes)
                .and_then(|total| total.checked_add(STATE_BYTES))
                .is_none_or(|total| total > self.max_bytes)
        {
            let Some(oldest) = state.entries.pop_front() else {
                return;
            };
            state.bytes -= oldest.bytes;
        }
        state.entries.push_back(Arc::new(Entry {
            key: Key {
                store: key.store,
                scope: key.scope.to_vec(),
                namespace: key.namespace,
                reference: key.reference.clone(),
                view: key.view,
                generation: key.generation,
                segment: key.segment,
            },
            value,
            bytes,
        }));
        state.bytes += bytes;
    }
}

impl<S> LexicalIndexStore<'_, S> {
    fn cache_key(
        &self,
        store: StoreInstanceId,
        generation: GraphGenerationId,
        segment: Option<Digest>,
    ) -> Option<Lookup<'_>> {
        let binding = self.cache.as_ref()?;
        Some(Lookup {
            store,
            scope: binding.scope,
            namespace: self.namespace,
            reference: &self.reference,
            view: self.view,
            generation,
            segment,
        })
    }

    pub(super) fn cached_metadata(
        &self,
        store: StoreInstanceId,
        generation: GraphGenerationId,
        limits: LexicalReadLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<(Manifest, usize)>, IndexError> {
        check(live)?;
        let Some(key) = self.cache_key(store, generation, None) else {
            return Ok(None);
        };
        let Some(entry) = self
            .cache
            .as_ref()
            .and_then(|binding| binding.cache.get(&key))
        else {
            return Ok(None);
        };
        let Value::Metadata(manifest, lengths) = &entry.value else {
            return Ok(None);
        };
        let mut bytes = 0;
        // Replay the original logical read charges in manifest/catalog order.
        // A warm read cannot widen a caller's selected payload ceiling.
        for &length in lengths {
            before_read(bytes, limits, live)?;
            bounded_add(
                &mut bytes,
                length,
                limits.max_payload_bytes,
                "index read bytes",
            )?;
        }
        let manifest = manifest.clone();
        check(live)?;
        Ok(Some((manifest, bytes)))
    }

    pub(super) fn retain_metadata(
        &self,
        store: StoreInstanceId,
        generation: GraphGenerationId,
        manifest: &Manifest,
        lengths: Vec<usize>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), IndexError> {
        let Some(key) = self.cache_key(store, generation, None) else {
            return Ok(());
        };
        let Some(binding) = &self.cache else {
            return Ok(());
        };
        let bytes = metadata_bytes(manifest, live)?
            .saturating_add(lengths.capacity() * std::mem::size_of::<usize>())
            .saturating_add(key.scope.len())
            .saturating_add(key.reference.as_bytes().len());
        if binding.cache.fits(bytes) {
            let value = Value::Metadata(manifest.clone(), lengths);
            check(live)?;
            binding.cache.insert(&key, value, bytes);
        }
        Ok(())
    }

    pub(super) fn cached_segment(
        &self,
        selection: &LexicalSelection,
        reference: &SegmentRef,
        bytes: &mut usize,
        limits: LexicalReadLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Arc<LexicalSegment>>, IndexError> {
        check(live)?;
        let Some(key) = self.cache_key(
            selection.store_instance,
            selection.activation.generation_id,
            Some(reference.root),
        ) else {
            return Ok(None);
        };
        let Some(entry) = self
            .cache
            .as_ref()
            .and_then(|binding| binding.cache.get(&key))
        else {
            return Ok(None);
        };
        let Value::Segment(segment) = &entry.value else {
            return Ok(None);
        };
        if segment.token_profile() != selection.token_profile() {
            return Err(super::LexicalError::Invalid("token profile mismatch").into());
        }
        bounded_add(
            bytes,
            reference.bytes as usize,
            limits.max_payload_bytes,
            "index read bytes",
        )?;
        check(live)?;
        Ok(Some(Arc::clone(segment)))
    }

    pub(super) fn verified_segment(
        &self,
        selection: &LexicalSelection,
        reference: &SegmentRef,
        raw: &[u8],
        live: &mut impl FnMut() -> bool,
    ) -> Result<Arc<LexicalSegment>, IndexError> {
        let segment = LexicalSegment::decode(raw, reference.root, self.namespace, live)?;
        if segment.token_profile() != selection.token_profile() {
            return Err(super::LexicalError::Invalid("token profile mismatch").into());
        }
        if SegmentRef::new(&segment, reference.root, raw.len())? != *reference {
            return Err(super::LexicalError::CommitmentMismatch.into());
        }
        omissions::disjoint(&selection.manifest.omissions, segment.documents(), live)?;
        check(live)?;
        let segment = Arc::new(segment);
        if let Some(key) = self.cache_key(
            selection.store_instance,
            selection.activation.generation_id,
            Some(reference.root),
        ) {
            let bytes = segment_bytes(&segment, live)?
                .saturating_add(key.scope.len())
                .saturating_add(key.reference.as_bytes().len());
            check(live)?;
            if let Some(binding) = &self.cache {
                binding
                    .cache
                    .insert(&key, Value::Segment(Arc::clone(&segment)), bytes);
            }
        }
        Ok(segment)
    }
}

pub(super) fn bind(cache: Arc<LexicalReadCache>, scope: &[u8]) -> Option<Binding<'_>> {
    // Too-small or oversized cache configuration changes retention only.
    (scope.len() <= MAX_SCOPE_BYTES && cache.max_bytes > STATE_BYTES)
        .then_some(Binding { cache, scope })
}

fn metadata_bytes(
    manifest: &Manifest,
    live: &mut impl FnMut() -> bool,
) -> Result<usize, IndexError> {
    let mut bytes = ENTRY_BYTES
        + manifest.source.reference.as_bytes().len()
        + manifest.segments.capacity() * std::mem::size_of::<SegmentRef>()
        + manifest.omissions.capacity() * std::mem::size_of::<super::LexicalOmission>();
    for segment in &manifest.segments {
        check(live)?;
        bytes = bytes.saturating_add(segment.path_capacity());
    }
    for omission in &manifest.omissions {
        check(live)?;
        bytes = bytes.saturating_add(omission.path.capacity());
    }
    Ok(bytes)
}

fn segment_bytes(
    segment: &LexicalSegment,
    live: &mut impl FnMut() -> bool,
) -> Result<usize, IndexError> {
    let mut bytes =
        ENTRY_BYTES + segment.documents.capacity() * std::mem::size_of::<super::IndexedDocument>();
    for document in &segment.documents {
        check(live)?;
        bytes = bytes.saturating_add(document.path.capacity());
    }
    for (term, postings) in &segment.terms {
        check(live)?;
        // Conservative room for partially occupied B-tree nodes and allocator
        // metadata, in addition to every separately allocated column capacity.
        bytes = bytes
            .saturating_add(256)
            .saturating_add(term.bytes.capacity())
            .saturating_add(postings.documents.capacity() * std::mem::size_of::<u64>())
            .saturating_add(postings.offsets.capacity() * std::mem::size_of::<u32>())
            .saturating_add(postings.lengths.capacity() * std::mem::size_of::<u16>());
    }
    Ok(bytes)
}
