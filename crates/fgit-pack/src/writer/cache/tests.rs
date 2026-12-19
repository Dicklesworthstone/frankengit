use super::*;
use crate::writer::{DeltaSearch, cache};
use crate::{
    CanonicalObjectSource, CanonicalPackObject, ObjectFormat, PackArtifactSink, PackError,
    PackOrderKey, PackPlanner, PackWriteReceipt, PackWriter, ThinBase,
};
use fgit_crypto::git_object_id;
use fgit_deflate::DeflateProfile;
use fgit_git_object::ObjectType;

#[derive(Default)]
struct Source(BTreeMap<ObjectId, CanonicalPackObject>);
impl CanonicalObjectSource for Source {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        self.0
            .get(id)
            .cloned()
            .ok_or(PackWriteError::MissingCanonicalObject(*id))
    }
}

#[derive(Default)]
struct Sink {
    bytes: Vec<u8>,
    promoted: bool,
    aborted: bool,
}
impl PackArtifactSink for Sink {
    type Temporary = Vec<u8>;
    fn create_temporary(&mut self) -> Result<Vec<u8>, PackWriteError> {
        Ok(Vec::new())
    }
    fn write_temporary(
        &mut self,
        temporary: &mut Vec<u8>,
        bytes: &[u8],
    ) -> Result<(), PackWriteError> {
        temporary.extend_from_slice(bytes);
        Ok(())
    }
    fn promote_temporary(&mut self, temporary: &mut Vec<u8>) -> Result<(), PackWriteError> {
        self.bytes = std::mem::take(temporary);
        self.promoted = true;
        Ok(())
    }
    fn abort_temporary(&mut self, _: Vec<u8>) {
        self.aborted = true;
    }
}

fn corpus(format: ObjectFormat) -> (Source, Vec<PackOrderKey>) {
    let mut source = Source::default();
    let mut order = Vec::new();
    let mut seed = 0x91ef_dd01_u64;
    let mut original = vec![0_u8; 8 * 1024];
    for byte in &mut original {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = seed as u8;
    }
    let bodies = [
        Vec::new(),
        b"a".repeat(16 * 1024),
        original.clone(),
        [&b"shift"[..], original.as_slice()].concat(),
        [
            original[..4000].to_vec(),
            b"changed region".repeat(20),
            original[4200..].to_vec(),
        ]
        .concat(),
        b"unrelated alternate source".repeat(300),
    ];
    for (index, body) in bodies.into_iter().enumerate() {
        let id = git_object_id(format, ObjectType::Blob, &body);
        let object = CanonicalPackObject::new(
            id,
            ObjectType::Blob,
            body,
            Vec::new(),
            100 - index as u64,
            0,
        );
        order.push(PackOrderKey {
            id,
            object_type: ObjectType::Blob,
            recency: object.recency(),
            path_hash: 0,
        });
        source.0.insert(id, object);
    }
    (source, order)
}

struct WorkCountingEncoder {
    encoder: DeterministicPackEncoder,
    work_units: u64,
}

impl WorkCountingEncoder {
    const fn new(limits: DeflateLimits, profile: PackWriteProfile) -> Self {
        Self {
            encoder: DeterministicPackEncoder::new(limits, profile.compression),
            work_units: 0,
        }
    }

    const fn for_profile(profile: PackWriteProfile) -> Self {
        Self::new(DeflateLimits::GIT_OBJECT, profile)
    }
}

impl PackEntryEncoder for WorkCountingEncoder {
    fn encode_entry(
        &mut self,
        input: &[u8],
        deadline: &mut dyn Deadline,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), PackWriteError>,
    ) -> Result<DeflateReceipt, PackWriteError> {
        let (receipt, work) = self.encoder.encode_with_work(input, deadline, emit)?;
        self.work_units = self.work_units.saturating_add(work);
        Ok(receipt)
    }
}

fn write_with_work(
    source: &Source,
    selected: &[PackOrderKey],
    thin: &[ThinBase],
    profile: PackWriteProfile,
    cache: Option<Arc<PackComputationCache>>,
) -> (Vec<u8>, PackWriteReceipt, u64) {
    let format = selected[0].id.algorithm();
    let limits = PackLimits::default();
    let mut planner = PackPlanner::new(format, profile, limits.clone());
    let mut sink = Sink::default();
    let (receipt, work_units) = match cache {
        Some(cache) => {
            planner = planner.with_computation_cache(cache.clone());
            let mut encoder = MemoizedPackEncoder::for_profile(profile, cache);
            let receipt = planner
                .stream_selected_thin(
                    source,
                    selected,
                    thin,
                    &PackWriter::new(limits),
                    &mut encoder,
                    &mut sink,
                    &mut || true,
                )
                .unwrap();
            (receipt, encoder.work_units())
        }
        None => {
            let mut encoder = WorkCountingEncoder::for_profile(profile);
            let receipt = planner
                .stream_selected_thin(
                    source,
                    selected,
                    thin,
                    &PackWriter::new(limits),
                    &mut encoder,
                    &mut sink,
                    &mut || true,
                )
                .unwrap();
            (receipt, encoder.work_units)
        }
    };
    assert!(sink.promoted);
    assert!(!sink.aborted);
    (sink.bytes, receipt, work_units)
}

fn write(
    source: &Source,
    selected: &[PackOrderKey],
    thin: &[ThinBase],
    profile: PackWriteProfile,
    cache: Option<Arc<PackComputationCache>>,
) -> (Vec<u8>, PackWriteReceipt) {
    let (bytes, receipt, _) = write_with_work(source, selected, thin, profile, cache);
    (bytes, receipt)
}

#[test]
fn cold_warm_evicted_disabled_and_overlapping_selections_match_uncached_writer() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let (source, order) = corpus(format);
        for profile in [
            PackWriteProfile::STORED_V1,
            PackWriteProfile::COMPRESSED_V1,
            PackWriteProfile::COMPRESSED_V5,
            PackWriteProfile::COMPRESSED_NO_DELTA_V1,
            PackWriteProfile::ADAPTIVE_V1,
        ] {
            for capacity in [0, 2048, 4 * 1024 * 1024] {
                let cache = Arc::new(PackComputationCache::new(capacity));
                for selection in [&order[..], &order[..], &order[2..], &order[..4], &order[..]] {
                    let expected = write_with_work(&source, selection, &[], profile, None);
                    let actual =
                        write_with_work(&source, selection, &[], profile, Some(cache.clone()));
                    assert_eq!(actual, expected, "{format:?} {profile:?} {capacity}");
                    assert!(cache.stats().resident_bytes <= capacity);
                }
                if capacity == 0 {
                    assert_eq!(cache.stats().entries, 0);
                }
                // Oversized entries are intentionally uncached. Dedicated
                // churn tests below force eviction of retainable entries.
                if capacity > 2048 {
                    assert!(cache.stats().compression_hits > 0);
                }
                if capacity > 2048 && profile.delta_window > 0 {
                    assert!(cache.stats().delta_hits > 0);
                }
            }
        }
    }
}

#[test]
fn thin_pack_base_identity_and_exact_limits_remain_in_the_memo_key() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let (source, order) = corpus(format);
        let cache = Arc::new(PackComputationCache::new(4 * 1024 * 1024));
        for base in [order[2].id, order[4].id, order[2].id] {
            let offers = [ThinBase::new(order[3].id, base)];
            let expected = write(
                &source,
                &order[3..4],
                &offers,
                PackWriteProfile::COMPRESSED_V5_THIN,
                None,
            );
            assert_eq!(
                write(
                    &source,
                    &order[3..4],
                    &offers,
                    PackWriteProfile::COMPRESSED_V5_THIN,
                    Some(cache.clone())
                ),
                expected
            );
        }
        assert!(cache.stats().delta_hits > 0);
    }
}

#[test]
fn delta_negative_results_never_cross_a_bound_base_target_or_profile() {
    let cache = PackComputationCache::new(4096);
    let base = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"base");
    let other = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"other base");
    let target = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"target");
    let profile = cache::delta_fingerprint(PackWriteProfile::COMPRESSED_V5, &PackLimits::default());
    let changed = cache::delta_fingerprint(
        PackWriteProfile {
            delta_search: DeltaSearch::PrefixSuffix,
            ..PackWriteProfile::COMPRESSED_V5
        },
        &PackLimits::default(),
    );
    let calls = std::cell::Cell::new(0);
    let compute = || {
        calls.set(calls.get() + 1);
        Ok(None)
    };
    assert_eq!(
        delta(&cache, &profile, base, target, 1, compute).unwrap(),
        None
    );
    assert_eq!(
        delta(&cache, &profile, base, target, 1, compute).unwrap(),
        None
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(
        delta(&cache, &profile, base, target, 10, || Ok(Some(vec![1, 2]))).unwrap(),
        Some(vec![1, 2])
    );
    assert_eq!(
        delta(&cache, &profile, other, target, 1, compute).unwrap(),
        None
    );
    assert_eq!(
        delta(&cache, &profile, base, other, 1, compute).unwrap(),
        None
    );
    assert_eq!(
        delta(&cache, &changed, base, target, 1, compute).unwrap(),
        None
    );
    assert_eq!(calls.get(), 4);
}

fn encode(
    encoder: &mut impl PackEntryEncoder,
    input: &[u8],
) -> Result<(Vec<u8>, DeflateReceipt), PackWriteError> {
    let mut output = Vec::new();
    let receipt = encoder.encode_entry(input, &mut || true, &mut |bytes| {
        output.extend_from_slice(bytes);
        Ok(())
    })?;
    Ok((output, receipt))
}

#[test]
fn warm_compression_retains_work_and_changed_work_ceiling_has_identical_refusal() {
    let cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let profile = PackWriteProfile::COMPRESSED_V5;
    let input = b"repeatable content with some runs".repeat(1500);
    let mut cold = MemoizedPackEncoder::for_profile(profile, cache.clone());
    let expected = encode(&mut cold, &input).unwrap();
    assert!(cold.work_units() > 0);
    let mut warm = MemoizedPackEncoder::for_profile(profile, cache.clone());
    assert_eq!(encode(&mut warm, &input).unwrap(), expected);
    assert_eq!(warm.work_units(), cold.work_units());
    assert_eq!(cache.stats().compression_hits, 1);
    for ceiling in [1, cold.work_units() - 1, cold.work_units()] {
        let limits = DeflateLimits {
            max_work_units: ceiling,
            ..DeflateLimits::GIT_OBJECT
        };
        let oracle = encode(
            &mut DeterministicPackEncoder::new(limits, profile.compression),
            &input,
        );
        for _ in 0..2 {
            let cached = encode(
                &mut MemoizedPackEncoder::new(limits, profile, cache.clone()),
                &input,
            );
            assert_eq!(cached, oracle);
        }
    }
}

#[test]
fn identical_profile_name_with_different_constants_cannot_reuse_compression() {
    let cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let input = b"compressible".repeat(2000);
    let original = PackWriteProfile::COMPRESSED_V5;
    let changed = PackWriteProfile {
        compression: DeflateProfile {
            block_bytes: 4096,
            ..original.compression
        },
        ..original
    };
    for profile in [original, changed, original] {
        let oracle = encode(&mut DeterministicPackEncoder::for_profile(profile), &input).unwrap();
        assert_eq!(
            encode(
                &mut MemoizedPackEncoder::for_profile(profile, cache.clone()),
                &input
            )
            .unwrap(),
            oracle
        );
    }
    assert_eq!(cache.stats().compression_hits, 1);
}

#[test]
fn corrupted_payload_or_receipt_is_invalidated_and_recomputed() {
    let cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let profile = PackWriteProfile::COMPRESSED_V5;
    let input = b"native source".repeat(200);
    let expected = encode(
        &mut MemoizedPackEncoder::for_profile(profile, cache.clone()),
        &input,
    )
    .unwrap();
    for metadata in [false, true] {
        {
            let mut state = cache.state.lock().unwrap();
            let entry =
                Arc::get_mut(&mut state.entries.values_mut().next().unwrap().entry).unwrap();
            if metadata {
                if let Value::Compressed { work, .. } = &mut entry.value {
                    *work += 1;
                }
            } else {
                entry.payload[0] ^= 1;
            }
        }
        assert_eq!(
            encode(
                &mut MemoizedPackEncoder::for_profile(profile, cache.clone()),
                &input
            )
            .unwrap(),
            expected
        );
    }
    assert_eq!(cache.stats().invalidations, 2);
}

#[test]
fn warm_cache_cannot_bypass_cancellation_or_object_selection() {
    let (mut source, order) = corpus(ObjectFormat::Sha256);
    let profile = PackWriteProfile::COMPRESSED_V5;
    let cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let _ = write(&source, &order, &[], profile, Some(cache.clone()));
    let limits = PackLimits::default();
    let planner = PackPlanner::new(ObjectFormat::Sha256, profile, limits.clone())
        .with_computation_cache(cache.clone());
    let mut sink = Sink::default();
    let result = planner.stream_selected_thin(
        &source,
        &order,
        &[],
        &PackWriter::new(limits.clone()),
        &mut MemoizedPackEncoder::for_profile(profile, cache.clone()),
        &mut sink,
        &mut || false,
    );
    assert_eq!(
        result,
        Err(PackWriteError::Pack(PackError::DeadlineExceeded))
    );
    assert!(!sink.promoted);
    source.0.remove(&order[0].id);
    let result = planner.stream_selected_thin(
        &source,
        &order,
        &[],
        &PackWriter::new(limits),
        &mut MemoizedPackEncoder::for_profile(profile, cache),
        &mut sink,
        &mut || true,
    );
    assert_eq!(
        result,
        Err(PackWriteError::MissingCanonicalObject(order[0].id))
    );
    assert!(!sink.promoted);
    assert!(sink.aborted);
}

#[test]
fn negative_delta_entries_and_mixed_inputs_remain_bounded() {
    let cache = PackComputationCache::new(2048);
    let profile = cache::delta_fingerprint(PackWriteProfile::COMPRESSED_V5, &PackLimits::default());
    let base = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"base");
    for index in 0..1000_u32 {
        let target = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &index.to_be_bytes());
        delta(&cache, &profile, base, target, 1, || Ok(None)).unwrap();
        assert!(cache.stats().resident_bytes <= 2048);
        assert!(cache.stats().entries <= 4);
    }
    assert_eq!(cache.stats().evictions, 996);
}

fn delta(
    cache: &PackComputationCache,
    fingerprint: &[u8; 32],
    base: ObjectId,
    target: ObjectId,
    bound: usize,
    compute: impl FnOnce() -> Result<Option<Vec<u8>>, PackWriteError>,
) -> Result<Option<Vec<u8>>, PackWriteError> {
    cache.delta(fingerprint, base, target, bound, &mut || true, |_| {
        compute()
    })
}

fn retain_delta(cache: &PackComputationCache, key: [u8; 32], payload: &[u8]) {
    let mut reservation = cache.reserve(ENTRY_OVERHEAD + payload.len()).unwrap();
    assert!(reservation.copy_delta(payload, &mut || true).unwrap());
    reservation
        .insert(key, Value::Delta { present: true }, &mut || true)
        .unwrap();
}

#[test]
fn cached_replay_preserves_the_exact_output_limit_refusal() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let (source, order) = corpus(format);
        let profile = PackWriteProfile::STORED_V1;
        let plan = PackPlanner::new(format, profile, PackLimits::default())
            .plan_selected(&source, &[order[0].id], &mut || true)
            .unwrap();
        for warm in [false, true] {
            let cache = Arc::new(PackComputationCache::new(4096));
            if warm {
                write(&source, &order[..1], &[], profile, Some(cache.clone()));
            }
            for ceiling in [14, 15, 23, 24, 25] {
                let writer = PackWriter::new(PackLimits {
                    max_input_bytes: ceiling,
                    ..PackLimits::default()
                });
                let mut oracle_sink = Sink::default();
                let expected = writer.write_into(
                    &plan,
                    &mut || true,
                    &mut DeterministicPackEncoder::for_profile(profile),
                    &mut oracle_sink,
                );
                if ceiling == 14 {
                    assert_eq!(
                        expected,
                        Err(PackWriteError::OutputLimit {
                            attempted: 15,
                            limit: 14
                        })
                    );
                }
                let mut actual_sink = Sink::default();
                let actual = writer.write_into(
                    &plan,
                    &mut || true,
                    &mut MemoizedPackEncoder::for_profile(profile, cache.clone()),
                    &mut actual_sink,
                );
                assert_eq!(actual, expected, "{format:?} warm={warm} ceiling={ceiling}");
                assert!(oracle_sink.aborted && actual_sink.aborted);
                assert!(!oracle_sink.promoted && !actual_sink.promoted);
                assert_eq!(cache.stats().reserved_bytes, 0);
            }
            if warm {
                assert!(cache.stats().compression_hits > 0);
            }
        }
    }
}

#[test]
fn eviction_skips_pinned_entries_and_never_releases_their_charge() {
    let charge = ENTRY_OVERHEAD + 32;
    let cache = PackComputationCache::new(2 * charge);
    retain_delta(&cache, [1; 32], &[1; 32]);
    retain_delta(&cache, [2; 32], &[2; 32]);
    let first = cache.lookup(&[1; 32], &mut || true).unwrap().unwrap();
    retain_delta(&cache, [3; 32], &[3; 32]);
    assert_eq!(first.payload.as_ref(), &[1; 32]);
    assert!(cache.lookup(&[2; 32], &mut || true).unwrap().is_none());
    let third = cache.lookup(&[3; 32], &mut || true).unwrap().unwrap();
    assert_eq!(cache.stats().resident_bytes, 2 * charge);
    assert!(cache.reserve(ENTRY_OVERHEAD).is_none());
    assert_eq!(cache.stats().reserved_bytes, 0);
    drop(third);
    let reservation = cache.reserve(charge).unwrap();
    assert_eq!(cache.stats().resident_bytes, charge);
    assert_eq!(cache.stats().reserved_bytes, charge);
    assert_eq!(first.payload.as_ref(), &[1; 32]);
    drop(reservation);
    drop(first);
    let whole_budget = cache.reserve(2 * charge).unwrap();
    assert_eq!(cache.stats().resident_bytes, 0);
    assert_eq!(cache.stats().reserved_bytes, cache.max_bytes());
    drop(whole_budget);
    assert_eq!(cache.stats().reserved_bytes, 0);
}

#[test]
fn corrupt_but_pinned_entries_remain_charged_until_released() {
    let charge = ENTRY_OVERHEAD + 32;
    let cache = PackComputationCache::new(charge);
    retain_delta(&cache, [1; 32], &[1; 32]);
    let pinned = {
        let mut state = cache.state.lock().unwrap();
        let retained = state.entries.get_mut(&[1; 32]).unwrap();
        Arc::get_mut(&mut retained.entry).unwrap().payload[0] ^= 1;
        Arc::clone(&retained.entry)
    };
    assert!(cache.lookup(&[1; 32], &mut || true).unwrap().is_none());
    assert_eq!(cache.stats().invalidations, 1);
    assert_eq!(cache.stats().resident_bytes, charge);
    assert!(cache.reserve(ENTRY_OVERHEAD).is_none());
    drop(pinned);
    let reservation = cache.reserve(charge).unwrap();
    assert_eq!(cache.stats().resident_bytes, 0);
    assert_eq!(cache.stats().reserved_bytes, charge);
    drop(reservation);
    assert_eq!(cache.stats().reserved_bytes, 0);
}

#[test]
fn concurrent_reservations_share_the_budget_and_drop_releases_it() {
    let cache = PackComputationCache::new(2048);
    let mut first = cache.reserve(1024).unwrap();
    assert!(cache.reserve(1025).is_none());
    let second = cache.reserve(1024).unwrap();
    assert_eq!(cache.stats().reserved_bytes, 2048);
    assert!(!first.grow(1));
    drop(second);
    assert!(first.grow(256));
    assert_eq!(cache.stats().reserved_bytes, 1280);
    drop(first);
    assert_eq!(cache.stats().reserved_bytes, 0);
    assert_eq!(cache.stats().resident_bytes, 0);
}

#[test]
fn full_in_flight_budget_bypasses_retention_without_changing_the_pack() {
    let (source, order) = corpus(ObjectFormat::Sha256);
    let profile = PackWriteProfile::COMPRESSED_V5;
    let cache = Arc::new(PackComputationCache::new(4096));
    let occupied = cache.reserve(cache.max_bytes()).unwrap();
    let expected = write(&source, &order, &[], profile, None);
    assert_eq!(
        write(&source, &order, &[], profile, Some(cache.clone())),
        expected
    );
    assert_eq!(cache.stats().reserved_bytes, cache.max_bytes());
    assert_eq!(cache.stats().entries, 0);
    drop(occupied);
    assert_eq!(cache.stats().reserved_bytes, 0);
}

#[test]
fn failed_emission_releases_payload_and_callback_metadata_reservations() {
    let cache = Arc::new(PackComputationCache::new(4096));
    let mut encoder = MemoizedPackEncoder::for_profile(PackWriteProfile::STORED_V1, cache.clone());
    let mut calls = 0;
    let mut peak_reserved = 0;
    let result = encoder.encode_entry(b"content", &mut || true, &mut |_| {
        calls += 1;
        let stats = cache.stats();
        assert!(stats.resident_bytes + stats.reserved_bytes <= cache.max_bytes());
        peak_reserved = peak_reserved.max(stats.reserved_bytes);
        if calls == 2 {
            Err(PackWriteError::TemporaryWriteRefused)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Err(PackWriteError::TemporaryWriteRefused));
    // The first callback emitted the two-byte zlib header. Its retained bytes
    // and one callback-length record were charged before the second callback.
    assert_eq!(peak_reserved, ENTRY_OVERHEAD + 2 + size_of::<usize>());
    assert_eq!(cache.stats().reserved_bytes, 0);
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn insertion_transfers_the_reservation_and_duplicate_completion_releases_it() {
    let cache = PackComputationCache::new(4096);
    let payload = [7; 64];
    let charge = ENTRY_OVERHEAD + payload.len();
    let mut first = cache.reserve(charge).unwrap();
    let mut racing = cache.reserve(charge).unwrap();
    assert!(first.copy_delta(&payload, &mut || true).unwrap());
    assert!(racing.copy_delta(&payload, &mut || true).unwrap());
    first
        .insert([1; 32], Value::Delta { present: true }, &mut || {
            // Checksum probes run without the cache mutex held.
            let stats = cache.stats();
            assert_eq!(stats.resident_bytes, 0);
            assert_eq!(stats.reserved_bytes, 2 * charge);
            true
        })
        .unwrap();
    assert_eq!(cache.stats().resident_bytes, charge);
    assert_eq!(cache.stats().reserved_bytes, charge);
    racing
        .insert([1; 32], Value::Delta { present: true }, &mut || true)
        .unwrap();
    assert_eq!(cache.stats().resident_bytes, charge);
    assert_eq!(cache.stats().reserved_bytes, 0);
    assert_eq!(cache.stats().entries, 1);
}

#[test]
fn cancellation_during_insert_checksum_releases_the_in_flight_reservation() {
    let payload = vec![7; 3 * ENCODER_INPUT_CHUNK_BYTES];
    let cache = PackComputationCache::new(ENTRY_OVERHEAD + payload.len());
    let mut reservation = cache.reserve(cache.max_bytes()).unwrap();
    assert!(reservation.copy_delta(&payload, &mut || true).unwrap());
    let mut probes = 0;
    let result = reservation.insert([1; 32], Value::Delta { present: true }, &mut || {
        probes += 1;
        // Permit the metadata and first payload chunk, then cancel hashing.
        probes < 3
    });
    assert_eq!(
        result,
        Err(PackWriteError::Pack(PackError::DeadlineExceeded))
    );
    assert_eq!(probes, 3);
    assert_eq!(cache.stats().reserved_bytes, 0);
    assert_eq!(cache.stats().resident_bytes, 0);
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn cancellation_during_lookup_checksum_does_not_invalidate_a_valid_entry() {
    let payload = vec![7; 3 * ENCODER_INPUT_CHUNK_BYTES];
    let cache = PackComputationCache::new(ENTRY_OVERHEAD + payload.len());
    retain_delta(&cache, [1; 32], &payload);
    let before = cache.stats();
    let mut probes = 0;
    let error = cache
        .lookup(&[1; 32], &mut || {
            probes += 1;
            // Lookup, metadata and first payload chunk pass; the next chunk cancels.
            probes < 4
        })
        .unwrap_err();
    assert_eq!(error, PackWriteError::Pack(PackError::DeadlineExceeded));
    assert_eq!(probes, 4);
    assert_eq!(cache.stats(), before);
    assert!(cache.lookup(&[1; 32], &mut || true).unwrap().is_some());
}

fn seeded_random_corpus(format: ObjectFormat, initial_seed: u64) -> (Source, Vec<PackOrderKey>) {
    let mut source = Source::default();
    let mut order = Vec::new();
    let mut state = initial_seed | 1;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut base_blob = vec![0_u8; 6 * 1024];
    for byte in &mut base_blob {
        *byte = (next_u64() & 0xff) as u8;
    }
    let mut bodies = Vec::new();
    for version in 0..8_usize {
        let mut mutated = base_blob.clone();
        let edit_pos = (next_u64() as usize) % (mutated.len() - 256);
        for slot in &mut mutated[edit_pos..edit_pos + 128] {
            *slot = (next_u64() & 0xff) as u8;
        }
        if version % 2 == 1 {
            let mut shifted = Vec::with_capacity(mutated.len() + 19);
            shifted.extend_from_slice(b"shifted-prefix-hdr:");
            shifted.extend_from_slice(&mutated);
            bodies.push(shifted);
        } else {
            bodies.push(mutated);
        }
    }
    // Add unrelated pseudo-random and compressible blobs so budget ranking and
    // both compressed and stored blocks exercise the memo.
    for extra in 0..6_usize {
        if extra % 2 == 0 {
            let mut rand_blob = vec![0_u8; 4 * 1024 + extra * 173];
            for byte in &mut rand_blob {
                *byte = (next_u64() & 0xff) as u8;
            }
            bodies.push(rand_blob);
        } else {
            let pattern = format!("seed-{initial_seed}-block-{extra}-");
            bodies.push(pattern.as_bytes().repeat(180));
        }
    }
    for (index, body) in bodies.into_iter().enumerate() {
        let id = git_object_id(format, ObjectType::Blob, &body);
        if source.0.contains_key(&id) {
            continue;
        }
        let object = CanonicalPackObject::new(
            id,
            ObjectType::Blob,
            body,
            Vec::new(),
            500 - index as u64,
            (index % 3) as u64,
        );
        order.push(PackOrderKey {
            id,
            object_type: ObjectType::Blob,
            recency: object.recency(),
            path_hash: object.path_hash(),
        });
        source.0.insert(id, object);
    }
    (source, order)
}

#[test]
fn random_corpora_clones_and_fetches_preserve_pack_bytes_and_work_units_and_catch_planted_key_negatives()
 {
    // Tight budget profile forces rank_for_budget + probe_score memoization on
    // modest-sized random corpora while preserving exactness against the oracle.
    let budgeted_profile = PackWriteProfile {
        delta_work: Some(crate::writer::DeltaWorkBudget {
            floor_bytes: 2 * 4096,
            target_multiple: 2,
        }),
        ..PackWriteProfile::COMPRESSED_V5_THIN
    };
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for seed in [0x11a2_b3c4_d5e6_f708_u64, 0x99f0_1234_5678_9abc_u64] {
            let (source, order) = seeded_random_corpus(format, seed);
            let thin_offers = [
                ThinBase::new(order[4].id, order[0].id),
                ThinBase::new(order[5].id, order[1].id),
            ];
            for profile in [
                PackWriteProfile::COMPRESSED_V5,
                PackWriteProfile::COMPRESSED_V5_THIN,
                budgeted_profile,
                PackWriteProfile::ADAPTIVE_V1,
            ] {
                for capacity in [0, 12 * 1024, 8 * 1024 * 1024] {
                    let cache = Arc::new(PackComputationCache::new(capacity));
                    let sequences: [(&[PackOrderKey], &[ThinBase]); 5] = [
                        (&order[..], &[]),
                        (&order[..], &[]),
                        (
                            &order[4..9],
                            if profile.thin { &thin_offers[..] } else { &[] },
                        ),
                        (
                            &order[4..9],
                            if profile.thin { &thin_offers[..] } else { &[] },
                        ),
                        (&order[2..], &[]),
                    ];
                    for (selection, thin) in sequences {
                        let expected = write_with_work(&source, selection, thin, profile, None);
                        let actual =
                            write_with_work(&source, selection, thin, profile, Some(cache.clone()));
                        assert_eq!(
                            actual, expected,
                            "differential mismatch for {format:?} seed={seed:#x} profile={} cap={capacity}",
                            profile.id
                        );
                        assert!(cache.stats().resident_bytes <= capacity);
                        assert_eq!(cache.stats().reserved_bytes, 0);
                    }
                    if capacity == 12 * 1024 {
                        assert!(
                            cache.stats().evictions > 0,
                            "small capacity must exercise eviction under churn"
                        );
                    }
                    if capacity == 8 * 1024 * 1024 {
                        assert!(cache.stats().compression_hits > 0);
                        assert!(cache.stats().delta_hits > 0);
                    }
                }
            }
        }
    }

    // Planted negative 1: a delta memo key that ignores base_id serves the
    // wrong delta program when two distinct bases are queried for one target.
    let (source, order) = seeded_random_corpus(ObjectFormat::Sha1, 0x55aa_1234_u64);
    let target = source.0.get(&order[1].id).unwrap();
    let similar_base = source.0.get(&order[0].id).unwrap();
    let unrelated_base = source.0.get(&order[order.len() - 1].id).unwrap();
    let fingerprint =
        cache::delta_fingerprint(PackWriteProfile::COMPRESSED_V5, &PackLimits::default());
    let bound = target.body().len();
    let real_cache = PackComputationCache::new(1024 * 1024);
    let oracle_similar = crate::writer::make_delta_program_with(
        similar_base.body(),
        target.body(),
        DeltaSearch::IndexedBlocks,
        None,
        None,
        bound,
        &mut || true,
    )
    .unwrap();
    let oracle_unrelated = crate::writer::make_delta_program_with(
        unrelated_base.body(),
        target.body(),
        DeltaSearch::IndexedBlocks,
        None,
        None,
        bound,
        &mut || true,
    )
    .unwrap();
    assert_ne!(
        oracle_similar, oracle_unrelated,
        "planted negative requires two bases with distinct delta outcomes"
    );
    // Real key keeps both bases separate:
    assert_eq!(
        delta(
            &real_cache,
            &fingerprint,
            similar_base.id(),
            target.id(),
            bound,
            || { Ok(oracle_similar.clone()) }
        )
        .unwrap(),
        oracle_similar
    );
    assert_eq!(
        delta(
            &real_cache,
            &fingerprint,
            unrelated_base.id(),
            target.id(),
            bound,
            || { Ok(oracle_unrelated.clone()) }
        )
        .unwrap(),
        oracle_unrelated
    );
    // Faulty key ignoring base_id collides on target.id() and returns the
    // wrong base's delta program (caught by oracle comparison):
    let mut faulty_delta_memo: BTreeMap<([u8; 32], ObjectId, usize), Option<Vec<u8>>> =
        BTreeMap::new();
    let _ = faulty_delta_memo
        .entry((fingerprint, target.id(), bound))
        .or_insert_with(|| oracle_similar.clone());
    let faulty_unrelated = faulty_delta_memo
        .entry((fingerprint, target.id(), bound))
        .or_insert_with(|| oracle_unrelated.clone())
        .clone();
    assert_ne!(
        faulty_unrelated, oracle_unrelated,
        "planted negative: omitting base_id from memo key MUST diverge from oracle"
    );

    // Planted negative 2: a compression memo key that ignores profile returns
    // COMPRESSED_V5 bytes when STORED_V1 is requested.
    let sample = b"compressible profile negative test ".repeat(200);
    let sample_id = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &sample);
    let real_enc_cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let mut oracle_v5 = DeterministicPackEncoder::for_profile(PackWriteProfile::COMPRESSED_V5);
    let mut oracle_stored = DeterministicPackEncoder::for_profile(PackWriteProfile::STORED_V1);
    let expected_v5 = encode(&mut oracle_v5, &sample).unwrap();
    let expected_stored = encode(&mut oracle_stored, &sample).unwrap();
    assert_ne!(expected_v5.0, expected_stored.0);
    let mut real_v5 =
        MemoizedPackEncoder::for_profile(PackWriteProfile::COMPRESSED_V5, real_enc_cache.clone());
    let mut real_stored =
        MemoizedPackEncoder::for_profile(PackWriteProfile::STORED_V1, real_enc_cache);
    let mut out_v5 = Vec::new();
    real_v5
        .encode_object_entry(sample_id, &sample, &mut || true, &mut |b| {
            out_v5.extend_from_slice(b);
            Ok(())
        })
        .unwrap();
    let mut out_stored = Vec::new();
    real_stored
        .encode_object_entry(sample_id, &sample, &mut || true, &mut |b| {
            out_stored.extend_from_slice(b);
            Ok(())
        })
        .unwrap();
    assert_eq!(out_v5, expected_v5.0);
    assert_eq!(out_stored, expected_stored.0);
    // Faulty key ignoring profile collides on sample_id and diverges from oracle:
    let mut faulty_profile_memo: BTreeMap<ObjectId, Vec<u8>> = BTreeMap::new();
    faulty_profile_memo.insert(sample_id, expected_v5.0);
    let faulty_stored = faulty_profile_memo.get(&sample_id).unwrap();
    assert_ne!(
        faulty_stored, &expected_stored.0,
        "planted negative: omitting profile from memo key MUST diverge from oracle"
    );
}

#[test]
fn whole_pack_work_ceiling_refuses_cold_and_warm_clone_at_exact_same_observed_count() {
    let (source, order) = corpus(ObjectFormat::Sha256);
    let profile = PackWriteProfile::COMPRESSED_V5;
    let limits = PackLimits::default();
    // Measure exact per-entry work units of the heaviest member so we can
    // bracket the refusal ceiling tightly against a near-identical permitted twin.
    let mut max_entry_work = 0_u64;
    let oracle_enc = DeterministicPackEncoder::for_profile(profile);
    for key in &order {
        let body = source.0.get(&key.id).unwrap().body();
        let (_, work) = oracle_enc
            .encode_with_work(body, &mut || true, &mut |_| Ok(()))
            .unwrap();
        max_entry_work = max_entry_work.max(work);
    }
    assert!(max_entry_work > 2);

    let warm_cache = Arc::new(PackComputationCache::new(4 * 1024 * 1024));
    let _ = write(&source, &order, &[], profile, Some(warm_cache.clone()));
    assert!(warm_cache.stats().entries > 0);

    for ceiling in [max_entry_work - 1, max_entry_work] {
        let deflate_limits = DeflateLimits {
            max_work_units: ceiling,
            ..DeflateLimits::GIT_OBJECT
        };
        let run_clone = |cache: Option<Arc<PackComputationCache>>| {
            let mut planner = PackPlanner::new(ObjectFormat::Sha256, profile, limits.clone());
            let mut sink = Sink::default();
            match cache {
                Some(cache) => {
                    planner = planner.with_computation_cache(cache.clone());
                    let mut encoder = MemoizedPackEncoder::new(deflate_limits, profile, cache);
                    planner.stream_selected_thin(
                        &source,
                        &order,
                        &[],
                        &PackWriter::new(limits.clone()),
                        &mut encoder,
                        &mut sink,
                        &mut || true,
                    )
                }
                None => {
                    let mut encoder =
                        DeterministicPackEncoder::new(deflate_limits, profile.compression);
                    planner.stream_selected_thin(
                        &source,
                        &order,
                        &[],
                        &PackWriter::new(limits.clone()),
                        &mut encoder,
                        &mut sink,
                        &mut || true,
                    )
                }
            }
        };
        let oracle = run_clone(None);
        let cold = run_clone(Some(Arc::new(PackComputationCache::new(4 * 1024 * 1024))));
        let warm = run_clone(Some(warm_cache.clone()));
        assert_eq!(
            cold, oracle,
            "cold clone mismatch at work ceiling {ceiling}"
        );
        assert_eq!(
            warm, oracle,
            "warm clone mismatch at work ceiling {ceiling}"
        );
        if ceiling < max_entry_work {
            assert!(
                matches!(
                    oracle,
                    Err(PackWriteError::Deflate(
                        fgit_deflate::DeflateRefusal::ResourceLimit {
                            resource: fgit_deflate::Resource::WorkUnits,
                            limit,
                            observed,
                        }
                    )) if limit == ceiling && observed > ceiling
                ),
                "expected exact WorkUnits refusal at ceiling={ceiling}, got {oracle:?}"
            );
        } else {
            assert!(
                oracle.is_ok(),
                "permitted twin at ceiling={ceiling} must succeed, got {oracle:?}"
            );
        }
    }
}

#[test]
fn whole_object_and_delta_keys_remain_disjoint_and_corrupted_probe_recomputes() {
    let cache = Arc::new(PackComputationCache::new(1024 * 1024));
    let profile = PackWriteProfile::COMPRESSED_V5;
    let body = b"whole canonical object body content ".repeat(10);
    let delta_same_len = b"delta program bytes of identical len".repeat(10);
    assert_eq!(body.len(), delta_same_len.len());
    let id = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &body);

    let mut enc = MemoizedPackEncoder::for_profile(profile, cache.clone());
    let mut whole_out = Vec::new();
    enc.encode_object_entry(id, &body, &mut || true, &mut |b| {
        whole_out.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    let mut delta_out = Vec::new();
    enc.encode_entry(&delta_same_len, &mut || true, &mut |b| {
        delta_out.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    let expected_whole = encode(&mut DeterministicPackEncoder::for_profile(profile), &body)
        .unwrap()
        .0;
    let expected_delta = encode(
        &mut DeterministicPackEncoder::for_profile(profile),
        &delta_same_len,
    )
    .unwrap()
    .0;
    assert_eq!(whole_out, expected_whole);
    assert_eq!(delta_out, expected_delta);
    assert_ne!(whole_out, delta_out);
    assert_eq!(cache.stats().entries, 2);

    // Probe score memoization caches exact score and recomputes if corrupted.
    let probe_cache = PackComputationCache::new(4096);
    let fp = cache::delta_fingerprint(profile, &PackLimits::default());
    let other_id = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"other");
    let calls = std::cell::Cell::new(0);
    let score = probe_cache
        .probe_score(&fp, id, other_id, &mut || true, |_| {
            calls.set(calls.get() + 1);
            Ok(7)
        })
        .unwrap();
    assert_eq!(score, 7);
    let hit = probe_cache
        .probe_score(&fp, id, other_id, &mut || true, |_| {
            calls.set(calls.get() + 1);
            Ok(99)
        })
        .unwrap();
    assert_eq!(hit, 7);
    assert_eq!(calls.get(), 1);
    assert_eq!(probe_cache.stats().delta_hits, 1);

    // Corrupt stored Probe score and verify lookup invalidates & recomputes.
    {
        let mut state = probe_cache.state.lock().unwrap();
        let entry = Arc::get_mut(&mut state.entries.values_mut().next().unwrap().entry).unwrap();
        entry.value = Value::Probe { score: 9 };
    }
    let repaired = probe_cache
        .probe_score(&fp, id, other_id, &mut || true, |_| {
            calls.set(calls.get() + 1);
            Ok(7)
        })
        .unwrap();
    assert_eq!(repaired, 7);
    assert_eq!(calls.get(), 2);
    assert_eq!(probe_cache.stats().invalidations, 1);
}

#[test]
fn s3_fifo_pack_computation_cache_resists_scan_pollution_and_preserves_pack_isomorphism() {
    use super::PackEvictionPolicy;

    let fp = cache::delta_fingerprint(PackWriteProfile::COMPRESSED_V5, &PackLimits::default());
    let base = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"hot-base");
    let cap = 64 * ENTRY_OVERHEAD; // room for 64 probe entries

    let run_scan = |policy: PackEvictionPolicy| -> (usize, PackCacheStats) {
        let cache = PackComputationCache::with_policy(cap, policy);
        // Warm 32 hot entries (accessed twice so S3-FIFO promotes to Main).
        for idx in 0_u32..32 {
            let target = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &idx.to_be_bytes());
            let _ = cache
                .probe_score(&fp, base, target, &mut || true, |_| Ok(5))
                .unwrap();
            let _ = cache
                .probe_score(&fp, base, target, &mut || true, |_| Ok(5))
                .unwrap();
            let _ = cache
                .probe_score(&fp, base, target, &mut || true, |_| Ok(5))
                .unwrap();
        }
        // Sweep 300 one-hit-wonder cold entries through the cache (~5x capacity).
        for cold in 1_000_u32..1_300 {
            let target = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &cold.to_be_bytes());
            let _ = cache
                .probe_score(&fp, base, target, &mut || true, |_| Ok(1))
                .unwrap();
        }
        // Count surviving hot entries (hitting cache without calling compute).
        let mut survived = 0_usize;
        for idx in 0_u32..32 {
            let target = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &idx.to_be_bytes());
            let computed = std::cell::Cell::new(false);
            let score = cache
                .probe_score(&fp, base, target, &mut || true, |_| {
                    computed.set(true);
                    Ok(5)
                })
                .unwrap();
            assert_eq!(score, 5);
            if !computed.get() {
                survived += 1;
            }
        }
        let stats = cache.stats();
        assert!(stats.resident_bytes <= cap);
        (survived, stats)
    };

    let (lru_survived, _) = run_scan(PackEvictionPolicy::LruBaseline);
    let (static_survived, static_stats) = run_scan(PackEvictionPolicy::S3FifoStatic);
    let (adaptive_survived, adaptive_stats) = run_scan(PackEvictionPolicy::S3FifoAdaptive);

    assert_eq!(lru_survived, 0, "LRU suffers 100% scan pollution");
    assert!(
        static_survived >= 28,
        "S3-FIFO Static must protect hot pack entries (survived={static_survived}/32, stats={static_stats:?})"
    );
    assert!(
        adaptive_survived >= 28,
        "S3-FIFO Adaptive must protect hot pack entries (survived={adaptive_survived}/32, stats={adaptive_stats:?})"
    );
    assert!(static_stats.promotions > 0);
    assert!(static_stats.small_evictions > 0);

    // Byte-for-byte pack output isomorphism across all three eviction policies
    // and both hash domains (SHA-1 and SHA-256).
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let (source, order) = corpus(format);
        let baseline = write(&source, &order, &[], PackWriteProfile::COMPRESSED_V5, None);
        for policy in [
            PackEvictionPolicy::S3FifoAdaptive,
            PackEvictionPolicy::S3FifoStatic,
            PackEvictionPolicy::LruBaseline,
        ] {
            let cache = Arc::new(PackComputationCache::with_policy(4 * 1024 * 1024, policy));
            let first = write(
                &source,
                &order,
                &[],
                PackWriteProfile::COMPRESSED_V5,
                Some(Arc::clone(&cache)),
            );
            let second = write(
                &source,
                &order,
                &[],
                PackWriteProfile::COMPRESSED_V5,
                Some(cache),
            );
            assert_eq!(
                first, baseline,
                "cold pack must match uncached ({format:?}, {policy:?})"
            );
            assert_eq!(
                second, baseline,
                "warm pack must match uncached ({format:?}, {policy:?})"
            );
        }
    }
}
