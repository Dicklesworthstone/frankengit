#![forbid(unsafe_code)]

//! Comprehensive tests for shift-invariant Robust Winnowing delta indexing
//! (`DeltaSearch::WinnowedBlocks`) and adaptive Huffman pack profiles
//! (`PackWriteProfile::ADAPTIVE_WINNOWED_V1`, `ADAPTIVE_WINNOWED_V1_THIN`,
//! `COMPRESSED_WINNOWED_V1`) (`frankengit-6tv6`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Instant;

use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;
use fgit_pack::{
    CanonicalBlobReader, CanonicalBlobStream, CanonicalObjectSource, CanonicalPackObject,
    DeltaSearch, DeterministicPackEncoder, IndexedDeltaBase, MAX_WINNOWED_INDEX_BYTES,
    NativeChecksumVerifier, ObjectFormat, ObjectId, PackArtifactSink, PackComputationCache,
    PackError, PackLimits, PackOrderKey, PackPlanner, PackWriteError, PackWriteProfile, PackWriter,
    ScalarResolver, ThinBase, WINNOWING_WINDOW_BYTES, apply_delta, encode_delta_program,
    read_verified_pack,
};

struct MapSource {
    objects: BTreeMap<ObjectId, CanonicalPackObject>,
}

impl CanonicalObjectSource for MapSource {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        Ok(self
            .objects
            .get(id)
            .expect("selected object in corpus")
            .clone())
    }
}

struct RecordingSink {
    aborted: bool,
    promoted: bool,
    written: Vec<u8>,
}

impl RecordingSink {
    const fn new() -> Self {
        Self {
            aborted: false,
            promoted: false,
            written: Vec::new(),
        }
    }
}

impl PackArtifactSink for RecordingSink {
    type Temporary = Vec<u8>;

    fn create_temporary(&mut self) -> Result<Self::Temporary, PackWriteError> {
        Ok(Vec::new())
    }

    fn write_temporary(
        &mut self,
        temporary: &mut Self::Temporary,
        bytes: &[u8],
    ) -> Result<(), PackWriteError> {
        temporary.extend_from_slice(bytes);
        Ok(())
    }

    fn promote_temporary(&mut self, temporary: &mut Self::Temporary) -> Result<(), PackWriteError> {
        self.promoted = true;
        self.written = temporary.clone();
        Ok(())
    }

    fn abort_temporary(&mut self, _temporary: Self::Temporary) {
        self.aborted = true;
    }
}

/// Deterministic synthetic JSONL blob resembling `.beads/issues.jsonl` with
/// distinct lines so no trivial RLE collapse hides shift behavior.
fn synthetic_jsonl_blob(target_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_bytes + 256);
    let mut line = 0_u64;
    let mut state = 0x517c_c1b7_2722_0a95_u64;
    while out.len() < target_bytes {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let tag = state >> 32;
        let _ = writeln!(
            &mut out,
            "{{\"id\":\"fg-{line:07}\",\"status\":\"open\",\"priority\":{},\"hash\":\"{tag:08x}{:08x}\",\"title\":\"deterministic bead record {line} payload\"}}",
            line % 4,
            (state & 0xffff_ffff)
        );
        line += 1;
    }
    out.truncate(target_bytes);
    out
}

/// Inspects the RFC 1951 block type of the first block in a whole-object pack entry.
fn first_full_block_type(pack: &[u8], offset: u64) -> u8 {
    let mut cursor = usize::try_from(offset).unwrap();
    loop {
        let byte = pack[cursor];
        cursor += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    (pack[cursor + 2] >> 1) & 3
}

/// Builds a valid Git tree body containing one regular-file entry (`100644`).
fn single_file_tree(name: &str, blob_id: ObjectId) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + name.len() + blob_id.as_bytes().len());
    body.extend_from_slice(b"100644 ");
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(blob_id.as_bytes());
    body
}

/// Builds a valid Git commit body referencing `tree_id` and an optional `parent_id`.
fn commit_body(tree_id: ObjectId, parent_id: Option<ObjectId>, seq: u64) -> Vec<u8> {
    let mut body = String::new();
    let _ = writeln!(body, "tree {tree_id}");
    if let Some(parent) = parent_id {
        let _ = writeln!(body, "parent {parent}");
    }
    let timestamp = 1_760_000_000_u64 + seq * 60;
    let _ = writeln!(
        body,
        "author FrankenGit Test <test@frankengit.invalid> {timestamp} +0000"
    );
    let _ = writeln!(
        body,
        "committer FrankenGit Test <test@frankengit.invalid> {timestamp} +0000"
    );
    let _ = writeln!(body);
    let _ = writeln!(body, "shifted jsonl snapshot {seq}");
    body.into_bytes()
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let token = rest.split_whitespace().next()?;
            return token.parse::<u64>().ok();
        }
    }
    None
}

fn verify_pack_objects_roundtrip(
    format: ObjectFormat,
    pack_bytes: &[u8],
    plan: &fgit_pack::PackPlan,
    source: &MapSource,
    limits: &PackLimits,
) {
    let verified = read_verified_pack(
        pack_bytes,
        format,
        limits,
        &mut || true,
        &NativeChecksumVerifier,
    )
    .expect("read_verified_pack");
    assert_eq!(verified.entries().len(), source.objects.len());
    let id_at_offset = verified
        .entries()
        .iter()
        .zip(plan.entries())
        .map(|(entry, planned)| (entry.offset, planned.object().id()))
        .collect::<BTreeMap<_, _>>();
    let objects = verified
        .into_scalar_objects(|offset| id_at_offset.get(&offset).copied())
        .expect("into_scalar_objects");
    let resolver = ScalarResolver::new(&objects, &(), limits, &mut || true).expect("resolver");
    let mut seen = BTreeSet::new();
    for (offset, expected_id) in id_at_offset {
        let body = resolver
            .resolve_offset(offset, &mut || true)
            .expect("resolve");
        let kind = source.objects[&expected_id].object_type();
        let recomputed = fgit_crypto::git_object_id(format, kind, &body);
        assert_eq!(recomputed, expected_id);
        assert_eq!(body.as_slice(), source.objects[&expected_id].body());
        assert!(seen.insert(recomputed));
    }
    assert_eq!(seen, source.objects.keys().copied().collect());
}

#[test]
fn shift_invariance_4mib_jsonl_prepends_1_7_1024_bytes_sha1_and_sha256() {
    let base = synthetic_jsonl_blob(4 * 1024 * 1024);
    let mut always = || true;

    // Under a tight index entry budget (typical of large 32-48 MiB blobs where
    // uniform stride widens to 768 B+), uniform stride misses shifted boundaries
    // while Robust Winnowing remains completely shift-invariant!
    let tight_limits = PackLimits {
        max_index_entries: 4_096,
        ..PackLimits::default()
    };
    let winnowed_index = IndexedDeltaBase::build_for_search(
        &base,
        DeltaSearch::WinnowedBlocks,
        &PackLimits::default(),
        &mut always,
    )
    .expect("build winnowed index")
    .expect("non-empty winnowed index");
    assert_eq!(winnowed_index.winnow_window(), Some(WINNOWING_WINDOW_BYTES));
    assert!(
        winnowed_index.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES,
        "4 MiB winnowed index {} bytes exceeded 16 MiB cap",
        winnowed_index.heap_bytes()
    );

    let uniform_tight = IndexedDeltaBase::build_for_search(
        &base,
        DeltaSearch::IndexedBlocks,
        &tight_limits,
        &mut always,
    )
    .expect("build tight uniform index")
    .expect("non-empty tight uniform index");
    assert_eq!(uniform_tight.winnow_window(), None);

    for prepend in [1_usize, 7, 1_024] {
        let mut target = Vec::with_capacity(prepend + base.len());
        for byte_idx in 0..prepend {
            target.push(b'a' + u8::try_from(byte_idx % 26).unwrap());
        }
        target.extend_from_slice(&base);

        let winnow_delta = encode_delta_program(
            &base,
            &target,
            DeltaSearch::WinnowedBlocks,
            Some(&winnowed_index),
            target.len(),
            &mut always,
        )
        .expect("winnow delta encode")
        .expect("winnow delta must beat target size");
        assert!(
            winnow_delta.len() * 50 < base.len(),
            "prepend {prepend}: expected winnowed delta < 2% of 4 MiB base ({}), got {} bytes",
            base.len(),
            winnow_delta.len()
        );
        let reconstructed = apply_delta(&base, &winnow_delta, &PackLimits::default(), &mut always)
            .expect("apply delta");
        assert_eq!(reconstructed, target);

        // Also check uniform-stride delta under tight stride degrades sharply
        // when small edits also break up continuous suffix copies.
        let mut shifted_multi_edit = target.clone();
        for splice in 1..=256_usize {
            let at = (splice * 15_000).min(shifted_multi_edit.len() - 4);
            shifted_multi_edit[at] ^= 0x5a;
        }
        let winnow_multi = encode_delta_program(
            &base,
            &shifted_multi_edit,
            DeltaSearch::WinnowedBlocks,
            Some(&winnowed_index),
            shifted_multi_edit.len(),
            &mut always,
        )
        .expect("winnow multi edit")
        .expect("winnow multi edit delta");
        let uniform_multi = encode_delta_program(
            &base,
            &shifted_multi_edit,
            DeltaSearch::IndexedBlocks,
            Some(&uniform_tight),
            shifted_multi_edit.len(),
            &mut always,
        )
        .expect("uniform multi edit");
        let uniform_size = uniform_multi
            .as_ref()
            .map_or(shifted_multi_edit.len(), Vec::len);
        assert!(
            winnow_multi.len() * 5 < uniform_size,
            "prepend {prepend}: winnowed multi-edit ({}) must beat tight uniform stride ({uniform_size}) by >5x",
            winnow_multi.len()
        );
        assert_eq!(
            apply_delta(&base, &winnow_multi, &PackLimits::default(), &mut always)
                .expect("apply multi"),
            shifted_multi_edit
        );
    }

    // End-to-end pack construction & verification in BOTH SHA-1 and SHA-256.
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut objects = BTreeMap::new();
        let mut ids = Vec::new();
        let mut variants = Vec::new();
        variants.push(base.clone());
        for prepend in [1_usize, 7, 1_024] {
            let mut shifted = vec![b'+'; prepend];
            shifted.extend_from_slice(&base);
            variants.push(shifted);
        }
        for (seq, body) in variants.into_iter().enumerate() {
            let id = fgit_crypto::git_object_id(format, ObjectType::Blob, &body);
            ids.push(id);
            objects.insert(
                id,
                CanonicalPackObject::new(
                    id,
                    ObjectType::Blob,
                    body,
                    Vec::new(),
                    seq as u64,
                    0x6a73_6f6e_6c21_0001,
                ),
            );
        }
        let source = MapSource { objects };
        let limits = PackLimits {
            max_object_bytes: 8 * 1024 * 1024,
            max_input_bytes: 32 * 1024 * 1024,
            max_total_expanded_bytes: 32 * 1024 * 1024,
            ..PackLimits::default()
        };
        let planner = PackPlanner::new(
            format,
            PackWriteProfile::ADAPTIVE_WINNOWED_V1,
            limits.clone(),
        );
        let plan = planner
            .plan_selected(&source, &ids, &mut always)
            .expect("plan");
        let writer = PackWriter::new(limits.clone());
        let (pack_a, receipt_a) = writer.write(&plan, &mut always).expect("write a");
        let (pack_b, receipt_b) = writer.write(&plan, &mut always).expect("write b");

        assert_eq!(pack_a, pack_b, "{format:?} pack must be byte-deterministic");
        assert_eq!(receipt_a, receipt_b);
        assert_eq!(receipt_a.profile, PackWriteProfile::ADAPTIVE_WINNOWED_V1);
        assert_eq!(
            receipt_a.delta_count, 3,
            "{format:?} all 3 shifted variants should delta"
        );

        // Confirm dynamic Huffman block (RFC 1951 block type 2) is actually emitted.
        let verified = read_verified_pack(
            &pack_a,
            format,
            &limits,
            &mut always,
            &NativeChecksumVerifier,
        )
        .expect("verified pack");
        assert!(
            verified
                .entries()
                .iter()
                .zip(plan.entries())
                .any(|(entry, planned)| {
                    entry.delta_base.is_none()
                        && planned.object().body().len() > 32_768
                        && first_full_block_type(&pack_a, entry.offset) == 2
                }),
            "{format:?} ADAPTIVE_WINNOWED_V1 must emit dynamic Huffman blocks"
        );

        verify_pack_objects_roundtrip(format, &pack_a, &plan, &source, &limits);
    }
}

#[test]
fn hard_16mib_ram_cap_on_48mib_structured_high_entropy_and_all_zero_blobs() {
    const BLOB_48_MIB: usize = 48 * 1024 * 1024;
    let limits = PackLimits::default();
    let mut always = || true;

    // 1. 48 MiB all-zero adversarial blob (checks Robust Winnowing duplicate suppression).
    let zeros = vec![0_u8; BLOB_48_MIB];
    let zero_idx = IndexedDeltaBase::build_for_search(
        &zeros,
        DeltaSearch::WinnowedBlocks,
        &limits,
        &mut always,
    )
    .expect("build zero 48 MiB index")
    .expect("zero index");
    assert!(
        zero_idx.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES,
        "all-zero 48 MiB index {} bytes > 16 MiB",
        zero_idx.heap_bytes()
    );
    assert!(zero_idx.winnow_window().unwrap() >= WINNOWING_WINDOW_BYTES);
    drop(zeros);
    drop(zero_idx);

    // 2. 48 MiB high-entropy PRNG blob (checks worst-case distinct anchor density).
    let mut entropy = Vec::with_capacity(BLOB_48_MIB);
    let mut state = 0xd1b5_4a32_d192_ed03_u64;
    for _ in 0..(BLOB_48_MIB / 8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        entropy.extend_from_slice(&z.to_le_bytes());
    }
    let entropy_idx = IndexedDeltaBase::build_for_search(
        &entropy,
        DeltaSearch::WinnowedBlocks,
        &limits,
        &mut always,
    )
    .expect("build entropy 48 MiB index")
    .expect("entropy index");
    assert!(
        entropy_idx.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES,
        "high-entropy 48 MiB index {} bytes > 16 MiB",
        entropy_idx.heap_bytes()
    );
    drop(entropy);
    drop(entropy_idx);

    // 3. 48 MiB structured JSONL blob + 7-byte shifted twin -> delta < 2% & exact reconstruction.
    let jsonl = synthetic_jsonl_blob(BLOB_48_MIB);
    let jsonl_idx = IndexedDeltaBase::build_for_search(
        &jsonl,
        DeltaSearch::WinnowedBlocks,
        &limits,
        &mut always,
    )
    .expect("build jsonl 48 MiB index")
    .expect("jsonl index");
    assert!(
        jsonl_idx.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES,
        "jsonl 48 MiB index {} bytes > 16 MiB",
        jsonl_idx.heap_bytes()
    );
    let mut shifted = Vec::with_capacity(BLOB_48_MIB + 7);
    shifted.extend_from_slice(b"SHIFTED");
    shifted.extend_from_slice(&jsonl);
    let delta = encode_delta_program(
        &jsonl,
        &shifted,
        DeltaSearch::WinnowedBlocks,
        Some(&jsonl_idx),
        shifted.len(),
        &mut always,
    )
    .expect("48 MiB shifted delta")
    .expect("48 MiB delta must beat target size");
    assert!(
        delta.len() * 50 < jsonl.len(),
        "48 MiB shifted delta {} bytes must be < 2% of 48 MiB",
        delta.len()
    );
    let large_limits = PackLimits {
        max_object_bytes: 64 * 1024 * 1024,
        ..PackLimits::default()
    };
    let reconstructed =
        apply_delta(&jsonl, &delta, &large_limits, &mut always).expect("apply 48 MiB delta");
    assert_eq!(reconstructed.len(), shifted.len());
    assert_eq!(sha256_digest(&reconstructed), sha256_digest(&shifted));
}

#[test]
fn mid_delta_cancellation_returns_deadline_exceeded_without_leaking_scratch() {
    let base = synthetic_jsonl_blob(512 * 1024);
    let mut shifted = vec![b'!'; 17];
    shifted.extend_from_slice(&base);

    // 1. Cancellation inside winnowed index construction.
    let mut remaining = 2_usize;
    let err = IndexedDeltaBase::build_for_search(
        &base,
        DeltaSearch::WinnowedBlocks,
        &PackLimits::default(),
        &mut || {
            if remaining == 0 {
                false
            } else {
                remaining -= 1;
                true
            }
        },
    )
    .expect_err("expiring deadline must abort winnowed index build");
    assert!(
        matches!(err, PackWriteError::Pack(PackError::DeadlineExceeded)),
        "expected Pack(DeadlineExceeded), got {err:?}"
    );

    // 2. Cancellation inside PackWriter::write_to_sink leaves sink aborted and unpromoted.
    let mut objects = BTreeMap::new();
    let mut ids = Vec::new();
    for (seq, body) in [base, shifted].into_iter().enumerate() {
        let id = fgit_crypto::git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &body);
        ids.push(id);
        objects.insert(
            id,
            CanonicalPackObject::new(id, ObjectType::Blob, body, Vec::new(), seq as u64, 7),
        );
    }
    let source = MapSource { objects };
    let limits = PackLimits::default();
    let planner = PackPlanner::new(
        ObjectFormat::Sha1,
        PackWriteProfile::ADAPTIVE_WINNOWED_V1,
        limits.clone(),
    );
    let plan = planner
        .plan_selected(&source, &ids, &mut || true)
        .expect("plan");
    let writer = PackWriter::new(limits);
    let mut sink = RecordingSink::new();
    let mut write_ticks = 1_usize;
    let mut encoder = DeterministicPackEncoder::for_profile(PackWriteProfile::ADAPTIVE_WINNOWED_V1);
    let write_err = writer
        .write_into(
            &plan,
            &mut || {
                if write_ticks == 0 {
                    false
                } else {
                    write_ticks -= 1;
                    true
                }
            },
            &mut encoder,
            &mut sink,
        )
        .expect_err("mid-write cancellation must refuse");
    assert!(
        matches!(write_err, PackWriteError::Pack(PackError::DeadlineExceeded)),
        "expected Pack(DeadlineExceeded), got {write_err:?}"
    );
    assert!(sink.aborted, "cancelled write must abort staged temporary");
    assert!(
        !sink.promoted,
        "cancelled write must never promote partial pack"
    );
}

#[test]
fn v6_streaming_large_blob_profile_thin_and_cache_isolation_preserved() {
    assert_eq!(
        PackWriteProfile::ADAPTIVE_WINNOWED_V1.stream_blob_threshold,
        Some(32 * 1024 * 1024)
    );
    assert!(PackWriteProfile::ADAPTIVE_WINNOWED_V1_THIN.thin);
    assert!(!PackWriteProfile::ADAPTIVE_WINNOWED_V1.thin);

    // 1. Streaming large blob above threshold bypasses delta buffering while
    //    smaller shifted blobs still use winnowed deltas cleanly.
    struct SliceReader<'a> {
        bytes: &'a [u8],
        cursor: usize,
    }

    impl CanonicalBlobReader for SliceReader<'_> {
        fn read(&mut self, output: &mut [u8]) -> Result<usize, PackWriteError> {
            let remaining = &self.bytes[self.cursor..];
            let count = remaining.len().min(output.len());
            output[..count].copy_from_slice(&remaining[..count]);
            self.cursor += count;
            Ok(count)
        }
    }

    struct StreamingSource {
        small: BTreeMap<ObjectId, CanonicalPackObject>,
        large_key: PackOrderKey,
        large_body: Vec<u8>,
    }

    impl CanonicalObjectSource for StreamingSource {
        fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
            Ok(self.small.get(id).expect("small object").clone())
        }

        fn open_blob(
            &self,
            id: &ObjectId,
        ) -> Result<Option<CanonicalBlobStream<'_>>, PackWriteError> {
            if *id == self.large_key.id {
                return Ok(Some(CanonicalBlobStream::new(
                    self.large_key,
                    self.large_body.len(),
                    SliceReader {
                        bytes: self.large_body.as_slice(),
                        cursor: 0,
                    },
                )));
            }
            Ok(None)
        }
    }

    let base = synthetic_jsonl_blob(96 * 1024);
    let mut shifted = vec![b'Z'; 19];
    shifted.extend_from_slice(&base);
    let large_body = synthetic_jsonl_blob(160 * 1024);

    let base_id = fgit_crypto::git_object_id(ObjectFormat::Sha256, ObjectType::Blob, &base);
    let shifted_id = fgit_crypto::git_object_id(ObjectFormat::Sha256, ObjectType::Blob, &shifted);
    let large_id = fgit_crypto::git_object_id(ObjectFormat::Sha256, ObjectType::Blob, &large_body);

    let mut small = BTreeMap::new();
    small.insert(
        base_id,
        CanonicalPackObject::new(base_id, ObjectType::Blob, base.clone(), Vec::new(), 1, 10),
    );
    small.insert(
        shifted_id,
        CanonicalPackObject::new(
            shifted_id,
            ObjectType::Blob,
            shifted.clone(),
            Vec::new(),
            2,
            10,
        ),
    );
    let large_key = PackOrderKey {
        id: large_id,
        object_type: ObjectType::Blob,
        recency: 3,
        path_hash: 10,
    };
    let stream_source = StreamingSource {
        small: small.clone(),
        large_key,
        large_body: large_body.clone(),
    };
    let streaming_profile = PackWriteProfile {
        stream_blob_threshold: Some(128 * 1024),
        ..PackWriteProfile::ADAPTIVE_WINNOWED_V1
    };
    let limits = PackLimits::default();
    let planner = PackPlanner::new(ObjectFormat::Sha256, streaming_profile, limits.clone());
    let ordered = vec![
        PackOrderKey {
            id: base_id,
            object_type: ObjectType::Blob,
            recency: 1,
            path_hash: 10,
        },
        PackOrderKey {
            id: shifted_id,
            object_type: ObjectType::Blob,
            recency: 2,
            path_hash: 10,
        },
        large_key,
    ];
    let mut sink = RecordingSink::new();
    let mut encoder = DeterministicPackEncoder::for_profile(streaming_profile);
    let receipt = planner
        .stream_selected_thin(
            &stream_source,
            &ordered,
            &[],
            &PackWriter::new(limits.clone()),
            &mut encoder,
            &mut sink,
            &mut || true,
        )
        .expect("streamed adaptive winnowed pack");
    assert!(sink.promoted);
    assert!(!sink.aborted);
    assert_eq!(receipt.object_count, 3);
    assert_eq!(receipt.delta_count, 1);
    let verified = read_verified_pack(
        &sink.written,
        ObjectFormat::Sha256,
        &limits,
        &mut || true,
        &NativeChecksumVerifier,
    )
    .expect("verified streamed pack");
    assert_eq!(verified.entries().len(), 3);

    // 2. Thin REF_DELTA under ADAPTIVE_WINNOWED_V1_THIN.
    let mut thin_objects = BTreeMap::new();
    thin_objects.insert(
        shifted_id,
        CanonicalPackObject::new(
            shifted_id,
            ObjectType::Blob,
            shifted.clone(),
            Vec::new(),
            2,
            10,
        ),
    );
    thin_objects.insert(
        base_id,
        CanonicalPackObject::new(base_id, ObjectType::Blob, base.clone(), Vec::new(), 1, 10),
    );
    let thin_source = MapSource {
        objects: thin_objects,
    };
    let thin_planner = PackPlanner::new(
        ObjectFormat::Sha256,
        PackWriteProfile::ADAPTIVE_WINNOWED_V1_THIN,
        limits.clone(),
    );
    let thin_plan = thin_planner
        .plan_selected_thin(
            &thin_source,
            &[shifted_id],
            &[ThinBase::new(shifted_id, base_id)],
            &mut || true,
        )
        .expect("thin plan");
    assert_eq!(thin_plan.entries().len(), 1);
    assert!(thin_plan.entries()[0].delta().is_some());

    // 3. Disjoint PackComputationCache isolation across profiles.
    let cache = Arc::new(PackComputationCache::new(4 * 1024 * 1024));
    let mut full_objects = small;
    full_objects.insert(
        large_id,
        CanonicalPackObject::new(large_id, ObjectType::Blob, large_body, Vec::new(), 3, 10),
    );
    let full_source = MapSource {
        objects: full_objects,
    };
    let ids = vec![base_id, shifted_id];
    let p_v6 = PackPlanner::new(
        ObjectFormat::Sha256,
        PackWriteProfile::COMPRESSED_V6,
        limits.clone(),
    )
    .with_computation_cache(Arc::clone(&cache))
    .plan_selected(&full_source, &ids, &mut || true)
    .expect("plan v6");
    let p_aw = PackPlanner::new(
        ObjectFormat::Sha256,
        PackWriteProfile::ADAPTIVE_WINNOWED_V1,
        limits.clone(),
    )
    .with_computation_cache(Arc::clone(&cache))
    .plan_selected(&full_source, &ids, &mut || true)
    .expect("plan aw");
    let writer = PackWriter::new(limits);
    let (bytes_v6, _) = writer.write(&p_v6, &mut || true).expect("write v6");
    let (bytes_aw, _) = writer.write(&p_aw, &mut || true).expect("write aw");
    assert_ne!(
        bytes_v6, bytes_aw,
        "profiles must remain disjoint in cache and bytes"
    );
}

#[test]
fn interleaved_ab_and_aa_shifted_jsonl_history_beats_baseline_by_2x_and_exports_for_git_fsck() {
    // 6-commit shifted JSONL history with a tight index-entry envelope modeling
    // 32-48 MiB blobs where legacy stride sampling loses shift invariance.
    let base_blob = synthetic_jsonl_blob(1024 * 1024);
    let out_dir = std::env::var_os("FGIT_WINNOW_E2E_OUT_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &out_dir {
        std::fs::create_dir_all(dir).expect("create e2e out dir");
    }

    let mut report_rows = Vec::new();
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut objects = BTreeMap::new();
        let mut ids = Vec::new();
        let mut parent: Option<ObjectId> = None;

        for rev in 0..6_u64 {
            let mut body = Vec::with_capacity(base_blob.len() + 2048);
            if rev > 0 {
                // Shift every line offset by a unique non-multiple-of-16 prepend,
                // plus scatter small line edits across the file so neither prefix
                // nor suffix copy can encode the body.
                let prepend = usize::try_from(rev * 37 + 1).unwrap();
                for idx in 0..prepend {
                    body.push(
                        b'0' + u8::try_from((idx + usize::try_from(rev).unwrap()) % 10).unwrap(),
                    );
                }
            }
            body.extend_from_slice(&base_blob);
            if rev > 0 {
                for edit in 1..=128_usize {
                    let pos =
                        (edit * 7_500 + usize::try_from(rev * 113).unwrap()).min(body.len() - 2);
                    body[pos] = b'X';
                }
            }
            let blob_id = fgit_crypto::git_object_id(format, ObjectType::Blob, &body);
            let tree = single_file_tree("issues.jsonl", blob_id);
            let tree_id = fgit_crypto::git_object_id(format, ObjectType::Tree, &tree);
            let commit = commit_body(tree_id, parent, rev);
            let commit_id = fgit_crypto::git_object_id(format, ObjectType::Commit, &commit);
            parent = Some(commit_id);

            for (id, kind, bytes, path_hash) in [
                (blob_id, ObjectType::Blob, body, 0x1111_u64),
                (tree_id, ObjectType::Tree, tree, 0x2222_u64),
                (commit_id, ObjectType::Commit, commit, 0x3333_u64),
            ] {
                if objects
                    .insert(
                        id,
                        CanonicalPackObject::new(id, kind, bytes, Vec::new(), rev, path_hash),
                    )
                    .is_none()
                {
                    ids.push(id);
                }
            }
        }
        let tip_commit = parent.expect("tip commit");
        let source = MapSource { objects };

        // Tight index entry ceiling (1024 entries on 1 MiB -> stride 1024 B,
        // equivalent to 65K entries on 64 MiB) demonstrates the exact stride
        // collapse on shifted large blobs vs winnowing's shift invariance!
        let legacy_limits = PackLimits {
            max_index_entries: 1_024,
            max_object_bytes: 8 * 1024 * 1024,
            max_input_bytes: 32 * 1024 * 1024,
            max_total_expanded_bytes: 32 * 1024 * 1024,
            ..PackLimits::default()
        };
        let candidate_limits = PackLimits {
            max_object_bytes: 8 * 1024 * 1024,
            max_input_bytes: 32 * 1024 * 1024,
            max_total_expanded_bytes: 32 * 1024 * 1024,
            ..PackLimits::default()
        };

        let run_profile = |profile: PackWriteProfile, limits: &PackLimits| {
            let start = Instant::now();
            let planner = PackPlanner::new(format, profile, limits.clone());
            let plan = planner
                .plan_selected(&source, &ids, &mut || true)
                .expect("plan");
            let writer = PackWriter::new(limits.clone());
            let (bytes, receipt) = writer.write(&plan, &mut || true).expect("write");
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            verify_pack_objects_roundtrip(format, &bytes, &plan, &source, limits);
            (bytes, receipt, elapsed_ms)
        };

        // Interleaved A/A and A/B control runs: A1, B1, A2, B2.
        let (a1_bytes, a1_rcpt, a1_ms) =
            run_profile(PackWriteProfile::COMPRESSED_V6, &legacy_limits);
        let (b1_bytes, b1_rcpt, b1_ms) =
            run_profile(PackWriteProfile::ADAPTIVE_WINNOWED_V1, &candidate_limits);
        let (a2_bytes, a2_rcpt, a2_ms) =
            run_profile(PackWriteProfile::COMPRESSED_V6, &legacy_limits);
        let (b2_bytes, b2_rcpt, b2_ms) =
            run_profile(PackWriteProfile::ADAPTIVE_WINNOWED_V1, &candidate_limits);

        // Exact A/A and B/B determinism.
        assert_eq!(a1_bytes, a2_bytes, "A/A baseline determinism ({format:?})");
        assert_eq!(a1_rcpt, a2_rcpt);
        assert_eq!(b1_bytes, b2_bytes, "B/B candidate determinism ({format:?})");
        assert_eq!(b1_rcpt, b2_rcpt);

        // >= 2x wire-byte reduction on shifted large-blob history.
        assert!(
            b1_bytes.len().saturating_mul(2) <= a1_bytes.len(),
            "{format:?}: expected >=2x wire reduction (candidate={} bytes vs baseline={} bytes)",
            b1_bytes.len(),
            a1_bytes.len()
        );

        let fmt_label = match format {
            ObjectFormat::Sha1 => "sha1",
            ObjectFormat::Sha256 => "sha256",
        };
        if let Some(dir) = &out_dir {
            std::fs::write(dir.join(format!("baseline-{fmt_label}.pack")), &a1_bytes)
                .expect("write baseline pack");
            std::fs::write(dir.join(format!("candidate-{fmt_label}.pack")), &b1_bytes)
                .expect("write candidate pack");
        }
        let vm_hwm = read_vm_hwm_kib().unwrap_or(0);
        report_rows.push(format!(
            "{{\"format\":\"{fmt_label}\",\"tip_commit\":\"{tip_commit}\",\"object_count\":{},\"baseline_bytes\":{},\"candidate_bytes\":{},\"baseline_deltas\":{},\"candidate_deltas\":{},\"baseline_sha256\":\"{}\",\"candidate_sha256\":\"{}\",\"aa_identical\":true,\"bb_identical\":true,\"a_ms\":[{a1_ms},{a2_ms}],\"b_ms\":[{b1_ms},{b2_ms}],\"vm_hwm_kib\":{vm_hwm}}}",
            ids.len(),
            a1_bytes.len(),
            b1_bytes.len(),
            a1_rcpt.delta_count,
            b1_rcpt.delta_count,
            hex_digest(&a1_bytes),
            hex_digest(&b1_bytes),
        ));
    }

    if let Some(dir) = &out_dir {
        let mut ndjson = String::new();
        for row in report_rows {
            ndjson.push_str(&row);
            ndjson.push('\n');
        }
        std::fs::write(dir.join("metrics.ndjson"), ndjson).expect("write metrics.ndjson");
    }
}
