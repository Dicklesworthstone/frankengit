use std::fmt::Write as _;

use fgit_git_object::ObjectType;
use fgit_pack::basename_path_hash;
use fgit_types::native::GitHashAlgorithm;

use super::candidates::{
    DeltaStoredPayload, EncodingSpec, encode_cdc_store, encode_delta_store, measure_candidate,
};
use super::codec::{
    CdcProfile, chunk_boundaries, compress_zlib, compute_native_oid, decompress_zlib,
};
use super::source::ObjectCorpus;
use super::{PrototypeRunConfig, result_to_ndjson_line, run_all_candidates};

fn deterministic_pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn build_rewritten_jsonl_corpus(algorithm: GitHashAlgorithm, versions: usize) -> ObjectCorpus {
    let path_hash = basename_path_hash(b"issues.jsonl");
    let mut content = String::with_capacity(versions * 160 + 64_000);
    for seed_row in 0..400usize {
        let _ = writeln!(
            content,
            "{{\"id\":\"bead-{seed_row:05}\",\"status\":\"open\",\"title\":\"seeded item {seed_row:05} with realistic text payload\"}}"
        );
    }
    let mut entries = Vec::with_capacity(versions);
    for v in 0..versions {
        let _ = writeln!(
            content,
            "{{\"id\":\"bead-v{v:05}\",\"status\":\"closed\",\"note\":\"agent revision {v:05} appended to ledger\"}}"
        );
        entries.push((ObjectType::Blob, content.as_bytes().to_vec(), path_hash));
    }
    // Nominal reference packed size (~50 KiB for 200 incremental JSONL versions)
    ObjectCorpus::from_in_memory(algorithm, entries, 50_000).expect("in-memory corpus")
}

#[test]
fn renamed_blob_uses_the_same_delta_group_in_both_tree_orders() {
    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let body = deterministic_pseudo_random(42, 8_192);
        let previous = &body[..8_000];
        let blob = compute_native_oid(algorithm, ObjectType::Blob, &body);
        let tree = |name: &str| {
            let mut bytes = format!("100644 {name}\0").into_bytes();
            bytes.extend_from_slice(blob.as_bytes());
            // The same tree also contains an alias later in Git entry order.
            bytes.extend_from_slice(b"100644 z-copy\0");
            bytes.extend_from_slice(blob.as_bytes());
            bytes
        };
        let old = tree("journal");
        let new = tree("copy");
        let name = if compute_native_oid(algorithm, ObjectType::Tree, &old)
            < compute_native_oid(algorithm, ObjectType::Tree, &new)
        {
            "journal"
        } else {
            "copy"
        };
        let prior = compute_native_oid(algorithm, ObjectType::Blob, previous);
        let mut history = format!("100644 {name}\0").into_bytes();
        history.extend_from_slice(prior.as_bytes());
        let entries = vec![
            (ObjectType::Blob, body.clone(), 0),
            (ObjectType::Blob, previous.to_vec(), 0),
            (ObjectType::Tree, old, 0),
            (ObjectType::Tree, new, 0),
            (ObjectType::Tree, history, 0),
        ];
        for reverse in [false, true] {
            let mut corpus = ObjectCorpus::from_in_memory(algorithm, entries.clone(), 512)
                .expect("alias corpus");
            if reverse {
                corpus.objects.reverse();
            }
            let order: Vec<_> = corpus.objects.iter().map(|m| m.oid).collect();
            corpus.populate_path_hashes().expect("assign path groups");
            assert!(corpus.objects.iter().map(|m| m.oid).eq(order));
            let shared = corpus.objects.iter().find(|m| m.oid == blob).expect("blob");
            assert_eq!(shared.path_hash, basename_path_hash(name.as_bytes()));
            let store = encode_delta_store(&corpus, 10, false, 2).expect("encode history");
            assert!(matches!(
                store.entries[&prior].payload,
                DeltaStoredPayload::Delta { base, .. } if base == blob
            ));
            let (decoded, _, depth) = store.reconstruct_and_verify(prior).expect("decode history");
            assert_eq!(decoded, previous);
            assert_eq!(depth, 1);
        }
    }
}

#[test]
fn delta_and_cdc_round_trips_preserve_exact_bytes_and_oids_in_sha1_and_sha256() {
    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let corpus = build_rewritten_jsonl_corpus(algorithm, 18);
        for compress in [false, true] {
            let delta_store = encode_delta_store(&corpus, 10, compress, 2).expect("encode delta");
            assert_eq!(delta_store.entries.len(), corpus.objects.len());
            for meta in &corpus.objects {
                let (_, original) = corpus.load_object(meta.oid).expect("load");
                let (reconstructed, _, depth) = delta_store
                    .reconstruct_and_verify(meta.oid)
                    .expect("reconstruct delta");
                assert_eq!(reconstructed, original);
                assert!(depth <= 10);
            }
        }
        for profile in [
            CdcProfile::TARGET_4K,
            CdcProfile::TARGET_16K,
            CdcProfile::TARGET_64K,
        ] {
            let cdc_store = encode_cdc_store(&corpus, profile, 2).expect("encode cdc");
            assert_eq!(cdc_store.manifests.len(), corpus.objects.len());
            for meta in &corpus.objects {
                let (_, original) = corpus.load_object(meta.oid).expect("load");
                let (reconstructed, _) = cdc_store
                    .reconstruct_and_verify(meta.oid)
                    .expect("reconstruct cdc");
                assert_eq!(reconstructed, original);
            }
        }
    }
}

#[test]
fn cdc_chunk_boundaries_are_byte_identical_across_repeated_runs() {
    let data = deterministic_pseudo_random(0x1234_5678_9abc_def0, 262_144);
    for profile in [
        CdcProfile::TARGET_4K,
        CdcProfile::TARGET_16K,
        CdcProfile::TARGET_64K,
    ] {
        let first = chunk_boundaries(&data, profile);
        let second = chunk_boundaries(&data, profile);
        assert_eq!(first, second);
        assert!(!first.is_empty());
        // Verify contiguous coverage and min/max bounds on every non-final chunk
        let mut prev_end = 0usize;
        for (idx, &(start, end)) in first.iter().enumerate() {
            assert_eq!(start, prev_end);
            assert!(end > start);
            let len = end - start;
            assert!(len <= profile.max_bytes);
            if idx + 1 < first.len() {
                assert!(len >= profile.min_bytes);
            }
            prev_end = end;
        }
        assert_eq!(prev_end, data.len());
    }
}

#[test]
fn measurement_requires_a_real_pack_size_and_repeated_observations() {
    let mut corpus = build_rewritten_jsonl_corpus(GitHashAlgorithm::Sha1, 3);
    let mut config = PrototypeRunConfig {
        sha: "test".into(),
        repo: "control".into(),
        corpus_class: "agent_driven_small_write".into(),
        commit: "0".repeat(40),
        threads: 1,
        aa_passes: 2,
    };
    for passes in [0, 1, usize::MAX] {
        config.aa_passes = passes;
        let error = run_all_candidates(&corpus, &config).expect_err("invalid A/A count");
        assert!(error.contains("A/A"), "{error}");
    }
    config.aa_passes = 3;
    config.threads = 0;
    assert!(run_all_candidates(&corpus, &config).is_err());
    config.threads = 1;
    let measured = run_all_candidates(&corpus, &config).expect("three actual observations");
    assert_eq!(measured.len(), 9);
    for result in measured {
        assert_eq!(result.aa_encode_ms_samples.len(), 3);
        assert_eq!(result.aa_reconstruct_p99_ms_samples.len(), 3);
        assert_eq!(result.primary.packed_bytes, corpus.packed_bytes);
        assert!(result.bytes_exact_across_passes);
        let primary = &result.primary;
        let mut repeat = primary.clone();
        repeat.elapsed_ns = repeat.elapsed_ns.wrapping_add(1);
        assert!(super::same_storage(primary, &repeat));
        repeat.verified_objects -= 1;
        assert!(!super::same_storage(primary, &repeat));
        let mut drift = primary.clone();
        drift.index_and_envelope_bytes -= 1;
        drift.payload_bytes += 1;
        assert!(!super::same_storage(primary, &drift));
        let mut reuse = primary.clone();
        reuse.direct_delta_reusable_entries += 1;
        assert!(!super::same_storage(primary, &reuse));
    }
    corpus.packed_bytes = 0;
    for spec in EncodingSpec::all() {
        assert!(measure_candidate(&corpus, spec, 1).is_err());
    }
}

#[test]
fn delta_chain_depth_bound_is_strictly_enforced_at_10_and_50() {
    let corpus = build_rewritten_jsonl_corpus(GitHashAlgorithm::Sha1, 75);
    for max_depth in [10u16, 50u16] {
        let m = measure_candidate(
            &corpus,
            EncodingSpec::CandidateADelta {
                max_depth,
                compress: true,
            },
            2,
        )
        .expect("measure candidate A");
        assert_eq!(m.oid_mismatches, 0);
        assert!(
            m.chain_depth_max <= max_depth,
            "chain_depth_max {} exceeded bound {max_depth}",
            m.chain_depth_max
        );
        // With 75 incremental versions, depth bound should actually be exercised.
        assert!(m.chain_depth_max >= 5);
        assert!(m.direct_delta_reusable_entries > 50);
    }
}

#[test]
fn planted_corrupt_delta_and_block_fail_oid_check_next_to_passing_clean_twins() {
    let corpus = build_rewritten_jsonl_corpus(GitHashAlgorithm::Sha1, 8);

    // Pair 1: Candidate A delta corruption vs clean twin
    let clean_delta = encode_delta_store(&corpus, 10, false, 1).expect("encode raw delta");
    let target_oid = clean_delta
        .entries
        .values()
        .find(|e| matches!(e.payload, DeltaStoredPayload::Delta { .. }))
        .expect("at least one delta entry")
        .oid;

    // Clean twin passes
    let (clean_bytes, _, _) = clean_delta
        .reconstruct_and_verify(target_oid)
        .expect("clean delta twin must pass");
    assert!(!clean_bytes.is_empty());

    // Planted corrupt twin A: flip 1 bit in the delta chain's root base payload so
    // `apply_delta` still succeeds with exact length and ONLY native OID hashing catches it.
    let mut corrupt_delta_base = clean_delta.clone();
    let mut cur_oid = target_oid;
    while let Some(entry) = corrupt_delta_base.entries.get(&cur_oid) {
        match &entry.payload {
            DeltaStoredPayload::Delta { base, .. } => cur_oid = *base,
            DeltaStoredPayload::Base { .. } => break,
        }
    }
    if let Some(root_entry) = corrupt_delta_base.entries.get_mut(&cur_oid)
        && let DeltaStoredPayload::Base { data } = &mut root_entry.payload
    {
        data[0] ^= 0x01;
    }
    let err_oid = corrupt_delta_base
        .reconstruct_and_verify(target_oid)
        .expect_err("corrupt delta chain base must fail native OID check");
    assert!(
        err_oid.contains("OID mismatch"),
        "expected OID mismatch, got: {err_oid}"
    );

    // Planted corrupt twin B: flip a byte directly inside the delta program itself.
    let mut corrupt_delta = clean_delta;
    if let Some(entry) = corrupt_delta.entries.get_mut(&target_oid)
        && let DeltaStoredPayload::Delta { program, .. } = &mut entry.payload
    {
        let last = program.last_mut().expect("non-empty delta program");
        *last ^= 0x01;
    }
    let err = corrupt_delta
        .reconstruct_and_verify(target_oid)
        .expect_err("corrupt delta must fail OID or delta check");
    assert!(
        err.contains("OID mismatch") || err.contains("apply_delta"),
        "unexpected error: {err}"
    );

    // Pair 2: Candidate B CDC block corruption (valid zlib, 1-bit flipped plaintext -> OID check)
    let clean_cdc = encode_cdc_store(&corpus, CdcProfile::TARGET_4K, 1).expect("encode cdc");
    let cdc_oid = corpus.objects[0].oid;

    // Clean twin passes both full and streaming verification
    let (plain_twin, _) = clean_cdc
        .reconstruct_and_verify(cdc_oid)
        .expect("clean CDC twin must pass");
    assert!(!plain_twin.is_empty());
    clean_cdc
        .verify_streaming(cdc_oid)
        .expect("clean CDC streaming twin must pass");

    // Corrupt twin: decode one block, flip 1 bit in plaintext, re-compress validly so
    // inflate succeeds and ONLY the native Git OID commitment check catches the tampering!
    let mut corrupt_cdc = clean_cdc;
    let victim_digest = corrupt_cdc.manifests[&cdc_oid].chunks[0];
    let (mut block_plain, _) =
        decompress_zlib(&corrupt_cdc.blocks[&victim_digest]).expect("inflate clean block");
    block_plain[0] ^= 0x80;
    let recompressed = compress_zlib(&block_plain).expect("recompress tampered block");
    corrupt_cdc.blocks.insert(victim_digest, recompressed);

    let err_full = corrupt_cdc
        .reconstruct_and_verify(cdc_oid)
        .expect_err("tampered CDC block must fail OID verification");
    assert!(
        err_full.contains("OID mismatch"),
        "expected OID mismatch, got: {err_full}"
    );
    let err_stream = corrupt_cdc
        .verify_streaming(cdc_oid)
        .expect_err("tampered CDC block must fail streaming OID verification");
    assert!(
        err_stream.contains("OID mismatch"),
        "expected streaming OID mismatch, got: {err_stream}"
    );
}

#[test]
fn integration_large_rewritten_file_and_binary_heavy_histories() {
    // History 1: one large file rewritten 200 times (agent-written JSONL shape)
    let rewritten = build_rewritten_jsonl_corpus(GitHashAlgorithm::Sha1, 200);
    let cfg = PrototypeRunConfig {
        sha: "test-sha".to_owned(),
        repo: "synthetic-rewritten-200".to_owned(),
        corpus_class: "agent_driven_small_write".to_owned(),
        commit: "0000000000000000000000000000000000000000".to_owned(),
        threads: 4,
        aa_passes: 2,
    };
    let results = run_all_candidates(&rewritten, &cfg).expect("run rewritten 200");
    assert_eq!(results.len(), 9);
    let baseline = results
        .iter()
        .find(|r| r.primary.spec == EncodingSpec::BaselineWholeFgob)
        .unwrap();
    let delta_d50_z = results
        .iter()
        .find(|r| {
            r.primary.spec
                == EncodingSpec::CandidateADelta {
                    max_depth: 50,
                    compress: true,
                }
        })
        .unwrap();
    let cdc_16k = results
        .iter()
        .find(|r| r.primary.spec == EncodingSpec::CandidateBCdc(CdcProfile::TARGET_16K))
        .unwrap();
    let deflate_only = results
        .iter()
        .find(|r| r.primary.spec == EncodingSpec::CandidateCDeflateOnly)
        .unwrap();

    // All 9 candidates have 0 mismatches and exact A-A byte reproducibility
    for r in &results {
        assert_eq!(r.primary.oid_mismatches, 0);
        assert!(r.bytes_exact_across_passes);
        let line = result_to_ndjson_line(&cfg, r);
        assert!(line.contains("\"oid_mismatches\":0"));
        assert!(line.contains("\"outcome\":\"pass\""));
    }
    // Cross-version encodings (Candidate A & B) must crush baseline AND deflate-only control
    assert!(delta_d50_z.primary.stored_bytes * 10 < baseline.primary.stored_bytes);
    assert!(delta_d50_z.primary.stored_bytes * 4 < deflate_only.primary.stored_bytes);
    assert!(cdc_16k.primary.stored_bytes * 5 < baseline.primary.stored_bytes);
    assert!(delta_d50_z.primary.direct_delta_reusable_entries >= 180);
    assert_eq!(cdc_16k.primary.direct_delta_reusable_entries, 0);

    // History 2: binary-heavy incompressible blobs (24 distinct random 64 KiB assets)
    let mut bin_entries = Vec::new();
    let mut raw_total = 0u64;
    for i in 0..24u64 {
        let blob = deterministic_pseudo_random(0xdead_beef + i, 65_536);
        raw_total += blob.len() as u64;
        bin_entries.push((
            ObjectType::Blob,
            blob,
            basename_path_hash(format!("asset_{i:02}.png").as_bytes()),
        ));
    }
    let bin_corpus = ObjectCorpus::from_in_memory(GitHashAlgorithm::Sha1, bin_entries, raw_total)
        .expect("binary corpus");
    let bin_cfg = PrototypeRunConfig {
        repo: "synthetic-binary-heavy".to_owned(),
        corpus_class: "binary_heavy".to_owned(),
        ..cfg
    };
    let bin_results = run_all_candidates(&bin_corpus, &bin_cfg).expect("run binary heavy");
    for r in &bin_results {
        assert_eq!(r.primary.oid_mismatches, 0);
        assert!(r.bytes_exact_across_passes);
    }
}

#[test]
fn fg_root_corpus_reads_pc9g_batch_microsegments_read_only() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use fgit_object_fabric::local::compacted_segment_limits;
    use fgit_object_fabric::{
        CryptoDigest, DigestAlgorithm, MicrosegmentBuilder, ObjectEnvelope, ObjectKind,
        SegmentLimits, SegmentRecordInput,
    };

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let root = std::env::temp_dir().join(format!(
        "frankengit-delta-proto-seg-root-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);

    let namespace = b"proto-seg-ns".to_vec();
    let ns_hex: String = namespace.iter().map(|b| format!("{b:02x}")).collect();
    let seg_dir = root.join("segments").join(&ns_hex);
    fs::create_dir_all(&seg_dir).expect("create segments dir");

    let seg_limits = compacted_segment_limits(&SegmentLimits::default());
    let mut records = Vec::new();
    let mut base_lines = String::new();
    for i in 0..16usize {
        let _ = writeln!(
            base_lines,
            "line-{i:04}: delta prototype segment test payload"
        );
        let payload = base_lines.as_bytes().to_vec();
        let oid =
            super::codec::compute_native_oid(GitHashAlgorithm::Sha1, ObjectType::Blob, &payload);
        let commitment = CryptoDigest
            .payload_commitment(ObjectKind::Blob, &payload)
            .expect("commitment");
        let envelope = ObjectEnvelope::new(
            namespace.clone(),
            oid,
            ObjectKind::Blob,
            u64::try_from(payload.len()).expect("len"),
            commitment,
            b"raw".to_vec(),
            commitment,
            None,
            &seg_limits,
        )
        .expect("envelope");
        records.push((oid, SegmentRecordInput { envelope, payload }));
    }
    records.sort_by_key(|(oid, _)| *oid);
    let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits);
    for (_, rec) in records {
        builder.push(rec).expect("push record");
    }
    let segment = builder.build().expect("build microsegment");
    let seg_hex: String = segment
        .segment_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let seg_path = seg_dir.join(format!("{seg_hex}.seg"));
    let seg_len = segment.as_bytes().len() as u64;
    fs::write(&seg_path, segment.as_bytes()).expect("write segment");

    // Deliberately NO objects/ directory: proves open_fg_root reads pc9g segments via LocalFilesystemFabric.
    assert!(!root.join("objects").exists());
    for invalid in [None, Some(0)] {
        assert!(ObjectCorpus::open_fg_root(&root, invalid).is_err());
    }
    let corpus = ObjectCorpus::open_fg_root(&root, Some(512)).expect("open pc9g segment fg root");
    assert_eq!(corpus.packed_bytes, 512);
    assert_eq!(corpus.algorithm, GitHashAlgorithm::Sha1);
    assert_eq!(corpus.objects.len(), 16);
    let total_baseline: u64 = corpus.objects.iter().map(|m| m.baseline_fgob_bytes).sum();
    assert_eq!(
        total_baseline, seg_len,
        "sum of amortized baseline bytes must equal exact .seg file length"
    );
    assert!(
        !root.join("objects").exists(),
        "open_fg_root must remain strictly read-only"
    );

    let cfg = PrototypeRunConfig {
        sha: "seg-test-sha".to_owned(),
        repo: "pc9g-segment-fixture".to_owned(),
        corpus_class: "many_small_repositories".to_owned(),
        commit: "0000000000000000000000000000000000000000".to_owned(),
        threads: 2,
        aa_passes: 2,
    };
    let results = run_all_candidates(&corpus, &cfg).expect("run candidates on pc9g root");
    assert_eq!(results.len(), 9);
    for r in &results {
        assert_eq!(r.primary.oid_mismatches, 0);
        assert!(r.bytes_exact_across_passes);
    }

    let _ = fs::remove_dir_all(&root);
}
