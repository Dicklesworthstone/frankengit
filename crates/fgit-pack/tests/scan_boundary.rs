#![forbid(unsafe_code)]
//! The incremental scanner finds the exact pack boundary a duplex transport
//! needs, under whole-buffer, chunked, and byte-by-byte delivery, and refuses
//! the same malformed streams the quarantine parser refuses.

#[path = "support/limits.rs"]
mod budgets;
mod fixtures;

use fgit_pack::{ObjectFormat, PackBoundaryScanner, PackError, PackLimits, ScanStatus};

const fn scanner() -> PackBoundaryScanner {
    PackBoundaryScanner::new(ObjectFormat::Sha1, budgets::limits())
}

fn ofs_delta_entry(distance: u8, payload: &[u8]) -> Vec<u8> {
    let mut entry = fgit_pack_entry_header(6, payload.len());
    assert!(distance & 0x80 == 0, "single-byte ofs varint fixture");
    entry.push(distance);
    entry.extend_from_slice(
        &fixtures::entry(1, payload)[fgit_pack_entry_header(1, payload.len()).len()..],
    );
    entry
}

/// Re-derives the fixture's entry-header encoding for one kind/size pair so a
/// delta fixture can splice a base between header and member.
fn fgit_pack_entry_header(kind: u8, declared_size: usize) -> Vec<u8> {
    let plain = fixtures::entry(kind_for_probe(kind), &vec![0_u8; declared_size]);
    let member_len = plain.len() - header_len_of(&plain);
    let mut header = plain;
    header.truncate(header.len() - member_len);
    let mut fixed = header;
    fixed[0] = (fixed[0] & 0x8f) | (kind << 4);
    fixed
}

const fn kind_for_probe(kind: u8) -> u8 {
    // The shared fixture refuses delta kinds; borrow a blob header of the same
    // size shape and rewrite the type nibble.
    if matches!(kind, 1..=4) { kind } else { 3 }
}

const fn header_len_of(entry: &[u8]) -> usize {
    let mut index = 0;
    while entry[index] & 0x80 != 0 {
        index += 1;
    }
    index + 1
}

#[test]
fn one_chunk_with_a_suffix_reports_the_exact_boundary() {
    let pack = fixtures::pack_with_entries(&[
        fixtures::entry(1, b"commit-shaped payload"),
        fixtures::entry(3, b"blob payload"),
    ]);
    let mut stream = pack.clone();
    stream.extend_from_slice(b"0000BYTES-THE-CLIENT-MUST-NOT-SEND");

    let mut scan = scanner();
    let status = scan
        .push(&stream, &mut budgets::always)
        .expect("a well-formed pack scans");

    assert_eq!(
        status,
        ScanStatus::Finished {
            pack_len: u64::try_from(pack.len()).expect("test pack length fits u64"),
        }
    );
    assert_eq!(scan.excess_bytes(), b"0000BYTES-THE-CLIENT-MUST-NOT-SEND");
}

#[test]
fn byte_by_byte_delivery_finishes_at_the_same_boundary() {
    let pack = fixtures::pack_with_entries(&[
        fixtures::entry(2, b"tree payload"),
        fixtures::entry(4, b"tag payload"),
        fixtures::entry(3, &[0x7f; 512]),
    ]);

    let mut scan = scanner();
    let mut finished = None;
    for (index, byte) in pack.iter().enumerate() {
        match scan
            .push(core::slice::from_ref(byte), &mut budgets::always)
            .expect("every prefix of a valid pack scans")
        {
            ScanStatus::NeedInput => {}
            ScanStatus::Finished { pack_len } => {
                finished = Some((index + 1, pack_len));
                break;
            }
        }
    }

    let (fed, pack_len) = finished.expect("the trailer byte finishes the scan");
    assert_eq!(fed, pack.len());
    assert_eq!(
        pack_len,
        u64::try_from(pack.len()).expect("length fits u64")
    );
    assert!(scan.excess_bytes().is_empty());
}

#[test]
fn an_empty_pack_is_header_plus_trailer() {
    let pack = fixtures::pack_with_entries(&[]);
    let mut scan = scanner();
    let status = scan
        .push(&pack, &mut budgets::always)
        .expect("an empty pack scans");
    assert_eq!(
        status,
        ScanStatus::Finished {
            pack_len: u64::try_from(pack.len()).expect("length fits u64"),
        }
    );
}

#[test]
fn an_ofs_delta_base_is_part_of_the_scanned_frame() {
    let first = fixtures::entry(3, b"the delta base object body");
    let first_len = first.len();
    let second = ofs_delta_entry(
        u8::try_from(first_len).expect("fixture base distance fits one varint byte"),
        b"delta program bytes",
    );
    let pack = fixtures::pack_with_entries(&[first, second]);

    let mut scan = scanner();
    let status = scan
        .push(&pack, &mut budgets::always)
        .expect("a pack with an OFS_DELTA entry scans");
    assert_eq!(
        status,
        ScanStatus::Finished {
            pack_len: u64::try_from(pack.len()).expect("length fits u64"),
        }
    );
}

#[test]
fn a_truncated_stream_keeps_asking_for_input() {
    let pack = fixtures::pack_with_entries(&[fixtures::entry(3, b"payload")]);
    let mut scan = scanner();
    for cut in [4_usize, 11, 13, pack.len() - 1] {
        let mut fresh = scanner();
        assert_eq!(
            fresh
                .push(&pack[..cut], &mut budgets::always)
                .expect("a truncated prefix is not an error, only incomplete"),
            ScanStatus::NeedInput,
            "cut at {cut} must still be waiting"
        );
    }
    assert_eq!(
        scan.push(&pack, &mut budgets::always)
            .expect("the complete stream scans"),
        ScanStatus::Finished {
            pack_len: u64::try_from(pack.len()).expect("length fits u64"),
        }
    );
}

#[test]
fn a_lying_declared_size_is_refused_at_the_member_boundary() {
    let honest = fixtures::entry(3, b"honest");
    let mut lying = fgit_pack_entry_header(3, 32);
    let member_start = header_len_of(&honest);
    lying.extend_from_slice(&honest[member_start..]);
    let pack = fixtures::pack_with_entries(&[lying]);

    let mut scan = scanner();
    let refusal = scan
        .push(&pack, &mut budgets::always)
        .expect_err("a declared size the member does not produce is refused");
    assert!(
        matches!(
            refusal,
            PackError::InflatedEntrySizeMismatch {
                declared: 32,
                actual: 6
            }
        ),
        "expected the exact mismatch, got {refusal:?}"
    );
}

#[test]
fn the_input_ceiling_applies_to_the_stream_not_only_a_slice() {
    let limits = PackLimits {
        max_input_bytes: 24,
        ..budgets::limits()
    };
    let pack = fixtures::pack_with_entries(&[fixtures::entry(3, b"a payload over the cap")]);
    let mut scan = PackBoundaryScanner::new(ObjectFormat::Sha1, limits);
    let refusal = scan
        .push(&pack, &mut budgets::always)
        .expect_err("a stream past the input ceiling is refused");
    assert!(matches!(refusal, PackError::InputLimit { .. }));
}

fn checksummed_pack(format: ObjectFormat, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = fixtures::pack_with_entries(entries);
    bytes.truncate(bytes.len() - fixtures::SHA1_TRAILER.len());
    match format {
        ObjectFormat::Sha1 => bytes.extend_from_slice(&fgit_crypto::sha1_digest(&bytes)),
        ObjectFormat::Sha256 => bytes.extend_from_slice(&fgit_crypto::sha256_digest(&bytes)),
    }
    bytes
}

fn compressed_entry(body: &[u8], profile: fgit_deflate::DeflateProfile) -> Vec<u8> {
    let member = fgit_deflate::deflate_zlib(body, fgit_deflate::DeflateLimits::GIT_OBJECT, profile)
        .expect("bounded compressed fixture");
    fixtures::declared_entry(3, body.len(), &member)
}

fn assert_completed(
    scan: &PackBoundaryScanner,
    status: ScanStatus,
    pack_len: usize,
    suffix: &[u8],
) {
    assert_eq!(
        status,
        ScanStatus::Finished {
            pack_len: u64::try_from(pack_len).unwrap(),
        }
    );
    assert_eq!(scan.accepted_bytes(), u64::try_from(pack_len).unwrap());
    assert_eq!(scan.excess_bytes(), suffix);
}

fn assert_latched(scan: &mut PackBoundaryScanner, expected: &PackError) {
    // Neither an empty retry, fresh input nor a replenished deadline can turn
    // a refused request into a completed frame. No further caller work is used.
    for input in [b"".as_slice(), b"PACK".as_slice()] {
        assert_eq!(
            scan.push(input, &mut || panic!("a failed scan must stay stopped")),
            Err(expected.clone()),
        );
    }
    assert!(scan.excess_bytes().is_empty());
}

#[test]
fn compressed_members_and_concatenated_suffixes_keep_exact_boundaries() {
    use fgit_deflate::DeflateProfile;
    use fgit_pack::{NativeChecksumVerifier, read_verified_pack};

    let body = b"overlapping DEFLATE matches: abcabcabcxxxxxxxx".repeat(2_000);
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for profile in [
            DeflateProfile::FAST_STORED,
            DeflateProfile::DEFAULT,
            DeflateProfile::DYNAMIC,
        ] {
            let pack = checksummed_pack(
                format,
                &[
                    compressed_entry(&body, profile),
                    fixtures::entry(3, b"next independent member"),
                ],
            );
            // The full quarantine reader is a separate framing path and
            // verifies the native trailer plus the exact original bodies.
            let parsed = read_verified_pack(
                &pack,
                format,
                &PackLimits::default(),
                &mut budgets::always,
                &NativeChecksumVerifier,
            )
            .expect("the valid pack authenticates independently");
            assert_eq!(parsed.entries()[0].inflated.as_slice(), body.as_slice());
            assert_eq!(
                parsed.entries()[1].inflated.as_slice(),
                b"next independent member"
            );

            let suffix = checksummed_pack(format, &[fixtures::entry(3, b"second pack")]);
            let mut stream = pack.clone();
            stream.extend_from_slice(&suffix);
            for chunk in [1, 2, 7, 31, 16 * 1024, stream.len()] {
                let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
                let mut status = ScanStatus::NeedInput;
                for bytes in stream.chunks(chunk) {
                    status = scan.push(bytes, &mut budgets::always).unwrap();
                }
                assert_completed(&scan, status, pack.len(), &suffix);
                let again = scan.push(&[], &mut budgets::always).unwrap();
                assert_completed(&scan, again, pack.len(), &suffix);
            }
        }
    }
}

#[test]
fn every_compressed_member_split_preserves_the_pack_trailer() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let body = vec![b'z'; 2 * fgit_pack::STREAM_PACK_CHUNK_BYTES + 97];
        let pack = checksummed_pack(
            format,
            &[compressed_entry(
                &body,
                fgit_deflate::DeflateProfile::ADAPTIVE,
            )],
        );
        for split in 0..=pack.len() {
            let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
            let first = scan.push(&pack[..split], &mut budgets::always).unwrap();
            if split < pack.len() {
                assert_eq!(first, ScanStatus::NeedInput);
            }
            let status = scan.push(&pack[split..], &mut budgets::always).unwrap();
            assert_completed(&scan, status, pack.len(), &[]);
        }
    }
}

#[test]
fn cancellation_inside_compressed_work_is_terminal_and_the_live_twin_finishes() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let body = vec![b'x'; 256 * 1024];
        let pack = checksummed_pack(
            format,
            &[compressed_entry(
                &body,
                fgit_deflate::DeflateProfile::ADAPTIVE,
            )],
        );
        // This member fits in one compressed input fragment but needs many
        // output drains. Merely checking around the whole inflate misses this
        // finite work budget and would finish instead of refusing.
        assert!(pack.len() < fgit_pack::STREAM_PACK_CHUNK_BYTES);
        let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
        let mut calls = 0_usize;
        let refusal = scan
            .push(&pack, &mut || {
                calls += 1;
                calls <= 32
            })
            .expect_err("caller cancellation must reach the inflater");
        assert!(matches!(
            refusal,
            PackError::DeadlineExceeded
                | PackError::Inflate(fgit_deflate::InflateRefusal::Cancelled)
        ));
        assert!(scan.accepted_bytes() < u64::try_from(pack.len()).unwrap());
        assert_latched(&mut scan, &refusal);

        let mut live = PackBoundaryScanner::new(format, PackLimits::default());
        let status = live.push(&pack, &mut budgets::always).unwrap();
        assert_completed(&live, status, pack.len(), &[]);
    }
}

#[test]
fn an_initial_cancellation_does_not_accept_input_or_allow_a_fresh_retry() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let pack = checksummed_pack(format, &[fixtures::entry(3, b"valid twin")]);
        let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
        let refusal = scan.push(&pack, &mut || false).unwrap_err();
        assert_eq!(refusal, PackError::DeadlineExceeded);
        assert_eq!(scan.accepted_bytes(), 0);
        assert_latched(&mut scan, &refusal);

        let mut live = PackBoundaryScanner::new(format, PackLimits::default());
        let status = live.push(&pack, &mut budgets::always).unwrap();
        assert_completed(&live, status, pack.len(), &[]);
    }
}

#[test]
fn suffix_bytes_obey_the_cumulative_input_limit_after_completion() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let pack = checksummed_pack(format, &[]);
        let limit = pack.len() + 3;
        let limits = PackLimits {
            max_input_bytes: limit,
            ..PackLimits::default()
        };
        let mut scan = PackBoundaryScanner::new(format, limits.clone());
        let status = scan.push(&pack, &mut budgets::always).unwrap();
        assert_completed(&scan, status, pack.len(), &[]);
        let status = scan.push(b"xy", &mut budgets::always).unwrap();
        assert_completed(&scan, status, pack.len(), b"xy");
        let status = scan.push(b"z", &mut budgets::always).unwrap();
        assert_completed(&scan, status, pack.len(), b"xyz");
        let refusal = scan.push(b"!", &mut budgets::always).unwrap_err();
        assert_eq!(
            refusal,
            PackError::InputLimit {
                actual: limit + 1,
                limit,
            }
        );
        assert_latched(&mut scan, &refusal);

        let mut exact = pack.clone();
        exact.extend_from_slice(b"xyz");
        let mut twin = PackBoundaryScanner::new(format, limits);
        let status = twin.push(&exact, &mut budgets::always).unwrap();
        assert_completed(&twin, status, pack.len(), b"xyz");
    }
}

#[test]
fn input_limit_refusal_cannot_be_retried_with_smaller_input() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let pack = checksummed_pack(format, &[]);
        let limits = PackLimits {
            max_input_bytes: pack.len(),
            ..PackLimits::default()
        };
        let mut oversized = pack.clone();
        oversized.push(0);
        let mut scan = PackBoundaryScanner::new(format, limits.clone());
        let refusal = scan.push(&oversized, &mut budgets::always).unwrap_err();
        assert_eq!(
            refusal,
            PackError::InputLimit {
                actual: oversized.len(),
                limit: pack.len(),
            }
        );
        assert_eq!(scan.accepted_bytes(), 0);
        assert_latched(&mut scan, &refusal);
        assert_eq!(scan.push(&pack, &mut budgets::always), Err(refusal));

        let mut twin = PackBoundaryScanner::new(format, limits);
        let status = twin.push(&pack, &mut budgets::always).unwrap();
        assert_completed(&twin, status, pack.len(), &[]);
    }
}

#[test]
fn completed_scans_still_honor_cancellation_for_empty_and_nonempty_input() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let pack = checksummed_pack(format, &[]);
        for input in [b"".as_slice(), b"excess".as_slice()] {
            let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
            scan.push(&pack, &mut budgets::always).unwrap();
            let refusal = scan.push(input, &mut || false).unwrap_err();
            assert_eq!(refusal, PackError::DeadlineExceeded);
            assert_latched(&mut scan, &refusal);
        }
    }
}

#[test]
fn corrupt_trailers_and_inflate_budgets_stay_refused_after_output_drains() {
    use fgit_deflate::{DeflateLimits, DeflateProfile, InflateRefusal, Resource, deflate_zlib};

    let body = vec![b'q'; 128 * 1024];
    let valid_member = deflate_zlib(&body, DeflateLimits::GIT_OBJECT, DeflateProfile::ADAPTIVE)
        .expect("bounded compressed fixture");
    let mut corrupt_member = valid_member.clone();
    *corrupt_member.last_mut().unwrap() ^= 1;

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let corrupt = checksummed_pack(
            format,
            &[fixtures::declared_entry(3, body.len(), &corrupt_member)],
        );
        let valid = checksummed_pack(
            format,
            &[fixtures::declared_entry(3, body.len(), &valid_member)],
        );
        let mut scan = PackBoundaryScanner::new(format, PackLimits::default());
        let refusal = scan.push(&corrupt, &mut budgets::always).unwrap_err();
        assert!(matches!(
            refusal,
            PackError::Inflate(InflateRefusal::Adler32Mismatch { .. })
        ));
        assert_latched(&mut scan, &refusal);

        for (limits, resource) in [
            (
                PackLimits {
                    max_inflate_work: 32,
                    ..PackLimits::default()
                },
                Resource::WorkUnits,
            ),
            (
                PackLimits {
                    max_expansion_ratio: 1,
                    ..PackLimits::default()
                },
                Resource::ExpansionRatio,
            ),
        ] {
            let mut scan = PackBoundaryScanner::new(format, limits);
            let refusal = scan.push(&valid, &mut budgets::always).unwrap_err();
            assert!(
                matches!(refusal, PackError::Inflate(InflateRefusal::ResourceLimit { resource: found, .. }) if found == resource)
            );
            assert_latched(&mut scan, &refusal);
        }
        let mut twin = PackBoundaryScanner::new(format, PackLimits::default());
        let status = twin.push(&valid, &mut budgets::always).unwrap();
        assert_completed(&twin, status, valid.len(), &[]);
    }
}
