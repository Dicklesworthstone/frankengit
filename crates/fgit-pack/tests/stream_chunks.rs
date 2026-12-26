#![forbid(unsafe_code)]
//! A large base blob is drained without an entry-sized allocation; all framing
//! evidence remains tentative through native trailer and exact EOF checks.
use fgit_deflate::{DeflateLimits, DeflateProfile, deflate_zlib};
use fgit_pack::{
    EntryKind, NativeChecksumVerifier, ObjectFormat, PackBoundaryScanner, PackError, PackLimits,
    STREAM_PACK_CHUNK_BYTES, ScanStatus, StreamPackError, StreamPackEvent, read_streamed_pack,
    read_streamed_pack_chunks, read_verified_pack,
};
use std::cell::Cell;
use std::convert::Infallible;
use std::io::{BufReader, Cursor};

fn header(kind: u8, mut size: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut byte = kind << 4 | (size & 15) as u8;
    size >>= 4;
    while size != 0 {
        bytes.push(byte | 128);
        byte = (size & 127) as u8;
        size >>= 7;
    }
    bytes.push(byte);
    bytes
}
fn member(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut entry = header(kind, body.len());
    if kind == 6 {
        entry.push(1);
    }
    if kind == 7 {
        entry.extend([0x11; 20]);
    }
    entry.extend(deflate_zlib(body, DeflateLimits::GIT_OBJECT, DeflateProfile::DYNAMIC).unwrap());
    entry
}
fn pack(format: ObjectFormat, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"PACK\0\0\0\x02".to_vec();
    bytes.extend((entries.len() as u32).to_be_bytes());
    for entry in entries {
        bytes.extend(entry);
    }
    match format {
        ObjectFormat::Sha1 => bytes.extend(fgit_crypto::sha1_digest(&bytes)),
        ObjectFormat::Sha256 => bytes.extend(fgit_crypto::sha256_digest(&bytes)),
    }
    bytes
}

#[test]
fn chunked_reader_preserves_whole_entry_bytes_boundaries_crc_and_native_receipt() {
    let bodies = [
        b"first base".to_vec(),
        vec![b'a'; 96 * 1024],
        Vec::new(),
        b"last base".to_vec(),
    ];
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let bytes = pack(
            format,
            &bodies.iter().map(|b| member(3, b)).collect::<Vec<_>>(),
        );
        let limits = PackLimits {
            max_object_bytes: 128,
            ..PackLimits::default()
        };
        let wide = PackLimits {
            max_object_bytes: 128 * 1024,
            ..limits.clone()
        };
        let expected =
            read_verified_pack(&bytes, format, &wide, &mut || true, &NativeChecksumVerifier)
                .unwrap();
        for input_chunk in [1, 17, 32 * 1024] {
            let mut reader = BufReader::with_capacity(input_chunk, Cursor::new(&bytes));
            let (mut starts, mut ends, mut seen) = (Vec::new(), Vec::new(), Vec::<Vec<u8>>::new());
            let receipt = read_streamed_pack_chunks(
                &mut reader,
                format,
                &limits,
                128 * 1024,
                &mut || true,
                |event| {
                    match event {
                        StreamPackEvent::Begin(start) => {
                            starts.push(start);
                            seen.push(Vec::new());
                        }
                        StreamPackEvent::Data(chunk) => {
                            assert!(chunk.len() <= STREAM_PACK_CHUNK_BYTES);
                            assert!(!chunk.is_empty());
                            seen.last_mut().unwrap().extend(chunk);
                        }
                        StreamPackEvent::End(end) => ends.push(end),
                    }
                    Ok::<_, Infallible>(())
                },
            )
            .unwrap();
            assert_eq!(seen, bodies);
            assert_eq!(receipt.trailer(), expected.trailer);
            assert_eq!(receipt.pack_sha256(), fgit_crypto::sha256_digest(&bytes));
            let mut old_entries = Vec::new();
            let old = read_streamed_pack(
                &mut Cursor::new(&bytes),
                format,
                &wide,
                &mut || true,
                |entry| {
                    old_entries.push(entry);
                    Ok::<_, Infallible>(())
                },
            )
            .unwrap();
            assert_eq!(receipt, old);
            for (i, entry) in old_entries.iter().enumerate() {
                assert_eq!(starts[i].header, entry.entry.header);
                assert_eq!(starts[i].offset, entry.entry.offset);
                assert_eq!(ends[i].end_offset, entry.end_offset);
                assert_eq!(ends[i].crc32, entry.crc32);
            }
        }
    }
}

#[test]
fn blob_allowance_does_not_widen_metadata_or_delta_programs() {
    let body = vec![b'x'; 4096];
    let limits = PackLimits {
        max_object_bytes: 1024,
        ..PackLimits::default()
    };
    for kind in [1, 2, 3, 4, 6, 7] {
        let bytes = pack(ObjectFormat::Sha1, &[member(kind, &body)]);
        let events = Cell::new(0);
        let result = read_streamed_pack_chunks(
            &mut Cursor::new(bytes),
            ObjectFormat::Sha1,
            &limits,
            body.len(),
            &mut || true,
            |_| {
                events.set(events.get() + 1);
                Ok::<_, Infallible>(())
            },
        );
        if kind == 3 {
            assert!(result.is_ok());
            assert!(events.get() > 0);
        } else {
            assert!(matches!(
                result,
                Err(StreamPackError::Pack(PackError::ObjectSizeLimit {
                    actual: 4096,
                    limit: 1024
                }))
            ));
            assert_eq!(events.get(), 0);
        }
    }
}

#[test]
fn entry_end_cannot_authenticate_corrupt_pack_or_nonempty_suffix() {
    let bytes = pack(ObjectFormat::Sha1, &[member(3, &vec![b'x'; 100_000])]);
    let mut bad_trailer = bytes.clone();
    *bad_trailer.last_mut().unwrap() ^= 1;
    let mut suffix = bytes.clone();
    suffix.push(0);
    for (input, trailer) in [(bad_trailer, true), (suffix, false)] {
        let (mut chunks, mut ends) = (0, 0);
        let result = read_streamed_pack_chunks(
            &mut Cursor::new(input),
            ObjectFormat::Sha1,
            &PackLimits::default(),
            200_000,
            &mut || true,
            |event| {
                if matches!(event, StreamPackEvent::Data(_)) {
                    chunks += 1;
                }
                if matches!(event, StreamPackEvent::End(_)) {
                    ends += 1;
                }
                Ok::<_, Infallible>(())
            },
        );
        assert!(chunks > 1);
        assert_eq!(ends, 1);
        assert!(matches!(
            (result, trailer),
            (
                Err(StreamPackError::Pack(PackError::TrailerChecksumMismatch)),
                true
            ) | (
                Err(StreamPackError::Pack(PackError::TrailingPackData)),
                false
            )
        ));
    }
    assert!(
        read_streamed_pack_chunks(
            &mut Cursor::new(bytes),
            ObjectFormat::Sha1,
            &PackLimits::default(),
            200_000,
            &mut || true,
            |_| Ok::<_, Infallible>(())
        )
        .is_ok()
    );
}

#[test]
fn corrupt_zlib_and_short_length_do_not_end_the_entry() {
    let body = vec![b'z'; 64 * 1024];
    let mut corrupt = member(3, &body);
    *corrupt.last_mut().unwrap() ^= 1;
    let mut short = header(3, body.len() + 1);
    short.extend(deflate_zlib(&body, DeflateLimits::GIT_OBJECT, DeflateProfile::DYNAMIC).unwrap());
    for entry in [corrupt, short] {
        let bytes = pack(ObjectFormat::Sha1, &[entry]);
        let mut ends = 0;
        let result = read_streamed_pack_chunks(
            &mut Cursor::new(bytes),
            ObjectFormat::Sha1,
            &PackLimits::default(),
            200_000,
            &mut || true,
            |event| {
                if matches!(event, StreamPackEvent::End(_)) {
                    ends += 1;
                }
                Ok::<_, Infallible>(())
            },
        );
        assert!(result.is_err());
        assert_eq!(ends, 0);
    }
}

#[test]
fn aggregate_blob_work_sink_and_cancellation_bounds_are_independent() {
    let body = vec![b'v'; 100_000];
    let bytes = pack(ObjectFormat::Sha1, &[member(3, &body)]);
    let limits = PackLimits::default();
    for profile in [
        PackLimits {
            max_total_expanded_bytes: body.len() - 1,
            ..limits.clone()
        },
        PackLimits {
            max_input_bytes: bytes.len() - 1,
            ..limits.clone()
        },
        PackLimits {
            max_inflate_work: 10,
            ..limits
        },
    ] {
        assert!(
            read_streamed_pack_chunks(
                &mut Cursor::new(&bytes),
                ObjectFormat::Sha1,
                &profile,
                body.len(),
                &mut || true,
                |_| Ok::<_, Infallible>(())
            )
            .is_err()
        );
    }
    assert!(matches!(
        read_streamed_pack_chunks(
            &mut Cursor::new(&bytes),
            ObjectFormat::Sha1,
            &limits,
            body.len() - 1,
            &mut || true,
            |_| Ok::<_, Infallible>(())
        ),
        Err(StreamPackError::Pack(PackError::ObjectSizeLimit { .. }))
    ));
    let mut data_calls = 0;
    let result = read_streamed_pack_chunks(
        &mut Cursor::new(&bytes),
        ObjectFormat::Sha1,
        &limits,
        body.len(),
        &mut || true,
        |event| {
            if matches!(event, StreamPackEvent::Data(_)) {
                data_calls += 1;
                return Err("sink-full");
            }
            Ok(())
        },
    );
    assert!(matches!(result, Err(StreamPackError::Sink("sink-full"))));
    assert_eq!(data_calls, 1);
    let cancelled = Cell::new(false);
    let result = read_streamed_pack_chunks(
        &mut Cursor::new(&bytes),
        ObjectFormat::Sha1,
        &limits,
        body.len(),
        &mut || !cancelled.get(),
        |event| {
            if matches!(event, StreamPackEvent::Data(_)) {
                cancelled.set(true);
            }
            Ok::<_, Infallible>(())
        },
    );
    assert!(result.is_err());
    let mut begin = 0;
    assert!(
        read_streamed_pack_chunks(
            &mut Cursor::new(&bytes),
            ObjectFormat::Sha1,
            &limits,
            body.len(),
            &mut || true,
            |event| {
                if let StreamPackEvent::Begin(start) = event {
                    assert_eq!(start.header.kind, EntryKind::Blob);
                    begin += 1;
                }
                Ok::<_, Infallible>(())
            }
        )
        .is_ok()
    );
    assert_eq!(begin, 1);
}

/// Letters without repetition: Huffman codes, hardly a match, no stored block.
fn letters(size: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            b'0' + (state >> 24) as u8 % 48
        })
        .collect()
}

/// A larger object allowance that leaves the decompression steps as they were
/// allows less than it says: base64 text above about 73 MiB was refused with an
/// allowance of 1 GiB (frankengit-j0cs5). The same proportions, 256 times
/// smaller: 128 KiB for an object with 16 steps for each byte.
#[test]
fn a_larger_object_allowance_includes_the_steps_to_decompress_it() {
    let small = PackLimits {
        max_object_bytes: 128 * 1024,
        max_inflate_work: 16 * 128 * 1024,
        ..PackLimits::default()
    };
    let body = letters(512 * 1024);
    let raised = small.clone().raised_to_object(body.len());
    assert_eq!(raised.max_object_bytes, body.len());
    assert_eq!(raised.max_inflate_work, 16 * body.len() as u64);
    // The object limit alone, as it was before.
    let only_bytes = PackLimits {
        max_object_bytes: body.len(),
        ..small.clone()
    };
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let bytes = pack(format, &[member(3, &body)]);
        let stream = |limits: &PackLimits, blob: usize| {
            let mut size = 0;
            read_streamed_pack_chunks(
                &mut Cursor::new(&bytes),
                format,
                limits,
                blob,
                &mut || true,
                |event| {
                    if let StreamPackEvent::Data(data) = event {
                        size += data.len();
                    }
                    Ok::<_, Infallible>(())
                },
            )
            .map(|_| size)
        };
        let scan = |limits: &PackLimits| {
            let mut scanner = PackBoundaryScanner::new(format, limits.clone());
            scanner.push(&bytes, &mut || true)
        };
        let whole = |limits: &PackLimits| {
            read_streamed_pack(
                &mut Cursor::new(&bytes),
                format,
                limits,
                &mut || true,
                |_| Ok::<_, Infallible>(()),
            )
        };
        // The blob allowance of the streaming reader is enough by itself.
        assert_eq!(stream(&small, body.len()).unwrap(), body.len());
        assert!(matches!(
            scan(&raised).unwrap(),
            ScanStatus::Finished { .. }
        ));
        assert!(whole(&raised).is_ok());

        let steps = Some(small.max_inflate_work);
        for refused in [
            scan(&only_bytes).unwrap_err(),
            match whole(&only_bytes).unwrap_err() {
                StreamPackError::Pack(error) => error,
                other => panic!("{other:?}"),
            },
            match stream(&only_bytes, body.len()).unwrap_err() {
                StreamPackError::Pack(error) => error,
                other => panic!("{other:?}"),
            },
        ] {
            assert_eq!(refused.inflate_work_limit(), steps);
            assert_eq!(
                refused.to_string(),
                "one object needs more than 2097152 decompression steps"
            );
        }
        // The allowance is for blobs. A tree of that size stays refused.
        let tree = pack(format, &[member(2, &body)]);
        assert!(matches!(
            read_streamed_pack_chunks(
                &mut Cursor::new(&tree),
                format,
                &small,
                body.len(),
                &mut || true,
                |_| Ok::<_, Infallible>(()),
            ),
            Err(StreamPackError::Pack(PackError::ObjectSizeLimit { .. }))
        ));
    }
}

#[test]
fn raising_the_object_limit_keeps_a_deliberately_tight_step_limit_and_every_total() {
    let default = PackLimits::default();
    for bytes in [0, 1, default.max_object_bytes] {
        assert_eq!(default.clone().raised_to_object(bytes), default);
    }
    let one_byte_more = default
        .clone()
        .raised_to_object(default.max_object_bytes + 1);
    assert_eq!(
        one_byte_more.max_inflate_work,
        default.max_inflate_work + 16
    );
    // Two steps for each byte stay two steps for each byte.
    let tight = PackLimits {
        max_object_bytes: 1_000,
        max_inflate_work: 2_000,
        ..default.clone()
    };
    assert_eq!(
        tight.clone().raised_to_object(5_000),
        PackLimits {
            max_object_bytes: 5_000,
            max_inflate_work: 10_000,
            ..tight
        }
    );
    // The end of the number range is a limit, not an overflow. Even an object
    // limit above every total leaves the totals as they were.
    assert_eq!(
        default.clone().raised_to_object(usize::MAX),
        PackLimits {
            max_object_bytes: usize::MAX,
            max_inflate_work: u64::MAX,
            ..default
        }
    );
    let nothing = PackLimits {
        max_object_bytes: 0,
        ..PackLimits::default()
    };
    assert!(nothing.raised_to_object(1).max_inflate_work >= 16);
}

/// The measured cost of real histories is up to 1.99 times their content, plus the
/// second reading of trees, commits and tags. The fixed default was 256 MiB
/// whatever the content (frankengit-48u0z).
#[test]
fn the_ample_delta_work_follows_the_content_and_the_object_count() {
    let limits = PackLimits {
        max_total_expanded_bytes: 1 << 30,
        max_entries: 10,
        max_delta_depth: 3,
        ..PackLimits::default()
    };
    assert_eq!(limits.ample_delta_work(), (4 << 30) + 10 * (3 + 2));
    // A small pack can build on a large file that the repository has already.
    let small = PackLimits {
        max_total_expanded_bytes: 1 << 20,
        ..limits
    };
    assert_eq!(
        small.ample_delta_work(),
        PackLimits::default().max_delta_work
    );
    let history = PackLimits {
        max_total_expanded_bytes: 187 << 30,
        max_entries: 214_283,
        ..PackLimits::default()
    };
    assert!(history.ample_delta_work() > 2 * (187 << 30) + 214_283);
    // A hostile pack cannot make the work grow faster than what was allowed.
    assert!(history.ample_delta_work() < 5 * (187 << 30));
    let widest = PackLimits {
        max_total_expanded_bytes: usize::MAX,
        max_entries: u32::MAX,
        max_delta_depth: usize::MAX,
        ..PackLimits::default()
    };
    assert_eq!(widest.ample_delta_work(), usize::MAX);
}

/// Writes DEFLATE bits by hand: streams that no ordinary encoder produces.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: usize,
}

impl Bits {
    /// A number, lowest bit first.
    fn number(&mut self, value: u32, width: usize) {
        for at in 0..width {
            if self.used % 8 == 0 {
                self.bytes.push(0);
            }
            *self.bytes.last_mut().unwrap() |= (((value >> at) & 1) as u8) << (self.used % 8);
            self.used += 1;
        }
    }

    /// A Huffman code, highest bit first.
    fn code(&mut self, code: u32, width: usize) {
        for at in (0..width).rev() {
            self.number(code >> at, 1);
        }
    }

    fn member(self, body: &[u8]) -> Vec<u8> {
        let (mut a, mut b) = (1_u32, 0_u32);
        for byte in body {
            a = (a + u32::from(*byte)) % 65_521;
            b = (b + a) % 65_521;
        }
        let mut entry = header(3, body.len());
        entry.extend([0x78, 0x01]);
        entry.extend(self.bytes);
        entry.extend(((b << 16) | a).to_be_bytes());
        entry
    }
}

/// `size` letters, each with a code of 15 bits, the longest there is.
fn longest_codes(size: usize) -> Vec<u8> {
    let mut bits = Bits::default();
    bits.number(1, 1); // the last block
    bits.number(2, 2); // with its own codes
    bits.number(0, 5); // 257 literal codes
    bits.number(0, 5); // 1 distance code
    bits.number(15, 4); // 19 code length codes
    for at in 0..19 {
        bits.number(if at < 3 { 0 } else { 4 }, 3);
    }
    // The end takes 1 bit, 13 unused bytes take 2 to 14, "a" and "b" take 15.
    for symbol in 0..=256_u32 {
        let length = match symbol {
            0..=12 => symbol + 2,
            97 | 98 => 15,
            256 => 1,
            _ => 0,
        };
        bits.code(length, 4);
    }
    bits.code(0, 4);
    let body: Vec<u8> = (0..size).map(|at| 97 + (at % 2) as u8).collect();
    for byte in &body {
        bits.code(0x7ffe + u32::from(*byte - 97), 15);
    }
    bits.code(0, 1);
    bits.member(&body)
}

/// 16 steps for each byte are enough for every byte with the longest code, but
/// not for the description of the codes besides. Such a stream is almost twice
/// as long as its content, and an ordinary encoder stores that content as it is.
#[test]
fn a_file_with_the_longest_codes_is_refused_only_within_one_percent_of_the_limit() {
    const ALLOWED: usize = 200_000;
    let limits = PackLimits {
        max_object_bytes: 1024,
        max_inflate_work: 16 * 1024,
        ..PackLimits::default()
    };
    let read = |size: usize| {
        read_streamed_pack_chunks(
            &mut Cursor::new(pack(ObjectFormat::Sha1, &[longest_codes(size)])),
            ObjectFormat::Sha1,
            &limits,
            ALLOWED,
            &mut || true,
            |_| Ok::<_, Infallible>(()),
        )
    };
    assert!(read(ALLOWED - ALLOWED / 100).is_ok());
    match read(ALLOWED) {
        Err(StreamPackError::Pack(error)) => {
            assert_eq!(error.inflate_work_limit(), Some(16 * ALLOWED as u64));
        }
        other => panic!("{other:?}"),
    }
}

/// The step limit counts for one object. What bounds a whole pack is its
/// length: no stream takes more than three steps for each bit.
#[test]
fn hostile_streams_take_at_most_three_steps_for_each_bit_of_input() {
    const BLOCKS: usize = 20_000;
    let mut empty_codes = Bits::default();
    let mut empty_stored = Bits::default();
    for at in 0..BLOCKS {
        let last = u32::from(at + 1 == BLOCKS);
        empty_codes.number(last, 1);
        empty_codes.number(1, 2);
        empty_codes.code(0, 7);
        empty_stored.number(last, 1);
        empty_stored.number(0, 2);
        while empty_stored.used % 8 != 0 {
            empty_stored.number(0, 1);
        }
        empty_stored.number(0, 16);
        empty_stored.number(0xffff, 16);
    }
    for (name, entry) in [
        ("empty blocks with codes", empty_codes.member(b"")),
        ("empty stored blocks", empty_stored.member(b"")),
        ("longest codes", longest_codes(BLOCKS)),
    ] {
        let bits = entry.len() as u64 * 8;
        let read = |steps: u64| {
            let limits = PackLimits {
                max_inflate_work: steps,
                ..PackLimits::default()
            };
            read_streamed_pack_chunks(
                &mut Cursor::new(pack(ObjectFormat::Sha1, std::slice::from_ref(&entry))),
                ObjectFormat::Sha1,
                &limits,
                BLOCKS,
                &mut || true,
                |_| Ok::<_, Infallible>(()),
            )
        };
        assert!(
            read(3 * bits).is_ok(),
            "{name}: more than 3 steps for a bit"
        );
        match read(bits / 16) {
            Err(StreamPackError::Pack(error)) => {
                assert_eq!(error.inflate_work_limit(), Some(bits / 16), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// The deadline of a command reads a clock and looks for signals. Asked for
/// every Huffman bit, it cost more than the decoding (frankengit-uin3l).
#[test]
fn decoding_asks_the_deadline_far_less_than_once_per_bit() {
    let body = letters(64 * 1024);
    let entry = member(3, &body);
    let bits = entry.len() * 8;
    assert!(bits > 4 * body.len(), "the body must not collapse");
    let bytes = pack(ObjectFormat::Sha1, &[entry]);
    let limits = PackLimits::default();
    let mut asked = 0_usize;
    read_streamed_pack_chunks(
        &mut Cursor::new(&bytes),
        ObjectFormat::Sha1,
        &limits,
        body.len(),
        &mut || {
            asked += 1;
            true
        },
        |_| Ok::<_, Infallible>(()),
    )
    .unwrap();
    assert!(
        asked < bits / 16,
        "{asked} questions for {bits} bits of compressed input"
    );
    // It is still asked while one entry is being decoded, not only around it.
    assert!(asked > bits / 256, "{asked} questions for {bits} bits");
}
