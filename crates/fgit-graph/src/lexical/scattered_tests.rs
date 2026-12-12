use super::*;

#[test]
fn segment_byte_omission_preserves_postings_in_both_profiles_and_hash_formats() {
    let big: Vec<u8> = (0..18_000)
        .flat_map(|n| format!("{n:040} ").into_bytes())
        .collect();
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scope = LexicalNamespace {
            object_format: format,
            ..namespace()
        };
        for profile in [
            LexicalTokenProfile::AsciiWordV1,
            LexicalTokenProfile::UnicodeWordV1,
        ] {
            let input = [
                (b"a", b"shared first".as_slice()),
                (b"b", &big),
                (b"c", b"shared last"),
            ];
            let mut walked = [0; 3];
            let build = |rows: &[(&[u8; 1], &[u8])], start: usize| {
                LexicalSegment::build_prefix_with_profile(
                    profile,
                    scope,
                    start as u64 + 1,
                    rows.iter().map(|&(path, content)| SourceDocument {
                        path,
                        content,
                        blob: git_object_id(format, GitObjectKind::Blob, content),
                    }),
                    &mut || true,
                )
            };
            let packed = pack_segments(
                &input,
                |rows, start| {
                    let result = build(rows, start);
                    let n = result
                        .as_ref()
                        .map_or_else(|e| (e.admitted + 1).min(rows.len()), |_| rows.len());
                    for visits in &mut walked[start..start + n] {
                        *visits += 1;
                    }
                    result
                },
                |&(path, bytes), error| {
                    LexicalOmission::for_segment_capacity(
                        error,
                        path,
                        git_object_id(format, GitObjectKind::Blob, bytes),
                        bytes.len(),
                    )
                },
            )
            .unwrap();
            assert!(walked.iter().all(|&n| (1..=3).contains(&n)));
            assert_eq!(ids(&packed), [vec![1, 3]]);
            assert_eq!(packed.omissions.len(), 1);
            assert_eq!(
                packed.omissions[0].reason,
                LexicalOmissionReason::SegmentBytes
            );
            let expected = LexicalSegment::concatenate(
                &[
                    build(&input[..1], 0).unwrap(),
                    build(&input[2..], 2).unwrap(),
                ],
                &mut || true,
            )
            .unwrap();
            let bytes = packed.segments[0].encode(&mut || true).unwrap();
            assert_eq!(bytes, expected.encode(&mut || true).unwrap());
            let root = expected.root(&mut || true).unwrap();
            assert_eq!(
                LexicalSegment::decode(&bytes, root, scope, &mut || true).unwrap(),
                expected
            );
        }
    }
}

#[test]
fn alternating_capacity_trace_stays_within_the_original_attempt_budget() {
    // Isolate the scheduling bound from tokenization cost. 450 repetitions
    // would consume 1,350 attempts when every separator forces a rebuild.
    let items: Vec<_> = (0..901).collect();
    let mut visits = vec![0; items.len()];
    let mut attempts = 0;
    let packing = pack_segments(
        &items,
        |window, position| {
            attempts += 1;
            visits[position] += 1;
            if position % 2 == 1 || window.len() > 1 {
                let admitted = usize::from(position % 2 == 0);
                if admitted == 1 {
                    visits[position + 1] += 1;
                }
                Err(SegmentRefusal {
                    error: LexicalError::Limit("dictionary terms"),
                    admitted,
                })
            } else {
                Ok(single(position))
            }
        },
        |i, error| {
            LexicalOmission::for_segment_capacity(
                error,
                format!("p{i:06}").as_bytes(),
                single(*i).documents()[0].blob,
                100_000,
            )
        },
    )
    .unwrap();
    assert!(attempts <= MAX_SEGMENT_BUILD_ATTEMPTS);
    assert!(visits.into_iter().all(|count| (1..=3).contains(&count)));
    assert_eq!(packing.omissions.len(), 450);
    assert_eq!(ids(&packing), [(1..=901).step_by(2).collect::<Vec<u64>>()]);
}

#[test]
fn cancellation_during_column_copy_cannot_commit_a_partial_group() {
    let mut open = OpenGroup::default();
    let mut completed = Vec::new();
    for position in [0, 2, 4] {
        open.push(single(position), &mut completed, &mut || true)
            .unwrap();
    }
    let mut polls = 0;
    assert!(matches!(
        open.finish(&mut completed, &mut || {
            polls += 1;
            polls < 5
        }),
        Err(LexicalError::Cancelled)
    ));
    assert!(completed.is_empty());
    open.finish(&mut completed, &mut || true).unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(
        completed[0]
            .documents()
            .iter()
            .map(|d| d.id)
            .collect::<Vec<_>>(),
        [1, 3, 5]
    );
}

#[test]
fn interrupted_join_and_forged_blob_after_a_gap_abort_the_entire_pack() {
    let mut docs = [
        doc("a", b"retained".to_vec()),
        doc("b", words(0, MAX_TERMS + 1)),
        doc("c", b"retained".to_vec()),
    ];
    let finished = std::cell::Cell::new(false);
    let result = pack_segments_with_live(
        &docs,
        |window, start, _| {
            let result = real_build(window, start);
            if start == 2 && result.is_ok() {
                finished.set(true);
            }
            result
        },
        real_omit,
        &mut || !finished.get(),
    );
    assert!(finished.get());
    assert!(matches!(
        result,
        Err(IndexError::Lexical(LexicalError::Cancelled))
    ));
    docs[2].blob = docs[1].blob;
    assert!(matches!(
        pack_segments(&docs, real_build, real_omit),
        Err(IndexError::Lexical(LexicalError::NativeIdentityMismatch))
    ));
}
