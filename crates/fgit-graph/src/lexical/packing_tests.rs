//! First-fit packing over the real segment builder, plus synthetic builders for
//! the encode-time, attempt and segment-count boundaries.
use super::*;
#[path = "scattered_tests.rs"]
mod scattered;
use crate::lexical::{
    LexicalNamespace, LexicalOmissionReason, LexicalTokenProfile, MAX_SEGMENT_BYTES, MAX_TERMS,
    SEGMENT_FRAME_BYTES, SourceDocument, document_frame_bytes, term_frame_bytes,
};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryId, RepositoryIncarnationId, TenantId};

fn namespace() -> LexicalNamespace {
    LexicalNamespace {
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        object_format: GitHashAlgorithm::Sha256,
    }
}
struct Doc {
    path: Vec<u8>,
    blob: GitOid,
    bytes: Vec<u8>,
}
fn doc(path: &str, bytes: Vec<u8>) -> Doc {
    Doc {
        path: path.as_bytes().to_vec(),
        blob: git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, &bytes),
        bytes,
    }
}
/// `count` distinct 6-byte words starting at `from`.
fn words(from: usize, count: usize) -> Vec<u8> {
    (from..from + count)
        .flat_map(|n| format!("w{n:05} ").into_bytes())
        .collect()
}
fn real_build(window: &[Doc], position: usize) -> Result<LexicalSegment, SegmentRefusal> {
    LexicalSegment::build_prefix_with_profile(
        LexicalTokenProfile::AsciiWordV1,
        namespace(),
        position as u64 + 1,
        window.iter().map(|d| SourceDocument {
            path: &d.path,
            blob: d.blob,
            content: &d.bytes,
        }),
        &mut || true,
    )
}
fn real_omit(d: &Doc, error: &LexicalError) -> Option<LexicalOmission> {
    LexicalOmission::for_segment_capacity(error, &d.path, d.blob, d.bytes.len())
}
fn ids(packing: &SegmentPacking) -> Vec<Vec<u64>> {
    packing
        .segments
        .iter()
        .map(|s| s.documents().iter().map(|d| d.id).collect())
        .collect()
}

#[test]
fn a_refusal_at_document_k_cuts_after_k_and_a_lone_refusal_is_the_only_omission() {
    // 20,000 + 10,000 terms fit one dictionary (32,768); the third pushes past
    // it, so the cut falls after b. c alone exceeds a segment and is omitted;
    // d starts the next segment with its absolute ID.
    let docs = [
        doc("a", words(0, 20_000)),
        doc("b", words(20_000, 10_000)),
        doc("c", words(40_000, 33_000)),
        doc("d", b"tail words".to_vec()),
    ];
    let packing = pack_segments(&docs, real_build, real_omit).unwrap();
    assert_eq!(ids(&packing), [vec![1, 2], vec![4]]);
    assert_eq!(packing.omissions.len(), 1);
    assert_eq!(packing.omissions[0].path, b"c");
    assert_eq!(
        packing.omissions[0].reason,
        LexicalOmissionReason::SegmentTerms
    );
    // Twin: c under the dictionary bound starts its own segment instead.
    let twin = [
        doc("a", words(0, 20_000)),
        doc("b", words(20_000, 10_000)),
        doc("c", words(40_000, 30_000)),
        doc("d", b"tail words".to_vec()),
    ];
    let packing = pack_segments(&twin, real_build, real_omit).unwrap();
    assert_eq!(ids(&packing), [vec![1, 2], vec![3, 4]]);
    assert!(packing.omissions.is_empty());
    // Deterministic: the same corpus packs to the same encoded segments.
    let again = pack_segments(&twin, real_build, real_omit).unwrap();
    for (left, right) in packing.segments.iter().zip(&again.segments) {
        assert_eq!(
            left.encode(&mut || true).unwrap(),
            right.encode(&mut || true).unwrap()
        );
    }
}

/// The encoded size a segment's layout implies, from the same per-field
/// accounting admission charges.
fn accounted(segment: &LexicalSegment) -> usize {
    SEGMENT_FRAME_BYTES
        + segment
            .documents
            .iter()
            .map(|d| document_frame_bytes(&d.path, &d.blob))
            .sum::<usize>()
        + segment
            .terms
            .iter()
            .map(|(term, postings)| {
                term_frame_bytes(&term.bytes)
                    + postings.documents.len() * segment.token_profile.posting_bytes()
            })
            .sum::<usize>()
}

#[test]
fn segment_size_accounting_is_the_exact_encoded_size() {
    // Raw path order; shared and repeated words, an empty file, a non-ASCII
    // path and words, in both formats and both token profiles, whole and
    // concatenated from two halves.
    let files: [(&[u8], &[u8]); 4] = [
        (b"README.md", b"Alpha beta gamma alpha"),
        (b"src/empty.rs", b""),
        (b"src/lib.rs", b"fn alpha() { beta_gamma(42) }"),
        (
            "z/\u{e9}t\u{e9}.txt".as_bytes(),
            "caf\u{e9} na\u{ef}ve r\u{e9}sum\u{e9} \u{3b1}\u{3b2}".as_bytes(),
        ),
    ];
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scope = LexicalNamespace {
            object_format: format,
            ..namespace()
        };
        for profile in [
            LexicalTokenProfile::AsciiWordV1,
            LexicalTokenProfile::UnicodeWordV1,
        ] {
            let build = |first: usize, files: &[(&[u8], &[u8])]| {
                LexicalSegment::build_with_profile(
                    profile,
                    scope,
                    first as u64,
                    files.iter().map(|&(path, content)| SourceDocument {
                        path,
                        blob: git_object_id(format, GitObjectKind::Blob, content),
                        content,
                    }),
                    &mut || true,
                )
                .unwrap()
            };
            let whole = build(1, &files);
            let halves = [build(1, &files[..2]), build(3, &files[2..])];
            let joined = LexicalSegment::concatenate(&halves, &mut || true).unwrap();
            for segment in [&whole, &halves[0], &halves[1], &joined] {
                assert!(segment.posting_count() > segment.documents.len());
                assert_eq!(
                    segment.encode(&mut || true).unwrap().len(),
                    accounted(segment),
                    "{format:?} {profile:?}"
                );
            }
        }
    }
}

#[test]
fn a_lone_file_is_omitted_only_when_its_real_encoding_passes_a_segment() {
    // SHA-256, path "a": 131 frame + 49 document + 22 for the path term "a"
    // = 202 bytes. Each distinct 40-byte word costs 61 (term 9 + 40, posting
    // 12); 17,186 of them cost 1,048,346, and a 7-byte tail word costs 28, for
    // exactly 1,048,576. The earlier estimate (13 bytes per term, 64 per
    // document) refused this file as segment_bytes although it encodes to
    // exactly the bound.
    let file = |tail: usize| {
        let mut bytes: Vec<u8> = (0..17_186)
            .flat_map(|n| format!("{n:0>40} ").into_bytes())
            .collect();
        bytes.extend(std::iter::repeat_n(b'z', tail));
        [doc("a", bytes)]
    };
    let at_bound = file(7);
    let packing = pack_segments(&at_bound, real_build, real_omit).unwrap();
    assert!(packing.omissions.is_empty());
    assert_eq!(ids(&packing), [vec![1]]);
    let segment = &packing.segments[0];
    let bytes = segment.encode(&mut || true).unwrap();
    assert_eq!(bytes.len(), MAX_SEGMENT_BYTES);
    // The largest admissible segment is also readable: the decoder's bound is
    // inclusive, so it round-trips to the same segment.
    let root = segment.root(&mut || true).unwrap();
    assert_eq!(
        &LexicalSegment::decode(&bytes, root, segment.namespace(), &mut || true).unwrap(),
        segment
    );
    // One more byte of word is over the bound: a segment_bytes omission.
    let over = file(8);
    let packing = pack_segments(&over, real_build, real_omit).unwrap();
    assert!(packing.segments.is_empty());
    assert_eq!(
        packing.omissions,
        [LexicalOmission {
            path: b"a".to_vec(),
            blob: over[0].blob,
            source_bytes: over[0].bytes.len(),
            reason: LexicalOmissionReason::SegmentBytes,
            limit: MAX_SEGMENT_BYTES,
        }]
    );

    // The dictionary bound is exact as well: 32,767 content words plus the
    // path term "a" fill it; one more word is a segment_terms omission.
    let full = [doc("a", words(0, MAX_TERMS - 1))];
    let packing = pack_segments(&full, real_build, real_omit).unwrap();
    assert!(packing.omissions.is_empty());
    assert_eq!(packing.segments[0].term_count(), MAX_TERMS);
    let over = [doc("a", words(0, MAX_TERMS))];
    let packing = pack_segments(&over, real_build, real_omit).unwrap();
    assert!(packing.segments.is_empty());
    assert_eq!(
        packing.omissions,
        [LexicalOmission {
            path: b"a".to_vec(),
            blob: over[0].blob,
            source_bytes: over[0].bytes.len(),
            reason: LexicalOmissionReason::SegmentTerms,
            limit: MAX_TERMS,
        }]
    );
}

#[test]
fn first_fit_reprocesses_each_document_at_most_three_times() {
    // 24 documents of 20,000 distinct words: no two fit one dictionary, so
    // every window is refused after its first document. Bisection offered each
    // document once per halving level; first-fit stays within three passes.
    let docs: Vec<Doc> = (0..24)
        .map(|n| doc(&format!("f{n:02}"), words(n * 20_000, 20_000)))
        .collect();
    let total: usize = docs.iter().map(|d| d.bytes.len()).sum();
    let mut processed = 0usize;
    let packing = pack_segments(
        &docs,
        |window, position| {
            let built = real_build(window, position);
            let seen = match &built {
                Ok(_) => window.len(),
                Err(refusal) => (refusal.admitted + 1).min(window.len()),
            };
            processed += window[..seen].iter().map(|d| d.bytes.len()).sum::<usize>();
            built
        },
        real_omit,
    )
    .unwrap();
    assert_eq!(ids(&packing), (1..=24).map(|n| vec![n]).collect::<Vec<_>>());
    assert!(packing.omissions.is_empty());
    assert!(processed <= 3 * total, "{processed} > 3 x {total}");
}

#[test]
fn only_capacity_refusals_split_and_an_unomittable_lone_refusal_fails() {
    let mut forged = vec![doc("a", b"alpha".to_vec()), doc("b", words(0, 33_000))];
    forged[0].blob = git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, b"other");
    assert!(matches!(
        pack_segments(&forged, real_build, real_omit),
        Err(IndexError::Lexical(LexicalError::NativeIdentityMismatch))
    ));
    let over = [doc("a", words(0, 33_000))];
    assert!(matches!(
        pack_segments(&over, real_build, |_, _| None),
        Err(IndexError::Lexical(LexicalError::Limit("dictionary terms")))
    ));
    assert!(
        pack_segments(&over, real_build, real_omit)
            .unwrap()
            .segments
            .is_empty()
    );
    assert!(
        pack_segments::<Doc>(&[], real_build, real_omit)
            .unwrap()
            .segments
            .is_empty()
    );
}

/// A one-document segment for synthetic builders.
fn single(position: usize) -> LexicalSegment {
    let bytes = format!("item{position}").into_bytes();
    let path = format!("p{position:06}").into_bytes();
    LexicalSegment::build(
        namespace(),
        position as u64 + 1,
        [SourceDocument {
            path: &path,
            blob: git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, &bytes),
            content: &bytes,
        }],
        &mut || true,
    )
    .unwrap()
}
/// Admits every document of a multi-document window, then refuses at encode.
fn encode_refusing(window: &[usize], position: usize) -> Result<LexicalSegment, SegmentRefusal> {
    if window.len() == 1 {
        Ok(single(position))
    } else {
        Err(SegmentRefusal {
            error: LexicalError::Limit("segment bytes"),
            admitted: window.len(),
        })
    }
}

#[test]
fn an_encode_time_refusal_cuts_one_document_and_segment_and_attempt_counts_are_bounded() {
    // Encoding refused after admitting everything: each attempt cuts one
    // document until a single one encodes. Three items need 3 + 2 + 1 attempts.
    let items: Vec<usize> = (0..3).collect();
    let packing = pack_segments(&items, encode_refusing, |_, _| None).unwrap();
    assert_eq!(ids(&packing), [vec![1], vec![2], vec![3]]);

    // One segment per item: 256 segments fit, the 257th refuses.
    let one_each = |window: &[usize], position| {
        if window.len() == 1 {
            Ok(single(position))
        } else {
            Err(SegmentRefusal {
                error: LexicalError::Limit("dictionary terms"),
                admitted: 1,
            })
        }
    };
    let fits: Vec<usize> = (0..MAX_SEGMENTS).collect();
    assert_eq!(
        pack_segments(&fits, one_each, |_, _| None)
            .unwrap()
            .segments
            .len(),
        MAX_SEGMENTS
    );

    // Every item refused alone and omitted: one attempt each, so 1,024 items
    // pack and the 1,025th exceeds the attempt bound.
    let omitting = |_: &usize, _: &LexicalError| {
        Some(LexicalOmission {
            path: b"x".to_vec(),
            blob: git_object_id(GitHashAlgorithm::Sha256, GitObjectKind::Blob, b"x"),
            source_bytes: 1,
            reason: LexicalOmissionReason::SegmentTerms,
            limit: crate::lexical::MAX_TERMS,
        })
    };
    let refuse_all = |_: &[usize], _| {
        Err(SegmentRefusal {
            error: LexicalError::Limit("dictionary terms"),
            admitted: 0,
        })
    };
    let at_bound: Vec<usize> = (0..MAX_SEGMENT_BUILD_ATTEMPTS).collect();
    assert_eq!(
        pack_segments(&at_bound, refuse_all, omitting)
            .unwrap()
            .omissions
            .len(),
        MAX_SEGMENT_BUILD_ATTEMPTS
    );
    let over: Vec<usize> = (0..=MAX_SEGMENT_BUILD_ATTEMPTS).collect();
    assert!(matches!(
        pack_segments(&over, refuse_all, omitting),
        Err(IndexError::Lexical(LexicalError::Limit(
            "segment build attempts"
        )))
    ));
}
