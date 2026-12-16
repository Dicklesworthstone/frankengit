use super::*;
use fgit_codec::{CanonicalBody, CodecRefusal, Decoder, Encoder, encode_body, read_frame_header};
use fgit_types::{DomainTag, SchemaFamily};

const UNICODE: LexicalTokenProfile = LexicalTokenProfile::UnicodeWordV1;

fn namespace(format: GitHashAlgorithm) -> LexicalNamespace {
    LexicalNamespace {
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        object_format: format,
    }
}
fn build(format: GitHashAlgorithm, path: &[u8], bytes: &[u8]) -> LexicalSegment {
    LexicalSegment::build_with_profile(
        UNICODE,
        namespace(format),
        7,
        [SourceDocument {
            path,
            content: bytes,
            blob: git_object_id(format, GitObjectKind::Blob, bytes),
        }],
        &mut || true,
    )
    .unwrap()
}
fn query(channel: LexicalChannel, words: &[&str]) -> LexicalQuery {
    LexicalQuery::new_with_profile(
        UNICODE,
        channel,
        &words
            .iter()
            .map(|word| word.as_bytes().to_vec())
            .collect::<Vec<_>>(),
        &[],
    )
    .unwrap()
}
fn search(segment: &LexicalSegment, words: &[&str]) -> LexicalReport {
    segment
        .search(
            &query(LexicalChannel::Content, words),
            None,
            Default::default(),
            &mut || true,
        )
        .unwrap()
}

#[test]
fn multilingual_content_and_paths_roundtrip_original_spans_in_both_git_formats() {
    let path = "src/搜索/ПРИВЕТ.rs".as_bytes();
    let bytes = "// \u{212A} İ Привет ΚΌΣΜΟΣ 搜索 café cafe\u{301}".as_bytes();
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let segment = build(format, path, bytes);
        let q = query(
            LexicalChannel::Content,
            &["K", "İ", "ПРИВЕТ", "ΚΌΣΜΟΣ", "搜索"],
        );
        let report = segment
            .search(&q, None, Default::default(), &mut || true)
            .unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].spans.len(), 5);
        for span in &report.hits[0].spans {
            assert!(UNICODE.matches_span(
                bytes,
                span.byte_offset as usize,
                span.byte_length,
                &q.terms()[span.query_index]
            ));
            if q.terms()[span.query_index] == b"k" {
                assert_eq!(span.byte_length, 3); // Kelvin sign shrinks to one UTF-8 byte.
            }
            if q.terms()[span.query_index] == "i\u{307}".as_bytes() {
                assert_eq!(span.byte_length, 2); // Dotted I expands to three UTF-8 bytes.
            }
        }
        let path_query = query(LexicalChannel::Path, &["привет", "搜索"]);
        let path_hits = segment
            .search(&path_query, None, Default::default(), &mut || true)
            .unwrap();
        assert_eq!(path_hits.hits.len(), 1);
        for span in &path_hits.hits[0].spans {
            assert!(UNICODE.matches_span(
                path,
                span.byte_offset as usize,
                span.byte_length,
                &path_query.terms()[span.query_index]
            ));
        }
        let encoded = segment.encode(&mut || true).unwrap();
        assert_eq!(
            read_frame_header(&encoded, encoding::decode_limits())
                .unwrap()
                .0
                .schema
                .major(),
            2
        );
        let decoded = LexicalSegment::decode(
            &encoded,
            segment.root(&mut || true).unwrap(),
            namespace(format),
            &mut || true,
        )
        .unwrap();
        assert_eq!(decoded, segment);
        assert_eq!(
            decoded
                .search(&q, None, Default::default(), &mut || true)
                .unwrap(),
            report
        );
    }
}

#[test]
fn scalar_lowercase_has_explicit_normalization_and_word_boundaries() {
    // No NFC/NFKC, full case folding, contextual sigma rule or substring claim.
    assert_eq!(UNICODE.normalize("ΟΣ".as_bytes()).unwrap(), "οσ".as_bytes());
    let segment = build(
        GitHashAlgorithm::Sha256,
        b"a",
        "É Straße 搜索引擎".as_bytes(),
    );
    assert_eq!(search(&segment, &["é"]).hits.len(), 1);
    for absent in ["e\u{301}", "strasse", "搜索"] {
        assert!(search(&segment, &[absent]).hits.is_empty());
    }
    let decomposed = "cafe\u{301}".as_bytes();
    assert!(UNICODE.matches_span(decomposed, 0, decomposed.len() as u16, decomposed));
    assert!(!UNICODE.matches_span(decomposed, 0, 4, b"cafe"));
    assert!(!UNICODE.matches_span("界alpha".as_bytes(), 3, 5, b"alpha"));
    assert!(!UNICODE.matches_span("alpha界".as_bytes(), 0, 5, b"alpha"));
    assert!(!UNICODE.matches_span("\u{212A}".as_bytes(), 0, 1, b"k"));
    assert!(UNICODE.matches_span("\u{212A}".as_bytes(), 0, 3, b"k"));
}

#[test]
fn invalid_utf8_delimits_and_oversized_words_never_emit_false_suffixes() {
    let too_long = "界".repeat(MAX_UNICODE_SOURCE_TERM_BYTES / 3 + 1);
    let expansion = "İ".repeat(64); // Exactly 128 source bytes, 192 normalized bytes.
    let mut bytes = "Привет".as_bytes().to_vec();
    bytes.push(0xff);
    bytes.extend_from_slice(format!("搜索 {too_long} {expansion}").as_bytes());
    let segment = build(GitHashAlgorithm::Sha1, b"src/\xff.rs", &bytes);
    assert_eq!(
        search(&segment, &["ПРИВЕТ", "搜索", &expansion]).hits.len(),
        1
    );
    assert!(search(&segment, &[&"界".repeat(42)]).hits.is_empty());
    assert!(search(&segment, &["界"]).hits.is_empty());
    let query = query(LexicalChannel::Content, &[&expansion]);
    assert_eq!(query.terms()[0].len(), 192);
    let decoded = LexicalSegment::decode(
        &segment.encode(&mut || true).unwrap(),
        segment.root(&mut || true).unwrap(),
        segment.namespace(),
        &mut || true,
    )
    .unwrap();
    let hits = decoded
        .search(&query, None, Default::default(), &mut || true)
        .unwrap();
    assert_eq!(hits.hits[0].spans[0].byte_length, 128);
    for invalid in ["", "two words", "界-界", &too_long] {
        assert!(
            LexicalQuery::new_with_profile(
                UNICODE,
                LexicalChannel::Content,
                &[invalid.as_bytes().to_vec()],
                &[]
            )
            .is_err()
        );
    }
    assert!(LexicalQuery::new_with_profile(UNICODE, LexicalChannel::Content, &[], &[]).is_err());
}

#[test]
fn profiles_are_explicit_and_cannot_be_mixed_during_query_or_compaction() {
    let unicode = build(GitHashAlgorithm::Sha1, b"a", "界alpha".as_bytes());
    let ascii = LexicalSegment::build(
        namespace(GitHashAlgorithm::Sha1),
        8,
        [SourceDocument {
            path: b"b",
            content: b"alpha",
            blob: git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, b"alpha"),
        }],
        &mut || true,
    )
    .unwrap();
    assert_eq!(ascii.token_profile(), LexicalTokenProfile::AsciiWordV1);
    assert!(LexicalQuery::new(LexicalChannel::Content, &["界".as_bytes().to_vec()], &[]).is_err());
    let legacy_query =
        LexicalQuery::new(LexicalChannel::Content, &[b"alpha".to_vec()], &[]).unwrap();
    assert!(matches!(
        unicode.search(&legacy_query, None, Default::default(), &mut || true),
        Err(LexicalError::Invalid("token profile mismatch"))
    ));
    assert!(matches!(
        ascii.search(
            &query(LexicalChannel::Content, &["alpha"]),
            None,
            Default::default(),
            &mut || true
        ),
        Err(LexicalError::Invalid("token profile mismatch"))
    ));
    assert!(matches!(
        LexicalSegment::concatenate(&[unicode, ascii], &mut || true),
        Err(LexicalError::Invalid("token profile mismatch"))
    ));
}

#[test]
fn unicode_long_word_scan_remains_bounded_and_cancellable() {
    let bytes = "界".repeat(4096).into_bytes();
    let mut checks = 0;
    let mut emitted = 0;
    let result = UNICODE.tokenize(
        &bytes,
        &mut || {
            checks += 1;
            checks < 3
        },
        |_, _, _| {
            emitted += 1;
            Ok(())
        },
    );
    assert!(matches!(result, Err(LexicalError::Cancelled)));
    assert_eq!(emitted, 0);
    assert_eq!(checks, 3);
}

#[test]
fn case_equivalent_source_spellings_do_not_disappear_at_the_query_input_bound() {
    let kelvin = "\u{212A}".repeat(43); // 129 original bytes, representable by 43 ASCII bytes.
    let decomposed = "i\u{307}".repeat(64); // 192 original bytes, named by 128-byte İ query.
    let bytes = format!("{kelvin} {decomposed}").into_bytes();
    let segment = build(GitHashAlgorithm::Sha256, b"a", &bytes);
    let q = query(LexicalChannel::Content, &[&"k".repeat(43), &"İ".repeat(64)]);
    let decoded = LexicalSegment::decode(
        &segment.encode(&mut || true).unwrap(),
        segment.root(&mut || true).unwrap(),
        segment.namespace(),
        &mut || true,
    )
    .unwrap();
    let report = decoded
        .search(&q, None, Default::default(), &mut || true)
        .unwrap();
    assert_eq!(report.hits.len(), 1);
    assert_eq!(
        report.hits[0]
            .spans
            .iter()
            .map(|span| span.byte_length)
            .collect::<Vec<_>>(),
        [192, 129]
    );
    for span in &report.hits[0].spans {
        assert!(UNICODE.matches_span(
            &bytes,
            span.byte_offset as usize,
            span.byte_length,
            &q.terms()[span.query_index]
        ));
    }
}

#[test]
fn pinned_unicode_lowercase_cannot_shrink_beyond_the_original_span_allowance() {
    assert_eq!(char::UNICODE_VERSION, UNICODE_VERSION);
    assert_eq!(
        UNICODE.max_source_token_bytes(),
        3 * MAX_NORMALIZED_TERM_BYTES
    );
    // Exhaust all scalars of the pinned standard library, without allocating
    // or assuming the simple UnicodeData mappings cover lowercase expansion.
    for value in (0..=0x10ffff).filter_map(char::from_u32) {
        let normalized_bytes: usize = value.to_lowercase().map(char::len_utf8).sum();
        assert!(normalized_bytes > 0);
        assert!(
            value.len_utf8() <= 3 * normalized_bytes,
            "shrink bound for U+{:04X}",
            value as u32
        );
    }
}

// Independent legacy wire fixture: V1 had only ID and offset columns. Do not
// derive it by serializing the new in-memory Postings representation.
struct LegacySegment(Vec<u8>);
impl CanonicalBody for LegacySegment {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/generation/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("source-lexical-segment");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;
    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_bytes("lexical.segment", &self.0)
    }
    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self(input.read_bytes("lexical.segment")?.to_vec()))
    }
}

#[test]
fn ascii_segment_bytes_and_roots_equal_the_original_v1_wire_fixture() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let ns = namespace(format);
        let blob = git_object_id(format, GitObjectKind::Blob, b"A");
        let segment = LexicalSegment::build(
            ns,
            7,
            [SourceDocument {
                path: b"a",
                content: b"A",
                blob,
            }],
            &mut || true,
        )
        .unwrap();
        let mut out = Encoder::new();
        encoding::namespace_write(&mut out, ns);
        out.write_scalar(1u32);
        out.write_scalar(7u64);
        out.write_bytes("lexical.path", b"a").unwrap();
        out.write_raw(blob.as_bytes());
        out.write_scalar(1u32);
        out.write_scalar(2u32);
        for channel in [0u8, 1u8] {
            out.write_scalar(channel);
            out.write_bytes("lexical.term", b"a").unwrap();
            out.write_scalar(1u32);
            out.write_scalar(7u64);
            out.write_scalar(0u32);
        }
        let fixture = LegacySegment(out.into_bytes());
        let encoded = encode_body(&fixture).unwrap();
        let root = encoding::payload_root(&fixture).unwrap();
        assert_eq!(segment.encode(&mut || true).unwrap(), encoded);
        assert_eq!(segment.root(&mut || true).unwrap(), root);
        assert_eq!(
            LexicalSegment::decode(&encoded, root, ns, &mut || true).unwrap(),
            segment
        );
    }
}
