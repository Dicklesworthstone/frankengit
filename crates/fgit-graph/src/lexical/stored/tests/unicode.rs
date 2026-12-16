//! Persisted lifecycle tests use the existing explicit memory-store adapter.
//! They verify commitments and query behavior, not filesystem durability.
use super::*;
use crate::lexical::encoding::{decode_limits, payload_root};
use crate::lexical::scoped::{LexicalScope, PreparedScopedLexicalIndex, ScopedLexicalIndexStore};
use fgit_codec::{CanonicalBody, CodecRefusal, Decoder, Encoder, read_frame_header};
use fgit_types::DomainTag;

const UNICODE: LexicalTokenProfile = LexicalTokenProfile::UnicodeWordV1;

fn built(format: GitHashAlgorithm, revision: u8, rows: &[(&str, &str)]) -> PreparedLexicalIndex {
    let source = source(format, revision);
    let segments = if rows.is_empty() {
        Vec::new()
    } else {
        vec![
            LexicalSegment::build_with_profile(
                UNICODE,
                source.namespace,
                1,
                rows.iter().map(|(path, bytes)| SourceDocument {
                    path: path.as_bytes(),
                    content: bytes.as_bytes(),
                    blob: git_object_id(format, GitObjectKind::Blob, bytes.as_bytes()),
                }),
                &mut || true,
            )
            .unwrap(),
        ]
    };
    PreparedLexicalIndex::with_profile(UNICODE, source, segments, 2, Vec::new(), &mut || true)
        .unwrap()
}
fn query(words: &[&str]) -> LexicalQuery {
    LexicalQuery::new_with_profile(
        UNICODE,
        LexicalChannel::Content,
        &words
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect::<Vec<_>>(),
        &[],
    )
    .unwrap()
}
fn payloads(index: &PreparedLexicalIndex) -> Vec<(&'static str, Digest, Vec<u8>)> {
    index
        .metadata
        .iter()
        .chain(&index.segments)
        .map(|row| (row.kind, row.root, row.bytes.clone()))
        .collect()
}

#[test]
fn unicode_persistence_ranked_async_cache_and_refresh_keep_original_spans() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let store = Store::new(984);
        let idx = index(&store, format).with_read_cache(
            std::sync::Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES)),
            b"unicode-lifecycle",
        );
        let before = [
            ("src/a.rs", "\u{212A} İ Привет"),
            ("src/b.rs", "Привет"),
            ("src/c.rs", "搜索"),
        ];
        let prepared = built(format, 1, &before);
        let activation = idx.publish(&prepared, None, &mut || true).unwrap();
        let selected = idx
            .select(None, None, Default::default(), &mut || true)
            .unwrap();
        assert_eq!(selected.token_profile(), UNICODE);
        let q = query(&["K", "İ", "ПРИВЕТ"]);
        let exact = idx
            .search(
                &selected,
                &q,
                None,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(exact.results.hits.len(), 1);
        for span in &exact.results.hits[0].spans {
            assert!(UNICODE.matches_span(
                before[0].1.as_bytes(),
                span.byte_offset as usize,
                span.byte_length,
                &q.terms()[span.query_index]
            ));
        }
        // Cold and warm readers, including the context-owned async route, agree.
        let async_selected = drive(idx.select_async(
            &41,
            Some(&activation),
            None,
            Default::default(),
            &mut || true,
        ))
        .unwrap();
        let again = drive(idx.search_async(
            &41,
            &async_selected,
            &q,
            None,
            Default::default(),
            Default::default(),
            &mut || true,
        ))
        .unwrap();
        assert_eq!(exact.results, again.results);
        let ranked_query = query(&["ПРИВЕТ", "搜索", "İ"]);
        let ranked = idx
            .search_ranked(
                &selected,
                &ranked_query,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            ranked
                .index
                .results
                .hits
                .iter()
                .map(|hit| hit.document_id)
                .collect::<Vec<_>>(),
            [1, 3, 2]
        );
        let ranked_async = drive(idx.search_ranked_async(
            &41,
            &selected,
            &ranked_query,
            Default::default(),
            Default::default(),
            &mut || true,
        ))
        .unwrap();
        assert_eq!(ranked.index.results, ranked_async.index.results);
        assert_eq!(ranked.scores, ranked_async.scores);
        for hit in &ranked.index.results.hits {
            for span in &hit.spans {
                assert!(UNICODE.matches_span(
                    before[(hit.document_id - 1) as usize].1.as_bytes(),
                    span.byte_offset as usize,
                    span.byte_length,
                    &ranked_query.terms()[span.query_index]
                ));
            }
        }
        let reuse =
            drive(idx.load_refresh_base_async(&41, &selected, Default::default(), &mut || true))
                .unwrap();
        assert_eq!(reuse.token_profile(), UNICODE);
        let after = [
            ("src/00.rs", "搜索 inserted"),
            before[0],
            before[2],
            ("src/z.rs", "δ"),
        ];
        let rows = after
            .iter()
            .map(|(path, content)| {
                let blob = git_object_id(format, GitObjectKind::Blob, content.as_bytes());
                RefreshDocument {
                    path: path.as_bytes(),
                    blob,
                    content: reuse
                        .document_bytes(path.as_bytes(), blob)
                        .is_none()
                        .then_some(content.as_bytes()),
                }
            })
            .collect::<Vec<_>>();
        let (refreshed, stats) = reuse
            .prepare(source(format, 2), &rows, 2, &mut || true)
            .unwrap();
        assert_eq!(stats.reused_documents, 2);
        assert_eq!(stats.rebuilt_documents, 2);
        assert_eq!(payloads(&refreshed), payloads(&built(format, 2, &after)));
        assert_eq!(refreshed.token_profile(), UNICODE);
        idx.publish(&refreshed, Some(activation.generation_id), &mut || true)
            .unwrap();
        let newer = idx
            .select(None, None, Default::default(), &mut || true)
            .unwrap();
        let report = idx
            .search(
                &newer,
                &q,
                None,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(report.results.hits[0].document_id, 2);
        assert_eq!(report.results.hits[0].spans, exact.results.hits[0].spans);
    }
}

#[test]
fn empty_and_omission_only_generations_bind_profile_before_any_segment_read() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for omitted in [false, true] {
            let store = Store::new(985);
            let idx = index(&store, format);
            let omissions = if omitted {
                vec![LexicalOmission {
                    path: "src/搜索.rs".as_bytes().to_vec(),
                    blob: git_object_id(format, GitObjectKind::Blob, b"oversized"),
                    source_bytes: 9,
                    reason: LexicalOmissionReason::FileBytes,
                    limit: 1,
                }]
            } else {
                Vec::new()
            };
            let p = PreparedLexicalIndex::with_profile(
                UNICODE,
                source(format, 1),
                Vec::new(),
                0,
                omissions,
                &mut || true,
            )
            .unwrap();
            for row in p
                .metadata
                .iter()
                .filter(|row| matches!(row.kind, "manifest" | "evidence"))
            {
                assert_eq!(
                    read_frame_header(&row.bytes, decode_limits())
                        .unwrap()
                        .0
                        .schema
                        .major(),
                    if omitted { 4 } else { 3 }
                );
            }
            idx.publish(&p, None, &mut || true).unwrap();
            let selected = idx
                .select(None, None, Default::default(), &mut || true)
                .unwrap();
            assert_eq!(selected.token_profile(), UNICODE);
            let report = idx
                .search(
                    &selected,
                    &query(&["搜索"]),
                    None,
                    Default::default(),
                    Default::default(),
                    &mut || true,
                )
                .unwrap();
            assert!(report.results.hits.is_empty());
            assert_eq!(report.coverage_complete, !omitted);
            assert_eq!(report.omissions, p.omissions());
            assert!(matches!(
                idx.search(
                    &selected,
                    &q(b"needle"),
                    None,
                    Default::default(),
                    Default::default(),
                    &mut || true
                ),
                Err(IndexError::Lexical(LexicalError::Invalid(
                    "token profile mismatch"
                )))
            ));
            assert!(matches!(
                idx.search_ranked(
                    &selected,
                    &q(b"needle"),
                    Default::default(),
                    Default::default(),
                    &mut || true
                ),
                Err(IndexError::Lexical(LexicalError::Invalid(
                    "token profile mismatch"
                )))
            ));
            let reuse = idx
                .load_refresh_base(&selected, Default::default(), &mut || true)
                .unwrap();
            let (empty, _) = reuse
                .prepare(source(format, 2), &[], 0, &mut || true)
                .unwrap();
            assert_eq!(empty.token_profile(), UNICODE);
            assert_eq!(empty.manifest.schema(), manifest::unicode_schema());
        }
    }
}

#[test]
fn scoped_unicode_refresh_retains_coverage_and_token_semantics() {
    let format = GitHashAlgorithm::Sha256;
    let src = source(format, 1);
    let scope = LexicalScope::new(&["src/搜索".as_bytes().to_vec()]).unwrap();
    let store = Store::new(986);
    let idx =
        ScopedLexicalIndexStore::new(&store, src.namespace, src.reference.clone(), scope.clone())
            .unwrap();
    let bytes = "\u{212A} İ 搜索".as_bytes();
    let path = "src/搜索/a.rs".as_bytes();
    let blob = git_object_id(format, GitObjectKind::Blob, bytes);
    let segment = LexicalSegment::build_with_profile(
        UNICODE,
        src.namespace,
        1,
        [SourceDocument {
            path,
            content: bytes,
            blob,
        }],
        &mut || true,
    )
    .unwrap();
    let p = PreparedScopedLexicalIndex::with_profile(
        UNICODE,
        src,
        scope.clone(),
        vec![segment],
        0,
        Vec::new(),
        &mut || true,
    )
    .unwrap();
    idx.publish(&p, None, &mut || true).unwrap();
    let selected = idx
        .select(None, None, Default::default(), &mut || true)
        .unwrap();
    assert_eq!(selected.token_profile(), UNICODE);
    let report = idx
        .search(
            &selected,
            &query(&["k", "İ"]),
            None,
            Default::default(),
            Default::default(),
            &mut || true,
        )
        .unwrap();
    assert_eq!(report.scope, scope);
    assert_eq!(report.index.results.hits.len(), 1);
    let reuse = idx
        .load_refresh_base(&selected, Default::default(), &mut || true)
        .unwrap();
    assert_eq!(reuse.token_profile(), UNICODE);
    let (fresh, stats) = reuse
        .prepare(
            source(format, 2),
            &[RefreshDocument {
                path,
                blob,
                content: None,
            }],
            0,
            &mut || true,
        )
        .unwrap();
    assert_eq!(fresh.token_profile(), UNICODE);
    assert_eq!(fresh.scope(), &scope);
    assert_eq!(stats.reused_documents, 1);
}

#[test]
fn preparation_refuses_relabeling_an_ascii_segment_as_unicode() {
    let format = GitHashAlgorithm::Sha1;
    assert!(matches!(
        PreparedLexicalIndex::with_profile(
            UNICODE,
            source(format, 1),
            segments(format, 1, &[b"needle"]),
            0,
            Vec::new(),
            &mut || true
        ),
        Err(IndexError::Lexical(LexicalError::Invalid(
            "token profile mismatch"
        )))
    ));
}

struct LegacyProfile(Vec<u8>);
impl CanonicalBody for LegacyProfile {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/generation/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("source-lexical-profile");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;
    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_bytes("source-lexical-profile", &self.0)
    }
    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self(input.read_bytes("source-lexical-profile")?.to_vec()))
    }
}

#[test]
fn legacy_profile_fingerprints_are_preserved_instead_of_regenerated_as_unicode() {
    let complete = LegacyProfile(b"ascii-word-postings-v1\0ASCII-alnum-underscore\0ASCII-fold\0first-byte-span\0content,path\0AND\0absolute-document-id-order".to_vec());
    let omitted = LegacyProfile(b"ascii-word-postings-omissions-v1\0ASCII-alnum-underscore\0ASCII-fold\0first-byte-span\0content,path\0AND\0absolute-document-id-order\0verified-native-file-bytes-omissions\0shared-source-document-budgets".to_vec());
    assert_eq!(
        manifest::profile_root().unwrap(),
        payload_root(&complete).unwrap()
    );
    assert_eq!(
        manifest::omission_profile_root().unwrap(),
        payload_root(&omitted).unwrap()
    );
    let legacy = prepared(GitHashAlgorithm::Sha1, 1, &[b"needle"]);
    assert_eq!(legacy.token_profile(), LexicalTokenProfile::AsciiWordV1);
    assert_eq!(legacy.manifest.schema().major(), 1);
    assert_eq!(
        legacy.manifest.profile_root().unwrap(),
        payload_root(&complete).unwrap()
    );
    assert_ne!(
        legacy.manifest.profile_root().unwrap(),
        built(GitHashAlgorithm::Sha1, 1, &[("src/a.rs", "needle")])
            .manifest
            .profile_root()
            .unwrap()
    );
}
