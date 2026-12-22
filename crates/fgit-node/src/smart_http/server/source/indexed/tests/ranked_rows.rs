//! Renderer boundary checks complement the persisted/authenticated HTTP tests.
//! These synthetic reports are not evidence of authority or source freshness.
use super::super::ranked::{append_metadata, rows as ranked_rows};
use super::*;
use fgit_graph::lexical::RankedLexicalScore;

fn fixture() -> (Command, RankedLexicalReport) {
    let command = command(
        b"object_format=sha1&ref=refs/heads/main&term_hex=616c706861&term_hex=6e6565646c65&ranked=true",
        GitHashAlgorithm::Sha1,
    )
    .unwrap();
    let mut index = super::report();
    index.query = command.query.clone();
    index.indexed_documents = 4;
    index.indexed_source_bytes = 48;
    let mut covered = index.results.hits[0].clone();
    covered.document_id = 3;
    covered.path = b"z.txt".to_vec();
    covered.content_bytes = 12;
    covered.spans = vec![
        LexicalSpan {
            query_index: 0,
            byte_offset: 0,
            byte_length: 5,
        },
        LexicalSpan {
            query_index: 1,
            byte_offset: 6,
            byte_length: 6,
        },
    ];
    let mut common = covered.clone();
    common.document_id = 1;
    common.path = b"a.txt".to_vec();
    common.spans.remove(0);
    let mut other = common.clone();
    other.document_id = 2;
    other.path = b"b.txt".to_vec();
    index.results.hits = vec![covered, common, other];
    (
        command,
        RankedLexicalReport {
            index,
            scores: vec![
                RankedLexicalScore {
                    matched_terms: 2,
                    rarity_q16: 245_760,
                },
                RankedLexicalScore {
                    matched_terms: 1,
                    rarity_q16: 81_920,
                },
                RankedLexicalScore {
                    matched_terms: 1,
                    rarity_q16: 81_920,
                },
            ],
            scoped_documents: 4,
            matched_documents: 3,
            term_document_frequencies: vec![1, 3],
        },
    )
}

#[test]
fn ranked_rows_accept_coverage_order_sparse_spans_and_top_k_without_a_cursor() {
    let (mut command, mut ranking) = fixture();
    let all = ranked_rows(&command, &ranking, usize::MAX, &mut || true).unwrap();
    assert!(all.starts_with("{\"document_id\":\"3\","));
    assert!(all.contains("\"matched_terms\":2,\"rarity_q16\":\"245760\""));
    assert!(all.contains("\"spans\":[{\"query_index\":1,"));
    assert!(super::rows(&command, &ranking.index, usize::MAX, &mut || true).is_err());
    command.limits.max_results = 1;
    ranking.index.results.hits.truncate(1);
    ranking.scores.truncate(1);
    ranking.index.results.complete = false;
    let first = ranked_rows(&command, &ranking, usize::MAX, &mut || true).unwrap();
    assert_eq!(
        first,
        all.split_once("},{\"document_id\"").unwrap().0.to_owned() + "}"
    );
    assert_eq!(ranking.term_document_frequencies, [1, 3]);
    assert!(ranking.index.results.next_after.is_none());
    ranking.index.results.next_after = Some(3);
    assert!(ranked_rows(&command, &ranking, usize::MAX, &mut || true).is_err());

    let (command, mut ranking) = fixture();
    ranking.index.results.hits.clear();
    ranking.scores.clear();
    ranking.matched_documents = 0;
    ranking.term_document_frequencies.fill(0);
    assert_eq!(
        ranked_rows(&command, &ranking, usize::MAX, &mut || true).unwrap(),
        ""
    );
}

#[test]
fn ranked_rows_refuse_forged_scores_frequencies_order_and_span_evidence() {
    for change in 0..19 {
        let (mut command, mut ranking) = fixture();
        match change {
            0 => ranking.scores[0].rarity_q16 += 1,
            1 => ranking.scores[0].matched_terms = 1,
            2 => {
                ranking.scores.pop();
            }
            3 => ranking.scoped_documents = 3,
            4 => ranking.matched_documents = 4,
            5 => ranking.term_document_frequencies[0] = 0,
            6 => ranking.term_document_frequencies[0] = 4,
            7 => ranking.index.results.hits.swap(1, 2),
            8 => ranking.index.results.hits[1].document_id = 3,
            9 => ranking.index.results.hits[1].path = b"z.txt".to_vec(),
            10 => ranking.index.results.hits[0].spans.swap(0, 1),
            11 => ranking.index.results.hits[0].spans[1].query_index = 0,
            12 => ranking.index.results.hits[1].spans[0].query_index = 2,
            13 => ranking.index.results.hits[1].spans[0].byte_offset = u32::MAX,
            14 => ranking.index.results.complete = false,
            15 => ranking.index.results.next_after = Some(2),
            16 => command.after = Some(1),
            17 => command.source_mode = SourceMode::Exact,
            _ => command.ranked = false,
        }
        let error = ranked_rows(&command, &ranking, usize::MAX, &mut || true).unwrap_err();
        assert!(
            matches!(error.status, Status::Unavailable),
            "{change}: {error:?}"
        );
        assert!(!error.outcome_unknown);
    }
}

#[test]
fn ranked_statistics_must_cover_observed_hits_even_when_scores_agree_with_forged_counts() {
    let (command, mut ranking) = fixture();
    // These inflated frequencies produce internally consistent scores, but a
    // complete answer itself proves that only one document contains alpha.
    ranking.term_document_frequencies[0] = 2;
    ranking.scores[0].rarity_q16 = 191_146;
    assert!(ranked_rows(&command, &ranking, usize::MAX, &mut || true).is_err());

    let (mut command, mut ranking) = fixture();
    command.limits.max_results = 2;
    ranking.index.results.hits.truncate(2);
    ranking.scores.truncate(2);
    ranking.index.results.complete = false;
    ranking.term_document_frequencies = vec![2, 1];
    ranking.scores[0].rarity_q16 = 273_066;
    ranking.scores[1].rarity_q16 = 163_840;
    // Top-k still cannot claim one needle document after returning two.
    assert!(ranked_rows(&command, &ranking, usize::MAX, &mut || true).is_err());
}

#[test]
fn ranked_output_is_bounded_and_cancellation_never_returns_a_successful_prefix() {
    let (command, ranking) = fixture();
    let mut checks = 0;
    let expected = ranked_rows(&command, &ranking, usize::MAX, &mut || {
        checks += 1;
        true
    })
    .unwrap();
    assert_eq!(
        ranked_rows(&command, &ranking, expected.len(), &mut || true).unwrap(),
        expected
    );
    assert!(ranked_rows(&command, &ranking, expected.len() - 1, &mut || true).is_err());
    for cancel_at in 0..checks {
        let mut observed = 0;
        let error = ranked_rows(&command, &ranking, usize::MAX, &mut || {
            let live = observed < cancel_at;
            observed += 1;
            live
        })
        .unwrap_err();
        assert!(
            matches!(error.status, Status::Timeout),
            "{cancel_at}: {error:?}"
        );
        assert!(!error.outcome_unknown);
    }

    let prefix = "retained-response-bytes,";
    let mut expected = prefix.to_owned();
    append_metadata(&mut expected, &ranking, usize::MAX, &mut || true).unwrap();
    let mut exact = prefix.to_owned();
    append_metadata(&mut exact, &ranking, expected.len(), &mut || true).unwrap();
    assert_eq!(exact, expected);
    let mut short = prefix.to_owned();
    assert!(append_metadata(&mut short, &ranking, expected.len() - 1, &mut || true).is_err());
    let mut cancelled = prefix.to_owned();
    let error = append_metadata(&mut cancelled, &ranking, usize::MAX, &mut || false).unwrap_err();
    assert!(matches!(error.status, Status::Timeout));
    assert_eq!(cancelled, prefix);
}
