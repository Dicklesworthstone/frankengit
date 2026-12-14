//! Explicit ANY-term ranking through the ordinary authenticated source gateway.
//! The native reader completes its bounded corpus scan before exposing a top-k;
//! this adapter preserves its source, generation, score and omission evidence.

use super::{
    ApiError, Command, JsonReply, LexicalChannel, OneNode, RankedLexicalReport, RenderReport,
    SourceMode, Status, TreePath, append, check, drive_request_while, failure, hex, quote,
    render_profile,
};
use crate::NodeRequestContext;
use crate::source_retrieval::current_index::RevalidatedIndexRequest;
use fgit_graph::lexical::{RARITY_SCALE, RankedLexicalScore};
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub(super) fn execute(
    node: &OneNode,
    context: &NodeRequestContext,
    command: &Command,
    maximum: u64,
    live: &mut impl FnMut() -> bool,
) -> Result<JsonReply, ApiError> {
    let report = drive_request_while(
        node,
        context,
        node.search_source_index_ranked_revalidated_local_in(
            context,
            RevalidatedIndexRequest {
                reference: &command.selection.reference,
                expected_head: command.selection.expected_head,
                expected_commit: command.selection.expected_commit,
                generation: command.generation.as_ref(),
                minimum: command.minimum.as_ref(),
                query: &command.query,
                after: command.after,
                query_limits: command.limits,
                read_limits: command.reads,
            },
        ),
        live,
    )
    .map_err(failure)?;
    let body = render_profile(
        node,
        command,
        RenderReport::Ranked(report.ranking()),
        report.current_source(),
        usize::try_from(maximum).unwrap_or(usize::MAX),
        live,
    )?;
    Ok(JsonReply {
        status: Status::Success,
        body,
        terminal: None,
    })
}

fn order(left: (RankedLexicalScore, &[u8]), right: (RankedLexicalScore, &[u8])) -> Ordering {
    right
        .0
        .matched_terms
        .cmp(&left.0.matched_terms)
        .then_with(|| right.0.rarity_q16.cmp(&left.0.rarity_q16))
        .then_with(|| left.1.cmp(right.1))
}

// Ranked results deliberately have different completeness, order and span
// rules. Keep the existing conjunction/page validator unchanged.
pub(super) fn rows(
    command: &Command,
    ranking: &RankedLexicalReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    check(live)?;
    let report = &ranking.index;
    report
        .validate_coverage()
        .map_err(|_| ApiError::unavailable())?;
    let hits = &report.results.hits;
    if !command.ranked
        || command.source_mode != SourceMode::Revalidated
        || command.after.is_some()
        || report.query != command.query
        || hits.len() != ranking.matched_documents.min(command.limits.max_results)
        || ranking.scores.len() != hits.len()
        || ranking.term_document_frequencies.len() != command.query.terms().len()
        || ranking.scoped_documents > report.indexed_documents
        || ranking.matched_documents > ranking.scoped_documents
        || ranking
            .term_document_frequencies
            .iter()
            .any(|frequency| *frequency > ranking.matched_documents)
        || report.results.work_units > command.limits.max_work
        || report.indexed_documents > 20_000
        || report.indexed_source_bytes > fgit_graph::lexical::MAX_SOURCE_BYTES
        || report.non_regular_entries > 50_000
        || report.segments_read > command.reads.max_segments
        || report.payload_bytes_read > command.reads.max_payload_bytes
        || report.generation_bytes_read > command.reads.generation.max_total_bytes
        || report.results.complete != (hits.len() == ranking.matched_documents)
        || report.results.next_after.is_some()
    {
        return Err(ApiError::unavailable());
    }
    if (command.query.prefixes().is_empty() && ranking.scoped_documents != report.indexed_documents)
        || ranking.term_document_frequencies.iter().sum::<usize>() < ranking.matched_documents
    {
        return Err(ApiError::unavailable());
    }
    let mut out = String::new();
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut previous = None;
    let mut observed_frequencies = vec![0; command.query.terms().len()];
    for (index, (hit, score)) in hits.iter().zip(&ranking.scores).enumerate() {
        check(live)?;
        TreePath::parse_default(&hit.path).map_err(|_| ApiError::unavailable())?;
        if hit.document_id == 0
            || !ids.insert(hit.document_id)
            || !paths.insert(hit.path.as_slice())
            || previous.is_some_and(|last| order(last, (*score, &hit.path)) != Ordering::Less)
            || hit.blob.is_zero()
            || hit.blob.algorithm() != report.source.namespace.object_format
            || hit.content_bytes as usize > 8 * 1024 * 1024
            || hit.spans.is_empty()
            || hit.spans.len() > command.query.terms().len()
            || score.matched_terms != hit.spans.len()
            || (!command.query.prefixes().is_empty()
                && !command.query.prefixes().iter().any(|prefix| {
                    hit.path == *prefix
                        || (hit.path.starts_with(prefix)
                            && hit.path.get(prefix.len()) == Some(&b'/'))
                }))
        {
            return Err(ApiError::unavailable());
        }
        previous = Some((*score, hit.path.as_slice()));
        append(
            &mut out,
            &format!(
                "{}{{\"document_id\":{},\"path_hex\":{},\"blob\":{},\"content_bytes\":{},\"matched_terms\":{},\"rarity_q16\":{},\"spans\":[",
                if index == 0 { "" } else { "," },
                command.source_mode.counter(hit.document_id),
                quote(&hex(&hit.path)),
                quote(&hit.blob.to_string()),
                hit.content_bytes,
                score.matched_terms,
                quote(&score.rarity_q16.to_string()),
            ),
            maximum,
        )?;
        let mut previous_term = None;
        let mut expected_rarity = 0_u64;
        for (ordinal, span) in hit.spans.iter().enumerate() {
            check(live)?;
            let term = command
                .query
                .terms()
                .get(span.query_index)
                .ok_or_else(ApiError::unavailable)?;
            let frequency = ranking
                .term_document_frequencies
                .get(span.query_index)
                .filter(|frequency| **frequency != 0)
                .ok_or_else(ApiError::unavailable)?;
            let bound = match command.query.channel() {
                LexicalChannel::Content => hit.content_bytes as usize,
                LexicalChannel::Path => hit.path.len(),
            };
            if previous_term.is_some_and(|previous| previous >= span.query_index)
                || !command
                    .query
                    .token_profile()
                    .valid_span_length(term.len(), span.byte_length)
                || (span.byte_offset as usize)
                    .checked_add(usize::from(span.byte_length))
                    .is_none_or(|end| end > bound)
            {
                return Err(ApiError::unavailable());
            }
            previous_term = Some(span.query_index);
            observed_frequencies[span.query_index] += 1;
            // Counts were bounded by the 20,000-document corpus above. The
            // formula is the native fixed-point profile, not a page statistic.
            expected_rarity +=
                (ranking.scoped_documents as u64 + 1) * RARITY_SCALE / (*frequency as u64 + 1);
            append(
                &mut out,
                &format!(
                    "{}{{\"query_index\":{},\"byte_offset\":{},\"byte_length\":{}}}",
                    if ordinal == 0 { "" } else { "," },
                    span.query_index,
                    span.byte_offset,
                    span.byte_length,
                ),
                maximum,
            )?;
        }
        if score.rarity_q16 != expected_rarity {
            return Err(ApiError::unavailable());
        }
        append(&mut out, "]}", maximum)?;
    }
    if observed_frequencies
        .iter()
        .zip(&ranking.term_document_frequencies)
        .any(|(observed, total)| observed > total || (report.results.complete && observed != total))
    {
        return Err(ApiError::unavailable());
    }
    check(live)?;
    Ok(out)
}

pub(super) fn append_metadata(
    out: &mut String,
    ranking: &RankedLexicalReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(), ApiError> {
    check(live)?;
    append(
        out,
        &format!(
            concat!(
                "\"query_mode\":\"any\",\"candidate_scan_complete\":true,",
                "\"ranking_order\":[\"matched_terms_desc\",\"rarity_q16_desc\",\"raw_path_asc\"],",
                "\"rarity_scale\":{},\"scoped_documents\":{},\"matched_documents\":{},",
                "\"term_document_frequencies\":["
            ),
            RARITY_SCALE, ranking.scoped_documents, ranking.matched_documents,
        ),
        maximum,
    )?;
    for (index, frequency) in ranking.term_document_frequencies.iter().enumerate() {
        check(live)?;
        append(
            out,
            &format!("{}{frequency}", if index == 0 { "" } else { "," }),
            maximum,
        )?;
    }
    append(out, "],", maximum)
}

#[cfg(test)]
mod tests {
    use super::super::command;
    use fgit_types::GitHashAlgorithm;

    fn form(suffix: &str) -> String {
        format!("object_format=sha1&ref=refs%2Fheads%2Fmain&term_hex=6e6565646c65{suffix}")
    }

    #[test]
    fn ranked_selection_is_explicit_and_does_not_reinterpret_a_document_cursor() {
        for suffix in ["", "&ranked=false", "&source_mode=exact&ranked=false"] {
            assert!(
                !command(form(suffix).as_bytes(), GitHashAlgorithm::Sha1)
                    .unwrap()
                    .ranked
            );
        }
        for suffix in ["&ranked=true", "&ranked=true&source_mode=revalidated"] {
            assert!(
                command(form(suffix).as_bytes(), GitHashAlgorithm::Sha1)
                    .unwrap()
                    .ranked
            );
        }
        for (suffix, code) in [
            ("&ranked=TRUE", "invalid_ranked_selector"),
            ("&ranked=1", "invalid_ranked_selector"),
            ("&ranked=", "invalid_ranked_selector"),
            ("&ranked=true&ranked=false", "duplicate_field"),
            (
                "&ranked=true&source_mode=exact",
                "unsupported_ranked_source_mode",
            ),
            ("&ranked=true&after=1", "unsupported_ranked_continuation"),
            ("&ranked=true&after=0", "unsupported_ranked_continuation"),
        ] {
            assert_eq!(
                command(form(suffix).as_bytes(), GitHashAlgorithm::Sha1)
                    .unwrap_err()
                    .code,
                code,
                "{suffix}",
            );
        }
    }
}
