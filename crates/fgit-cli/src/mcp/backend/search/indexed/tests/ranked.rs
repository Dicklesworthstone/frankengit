//! Ranked MCP input and explanation checks, separate from persisted-node tests.
use super::*;

fn args() -> Object {
    let mut args = base();
    args.insert("ranked".into(), Value::Bool(true));
    args.insert(
        "terms_hex".into(),
        Value::Array(
            [b"zeta".as_slice(), b"APPLE", b"needle"]
                .map(|term| text(hex(term)))
                .into(),
        ),
    );
    args
}

fn metadata(doc: &mut Object, scoped: u64, matched: u64, frequencies: &[u64]) {
    doc.insert("type".into(), text("source_search_index_ranked"));
    doc.insert("profile".into(), text("source-lexical-coverage-rarity-v1"));
    doc.insert("query_mode".into(), text("any"));
    doc.insert("candidate_scan_complete".into(), Value::Bool(true));
    doc.insert(
        "ranking_order".into(),
        Value::Array(
            ["matched_terms_desc", "rarity_q16_desc", "raw_path_asc"]
                .map(text)
                .into(),
        ),
    );
    doc.insert("rarity_scale".into(), json::number(65_536));
    doc.insert("scoped_documents".into(), json::number(scoped));
    doc.insert("matched_documents".into(), json::number(matched));
    doc.insert(
        "term_document_frequencies".into(),
        Value::Array(
            frequencies
                .iter()
                .map(|value| json::number(*value))
                .collect(),
        ),
    );
}

fn report() -> Object {
    let mut doc = native(input::Mode::Revalidated, 1);
    metadata(&mut doc, 4, 3, &[2, 2, 1]);
    doc.insert("indexed_documents".into(), json::number(4));
    doc.insert("returned_hits".into(), json::number(3));
    doc.insert(
        "terms_hex".into(),
        Value::Array(
            [b"apple".as_slice(), b"needle", b"zeta"]
                .map(|term| text(hex(term)))
                .into(),
        ),
    );
    let row = |id: u64, path: &[u8], indices: &[usize], rarity: u64| {
        object([
            ("document_id", text(id.to_string())),
            ("path_hex", text(hex(path))),
            ("blob", text("d".repeat(40))),
            ("content_bytes", json::number(13)),
            ("matched_terms", json::number(indices.len() as u64)),
            ("rarity_q16", text(rarity.to_string())),
            (
                "spans",
                Value::Array(
                    indices
                        .iter()
                        .enumerate()
                        .map(|(position, &index)| {
                            object([
                                ("query_index", json::number(index as u64)),
                                ("byte_offset", json::number(position as u64 * 7)),
                                ("byte_length", json::number([5, 6, 4][index])),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    };
    doc.insert(
        "hits".into(),
        Value::Array(vec![
            row(3, b"z.rs", &[1, 2], 273_066),
            row(1, b"a.rs", &[0, 1], 218_452),
            row(2, b"b.rs", &[0], 109_226),
        ]),
    );
    doc
}

#[test]
fn ranked_is_explicit_boolean_current_source_only_and_has_no_document_cursor() {
    let ordinary = parse(&base()).unwrap();
    assert!(!ordinary.ranked);
    assert!(ordinary.fields.iter().all(|(name, _)| name != "ranked"));
    for selected in [false, true] {
        let mut args = base();
        args.insert("ranked".into(), Value::Bool(selected));
        let query = parse(&args).unwrap();
        assert_eq!(query.ranked, selected);
        assert!(
            query
                .fields
                .contains(&("ranked".into(), selected.to_string()))
        );
    }
    for value in [text("true"), json::number(1), Value::Null] {
        let mut args = base();
        args.insert("ranked".into(), value);
        assert_eq!(parse(&args).unwrap_err().code, "invalid_ranked_selector");
    }
    let mut selected = args();
    selected.insert("source_mode".into(), text("exact"));
    assert_eq!(
        parse(&selected).unwrap_err().code,
        "unsupported_ranked_source_mode"
    );
    selected.insert("ranked".into(), Value::Bool(false));
    assert!(parse(&selected).is_ok());
    selected.remove("source_mode");
    pins(&mut selected);
    selected.insert("after".into(), text("1"));
    assert!(parse(&selected).is_ok());
    selected.insert("ranked".into(), Value::Bool(true));
    assert_eq!(
        parse(&selected).unwrap_err().code,
        "unsupported_ranked_continuation"
    );
    selected.remove("after");
    assert!(
        parse(&selected).is_ok(),
        "exact source and generation pins remain supported"
    );
}

#[test]
fn ranked_scores_keep_any_term_spans_and_lossless_statistics_in_relevance_order() {
    let query = parse(&args()).unwrap();
    let result = decoded(report(), &query).unwrap();
    let fields = result.object().unwrap();
    assert_eq!(fields["query_mode"].text(), Some("any"));
    assert_eq!(fields["rarity_scale"].text(), Some("65536"));
    assert_eq!(fields["scoped_documents"].text(), Some("4"));
    assert_eq!(fields["matched_documents"].text(), Some("3"));
    assert_eq!(
        fields["term_document_frequencies"],
        Value::Array(["2", "2", "1"].map(text).into())
    );
    let Value::Array(hits) = &fields["hits"] else {
        unreachable!()
    };
    assert_eq!(hits[0].object().unwrap()["document_id"].text(), Some("3"));
    assert_eq!(hits[1].object().unwrap()["document_id"].text(), Some("1"));
    assert_eq!(hits[0].object().unwrap()["matched_terms"].text(), Some("2"));
    assert_eq!(
        hits[0].object().unwrap()["rarity_q16"].text(),
        Some("273066")
    );
    let Value::Array(spans) = &hits[0].object().unwrap()["spans"] else {
        unreachable!()
    };
    assert_eq!(spans[0].object().unwrap()["query_index"].text(), Some("1"));
    assert_eq!(spans[1].object().unwrap()["query_index"].text(), Some("2"));
    assert_eq!(fields["complete"], Value::Bool(true));
    assert_eq!(fields["next_after"], Value::Null);

    let contract = fgit_schema::mcp::find_tool(NAME).unwrap();
    let expected: BTreeSet<_> = contract
        .output_fields
        .iter()
        .filter(|field| field.name != "token_profile")
        .map(|field| field.name)
        .collect();
    assert_eq!(expected, fields.keys().map(String::as_str).collect());
    let schema = tool().schema;
    let ranked = schema.object().unwrap()["properties"].object().unwrap()["ranked"]
        .object()
        .unwrap();
    assert_eq!(ranked["type"].text(), Some("boolean"));
    assert_eq!(ranked["default"], Value::Bool(false));
}

#[test]
fn ranked_top_k_can_be_incomplete_without_claiming_a_document_continuation() {
    let mut args = args();
    args.insert("limit".into(), json::number(2));
    let query = parse(&args).unwrap();
    let mut doc = report();
    doc.insert("limit".into(), json::number(2));
    doc.insert("returned_hits".into(), json::number(2));
    doc.insert("complete".into(), Value::Bool(false));
    array_mut(doc.get_mut("hits").unwrap()).truncate(2);
    assert!(decoded(doc.clone(), &query).is_ok());
    for (name, value) in [
        ("next_after", text("1")),
        ("complete", Value::Bool(true)),
        ("matched_documents", json::number(2)),
        ("returned_hits", json::number(1)),
    ] {
        let mut bad = doc.clone();
        bad.insert(name.into(), value);
        assert_eq!(
            decoded(bad, &query).unwrap_err().code,
            "invalid_index_report",
            "{name}"
        );
    }
}

#[test]
fn ranking_must_explain_every_score_count_and_order_with_refusal_twins() {
    let query = parse(&args()).unwrap();
    let good = report();
    assert!(decoded(good.clone(), &query).is_ok());
    for variant in 0..18 {
        let mut bad = good.clone();
        match variant {
            0 => {
                bad.insert("type".into(), text("source_search_index_current"));
            }
            1 => {
                bad.insert("profile".into(), text("source-lexical-revalidated-v1"));
            }
            2 => {
                bad.insert("query_mode".into(), text("all"));
            }
            3 => {
                bad.insert("candidate_scan_complete".into(), Value::Bool(false));
            }
            4 => {
                array_mut(bad.get_mut("ranking_order").unwrap()).swap(0, 1);
            }
            5 => {
                bad.insert("rarity_scale".into(), json::number(65_535));
            }
            6 => {
                bad.insert("scoped_documents".into(), json::number(5));
            }
            7 => {
                bad.insert("matched_documents".into(), json::number(5));
            }
            8 => {
                array_mut(bad.get_mut("term_document_frequencies").unwrap())[2] = json::number(0);
            }
            9 => {
                array_mut(bad.get_mut("term_document_frequencies").unwrap()).pop();
            }
            10 => {
                hit(&mut bad).insert("matched_terms".into(), json::number(1));
            }
            11 => {
                hit(&mut bad).insert("rarity_q16".into(), text("273067"));
            }
            12 => {
                hit(&mut bad).insert("rarity_q16".into(), json::number(273_066));
            }
            13 => {
                array_mut(bad.get_mut("hits").unwrap()).swap(0, 1);
            }
            14 => {
                hit(&mut bad).insert("document_id".into(), text("1"));
            }
            15 => {
                hit(&mut bad).insert("path_hex".into(), text(hex(b"a.rs")));
            }
            16 => {
                let spans = array_mut(hit(&mut bad).get_mut("spans").unwrap());
                object_mut(&mut spans[1]).insert("query_index".into(), json::number(1));
            }
            _ => {
                let spans = array_mut(hit(&mut bad).get_mut("spans").unwrap());
                object_mut(&mut spans[0]).insert("query_index".into(), json::number(3));
            }
        }
        assert_eq!(
            decoded(bad, &query).unwrap_err().code,
            "invalid_index_report",
            "variant {variant}"
        );
    }
    let query = parse(&base()).unwrap();
    let mut ordinary = native(input::Mode::Revalidated, 1);
    ordinary.insert("matched_documents".into(), json::number(1));
    assert!(
        decoded(ordinary, &query).is_err(),
        "default AND cannot carry ranked statistics"
    );
}

#[test]
fn equal_rank_scores_use_raw_path_ties_and_keep_unique_document_identities() {
    let mut args = base();
    args.insert("ranked".into(), Value::Bool(true));
    let query = parse(&args).unwrap();
    let mut doc = native(input::Mode::Revalidated, 1);
    metadata(&mut doc, 3, 2, &[2]);
    doc.insert("indexed_documents".into(), json::number(3));
    doc.insert("returned_hits".into(), json::number(2));
    let first = hit(&mut doc);
    first.insert("path_hex".into(), text(hex(b"a.rs")));
    first.insert("matched_terms".into(), json::number(1));
    first.insert("rarity_q16".into(), text("87381"));
    let mut second = first.clone();
    second.insert("document_id".into(), text("2"));
    second.insert("path_hex".into(), text(hex(b"b.rs")));
    array_mut(doc.get_mut("hits").unwrap()).push(Value::Object(second));
    assert!(decoded(doc.clone(), &query).is_ok());
    array_mut(doc.get_mut("hits").unwrap()).swap(0, 1);
    assert_eq!(
        decoded(doc, &query).unwrap_err().code,
        "invalid_index_report"
    );
}

#[test]
fn ranked_unicode_preserves_original_span_bytes_and_empty_matches_preserve_omissions() {
    let mut args = base();
    args.insert("ranked".into(), Value::Bool(true));
    args.insert("token_profile".into(), text("unicode-word-postings-v1"));
    args.insert(
        "terms_hex".into(),
        Value::Array(vec![text(hex("İ".as_bytes()))]),
    );
    let query = parse(&args).unwrap();
    let mut doc = native(input::Mode::Revalidated, 1);
    metadata(&mut doc, 1, 1, &[1]);
    doc.insert("schema_version".into(), json::number(3));
    doc.insert("token_profile".into(), text("unicode-word-postings-v1"));
    doc.insert(
        "terms_hex".into(),
        Value::Array(vec![text(hex("i\u{307}".as_bytes()))]),
    );
    let row = hit(&mut doc);
    row.insert("content_bytes".into(), json::number(2));
    row.insert("matched_terms".into(), json::number(1));
    row.insert("rarity_q16".into(), text("65536"));
    object_mut(&mut array_mut(row.get_mut("spans").unwrap())[0])
        .insert("byte_length".into(), json::number(2));
    assert!(decoded(doc.clone(), &query).is_ok());
    object_mut(&mut array_mut(hit(&mut doc).get_mut("spans").unwrap())[0])
        .insert("byte_length".into(), json::number(3));
    assert!(decoded(doc, &query).is_err());

    let mut args = base();
    args.insert("ranked".into(), Value::Bool(true));
    let query = parse(&args).unwrap();
    let mut doc = partial(vec![omission(1)]);
    metadata(&mut doc, 1, 0, &[0]);
    doc.insert("hits".into(), Value::Array(vec![]));
    doc.insert("returned_hits".into(), json::number(0));
    let result = decoded(doc, &query).unwrap();
    let fields = result.object().unwrap();
    assert_eq!(fields["complete"], Value::Bool(true));
    assert_eq!(fields["coverage_complete"], Value::Bool(false));
    assert_eq!(fields["omitted_files"].text(), Some("1"));
}
