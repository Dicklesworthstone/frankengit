//! Publication, omission receipts and post-gap search through the real codec.
//! The authority store and source stamps are the refresh test fixtures.
use super::*;
use crate::lexical::MAX_TERMS;

#[test]
fn scattered_large_files_leave_a_searchable_generation_identical_to_a_full_build() {
    let format = GitHashAlgorithm::Sha256;
    let store = memory();
    let old = source(format, 1);
    let new = source(format, 2);
    let index = LexicalIndexStore::new(&store, old.namespace, old.reference.clone()).unwrap();
    let small: Corpus = (0..400)
        .map(|i| {
            (
                format!("src/{i:03}.rs").into_bytes(),
                format!("pub marker{i:03}").into_bytes(),
            )
        })
        .collect();
    let ordinary = fresh(old.clone(), &small);
    assert_same(&packed(old, &small), &ordinary);
    let prior = base(&index, &ordinary);
    let (plain, _) = prior
        .prepare(new.clone(), &inputs(&prior, &small), 2, &mut || true)
        .unwrap();
    assert_same(&plain, &fresh(new.clone(), &small));

    // Repeated native identity still needs an individual admission and receipt
    // for every path. Each file exceeds the dictionary even without path terms.
    let big: Vec<u8> = (0..=MAX_TERMS)
        .flat_map(|n| format!("w{n:05} ").into_bytes())
        .collect();
    let oid = blob(format, &big);
    let mut mixed = Vec::with_capacity(700);
    for (i, row) in small.into_iter().enumerate() {
        mixed.push(row);
        if i < 300 {
            mixed.push((format!("src/{i:03}.txt").into_bytes(), big.clone()));
        }
    }
    let expected = packed(new.clone(), &mixed);
    let (candidate, stats) = prior
        .prepare(new, &inputs(&prior, &mixed), 2, &mut || true)
        .unwrap();
    assert_same(&candidate, &expected);
    assert_eq!(
        (stats.reused_documents, stats.rebuilt_documents),
        (400, 300)
    );
    assert_eq!(stats.rebuilt_source_bytes, 300 * big.len());
    assert!(stats.build_work_bytes <= 3 * (stats.rebuilt_source_bytes + stats.reused_source_bytes));
    assert_eq!(candidate.segments.len(), 1);
    assert_eq!(candidate.document_count(), 400);
    assert_eq!(candidate.omissions().len(), 300);
    let payload = &candidate.segments[0];
    let decoded = LexicalSegment::decode(
        &payload.bytes,
        payload.root,
        candidate.source().namespace,
        &mut || true,
    )
    .unwrap();
    assert_eq!(decoded.documents().len(), 400);
    for (i, doc) in decoded.documents().iter().enumerate() {
        let position = i + i.min(300);
        assert_eq!(doc.id, position as u64 + 1);
        assert_eq!(doc.path, mixed[position].0);
        assert_eq!(doc.blob, blob(format, &mixed[position].1));
    }
    for (i, entry) in candidate.omissions().iter().enumerate() {
        assert_eq!(entry.path, format!("src/{i:03}.txt").as_bytes());
        assert_eq!(entry.blob, oid);
        assert_eq!(entry.source_bytes, big.len());
        assert_eq!(entry.reason, LexicalOmissionReason::SegmentTerms);
        assert_eq!(entry.limit, MAX_TERMS);
    }
    let published = index
        .publish(
            &candidate,
            Some(prior.activation.generation_id),
            &mut || true,
        )
        .unwrap();
    let selection = index
        .select(Some(&published), None, Default::default(), &mut || true)
        .unwrap();
    let search = |term: &[u8]| {
        let query = LexicalQuery::new(LexicalChannel::Content, &[term.to_vec()], &[]).unwrap();
        index
            .search(
                &selection,
                &query,
                None,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap()
    };
    for i in [0, 1, 299, 300, 399] {
        let report = search(format!("marker{i:03}").as_bytes());
        assert!(!report.coverage_complete);
        assert_eq!(report.omissions, candidate.omissions());
        assert_eq!(report.segments_read, 1);
        assert_eq!(report.results.hits.len(), 1);
        let hit = &report.results.hits[0];
        assert_eq!(hit.document_id, i + 1 + i.min(300));
        assert_eq!(hit.path, format!("src/{i:03}.rs").as_bytes());
        assert_eq!(hit.spans[0].byte_offset, 4);
    }
    assert!(search(b"w00001").results.hits.is_empty());
    let loaded = index
        .load_refresh_base(&selection, Default::default(), &mut || true)
        .unwrap();
    for (path, content) in &mixed {
        let want = if content == &big {
            None
        } else {
            Some(content.len())
        };
        assert_eq!(loaded.document_bytes(path, blob(format, content)), want);
    }
}
