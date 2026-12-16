//! Real native source, persisted Unicode index, refresh, hydration and packets.
use super::*;
use crate::source_retrieval::agent_context::document::{
    AgentContextRequest, read_agent_context_revalidated_in,
};
use crate::source_retrieval::context::{ContextChannel, ContextLimits};
use fgit_graph::lexical::LexicalTokenProfile;
use fgit_schema::json::{self, Value};
use std::time::Duration;

const UNICODE: LexicalTokenProfile = LexicalTokenProfile::UnicodeWordV1;
const PATH: &str = "src/\u{212a}/İ-搜索.rs";
const SOURCE: &str = "// \u{212a} İ Привет 搜索\n";

fn add_unicode_file(fixture: &mut Fixture) {
    let node = fixture.node();
    let request = node.request_context();
    let patch = format!(
        "diff --git a/{PATH} b/{PATH}\nnew file mode 100644\n--- /dev/null\n+++ b/{PATH}\n@@ -0,0 +1 @@\n+{SOURCE}"
    );
    let plan = node
        .runtime()
        .block_on(node.prepare_trusted_patch_in(
            &request,
            &fixture.reference,
            fixture.commit,
            [0x65; 16],
            patch.as_bytes(),
            &metadata(),
            Default::default(),
        ))
        .unwrap();
    let applied = node
        .runtime()
        .block_on(node.apply_workspace_bundle_durable_in(
            &request,
            PrincipalId::from_bytes([0x63; 16]),
            b"unicode-source",
            &fixture.reference,
            fixture.commit,
            plan.candidate_commit,
            plan.bundle_bytes(),
        ))
        .unwrap();
    assert!(matches!(
        applied.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    fixture.commit = plan.candidate_commit;
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    &value.object().unwrap()[key]
}

#[test]
fn unicode_native_upgrade_refresh_reopen_and_hydration_preserve_query_semantics() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut fixture = Fixture::new(format);
        add_unicode_file(&mut fixture);
        let q =
            InitialQuery::new_with_profile(UNICODE, &[b"K".to_vec(), "İ".as_bytes().to_vec()], &[])
                .unwrap();
        assert_eq!(q.content().token_profile(), UNICODE);
        assert_eq!(q.path().token_profile(), UNICODE);

        fixture.build_lexical();
        assert!(
            fixture
                .query(&q, &Checkpoints::default(), InitialLimits::default())
                .is_err()
        );
        let node = fixture.node();
        let (_, generation) = node
            .runtime()
            .block_on(node.build_source_index_with_profile_local_in(
                &node.request_context(),
                &fixture.reference,
                None,
                Some(fixture.commit),
                fixture.lexical.as_ref().map(|value| value.generation_id),
                Default::default(),
                UNICODE,
            ))
            .unwrap();
        fixture.lexical = Some(generation);
        fixture.unrelated("unicode-metadata");
        let before = fixture.head();
        let report = fixture
            .query(&q, &Checkpoints::default(), InitialLimits::default())
            .unwrap();
        for channel in [report.content(), report.path()] {
            assert_eq!(channel.query.token_profile(), UNICODE);
            assert_eq!(channel.results.hits.len(), 1);
            assert_eq!(channel.results.hits[0].path, PATH.as_bytes());
            assert_eq!(
                channel.results.hits[0]
                    .spans
                    .iter()
                    .map(|span| span.byte_length)
                    .collect::<Vec<_>>(),
                [2, 3]
            );
        }
        let context =
            hydration::hydrate(&fixture, report.clone(), ContextLimits::default()).unwrap();
        assert_eq!(context.files().len(), 1);
        assert_eq!(context.files()[0].path(), PATH.as_bytes());
        assert_eq!(
            context.files()[0].excerpts()[0].untrusted_bytes(),
            SOURCE.as_bytes()
        );
        assert_eq!(
            context.files()[0]
                .anchors()
                .iter()
                .filter(|anchor| anchor.channel == ContextChannel::Content)
                .count(),
            2
        );
        assert_eq!(
            context.files()[0]
                .anchors()
                .iter()
                .filter(|anchor| anchor.channel == ContextChannel::Path)
                .count(),
            2
        );
        context.files()[0]
            .validate_revalidated_lineage(&report, &mut || Ok(()))
            .unwrap();
        assert_eq!(fixture.head(), before);

        // Real agent context retains the selector in the sealed request and
        // every packet-bound evidence layer; the read does not publish state.
        let node = fixture.node();
        let authorization = SourceReadContext::trusted_local_native(node);
        let checkpoints = Checkpoints {
            lexical: fixture.lexical.clone(),
            symbols: None,
        };
        let document = node
            .runtime()
            .block_on(read_agent_context_revalidated_in(
                node,
                &node.request_context(),
                AgentContextRequest {
                    authorization: &authorization,
                    reference: &fixture.reference,
                    query: &q,
                    checkpoints: &checkpoints,
                    retrieval_limits: Default::default(),
                    context_limits: Default::default(),
                    sponsor: PrincipalId::from_bytes([0x63; 16]),
                    expected_head: Some(report.current_source().source_head),
                    expires_after: Duration::from_secs(120),
                    max_output_bytes: 1024 * 1024,
                },
            ))
            .unwrap();
        let value = json::parse(document.json.as_bytes()).unwrap();
        let evidence = field(&value, "retrieval_evidence");
        for layer in [
            &value,
            field(&value, "request"),
            evidence,
            field(evidence, "content_channel"),
            field(evidence, "path_channel"),
        ] {
            assert_eq!(field(layer, "schema_version").unsigned(), Some(2));
            assert_eq!(field(layer, "token_profile").text(), Some(UNICODE.as_str()));
        }
        assert!(document.complete);
        assert_eq!(fixture.head(), before);

        // The unchanged Unicode blob is reused after an unrelated source edit;
        // refresh keeps its tokenizer and original byte lengths without a flag.
        fixture.change_code();
        assert!(
            fixture
                .query(&q, &Checkpoints::default(), InitialLimits::default())
                .is_err()
        );
        let node = fixture.node();
        let (_, generation, stats) = node
            .runtime()
            .block_on(node.refresh_source_index_local_in(
                &node.request_context(),
                &fixture.reference,
                None,
                Some(fixture.commit),
                fixture.lexical.as_ref().unwrap().generation_id,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(stats.reused_documents, 3);
        assert_eq!(stats.rebuilt_documents, 1);
        fixture.lexical = Some(generation);
        fixture.reopen();
        let refreshed = fixture
            .query(&q, &Checkpoints::default(), InitialLimits::default())
            .unwrap();
        assert_eq!(refreshed.content().query.token_profile(), UNICODE);
        assert_eq!(
            refreshed.content().results.hits[0].spans,
            report.content().results.hits[0].spans
        );
        let context = hydration::hydrate(&fixture, refreshed, ContextLimits::default()).unwrap();
        assert_eq!(
            context.files()[0].excerpts()[0].untrusted_bytes(),
            SOURCE.as_bytes()
        );
        let ascii = InitialQuery::new(&[b"K".to_vec()], &[]).unwrap();
        assert!(
            fixture
                .query(&ascii, &Checkpoints::default(), InitialLimits::default())
                .is_err()
        );
    }
}
