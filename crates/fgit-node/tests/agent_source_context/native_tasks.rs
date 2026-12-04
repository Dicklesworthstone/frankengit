//! Real source retrieval retained by the original native task claim and run.

use super::*;
use fgit_agent::native_tasks::{
    NativeTaskClaimRequest, NativeTaskDefinition, NativeTaskRefusal, NativeTaskStore,
};
use fgit_agent::{ContextPacket, TaskClaimPersistenceOutcome, TaskProjectionStoreWriteDisposition};
use fgit_authority::AuthenticatedHead;
use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_node::source_retrieval::agent_context::document::retain_agent_context_for_run;
use fgit_schema::json::{self, Value};
use fgit_types::{Digest, DigestBytes};
use std::{fs, io::Write, path::PathBuf};

const MAX_EVIDENCE: usize = 48 * 1024;

fn task_run(node: &OneNode, id: u128) -> (IntentRun, AuthenticatedHead) {
    let authenticated = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    let receipt = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        LogicalTime::new(40),
        [0x14; 32],
    )
    .unwrap();
    let run = IntentRun::new_authenticated(
        RunId::new(id),
        receipt,
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::ConsumeBudget,
        ]),
        ResourceVector::from_grades(&[
            (Grade::Bytes, 128 * 1024 * 1024),
            (Grade::CpuMicros, 20_000),
        ]),
        LogicalTime::new(100),
    )
    .unwrap();
    (run, authenticated)
}

fn task_control(run: &IntentRun, classes: ClassSet) -> ContextControl {
    ContextControl::new(
        *run.commitment().unwrap().as_bytes(),
        classes,
        sha256_digest(b"source-initial-retrieval-v1/raw-path-prefix/v1\0"),
        vec![],
        vec![],
    )
}

fn source(node: &OneNode, run: &IntentRun) -> AgentSourceContext {
    invoke(
        node,
        run,
        &query(),
        task_control(run, scope()),
        Default::default(),
        &|| LogicalTime::new(41),
    )
    .unwrap()
}

fn retain(run: &IntentRun, context: &AgentSourceContext) -> (ContextPacket, Vec<u8>, bool) {
    retain_agent_context_for_run(run, context, &mut || Ok(()), MAX_EVIDENCE).unwrap()
}

fn task_directory(root: &Scratch) -> PathBuf {
    let path = root.0.join("native-task");
    fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    path
}

fn definition() -> NativeTaskDefinition {
    NativeTaskDefinition::parse(
        br#"{"name":"source-grounded-task","objective":"Preserve source bytes as untrusted context","acceptance":"Original run and retrieval evidence survive restart","paths":["alpha.txt"],"checks":["native source-context acceptance"]}"#,
    )
    .unwrap()
}

fn approval() -> Digest {
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&sha256_digest(b"explicit task approval")).unwrap(),
    )
}

fn decode_evidence(bytes: &[u8]) -> Value {
    json::parse_with(
        bytes,
        json::Limits {
            input: MAX_EVIDENCE,
            depth: 16,
            nodes: 65_536,
            items: 16_384,
            string: MAX_EVIDENCE,
        },
    )
    .unwrap()
}

#[test]
fn native_claim_retains_real_source_and_evidence_through_request_and_node_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, _) = prepared(&root, format);
        let (run, authenticated) = task_run(&node, 17);
        let context = source(&node, &run);
        let (packet, evidence, complete) = retain(&run, &context);
        assert_eq!(complete, context.context().complete());
        assert_eq!(packet.sources(), context.packet().sources());
        assert_eq!(packet.sources()[0].untrusted_bytes(), SOURCE);
        assert!(packet.control().coverage_claims().is_empty());
        let value = decode_evidence(&evidence);
        let fields = value.object().unwrap();
        assert_eq!(fields["profile"], json::text("agent-context-evidence-v1"));
        assert_eq!(fields["complete"], Value::Bool(complete));
        for field in [
            "source",
            "authorization_binding",
            "lexical_generation",
            "content_channel",
            "path_channel",
            "symbol_channel",
            "files",
            "omitted_candidate_files",
        ] {
            assert!(
                fields.contains_key(field),
                "native evidence omitted {field}"
            );
        }
        let mut evidence_identity = b"frankengit/agent-context-evidence/v1\0".to_vec();
        evidence_identity.extend_from_slice(&(evidence.len() as u64).to_be_bytes());
        evidence_identity.extend_from_slice(&evidence);
        assert_eq!(
            packet.control().omission_commitments(),
            &[sha256_digest(&evidence_identity)]
        );

        let directory = task_directory(&root);
        let clock = || Ok(LogicalTime::new(42));
        let mut store = NativeTaskStore::create(
            &directory,
            run.authority_read_receipt().unwrap(),
            OWNER,
            definition(),
            &clock,
        )
        .unwrap();
        let task_generation = *store.view().unwrap().snapshot.generation();
        let before = store.position();
        let request = store
            .prepare_claim_with_context(
                &run,
                &authenticated,
                task_generation,
                approval(),
                LogicalTime::new(80),
                std::slice::from_ref(&packet),
                std::slice::from_ref(&evidence),
            )
            .unwrap();
        assert_eq!(
            store.position(),
            before,
            "preparation cannot claim the task"
        );
        assert!(store.view().unwrap().snapshot.lease().is_none());
        let contextless = store
            .prepare_claim(
                &run,
                &authenticated,
                task_generation,
                approval(),
                LogicalTime::new(80),
            )
            .unwrap();
        assert_eq!(contextless.expected_run(), request.expected_run());
        assert_ne!(
            contextless.claimed_position(),
            request.claimed_position(),
            "the retained packet must change the planned claim transition"
        );
        let encoded = request.encode().unwrap();
        assert_eq!(&encoded[..8], b"FGTREQ02");
        let request_id = request.request_id();
        let original_run_pin = request.expected_run();
        let request_path = root.0.join("original-claim.request");
        let mut saved = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&request_path)
            .unwrap();
        saved.write_all(&encoded).unwrap();
        saved.sync_all().unwrap();
        fs::File::open(&root.0).unwrap().sync_all().unwrap();
        drop(saved);
        drop(store);
        let head_before = generation(&node);
        node.shutdown().unwrap();

        let node = reopen(&config);
        let decoded = NativeTaskClaimRequest::decode(&fs::read(request_path).unwrap()).unwrap();
        assert_eq!(decoded.request_id(), request_id);
        assert_eq!(decoded.expected_run(), original_run_pin);
        let restored = node
            .runtime()
            .block_on(node.restore_agent_run_checkpoint_in(
                &node.request_context(),
                decoded.checkpoint(),
                &original_run_pin,
            ))
            .unwrap();
        assert_eq!(restored, run, "restart cannot mint a replacement task run");
        assert_eq!(decoded.context_packet_count(), 1);
        assert_eq!(
            decoded.context_packet_ids(),
            vec![*packet.packet_id().as_bytes()]
        );
        assert_eq!(decoded.context_packets(&restored).unwrap(), vec![packet]);
        assert_eq!(decoded.context_evidence(), vec![evidence.as_slice()]);
        let mut store = NativeTaskStore::open(
            &directory,
            restored.authority_read_receipt().unwrap(),
            OWNER,
            Some(decoded.before_position()),
            &clock,
        )
        .unwrap();
        let result = store.persist_claim(&decoded, &restored).unwrap();
        assert!(matches!(
            result.persistence,
            TaskClaimPersistenceOutcome::Persisted(_)
        ));
        assert!(result.activation.is_some());
        assert_eq!(result.position, decoded.claimed_position());
        let retry = store.persist_claim(&decoded, &restored).unwrap();
        assert_eq!(retry.position, result.position);
        let TaskClaimPersistenceOutcome::Persisted(persisted) = retry.persistence else {
            panic!("the exact original context-bound claim remains confirmed");
        };
        assert_eq!(
            persisted.write_disposition(),
            TaskProjectionStoreWriteDisposition::NotAttempted
        );
        assert_eq!(
            generation(&node),
            head_before,
            "a derived claim cannot publish"
        );
        drop(store);
        node.shutdown().unwrap();
    }
}

#[test]
fn retained_native_evidence_requires_original_run_read_scope_and_bounded_live_work() {
    let root = Scratch::new();
    let (node, _) = prepared(&root, GitHashAlgorithm::Sha256);
    let (run, _) = task_run(&node, 21);
    let context = source(&node, &run);
    let (packet, evidence, _) = retain(&run, &context);
    assert!(retain_agent_context_for_run(&run, &context, &mut || Ok(()), evidence.len()).is_ok());
    assert!(
        retain_agent_context_for_run(&run, &context, &mut || Ok(()), evidence.len() - 1).is_err()
    );
    assert!(
        retain_agent_context_for_run(
            &run,
            &context,
            &mut || Err("cancelled original run".into()),
            MAX_EVIDENCE,
        )
        .is_err()
    );
    let other_run = IntentRun::new_authenticated(
        RunId::new(22),
        run.authority_read_receipt().unwrap().clone(),
        run.allowed_operation_classes(),
        run.resource_budget(),
        run.expiry(),
    )
    .unwrap();
    assert!(
        retain_agent_context_for_run(&other_run, &context, &mut || Ok(()), MAX_EVIDENCE).is_err()
    );
    // The ordinary native reader permits a narrower control label, but it is
    // not the two-read-operation source contract required by durable claims.
    let narrow = invoke(
        &node,
        &run,
        &query(),
        task_control(
            &run,
            ClassSet::from_classes(&[OperationClass::ReadCanonicalObject]),
        ),
        Default::default(),
        &|| LogicalTime::new(41),
    )
    .unwrap();
    assert!(retain_agent_context_for_run(&run, &narrow, &mut || Ok(()), MAX_EVIDENCE).is_err());
    assert_eq!(retain(&run, &context).0, packet);

    let mut probes = 0usize;
    retain_agent_context_for_run(
        &run,
        &context,
        &mut || {
            probes += 1;
            Ok(())
        },
        MAX_EVIDENCE,
    )
    .unwrap();
    let mut seen = 0usize;
    assert!(
        retain_agent_context_for_run(
            &run,
            &context,
            &mut || {
                seen += 1;
                if seen == probes {
                    Err("cancelled before release".into())
                } else {
                    Ok(())
                }
            },
            MAX_EVIDENCE,
        )
        .is_err()
    );
    assert_eq!(seen, probes);
    node.shutdown().unwrap();
}

#[test]
fn retained_ranked_context_keeps_partial_coverage_and_actual_channel_contributions() {
    let root = Scratch::new();
    let (node, _) = fixture_with_text(
        &root,
        GitHashAlgorithm::Sha256,
        root.config(GitHashAlgorithm::Sha256),
        b"nested\n",
    );
    build_index(&node);
    let (run, _) = task_run(&node, 25);
    let ranking = sha256_digest(b"source-initial-retrieval-v1/context-weighted-rrf-q16-v1\0");
    let context = node
        .runtime()
        .block_on(node.retrieve_agent_context_selected_local_in(
            &node.outbox_delivery_context(),
            AgentContextRead {
                run: &run,
                authorization: &SourceReadContext::trusted_local_native(&node),
                reference: &reference(),
                query: &InitialQuery::new(&[b"nested".to_vec()], &[]).unwrap(),
                checkpoints: &Checkpoints::default(),
                retrieval_limits: Default::default(),
                context_limits: ContextLimits {
                    max_files: 1,
                    ..Default::default()
                },
                control: ContextControl::new(
                    *run.commitment().unwrap().as_bytes(),
                    scope(),
                    ranking,
                    vec![],
                    vec![],
                ),
            },
            AgentContextSelection::WeightedRrf,
            &|| LogicalTime::new(41),
        ))
        .unwrap();
    let (packet, evidence, complete) = retain(&run, &context);
    assert!(!complete, "the bounded file selection omits a candidate");
    assert_eq!(packet.control().ranking_and_fusion_identity(), ranking);
    assert_eq!(packet.sources(), context.packet().sources());
    assert_eq!(packet.sources()[0].untrusted_bytes(), b"needle in nested\n");
    let value = decode_evidence(&evidence);
    let fields = value.object().unwrap();
    assert_eq!(
        fields["selection"],
        json::text("context-weighted-rrf-q16-v1")
    );
    assert_eq!(fields["complete"], Value::Bool(false));
    assert_eq!(fields["candidate_files"], json::number(2));
    assert_eq!(fields["omitted_candidate_files"], json::number(1));
    let ranked = fields["ranking"].object().unwrap();
    assert_eq!(ranked["semantic_relevance"], Value::Bool(false));
    let Value::Array(selected) = &ranked["selected"] else {
        panic!("the native ranking receipt retains its selected rows");
    };
    assert_eq!(selected.len(), 1);
    let winner = selected[0].object().unwrap();
    assert_eq!(winner["path_hex"], json::text(hex(b"dir/nested.txt")));
    let Value::Array(contributions) = &winner["contributions"] else {
        panic!("the native ranking receipt retains channel contributions");
    };
    assert_eq!(contributions.len(), 2);
    node.shutdown().unwrap();
}

#[test]
fn native_claim_refuses_mixed_source_heads_and_widened_scope_without_a_journal_write() {
    let root = Scratch::new();
    let (node, base) = prepared(&root, GitHashAlgorithm::Sha1);
    let (old_run, _) = task_run(&node, 31);
    let old_context = source(&node, &old_run);
    let (old_packet, old_evidence, _) = retain(&old_run, &old_context);
    let predecessor = old_context
        .context()
        .retrieval()
        .generations()
        .lexical
        .generation_id;
    let directory = task_directory(&root);
    let clock = || Ok(LogicalTime::new(42));
    let store = NativeTaskStore::create(
        &directory,
        old_run.authority_read_receipt().unwrap(),
        OWNER,
        definition(),
        &clock,
    )
    .unwrap();
    let before = store.position();
    drop(store);

    let operation = node.outbox_delivery_context();
    let change = node.runtime().block_on(node.prepare_trusted_patch_in(
        &operation,
        &reference(),
        base,
        [0x94; 16],
        b"diff --git a/added b/added\nnew file mode 100644\n--- /dev/null\n+++ b/added\n@@ -0,0 +1,1 @@\n+new needle source\n",
        &MergeMetadata {
            author: "Fixture <fixture@example.invalid>".into(),
            committer: "Fixture <fixture@example.invalid>".into(),
            timestamp: 2,
            message: b"advance task context\n".to_vec(),
        },
        Default::default(),
    )).unwrap();
    let applied = node
        .runtime()
        .block_on(node.apply_workspace_bundle_durable_in(
            &operation,
            OWNER,
            b"advance-task-context",
            &reference(),
            base,
            change.candidate_commit,
            change.bundle_bytes(),
        ))
        .unwrap();
    assert!(
        applied
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    node.runtime()
        .block_on(node.build_source_index_local_in(
            &operation,
            &reference(),
            None,
            Some(change.candidate_commit),
            Some(predecessor),
            Default::default(),
        ))
        .unwrap();
    let (run, authenticated) = task_run(&node, 32);
    let current_context = source(&node, &run);
    let (packet, evidence, _) = retain(&run, &current_context);
    assert_ne!(
        packet.authority_read_receipt(),
        old_packet.authority_read_receipt()
    );
    assert!(
        retain_agent_context_for_run(&run, &old_context, &mut || Ok(()), MAX_EVIDENCE).is_err()
    );
    let mut store = NativeTaskStore::open(
        &directory,
        run.authority_read_receipt().unwrap(),
        OWNER,
        Some(before),
        &clock,
    )
    .unwrap();
    let task_generation = *store.view().unwrap().snapshot.generation();
    let bytes_before = fs::read(directory.join("task.journal")).unwrap();
    let mixed = store.prepare_claim_with_context(
        &run,
        &authenticated,
        task_generation,
        approval(),
        LogicalTime::new(80),
        &[old_packet, packet.clone()],
        &[old_evidence, evidence.clone()],
    );
    assert!(matches!(mixed, Err(NativeTaskRefusal::Binding)));

    let widened = ContextPacket::build(
        run.authority_read_receipt().unwrap().clone(),
        ContextControl::new(
            *run.commitment().unwrap().as_bytes(),
            ClassSet::from_classes(&[
                OperationClass::ReadCanonicalObject,
                OperationClass::ReadDerivedGeneration,
                OperationClass::ExternalIntegration,
            ]),
            packet.control().ranking_and_fusion_identity(),
            vec![],
            packet.control().omission_commitments().to_vec(),
        ),
        packet.sources().to_vec(),
    )
    .unwrap();
    let refused = store.prepare_claim_with_context(
        &run,
        &authenticated,
        task_generation,
        approval(),
        LogicalTime::new(80),
        &[widened],
        std::slice::from_ref(&evidence),
    );
    assert!(matches!(refused, Err(NativeTaskRefusal::Binding)));
    assert_eq!(store.position(), before);
    assert_eq!(
        fs::read(directory.join("task.journal")).unwrap(),
        bytes_before
    );
    let permitted = store
        .prepare_claim_with_context(
            &run,
            &authenticated,
            task_generation,
            approval(),
            LogicalTime::new(80),
            &[packet],
            &[evidence],
        )
        .unwrap();
    assert!(
        store
            .persist_claim(&permitted, &run)
            .unwrap()
            .activation
            .is_some()
    );
    drop(store);
    node.shutdown().unwrap();
}
