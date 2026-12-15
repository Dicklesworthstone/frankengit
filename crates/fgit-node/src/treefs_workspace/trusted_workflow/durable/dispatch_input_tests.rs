//! Real pinned source, process, batch fence and durable recovery in both domains.
use super::*;
use std::collections::BTreeMap;

const MANUAL: &str = "name: manual\non:\n  workflow_dispatch:\n    inputs:\n      version:\n        type: string\n        required: true\n      ship:\n        type: boolean\n        default: false\n      mode:\n        type: choice\n        options: [debug, release]\n        default: debug\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    env:\n      VERSION: ${{ inputs.version }}\n      SHIP: ${{ inputs.ship }}\n    steps:\n      - run: printf '%s/%s' \"$VERSION\" \"$SHIP\"\n      - run: test ! -e should_not_exist\n";

#[test]
fn a_later_missing_required_value_prevents_an_earlier_valid_workflow_from_starting() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let marker = temp.0.join("must-not-run");
        let first = format!(
            "name: first\non: workflow_dispatch\njobs:\n  first:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf started > '{}'\n",
            marker.display()
        );
        let (node, _, tip) =
            workflow_node_with_extra_source(&temp, format, &first, Some((b"z.yml", MANUAL)));
        let head = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .unwrap()
            .basis()
            .id();
        let parent = temp.0.join("batch-runs");
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let refused = node
            .runtime()
            .block_on(node.dispatch_trusted_workflows_with_inputs_in(
                &node.request_context(),
                &reference,
                b"ci",
                "workflow_dispatch",
                [0x73; 16],
                &parent,
                &[b"ci".to_vec()],
                (head, tip),
                limits(),
                None,
                &BTreeMap::new(),
            ));
        assert!(matches!(
            refused,
            Err(TrustedWorkflowFailure::Workflow(
                fgit_runner::workflow::WorkflowError::Schema(
                    fgit_schema::workflow::WorkflowRefusal::DispatchInput {
                        reason: fgit_schema::workflow::DispatchInputRefusal::MissingRequired,
                        ..
                    }
                )
            ))
        ));
        assert!(!marker.exists());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        node.shutdown().unwrap();
    }
}

#[test]
fn manual_dispatch_preflights_all_values_executes_exact_bindings_and_recovers_original_evidence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, _, tip) = workflow_node_with_source(&temp, format, MANUAL);
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let head = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .unwrap()
            .basis()
            .id();
        let parent = temp.0.join("manual-runs");
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let path = b"ci/workflow.yml".to_vec();
        let payload = "$(touch should_not_exist);${{ inputs.ship }}\nλ";
        let values = vec![
            ("version".to_owned(), payload.to_owned()),
            ("ship".into(), "true".into()),
        ];
        let invalid = [
            BTreeMap::new(),
            BTreeMap::from([(b"ci/absent.yml".to_vec(), values.clone())]),
            BTreeMap::from([(path.clone(), vec![("unknown".into(), "x".into())])]),
            BTreeMap::from([(
                path.clone(),
                [values.clone(), vec![("mode".into(), "typo".into())]].concat(),
            )]),
            BTreeMap::from([(
                path.clone(),
                vec![
                    ("version".into(), "x".into()),
                    ("ship".into(), "TRUE".into()),
                ],
            )]),
            BTreeMap::from([(
                path.clone(),
                [values.clone(), vec![("version".into(), "second".into())]].concat(),
            )]),
        ];
        for (index, inputs) in invalid.iter().enumerate() {
            let result = node
                .runtime()
                .block_on(node.dispatch_trusted_workflows_with_inputs_in(
                    &node.request_context(),
                    &reference,
                    b"ci",
                    "workflow_dispatch",
                    [index as u8 + 1; 16],
                    &parent,
                    &[b"ci".to_vec()],
                    (head, tip),
                    limits(),
                    None,
                    inputs,
                ));
            assert!(
                result.is_err(),
                "invalid manual input set {index} was admitted"
            );
            assert_eq!(
                fs::read_dir(&parent).unwrap().count(),
                0,
                "preflight reserved a batch"
            );
        }
        // Required manual values must not prevent unrelated event selection.
        let unmatched = node
            .runtime()
            .block_on(node.dispatch_trusted_workflows_with_artifacts_in(
                &node.request_context(),
                &reference,
                b"ci",
                "push",
                [0x71; 16],
                &parent,
                &[b"ci".to_vec()],
                (head, tip),
                limits(),
                None,
            ))
            .unwrap();
        assert!(unmatched.succeeded());
        assert!(unmatched.runs().is_empty());

        let selected = BTreeMap::from([(path.clone(), values.clone())]);
        let dispatch = node
            .runtime()
            .block_on(node.dispatch_trusted_workflows_with_inputs_in(
                &node.request_context(),
                &reference,
                b"ci",
                "workflow_dispatch",
                [0x72; 16],
                &parent,
                &[b"ci".to_vec()],
                (head, tip),
                limits(),
                None,
                &selected,
            ))
            .unwrap();
        assert!(dispatch.succeeded());
        assert_eq!(dispatch.runs().len(), 1);
        let run = &dispatch.runs()[0];
        let plan = WorkflowPlan::compile_with_dispatch_inputs(MANUAL, &values).unwrap();
        assert_eq!(run.execution.source, plan.source_commitment());
        assert_eq!(run.execution.graph, plan.graph_commitment());
        assert_eq!(
            run.execution.jobs[0].steps[0].observation.stdout,
            format!("{payload}/true").as_bytes()
        );
        assert!(run.workspaces_closed);
        let manifest = fs::read(dispatch.run_directory.join("dispatch.json")).unwrap();
        assert!(
            String::from_utf8(manifest.clone())
                .unwrap()
                .contains(&hex(payload.as_bytes()))
        );
        assert!(
            String::from_utf8(manifest)
                .unwrap()
                .contains("\"name\":\"mode\",\"type\":\"choice\",\"value_hex\":\"6465627567\"")
        );
        let marker = fs::read(run.run_directory.join("attempt.json")).unwrap();
        let saved_scope = run.check_journal_scope();
        assert_eq!(saved_scope.journal_id, Commitment::of_bytes(&marker));
        let mut journal = run.open_check_journal(None, &|| true).unwrap();
        let pin = journal.pin();
        let batch = journal.next_batch().unwrap().unwrap();
        assert_eq!(batch.graph_commitment(), plan.graph_commitment());
        let retained = batch.body().to_vec();
        drop(journal);
        let mut changed = selected;
        changed
            .get_mut(&path)
            .unwrap()
            .push(("mode".into(), "release".into()));
        assert!(matches!(
            node.runtime()
                .block_on(node.dispatch_trusted_workflows_with_inputs_in(
                    &node.request_context(),
                    &reference,
                    b"ci",
                    "workflow_dispatch",
                    [0x72; 16],
                    &parent,
                    &[b"ci".to_vec()],
                    (head, tip),
                    limits(),
                    None,
                    &changed,
                )),
            Err(TrustedWorkflowFailure::AttemptExists(_))
        ));
        assert_ne!(
            plan.graph_commitment(),
            WorkflowPlan::compile_with_dispatch_inputs(MANUAL, &changed[&path])
                .unwrap()
                .graph_commitment()
        );
        node.shutdown().unwrap();
        let mut recovered = OneNode::open_trusted_workflow_journal(
            &run.run_directory,
            saved_scope,
            Some(pin),
            &|| true,
        )
        .unwrap();
        assert_eq!(recovered.next_batch().unwrap().unwrap().body(), retained);
        assert_eq!(
            fs::read(run.run_directory.join("attempt.json")).unwrap(),
            marker
        );
    }
}
