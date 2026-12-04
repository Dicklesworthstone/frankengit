//! Real native authority, policy, MCP dispatch and durable original-key recovery.
use super::super::outcomes;
use super::*;
use crate::mcp::{
    Options, WriteGrants,
    protocol::{self, ReadTools},
};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_forge::{
    AggregateVersion, ExpectedVersion,
    event::protection::{ProtectionCommand, ReviewProtection},
    preparation::MergeMetadata,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{DecisionOutcome, HeadGeneration, PrincipalId, RepositoryId, TenantId};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const MAIN: &[u8] = b"refs/heads/main";
const TOPIC: &[u8] = b"refs/heads/topic";
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"default-branch","version":"1"}}}"#;
const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

struct Fixture {
    root: PathBuf,
    options: Options,
    tip: Option<GitOid>,
}
impl Fixture {
    fn new(format: GitHashAlgorithm, seeded: bool) -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-mcp-default-branch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let mut options = Options {
            storage: root.join("node"),
            tenant: TenantId::from_bytes([0x71; 16]),
            repository: RepositoryId::from_bytes([0x72; 16]),
            format,
            incarnation: None,
            issues: false,
            discussions: false,
            pulls: false,
            source: true,
            writes: WriteGrants {
                default_branch: true,
                ..Default::default()
            },
            outcomes: true,
            principal: Some(actor()),
            queues: Default::default(),
            agent_context: false,
            artifacts: false,
            artifact_root: None,
            agent_token_file: None,
            max_messages: 128,
            index_maintenance: None,
        };
        let (mut node, _) = OneNode::init(config(&options)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let tip = seeded.then(|| seed(&node));
        options.incarnation = Some(node.repository_incarnation_id());
        node.shutdown().unwrap();
        Self { root, options, tip }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn config(options: &Options) -> NodeConfig {
    NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
        .with_object_format(options.format)
        .with_worker_threads(2)
}
fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x73; 16])
}
fn other() -> PrincipalId {
    PrincipalId::from_bytes([0x74; 16])
}
fn reference(bytes: &[u8]) -> RefName {
    RefName::try_new(bytes).unwrap()
}
fn session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}
fn seed(node: &OneNode) -> GitOid {
    let request = node.request_context();
    let main = reference(MAIN);
    let metadata = MergeMetadata {
        author: "A <a@example.invalid>".into(),
        committer: "C <c@example.invalid>".into(),
        timestamp: 1,
        message: b"default fixture\n".to_vec(),
    };
    let (_, plan, bundle) = node
        .runtime()
        .block_on(node.prepare_trusted_initial_patch_in(
            &request,
            &main,
            b"diff --git a/file b/file\nnew file mode 100644\n--- /dev/null\n+++ b/file\n@@ -0,0 +1 @@\n+default fixture\n",
            &metadata,
            Default::default(),
            None,
        ))
        .unwrap();
    let accepted = node
        .runtime()
        .block_on(node.apply_initial_patch_bundle_durable_in(
            &request,
            &session(actor(), "seed-default"),
            &main,
            plan.commit,
            bundle.bytes(),
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        accepted.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    branch_change(node, TOPIC, plan.commit, false, "seed-topic");
    plan.commit
}
fn branch_change(node: &OneNode, name: &[u8], tip: GitOid, delete: bool, key: &str) {
    let command = RefCommand {
        name: reference(name),
        expected_old: if delete {
            ExpectedOld::Exactly(tip)
        } else {
            ExpectedOld::Absent
        },
        proposed_new: if delete {
            ProposedNew::Delete
        } else {
            ProposedNew::Update(tip)
        },
        force: false,
    };
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session(actor(), key),
            &[command],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}
fn state(
    node: &OneNode,
) -> (
    RepositoryAuthorityHeadId,
    Option<RefName>,
    BTreeMap<RefName, GitOid>,
) {
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap();
    (
        selected.basis().id(),
        selected.snapshot().head_target.clone(),
        selected.snapshot().refs.clone(),
    )
}
fn policy(
    node: &OneNode,
    principal: PrincipalId,
    administrator: PrincipalId,
    version: ExpectedVersion,
    key: &str,
) {
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap();
    let command = ProtectionCommand {
        expected_version: version,
        expected_epoch: selected.basis().body().policy_epoch,
        protection: ReviewProtection {
            administrators: vec![administrator],
            branches: Vec::new(),
            ref_policy: None,
        },
    };
    let result = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &node.request_context(),
            &session(principal, key),
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.1.outcome,
        DecisionOutcome::Committed { .. }
    ));
}
fn command(old: Option<&[u8]>, target: &[u8], tip: GitOid, key: &str) -> Object {
    let mut args = object([
        ("reference_hex", text(hex(target))),
        ("expected_tip", text(tip.to_string())),
        ("idempotency_key", text(key)),
    ])
    .object()
    .unwrap()
    .clone();
    if let Some(old) = old {
        args.insert("expected_default_hex".into(), text(hex(old)));
    } else {
        args.insert("expect_no_default".into(), Value::Bool(true));
    }
    args
}
fn recovery(key: &str) -> Object {
    object([("idempotency_key", text(key))])
        .object()
        .unwrap()
        .clone()
}
fn committed(value: &Value) {
    let fields = value.object().unwrap();
    assert_eq!(fields["outcome"], text("committed"), "{value:?}");
    assert_eq!(fields["terminal"], Value::Bool(true));
    assert_eq!(fields["outcome_unknown"], Value::Bool(false));
    assert_eq!(fields["historical_outcome"], Value::Bool(true));
    assert_eq!(fields["current_default_asserted"], Value::Bool(false));
    assert_eq!(fields["direct_refs_changed"], Value::Bool(false));
}
fn message(id: u64, name: &str, args: Object) -> String {
    object([
        ("jsonrpc", text("2.0")),
        ("id", json::number(id)),
        ("method", text("tools/call")),
        (
            "params",
            object([("name", text(name)), ("arguments", Value::Object(args))]),
        ),
    ])
    .encode(json::MAX_INPUT)
    .unwrap()
}

#[test]
fn observations_preserve_unborn_absent_and_raw_names_without_publishing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, false);
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let before = state(&backend.node);
        let unborn = backend.call(READ, &Object::new()).unwrap();
        assert_eq!(
            unborn.object().unwrap()["default_reference_hex"],
            text(hex(MAIN))
        );
        assert_eq!(unborn.object().unwrap()["tip"], Value::Null);
        assert_eq!(unborn.object().unwrap()["unborn"], Value::Bool(true));
        assert_eq!(
            unborn.object().unwrap()["transaction_created"],
            Value::Bool(false)
        );
        assert_eq!(state(&backend.node), before);

        // A missing symbolic target differs from an unborn one. The renderer
        // must preserve this native shape instead of guessing main/master.
        let absent = observation(&backend, before.0, None, None, None).unwrap();
        assert_eq!(
            absent.object().unwrap()["default_reference_hex"],
            Value::Null
        );
        assert_eq!(absent.object().unwrap()["default_reference"], Value::Null);
        assert_eq!(absent.object().unwrap()["unborn"], Value::Bool(false));

        let tip = seed(&backend.node);
        let raw = b"refs/heads/topic-\xff";
        branch_change(&backend.node, raw, tip, false, "seed-raw-topic");
        let before = state(&backend.node);
        let changed = backend
            .call(WRITE, &command(Some(MAIN), raw, tip, "select-raw"))
            .unwrap();
        committed(&changed);
        assert_eq!(state(&backend.node).2, before.2);
        let observed = backend.call(READ, &Object::new()).unwrap();
        let fields = observed.object().unwrap();
        assert_eq!(fields["default_reference_hex"], text(hex(raw)));
        assert_eq!(fields["default_reference"], Value::Null);
        assert_eq!(fields["tip"], text(tip.to_string()));
        assert_eq!(fields["unborn"], Value::Bool(false));
        let pinned = object([("expected_head", fields["snapshot_token"].clone())]);
        assert_eq!(
            backend.call(READ, pinned.object().unwrap()).unwrap(),
            observed
        );
        let stale = object([("expected_head", text(super::super::head_token(before.0)))]);
        assert_eq!(
            backend
                .call(READ, stale.object().unwrap())
                .unwrap_err()
                .code,
            "snapshot_moved"
        );
        assert!(observation(&backend, before.0, None, Some(tip), None).is_err());
        backend.close().unwrap();
    }
}

#[test]
fn exact_old_and_target_tip_mismatches_remain_canonical_refusals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, true);
        let tip = fixture.tip.unwrap();
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let wrong_tip = GitOid::from_hex(format, &"ef".repeat(format.digest_len())).unwrap();
        for args in [
            command(Some(TOPIC), TOPIC, tip, "wrong-default"),
            command(None, TOPIC, tip, "expected-absent"),
            command(Some(MAIN), TOPIC, wrong_tip, "wrong-tip"),
            command(Some(MAIN), b"refs/heads/missing", tip, "missing-target"),
        ] {
            let before = state(&backend.node);
            let refused = backend.call(WRITE, &args).unwrap();
            let fields = refused.object().unwrap();
            assert_eq!(fields["outcome"], text("refused"));
            assert_eq!(fields["refusal_code"], text("ExpectedOldRefMismatch"));
            assert_eq!(fields["terminal"], Value::Bool(true));
            assert!(backend.result_is_error(WRITE, &refused));
            let after = state(&backend.node);
            assert_eq!(after.1, before.1);
            assert_eq!(after.2, before.2);
            assert_eq!(backend.call(WRITE, &args).unwrap(), refused);
            assert_eq!(state(&backend.node), after);
        }
        let noop = backend
            .call(WRITE, &command(Some(MAIN), MAIN, tip, "same-target"))
            .unwrap();
        committed(&noop);
        assert_eq!(state(&backend.node).1, Some(reference(MAIN)));
        backend.close().unwrap();
    }
}

#[test]
fn current_administrator_policy_refuses_nonadmins_and_historical_refusals_stay_refused() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, true);
        let tip = fixture.tip.unwrap();
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        policy(
            &backend.node,
            actor(),
            other(),
            ExpectedVersion::NewStream,
            "install-policy",
        );
        let before = state(&backend.node);
        let denied = command(Some(MAIN), TOPIC, tip, "not-administrator");
        let refused = backend.call(WRITE, &denied).unwrap();
        assert_eq!(refused.object().unwrap()["outcome"], text("refused"));
        assert_eq!(
            refused.object().unwrap()["refusal_code"],
            text("PublicationPolicyRefused")
        );
        assert_eq!(state(&backend.node).1, before.1);
        assert_eq!(state(&backend.node).2, before.2);

        backend.options.principal = Some(other());
        committed(
            &backend
                .call(WRITE, &command(Some(MAIN), TOPIC, tip, "administrator"))
                .unwrap(),
        );
        policy(
            &backend.node,
            other(),
            actor(),
            ExpectedVersion::Exactly(AggregateVersion::FIRST),
            "rotate-policy",
        );
        backend.options.principal = Some(actor());
        let held = state(&backend.node);
        assert_eq!(backend.call(WRITE, &denied).unwrap(), refused);
        assert_eq!(state(&backend.node), held);
        committed(
            &backend
                .call(WRITE, &command(Some(TOPIC), MAIN, tip, "new-administrator"))
                .unwrap(),
        );
        let recovered = backend
            .call(outcomes::NAME, &recovery("not-administrator"))
            .unwrap();
        assert_eq!(
            recovered.object().unwrap()["tx_id"],
            refused.object().unwrap()["tx_id"]
        );
        assert_eq!(recovered.object().unwrap()["outcome"], text("refused"));
        backend.close().unwrap();
    }
}

#[test]
fn original_key_retry_survives_changed_default_deleted_target_policy_rotation_and_stopped_intake() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, true);
        let tip = fixture.tip.unwrap();
        let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
        let original = command(Some(MAIN), TOPIC, tip, "original-default");
        let accepted = backend.call(WRITE, &original).unwrap();
        committed(&accepted);
        committed(
            &backend
                .call(WRITE, &command(Some(TOPIC), MAIN, tip, "return-default"))
                .unwrap(),
        );
        branch_change(&backend.node, TOPIC, tip, true, "delete-former-default");
        policy(
            &backend.node,
            actor(),
            other(),
            ExpectedVersion::NewStream,
            "replace-admin",
        );
        let held = state(&backend.node);
        assert_eq!(backend.call(WRITE, &original).unwrap(), accepted);
        assert_eq!(state(&backend.node), held);
        let conflicting = command(Some(MAIN), MAIN, tip, "original-default");
        let error = backend.call(WRITE, &conflicting).unwrap_err();
        assert_eq!(error.code, "default_branch_mutation_outcome_unknown");
        assert!(!error.invalid);
        assert_eq!(state(&backend.node), held);
        backend.close().unwrap();

        let mut options = fixture.options.clone();
        options.source = false;
        let mut stopped = NodeTools {
            agent: None,
            maintenance: None,
            node: OneNode::open_existing(config(&options)).unwrap(),
            options,
        };
        assert_eq!(stopped.call(WRITE, &original).unwrap(), accepted);
        let recovered = stopped
            .call(outcomes::NAME, &recovery("original-default"))
            .unwrap();
        assert_eq!(
            recovered.object().unwrap()["tx_id"],
            accepted.object().unwrap()["tx_id"]
        );
        assert_eq!(recovered.object().unwrap()["outcome"], text("committed"));
        assert_eq!(state(&stopped.node), held);
        stopped.close().unwrap();
    }
}

#[test]
fn cancellation_and_missing_host_grants_never_become_administrator_authority() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, true);
    let tip = fixture.tip.unwrap();
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    let args = command(Some(MAIN), TOPIC, tip, "cancelled-default");
    let before = state(&backend.node);
    backend.options.writes.default_branch = false;
    backend.options.writes.source = true;
    assert_eq!(
        backend.call(WRITE, &args).unwrap_err().code,
        "tool_not_granted"
    );
    assert_eq!(write(&backend, &args).unwrap_err().code, "tool_not_granted");
    backend.options.writes.default_branch = true;
    backend.options.incarnation = None;
    assert_eq!(
        write(&backend, &args).unwrap_err().code,
        "repository_incarnation_not_bound"
    );
    backend.options.incarnation = fixture.options.incarnation;
    backend.options.principal = None;
    assert_eq!(
        write(&backend, &args).unwrap_err().code,
        "principal_not_bound"
    );
    backend.options.principal = Some(actor());
    assert_eq!(state(&backend.node), before);

    let cancelled = backend.node.request_context();
    cancelled.cancel();
    assert_eq!(
        read_in(&backend, &Object::new(), &cancelled)
            .unwrap_err()
            .code,
        "read_cancelled"
    );
    let error = write_in(&backend, &args, &cancelled).unwrap_err();
    assert_eq!(error.code, "default_branch_mutation_outcome_unknown");
    assert!(
        !error.invalid,
        "an interrupted mutation must retain noncommit uncertainty"
    );
    assert_eq!(state(&backend.node), before);
    committed(&backend.call(WRITE, &args).unwrap());
    backend.close().unwrap();
}

#[test]
fn lost_default_reply_recovers_original_key_and_does_not_run_the_next_command() {
    struct Lost {
        flushed: bool,
    }
    impl Write for Lost {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.flushed {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, true);
    let tip = fixture.tip.unwrap();
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    let original = command(Some(MAIN), TOPIC, tip, "lost-default");
    let first = message(2, WRITE, original.clone());
    let second = message(3, WRITE, command(Some(TOPIC), MAIN, tip, "unread-default"));
    let transcript = format!("{INIT}\n{READY}\n{first}\n{second}\n");
    assert!(
        protocol::serve(
            &mut Cursor::new(transcript),
            &mut Lost { flushed: false },
            &mut backend,
            10,
        )
        .is_err()
    );
    backend.close().unwrap();
    let mut reopened = NodeTools::open(fixture.options.clone()).unwrap();
    let held = state(&reopened.node);
    assert_eq!(held.1, Some(reference(TOPIC)));
    let recovered = reopened
        .call(outcomes::NAME, &recovery("lost-default"))
        .unwrap();
    assert_eq!(recovered.object().unwrap()["outcome"], text("committed"));
    let unread = reopened
        .call(outcomes::NAME, &recovery("unread-default"))
        .unwrap();
    assert_eq!(
        unread.object().unwrap()["observation"],
        text("key_not_observed")
    );
    let retried = reopened.call(WRITE, &original).unwrap();
    committed(&retried);
    assert_eq!(
        retried.object().unwrap()["tx_id"],
        recovered.object().unwrap()["tx_id"]
    );
    assert_eq!(state(&reopened.node), held);
    reopened.close().unwrap();
}
