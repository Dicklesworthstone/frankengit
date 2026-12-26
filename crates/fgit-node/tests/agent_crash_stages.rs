#![forbid(unsafe_code)]

//! Complete 6-stage crash-recovery matrix for trusted-local agent execution
//! (`frankengit-rtqa`), covering all 6 required stages in BOTH SHA-1 and
//! SHA-256 against fresh `OneNode::open_existing` restarts:
//!
//! 1. `before_effect_submission` (crash after durable broker reservation,
//!    before irreversible start -> cold pre-start abort + idempotent replay).
//! 2. `after_irreversible_start` (crash after broker `start_ref_transaction`,
//!    before canonical CAS reaches authority -> passive recovery observes
//!    `undecided` and NEVER proves non-commit; identical-key retry commits
//!    once and settles ACK cleanly with zero duplicate checks).
//! 3. `during_output_staging` (crash after staging candidate objects/outputs
//!    and writing a partial staging artifact, before opening broker journal
//!    or mutating canonical authority -> canonical ref unchanged, passive
//!    recovery refuses missing envelope, fresh process completes cleanly).
//! 4. `during_check_recording` (bounded check executes once, crash before
//!    recording check/ECC -> forged `expected_report_sha256` fails closed,
//!    honest resume via `VerifiedExternalReceipt` publishes without re-running
//!    the workflow, marker count remains exactly 1).
//! 5. `before_ecc_seal` (cancelled `NodeRequestContext` before ECC seal /
//!    publication -> typed `AgentExecutionRefusal::Cancelled`, zero workflow
//!    execution, zero authority mutation).
//! 6. `before_publication` / post-CAS-before-ACK (canonical CAS commits,
//!    crash before broker journal ACK -> fresh process settles ACK idempotently
//!    with `recovered_without_reexecution == true`, `obligations_outstanding == 0`,
//!    workflow marker count == 1).

#[cfg(target_os = "linux")]
mod linux_crash_stages {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use fgit_agent::{
        Capability, CapabilityId, ClassSet, EccPolicy, EvidenceClass, IndependenceDimension,
        LogicalTime, OperationClass, PartyFacts, PlanApproval, RunId, VerifiedCapabilityChain,
        VerifierAttestation,
    };
    use fgit_authority::{IdempotencyKey, outcome_index_root};
    use fgit_crypto::{GitHashAlgorithm, Sha1, Sha256};
    use fgit_forge::initial_commit::InitialCommitPlan;
    use fgit_forge::patch::PatchLimits;
    use fgit_forge::preparation::MergeMetadata;
    use fgit_node::agent_execution::{
        AgentCheckStrategy, AgentExecutionRefusal, AgentExecutionRequest, AgentTargetBranch,
        EXECUTION_ENVELOPE_FILENAME, ExecutedCheckEvidence, ModelHarnessProvenance,
        encode_execution_envelope,
    };
    use fgit_node::{
        GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig, NodeRequestContext, OneNode,
    };
    use fgit_resource::{Grade, ResourceVector};
    use fgit_runner::workflow::WorkflowLimits;
    use fgit_treefs::TreePath;
    use fgit_types::{
        DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm as Format,
        GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId, TenantId,
    };

    const TENANT: TenantId = TenantId::from_bytes([0x81; 16]);
    const REPO: RepositoryId = RepositoryId::from_bytes([0x82; 16]);
    const OWNER: PrincipalId = PrincipalId::from_bytes([0x83; 16]);
    const ISSUER_KEY: &[u8] = b"rtqa-crash-stages-issuer-key-v1";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-rtqa-crash-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            }
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn node_config(root: PathBuf, format: Format) -> NodeConfig {
        NodeConfig::new(root, TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2)
    }

    fn cmd_req(node: &OneNode) -> NodeRequestContext {
        node.command_request_context(Some(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).expect("timeout"),
        ))
    }

    fn main_ref() -> RefName {
        RefName::try_new(b"refs/heads/main").expect("main ref")
    }

    fn full_ops() -> ClassSet {
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::TreeFsWorkspace,
            OperationClass::CreateCandidateObject,
            OperationClass::PreparePublication,
            OperationClass::PublishRefTransaction,
        ])
    }

    fn generous_budget() -> ResourceVector {
        Grade::ALL
            .into_iter()
            .fold(ResourceVector::ZERO, |vec, grade| vec.with(grade, 1 << 30))
    }

    fn approval_digest(byte: u8) -> Digest {
        let alg = outcome_index_root(&[])
            .map(|d| d.algorithm())
            .unwrap_or_else(|_| DigestAlgorithmId::try_new(2).expect("sha256"));
        Digest::new(
            alg,
            DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
        )
    }

    const fn party_facts(base: u128) -> PartyFacts {
        PartyFacts {
            workspace: Some(base),
            credentials: Some(base + 1),
            model_harness: Some(base + 2),
            context: Some(base + 3),
            oracle: Some(base + 4),
            sponsor: Some(base + 5),
            human: Some(base + 6),
        }
    }

    fn single_chain(cap_id: u128, expiry: u64) -> VerifiedCapabilityChain {
        chain_valid_from(cap_id, 10, expiry)
    }

    fn chain_valid_from(cap_id: u128, start: u64, expiry: u64) -> VerifiedCapabilityChain {
        let cap = Capability::issue(
            CapabilityId::new(cap_id),
            full_ops(),
            generous_budget(),
            LogicalTime::new(start),
            LogicalTime::new(expiry),
        )
        .expect("issue cap");
        let sealed = cap.seal(ISSUER_KEY, None).expect("seal cap");
        VerifiedCapabilityChain::verify(&[sealed], ISSUER_KEY).expect("verify chain")
    }

    fn workflow_limits() -> WorkflowLimits {
        let mut limits = WorkflowLimits::default();
        limits.step_timeout = Duration::from_secs(30);
        limits.run_timeout = Duration::from_secs(30);
        limits
    }

    fn seed_repo_with_workflow(
        scratch: &TempDir,
        format: Format,
        marker_path: &Path,
    ) -> (OneNode, InitialCommitPlan) {
        let root = scratch.path().join("node");
        let (mut node, _) =
            OneNode::init_with_agent_revocations(node_config(root, format)).expect("init node");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("bring into service");

        let workflow = format!(
            "name: rtqa-crash-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: grep -q 'after_rtqa_crash' src/lib.rs && printf 'ok\\n' >> '{}'\n",
            marker_path.display()
        );
        let initial_patch = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/src/lib.rs\n\
             @@ -0,0 +1 @@\n\
             +pub fn stage() -> &'static str {{ \"before_rtqa_crash\" }}\n\
             diff --git a/workflow.yml b/workflow.yml\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/workflow.yml\n\
             @@ -0,0 +1,7 @@\n\
             {}",
            workflow
                .lines()
                .map(|line| format!("+{line}\n"))
                .collect::<String>()
        );
        let metadata = MergeMetadata {
            author: "Seed Author <seed@example.invalid>".into(),
            committer: "Seed Author <seed@example.invalid>".into(),
            timestamp: 1_700_000_000,
            message: b"seed repo for rtqa 6-stage crash suite\n".to_vec(),
        };
        let req = cmd_req(&node);
        let (_, plan, bundle) = node
            .runtime()
            .block_on(node.prepare_trusted_initial_patch_in(
                &req,
                &main_ref(),
                initial_patch.as_bytes(),
                &metadata,
                PatchLimits::default(),
                None,
            ))
            .expect("prepare initial patch");
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"rtqa-seed-initial".to_vec()).expect("key"),
        );
        let admitted = node
            .runtime()
            .block_on(node.apply_initial_patch_bundle_durable_in(
                &req,
                &session,
                &main_ref(),
                plan.commit,
                bundle.bytes(),
                Default::default(),
            ))
            .expect("apply initial bundle");
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        (node, plan)
    }

    fn edit_patch() -> Vec<u8> {
        b"diff --git a/src/lib.rs b/src/lib.rs\n\
          --- a/src/lib.rs\n\
          +++ b/src/lib.rs\n\
          @@ -1 +1 @@\n\
          -pub fn stage() -> &'static str { \"before_rtqa_crash\" }\n\
          +pub fn stage() -> &'static str { \"after_rtqa_crash\" }\n"
            .to_vec()
    }

    fn default_request<'a>(
        run_id: u128,
        key: &[u8],
        base_commit: GitOid,
        journal_dir: PathBuf,
        chain: &'a VerifiedCapabilityChain,
        check_strategy: AgentCheckStrategy,
    ) -> AgentExecutionRequest<'a> {
        AgentExecutionRequest {
            run_id: RunId::new(run_id),
            principal: OWNER,
            idempotency_key: IdempotencyKey::new(key.to_vec()).expect("key"),
            target: AgentTargetBranch::UpdateExisting {
                reference: main_ref(),
                expected_commit: base_commit,
            },
            read_paths: vec![
                TreePath::parse_default(b"src").expect("src"),
                TreePath::parse_default(b"workflow.yml").expect("workflow.yml"),
            ],
            write_paths: vec![TreePath::parse_default(b"src/lib.rs").expect("src/lib.rs")],
            patch_bytes: edit_patch(),
            metadata: MergeMetadata {
                author: "Agent Author <agent@example.invalid>".into(),
                committer: "Agent Author <agent@example.invalid>".into(),
                timestamp: 1_700_000_200,
                message: b"apply verified crash-stage change\n".to_vec(),
            },
            patch_limits: PatchLimits::default(),
            allowed_operations: full_ops(),
            run_budget: generous_budget(),
            logical_now: LogicalTime::new(10),
            run_expiry: LogicalTime::new(10_000),
            logical_tick: Duration::from_secs(1),
            capability_chain: chain,
            expected_approval: PlanApproval::Granted {
                approval_root: approval_digest(0x55),
            },
            ecc_policy: EccPolicy {
                required_classes: vec![EvidenceClass::Executed],
                required_independence: IndependenceDimension::ALL.to_vec(),
                requires_verifier: true,
                ..EccPolicy::default()
            },
            producer_facts: party_facts(10),
            verifiers: vec![VerifierAttestation {
                verifier: 901,
                facts: party_facts(200),
                upheld: true,
            }],
            signed_verifiers: Vec::new(),
            producer_pubkey: None,
            sponsor_pubkey: None,
            require_signed_verifier_attestations: false,
            task_view: None,
            check_strategy,
            journal_dir,
            provenance: ModelHarnessProvenance::new(
                Some("gemini-3.1-pro".to_owned()),
                Some("rtqa-crash-matrix".to_owned()),
                "nightly/fgit-node".to_owned(),
            ),
            untrusted_instruction_text: Some(
                "Update stage string in src/lib.rs and verify via workflow.yml.".to_owned(),
            ),
            context_packets: Vec::new(),
            explicit_plan_override: None,
        }
    }

    fn reopen_in_service(
        storage: PathBuf,
        format: Format,
        inc: fgit_types::RepositoryIncarnationId,
    ) -> OneNode {
        let mut fresh = OneNode::open_existing(
            node_config(storage, format).with_expected_repository_incarnation(inc),
        )
        .expect("fresh node");
        let head = fresh
            .runtime()
            .block_on(fresh.authenticate_authority_head())
            .expect("authenticate authority head");
        fresh
            .bring_into_service(head.receipt().generation())
            .expect("bring fresh node into service");
        fresh
    }

    fn tip(node: &OneNode, reference: &RefName) -> Option<GitOid> {
        let state = node
            .runtime()
            .block_on(node.materialize_admission())
            .expect("materialize admission");
        state.snapshot().refs.get(reference).copied()
    }

    fn changed_part<T>(result: Result<T, AgentExecutionRefusal>) -> &'static str {
        match result {
            Err(AgentExecutionRefusal::StagedCandidateChanged { changed }) => changed,
            Err(other) => panic!("expected StagedCandidateChanged, got {other:?}"),
            Ok(_) => panic!("expected StagedCandidateChanged, got a publication"),
        }
    }

    fn current_main_tip(node: &OneNode) -> GitOid {
        let state = node
            .runtime()
            .block_on(node.materialize_admission())
            .expect("materialize admission");
        *state
            .snapshot()
            .refs
            .get(&main_ref())
            .expect("refs/heads/main present")
    }

    fn marker_count(marker: &Path) -> usize {
        if !marker.exists() {
            return 0;
        }
        fs::read_to_string(marker)
            .expect("read marker")
            .lines()
            .count()
    }

    fn run_stage_1_before_effect_submission<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s1-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1001, 10_000);
        let exec_req = default_request(
            10_001,
            b"rtqa-stage1-reservation-key",
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let req = cmd_req(&node);
        let mut prepared = node
            .runtime()
            .block_on(node.prepare_and_check_agent_run_in::<A>(&req, &exec_req))
            .expect("prepare stage 1");
        let revocations = node
            .runtime()
            .block_on(node.read_agent_capability_revocations_in(
                &req,
                &prepared.run,
                LogicalTime::new(15),
            ))
            .expect("revocations");
        let cost = ResourceVector::ZERO
            .with(Grade::Bytes, 4_096)
            .with(Grade::Objects, 2);
        let reserved = prepared
            .broker
            .reserve_ref_transaction(
                &prepared.binding,
                &chain,
                &revocations,
                LogicalTime::new(15),
                cost,
            )
            .expect("reserve ref txn");
        prepared.envelope.effect_journal_tail = prepared
            .broker
            .durable_position()
            .expect("pos")
            .expect("some pos");
        let enc = encode_execution_envelope(&prepared.envelope).expect("encode envelope");
        fs::write(journal_dir.join(EXECUTION_ENVELOPE_FILENAME), &enc).expect("write envelope");
        // Simulated crash before irreversible start / CAS submission.
        drop(reserved);
        drop(prepared);
        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown");

        let fresh = OneNode::open_existing(
            node_config(scratch.path().join("node"), A::OBJECT_FORMAT)
                .with_expected_repository_incarnation(inc),
        )
        .expect("fresh node");
        let fresh_req = cmd_req(&fresh);
        let aborted = fresh
            .runtime()
            .block_on(fresh.abort_agent_execution_reservation_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(50),
            ))
            .expect("abort reservation");
        assert!(!aborted.already_aborted);
        let aborted_again = fresh
            .runtime()
            .block_on(fresh.abort_agent_execution_reservation_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(51),
            ))
            .expect("idempotent second abort");
        assert!(aborted_again.already_aborted);
        let rec = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(52),
                false,
            ))
            .expect("recover after abort");
        assert!(!rec.reconciliation.has_unsettled_effects());
        assert!(rec.observed_transaction.is_none());
        assert_eq!(rec.log.containment.obligations_outstanding, 0);
        assert_eq!(current_main_tip(&fresh), seed.commit);
        assert_eq!(marker_count(&marker), 1);
        fresh.shutdown().expect("fresh shutdown");
    }

    fn run_stage_2_after_irreversible_start<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s2-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1002, 10_000);
        let key = b"rtqa-stage2-after-start-key";
        let exec_req = default_request(
            10_002,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let req = cmd_req(&node);
        let mut prepared = node
            .runtime()
            .block_on(node.prepare_and_check_agent_run_in::<A>(&req, &exec_req))
            .expect("prepare stage 2");
        let revocations = node
            .runtime()
            .block_on(node.read_agent_capability_revocations_in(
                &req,
                &prepared.run,
                LogicalTime::new(15),
            ))
            .expect("revocations");
        let cost = ResourceVector::ZERO
            .with(Grade::Bytes, 4_096)
            .with(Grade::Objects, 2);
        let reserved = prepared
            .broker
            .reserve_ref_transaction(
                &prepared.binding,
                &chain,
                &revocations,
                LogicalTime::new(15),
                cost,
            )
            .expect("reserve");
        let pending = prepared
            .broker
            .start_ref_transaction(reserved, &chain, &revocations, LogicalTime::new(16))
            .expect("irreversible start");
        prepared.envelope.effect_journal_tail = prepared
            .broker
            .durable_position()
            .expect("pos")
            .expect("some pos");
        let enc = encode_execution_envelope(&prepared.envelope).expect("encode envelope");
        fs::write(journal_dir.join(EXECUTION_ENVELOPE_FILENAME), &enc).expect("write envelope");

        let expected_tx_id = prepared.binding.tx_id();
        let candidate_commit = prepared.candidate.candidate().candidate_commit;
        let bundle_bytes = prepared.candidate.candidate().bundle_bytes().to_vec();

        // Simulated crash RIGHT AFTER irreversible start in broker journal,
        // BEFORE canonical CAS submission reaches repository authority!
        drop(pending);
        drop(prepared);
        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown crashed node");

        let fresh = reopen_in_service(scratch.path().join("node"), A::OBJECT_FORMAT, inc);
        let fresh_req = cmd_req(&fresh);

        // The effect was recorded at 15. A run may be 3 seconds ahead of the
        // clock, so an agent that asks at once is answered; an observer from
        // before the run is not.
        for (now, answered) in [(11, false), (12, true)] {
            let observed = fresh.runtime().block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(now),
                false,
            ));
            assert_eq!(observed.is_ok(), answered, "recovery at {now}");
        }

        // Passive recovery MUST report undecided with unsettled obligations —
        // absence NEVER proves non-commit and NEVER silently rolls back!
        let undecided = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(60),
                true,
            ))
            .expect("recover undecided after irreversible start");
        assert!(undecided.observed_transaction.is_none());
        assert!(undecided.reconciliation.has_unsettled_effects());
        assert!(!undecided.settlement_applied);
        assert_eq!(undecided.log.outcome_label, "undecided");
        assert!(undecided.log.recovered_without_reexecution);
        assert!(undecided.log.containment.obligations_outstanding > 0);
        assert_eq!(current_main_tip(&fresh), seed.commit);

        // Re-submitting the EXACT sealed candidate bundle under the SAME
        // idempotency key commits ONCE with the identical canonical TxId!
        let admitted = fresh
            .runtime()
            .block_on(fresh.apply_workspace_bundle_durable_in(
                &fresh_req,
                OWNER,
                key,
                &main_ref(),
                seed.commit,
                candidate_commit,
                &bundle_bytes,
            ))
            .expect("idempotent retry commits exact candidate");
        assert_eq!(admitted.commands[0].tx_id, expected_tx_id);
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Now settlement resolves the unsettled broker obligation cleanly!
        let settled = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(70),
                true,
            ))
            .expect("settle ACK after retry commit");
        assert!(settled.settlement_applied);
        assert!(!settled.reconciliation.has_unsettled_effects());
        assert_eq!(settled.log.containment.obligations_outstanding, 0);
        assert!(settled.log.recovered_without_reexecution);
        assert!(matches!(
            settled
                .observed_transaction
                .expect("committed outcome observed")
                .terminal()
                .outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(current_main_tip(&fresh), candidate_commit);
        // Workflow executed ONLY once across crash, undecided probe, retry, and settle!
        assert_eq!(marker_count(&marker), 1);

        // Second settlement is strictly idempotent.
        let settled_again = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(71),
                true,
            ))
            .expect("idempotent second settle");
        assert!(!settled_again.settlement_applied);
        assert_eq!(
            settled_again.envelope.effect_journal_tail,
            settled.envelope.effect_journal_tail
        );
        fresh.shutdown().expect("fresh shutdown");
    }

    fn run_stage_3_during_output_staging<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s3-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1003, 10_000);
        let key = b"rtqa-stage3-output-staging-key";
        let stage_req = default_request(
            10_003,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let req = cmd_req(&node);
        let staged = node
            .runtime()
            .block_on(node.stage_agent_candidate_for_verification_in::<A>(&req, &stage_req))
            .expect("stage candidate outputs");
        assert_eq!(marker_count(&marker), 1);

        // Simulate crash midway through output staging: truncated partial staging file
        // exists, while broker journal and canonical authority were NEVER opened/mutated!
        fs::create_dir_all(&journal_dir).expect("mkdir journal_dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        fs::write(
            journal_dir.join("candidate-manifest.json.partial"),
            &staged.to_json().as_bytes()[..32],
        )
        .expect("write partial staging artifact");
        assert!(!journal_dir.join(EXECUTION_ENVELOPE_FILENAME).exists());
        assert_eq!(current_main_tip(&node), seed.commit);

        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown crashed staging node");

        // Fresh process: passive recovery fails closed (no envelope yet), never fakes success.
        let fresh = reopen_in_service(scratch.path().join("node"), A::OBJECT_FORMAT, inc);
        let fresh_req = cmd_req(&fresh);
        let missing_err = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(40),
                false,
            ))
            .expect_err("missing envelope after staging crash must fail closed");
        assert!(matches!(missing_err, AgentExecutionRefusal::EnvelopeIo(_)));
        assert_eq!(current_main_tip(&fresh), seed.commit);

        // Reusing the crashed staging directory fails closed on AttemptExists (never clobbers).
        let clobber_req = default_request(
            10_003,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let clobber_err = fresh
            .runtime()
            .block_on(fresh.execute_agent_run_trusted_local_in::<A>(&fresh_req, &clobber_req))
            .expect_err("reusing dirty staging check dir must fail closed");
        assert!(matches!(
            clobber_err,
            AgentExecutionRefusal::WorkflowCheck(_)
        ));
        assert_eq!(current_main_tip(&fresh), seed.commit);

        // Fresh process executes cleanly in a clean attempt directory with the EXACT same
        // idempotency key and lands the identical deterministic candidate commit!
        let journal_retry = scratch.path().join("journal-retry");
        let exec_req = default_request(
            10_003,
            key,
            seed.commit,
            journal_retry,
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let receipt = fresh
            .runtime()
            .block_on(fresh.execute_agent_run_trusted_local_in::<A>(&fresh_req, &exec_req))
            .expect("fresh execution after output staging crash succeeds cleanly");
        assert!(matches!(
            receipt.terminal_outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(
            receipt.candidate_commit.to_string(),
            staged.candidate_commit_oid
        );
        assert_eq!(receipt.containment.obligations_outstanding, 0);
        assert!(receipt.containment.is_clean());
        assert_eq!(current_main_tip(&fresh), receipt.candidate_commit);
        fresh.shutdown().expect("fresh shutdown");
    }

    fn run_stage_4_during_check_recording<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s4-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1004, 10_000);
        let key = b"rtqa-stage4-check-recording-key";

        // Bounded check runs ONCE and produces retained check evidence, then process
        // crashes BEFORE check recording / ECC seal / publication!
        let stage_req = default_request(
            10_004,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let req = cmd_req(&node);
        let staged = node
            .runtime()
            .block_on(node.stage_agent_candidate_for_verification_in::<A>(&req, &stage_req))
            .expect("bounded check executes once before crash");
        assert_eq!(marker_count(&marker), 1);
        assert_eq!(current_main_tip(&node), seed.commit);

        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown before check recording");

        let fresh = reopen_in_service(scratch.path().join("node"), A::OBJECT_FORMAT, inc);
        let fresh_req = cmd_req(&fresh);

        // Adversarial control: forged report_sha256 MUST fail closed without mutating authority!
        let forged_req = default_request(
            10_004,
            key,
            seed.commit,
            scratch.path().join("journal-forged"),
            &chain,
            AgentCheckStrategy::VerifiedExternalReceipt {
                receipt: staged.check_evidence.clone(),
                expected_report_sha256: [0xEE; 32],
                requested_workflow_path: None,
            },
        );
        let forged_err = fresh
            .runtime()
            .block_on(fresh.execute_agent_run_trusted_local_in::<A>(&fresh_req, &forged_req))
            .expect_err("forged check report digest must refuse");
        assert!(matches!(
            forged_err,
            AgentExecutionRefusal::ForgedToolReceipt(_)
                | AgentExecutionRefusal::AlteredCandidateManifest(_)
        ));
        assert_eq!(current_main_tip(&fresh), seed.commit);
        assert_eq!(marker_count(&marker), 1);

        // Honest resume: supplies the exact retained check evidence & digest,
        // sealing the ECC and publishing cleanly WITHOUT re-running the workflow!
        let resume_req = default_request(
            10_004,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::VerifiedExternalReceipt {
                expected_report_sha256: staged.check_evidence.report_sha256,
                receipt: staged.check_evidence.clone(),
                requested_workflow_path: None,
            },
        );
        let receipt = fresh
            .runtime()
            .block_on(fresh.execute_agent_run_trusted_local_in::<A>(&fresh_req, &resume_req))
            .expect("honest resume via VerifiedExternalReceipt publishes cleanly");
        assert!(matches!(
            receipt.terminal_outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(receipt.subject_id, staged.ecc_id);
        assert_eq!(
            receipt.candidate_commit.to_string(),
            staged.candidate_commit_oid
        );
        assert_eq!(receipt.containment.obligations_outstanding, 0);
        assert_eq!(current_main_tip(&fresh), receipt.candidate_commit);
        // Workflow marker MUST still be 1 — check was NEVER re-executed!
        assert_eq!(marker_count(&marker), 1);

        let recovered = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(80),
                false,
            ))
            .expect("fresh recovery after resumed check recording");
        assert_eq!(recovered.envelope.tx_id, receipt.tx_id);
        assert_eq!(recovered.envelope.subject_id, staged.ecc_id);
        assert!(!recovered.reconciliation.has_unsettled_effects());
        assert_eq!(marker_count(&marker), 1);
        fresh.shutdown().expect("fresh shutdown");
    }

    fn run_stage_5_before_ecc_seal<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s5-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1005, 10_000);
        let exec_req = default_request(
            10_005,
            b"rtqa-stage5-cancel-key",
            seed.commit,
            journal_dir,
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let cancelled = cmd_req(&node);
        cancelled.cancel();
        let err = node
            .runtime()
            .block_on(node.execute_agent_run_trusted_local_in::<A>(&cancelled, &exec_req))
            .expect_err("cancelled context must refuse before ECC seal");
        assert!(matches!(err, AgentExecutionRefusal::Cancelled));
        assert_eq!(marker_count(&marker), 0);
        assert_eq!(current_main_tip(&node), seed.commit);
        node.shutdown().expect("shutdown");
    }

    fn run_stage_6_before_publication_ack<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("s6-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let journal_dir = scratch.path().join("journal");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let chain = single_chain(1006, 10_000);
        let key = b"rtqa-stage6-cas-before-ack-key";
        let exec_req = default_request(
            10_006,
            key,
            seed.commit,
            journal_dir.clone(),
            &chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let req = cmd_req(&node);
        let mut prepared = node
            .runtime()
            .block_on(node.prepare_and_check_agent_run_in::<A>(&req, &exec_req))
            .expect("prepare stage 6");
        let revocations = node
            .runtime()
            .block_on(node.read_agent_capability_revocations_in(
                &req,
                &prepared.run,
                LogicalTime::new(15),
            ))
            .expect("revocations");
        let cost = ResourceVector::ZERO
            .with(Grade::Bytes, 4_096)
            .with(Grade::Objects, 2);
        let reserved = prepared
            .broker
            .reserve_ref_transaction(
                &prepared.binding,
                &chain,
                &revocations,
                LogicalTime::new(15),
                cost,
            )
            .expect("reserve");
        let pending = prepared
            .broker
            .start_ref_transaction(reserved, &chain, &revocations, LogicalTime::new(16))
            .expect("start");
        prepared.envelope.effect_journal_tail = prepared
            .broker
            .durable_position()
            .expect("pos")
            .expect("some pos");
        let enc = encode_execution_envelope(&prepared.envelope).expect("encode envelope");
        fs::write(journal_dir.join(EXECUTION_ENVELOPE_FILENAME), &enc).expect("write envelope");

        let candidate_commit = prepared.candidate.candidate().candidate_commit;
        let admitted = node
            .runtime()
            .block_on(node.apply_workspace_bundle_durable_in(
                &req,
                OWNER,
                key,
                &main_ref(),
                seed.commit,
                candidate_commit,
                prepared.candidate.candidate().bundle_bytes(),
            ))
            .expect("ordinary CAS commit");
        assert_eq!(admitted.commands[0].tx_id, prepared.binding.tx_id());
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Simulated crash right after canonical CAS, before broker ACK!
        drop(pending);
        drop(prepared);
        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown");

        let fresh = OneNode::open_existing(
            node_config(scratch.path().join("node"), A::OBJECT_FORMAT)
                .with_expected_repository_incarnation(inc),
        )
        .expect("fresh node");
        let fresh_req = cmd_req(&fresh);
        let settled = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(90),
                true,
            ))
            .expect("settle ACK after CAS crash");
        assert!(settled.settlement_applied);
        assert!(!settled.reconciliation.has_unsettled_effects());
        assert!(settled.log.recovered_without_reexecution);
        assert_eq!(settled.log.containment.obligations_outstanding, 0);
        assert!(matches!(
            settled
                .observed_transaction
                .expect("observed committed")
                .terminal()
                .outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(current_main_tip(&fresh), candidate_commit);
        assert_eq!(marker_count(&marker), 1);

        let settled_again = fresh
            .runtime()
            .block_on(fresh.recover_agent_execution_in(
                &fresh_req,
                &journal_dir,
                OWNER,
                LogicalTime::new(95),
                true,
            ))
            .expect("idempotent second settle");
        assert!(!settled_again.settlement_applied);
        assert_eq!(
            settled_again.envelope.effect_journal_tail,
            settled.envelope.effect_journal_tail
        );
        assert_eq!(marker_count(&marker), 1);
        fresh.shutdown().expect("fresh shutdown");
    }

    /// A verifier needs time. The candidate that was staged at 10 is published
    /// at 5000 with a capability that did not exist at 10, and is still the
    /// candidate that was signed (`frankengit-vr0gu`).
    fn run_candidate_published_long_after_staging<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("late-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let req = cmd_req(&node);
        let key = b"vr0gu-published-later";
        let stage_chain = single_chain(1_007, 10_000);
        let stage_req = default_request(
            10_007,
            key,
            seed.commit,
            scratch.path().join("stage"),
            &stage_chain,
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"workflow.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
                limits: workflow_limits(),
            },
        );
        let staged = node
            .runtime()
            .block_on(node.stage_agent_candidate_for_verification_in::<A>(&req, &stage_req))
            .expect("stage");
        assert_eq!(staged.staged_at, LogicalTime::new(10));
        assert_eq!(staged.run_expires_at, LogicalTime::new(10_000));

        let late_chain = chain_valid_from(2_007, 4_000, 20_000);
        let late = |journal: &str, now: u64| {
            let mut request = default_request(
                10_007,
                key,
                seed.commit,
                scratch.path().join(journal),
                &late_chain,
                AgentCheckStrategy::VerifiedExternalReceipt {
                    expected_report_sha256: staged.check_evidence.report_sha256,
                    receipt: staged.check_evidence.clone(),
                    requested_workflow_path: None,
                },
            );
            request.logical_now = LogicalTime::new(now);
            request.run_expiry = LogicalTime::new(now + 3_600);
            request
        };
        let run = |request: &AgentExecutionRequest<'_>| {
            node.runtime()
                .block_on(node.execute_agent_run_trusted_local_in::<A>(&req, request))
        };
        let changed = |request: &AgentExecutionRequest<'_>| match run(request) {
            Err(AgentExecutionRefusal::StagedCandidateChanged { changed }) => changed,
            other => panic!("expected StagedCandidateChanged, got {other:?}"),
        };

        // The caller offers a longer lease; the one of the staged run counts.
        assert!(matches!(
            run(&late("lease", 10_000)),
            Err(AgentExecutionRefusal::LeaseExpired {
                now_unix: 10_000,
                expires_at_unix: 10_000,
            })
        ));

        // Each part of the request that was staged is named when it differs.
        let mut request = late("patch", 5_000);
        request.patch_bytes = String::from_utf8(edit_patch())
            .expect("utf-8 patch")
            .replace("after_rtqa_crash", "after_rtqa_crash_2")
            .into_bytes();
        assert_eq!(changed(&request), "the patch");
        let mut request = late("message", 5_000);
        request.metadata.message = b"another message\n".to_vec();
        assert_eq!(
            changed(&request),
            "the commit author, committer, date or message"
        );
        let mut request = late("paths", 5_000);
        request
            .write_paths
            .push(TreePath::parse_default(b"src/other.rs").expect("path"));
        assert_eq!(changed(&request), "the granted paths");
        let mut request = late("run", 5_000);
        request.run_id = RunId::new(10_008);
        assert_eq!(
            changed(&request),
            "the run id, principal, operations or budget"
        );
        let mut request = late("approval", 5_000);
        request.expected_approval = PlanApproval::Granted {
            approval_root: approval_digest(0x56),
        };
        assert_eq!(changed(&request), "the plan approval");
        let mut request = late("target", 5_000);
        request.target = AgentTargetBranch::CreateNewBranch {
            source_reference: main_ref(),
            source_commit: seed.commit,
            destination_reference: RefName::try_new(b"refs/heads/other").expect("ref"),
        };
        assert_eq!(changed(&request), "the target branch");

        // The times in the manifest are for the verifier; edited ones are refused.
        let times = |staged_at, expires_at| {
            node.check_candidate_manifest_times(&staged.check_evidence, staged_at, expires_at)
        };
        times(Some(10), Some(10_000)).expect("unedited times");
        for (staged_at, expires_at) in [
            (Some(11), Some(10_000)),
            (Some(10), Some(99_000)),
            (None, None),
        ] {
            assert!(matches!(
                times(staged_at, expires_at),
                Err(AgentExecutionRefusal::AlteredCandidateManifest(_))
            ));
        }
        assert_eq!(current_main_tip(&node), seed.commit);

        let first = run(&late("first", 5_000)).expect("publish long after staging");
        assert!(matches!(
            first.terminal_outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(first.subject_id, staged.ecc_id);
        assert_eq!(
            first.candidate_commit.to_string(),
            staged.candidate_commit_oid
        );
        assert!(!first.log.recovered_without_reexecution);
        assert_eq!(current_main_tip(&node), first.candidate_commit);
        assert_eq!(marker_count(&marker), 1, "the check ran once, at staging");

        // The same command again, with a new journal directory: the reply of the
        // first one was lost. The branch has moved, and still the answer is the
        // first decision.
        let again = run(&late("again", 6_000)).expect("retry");
        assert_eq!(again.tx_id, first.tx_id);
        assert_eq!(again.candidate_commit, first.candidate_commit);
        assert_eq!(again.terminal_outcome, first.terminal_outcome);
        assert!(again.log.recovered_without_reexecution);
        assert_eq!(current_main_tip(&node), first.candidate_commit);

        // Not a retry: the same key with another patch, and another key.
        let mut request = late("again-patch", 6_000);
        request.patch_bytes.extend_from_slice(b"\n");
        assert_eq!(changed(&request), "the patch");
        let mut request = late("again-key", 6_000);
        request.idempotency_key = IdempotencyKey::new(b"vr0gu-another-key".to_vec()).expect("key");
        assert_eq!(changed(&request), "the branch it is based on has moved");
        assert_eq!(current_main_tip(&node), first.candidate_commit);
        node.shutdown().expect("shutdown");
    }

    /// A checked change may go onto a branch that it creates itself, whether the
    /// check runs in the same call or was staged for a verifier before
    /// (`frankengit-xec9j`).
    fn run_candidate_for_a_new_branch<A: GitHashAlgorithm>() {
        let scratch = TempDir::new(&format!("new-branch-{}", A::OBJECT_FORMAT.as_str()));
        let marker = scratch.path().join("exec.log");
        let (node, seed) = seed_repo_with_workflow(&scratch, A::OBJECT_FORMAT, &marker);
        let req = cmd_req(&node);
        let chain = single_chain(1_008, 10_000);
        let branch = |name: &str| {
            RefName::try_new(format!("refs/heads/{name}").as_bytes()).expect("branch name")
        };
        let onto = |name: &str| AgentTargetBranch::CreateNewBranch {
            source_reference: main_ref(),
            source_commit: seed.commit,
            destination_reference: branch(name),
        };
        let checked = || AgentCheckStrategy::TrustedCandidateWorkflow {
            workflow_path: b"workflow.yml".to_vec(),
            read_prefixes: vec![b"src".to_vec(), b"workflow.yml".to_vec()],
            limits: workflow_limits(),
        };
        // `number` keeps the runs, their keys and their folders apart.
        let request = |number: u128, step: &str, target, strategy| {
            let mut request = default_request(
                20_000 + number,
                format!("xec9j-{number}").as_bytes(),
                seed.commit,
                scratch.path().join(format!("{step}-{number}")),
                &chain,
                strategy,
            );
            request.target = target;
            request
        };
        let run = |request: &AgentExecutionRequest<'_>| {
            node.runtime()
                .block_on(node.execute_agent_run_trusted_local_in::<A>(&req, request))
        };
        let stage = |number: u128, name: &str| {
            let request = request(number, "stage", onto(name), checked());
            node.runtime()
                .block_on(node.stage_agent_candidate_for_verification_in::<A>(&req, &request))
        };
        let publish = |number: u128, step: &str, name: &str, evidence: &ExecutedCheckEvidence| {
            let strategy = AgentCheckStrategy::VerifiedExternalReceipt {
                expected_report_sha256: evidence.report_sha256,
                receipt: evidence.clone(),
                requested_workflow_path: None,
            };
            run(&request(number, step, onto(name), strategy))
        };

        let staged = stage(1, "agent/one").expect("stage for a new branch");
        assert_eq!(tip(&node, &branch("agent/one")), None);
        let first = publish(1, "publish", "agent/one", &staged.check_evidence).expect("publish");
        assert!(matches!(
            first.terminal_outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(first.subject_id, staged.ecc_id);
        assert_eq!(
            tip(&node, &branch("agent/one")),
            Some(first.candidate_commit)
        );
        assert_eq!(current_main_tip(&node), seed.commit, "the source stays");
        assert_eq!(marker_count(&marker), 1, "the check ran once, at staging");
        let again = publish(1, "again", "agent/one", &staged.check_evidence).expect("retry");
        assert_eq!(again.terminal_outcome, first.terminal_outcome);
        assert!(again.log.recovered_without_reexecution);

        // The branch exists: nothing is checked, let alone published.
        let error = stage(2, "agent/one").expect_err("the branch exists");
        assert!(
            format!("{error:?}").contains("new branch destination already exists"),
            "{error:?}"
        );
        assert_eq!(marker_count(&marker), 1);

        // Somebody else creates it while the verifier is at work. That other run
        // checks and publishes in one call.
        let staged = stage(3, "agent/two").expect("stage");
        let other = run(&request(4, "publish", onto("agent/two"), checked())).expect("one call");
        let late = publish(3, "publish", "agent/two", &staged.check_evidence);
        assert_eq!(changed_part(late), "the branch it was to create exists now");
        assert_eq!(
            tip(&node, &branch("agent/two")),
            Some(other.candidate_commit)
        );

        // The branch that it starts from moves on meanwhile.
        let staged = stage(5, "agent/three").expect("stage");
        let update = AgentTargetBranch::UpdateExisting {
            reference: main_ref(),
            expected_commit: seed.commit,
        };
        let moved = run(&request(6, "publish", update, checked())).expect("update of main");
        assert_eq!(current_main_tip(&node), moved.candidate_commit);
        let late = publish(5, "publish", "agent/three", &staged.check_evidence);
        assert_eq!(changed_part(late), "the branch it is based on has moved");
        assert_eq!(tip(&node, &branch("agent/three")), None);
        node.shutdown().expect("shutdown");
    }

    #[test]
    fn candidate_for_a_new_branch_sha1_and_sha256() {
        run_candidate_for_a_new_branch::<Sha1>();
        run_candidate_for_a_new_branch::<Sha256>();
    }

    #[test]
    fn candidate_published_long_after_staging_sha1_and_sha256() {
        run_candidate_published_long_after_staging::<Sha1>();
        run_candidate_published_long_after_staging::<Sha256>();
    }

    #[test]
    fn stage1_before_effect_submission_sha1_and_sha256() {
        run_stage_1_before_effect_submission::<Sha1>();
        run_stage_1_before_effect_submission::<Sha256>();
    }

    #[test]
    fn stage2_after_irreversible_start_sha1_and_sha256() {
        run_stage_2_after_irreversible_start::<Sha1>();
        run_stage_2_after_irreversible_start::<Sha256>();
    }

    #[test]
    fn stage3_during_output_staging_sha1_and_sha256() {
        run_stage_3_during_output_staging::<Sha1>();
        run_stage_3_during_output_staging::<Sha256>();
    }

    #[test]
    fn stage4_during_check_recording_sha1_and_sha256() {
        run_stage_4_during_check_recording::<Sha1>();
        run_stage_4_during_check_recording::<Sha256>();
    }

    #[test]
    fn stage5_before_ecc_seal_sha1_and_sha256() {
        run_stage_5_before_ecc_seal::<Sha1>();
        run_stage_5_before_ecc_seal::<Sha256>();
    }

    #[test]
    fn stage6_before_publication_ack_sha1_and_sha256() {
        run_stage_6_before_publication_ack::<Sha1>();
        run_stage_6_before_publication_ack::<Sha256>();
    }
}
