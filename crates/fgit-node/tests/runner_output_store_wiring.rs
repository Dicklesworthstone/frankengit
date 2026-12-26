#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

//! End-to-end integration tests for `frankengit-8j8t`:
//! - Real `fgit_runner::BuildInputCapsule`, `CheckReceipt`, and durable
//!   `fgit_runner::output_store::FileOutputStore` custody wired into `fgit-node`
//!   trusted workflow execution (both SHA-1 and SHA-256).
//! - Non-null canonical 64-hex `build_input_capsule_id` and `check_receipt_id`
//!   in artifact & log provenance manifests and `ArtifactIdentity` metadata,
//!   while keeping `cache_reuse_authorized: false` enforced via
//!   `active_trusted_shell_reuse_policy()`.
//! - Strict `(tenant, repository, incarnation, trust_domain)` isolation between
//!   `Fork` and `TrustedBranch` runs, anti-rollback `OutputStorePin` detection,
//!   tampered blob refusal, symlink traversal refusal, malformed capsule/receipt
//!   ID refusal in `retained.rs`, over-budget refusal, and cancellation cleanup.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_crypto::{DigestAlgorithm, GitObjectKind, git_object_id, sha256_digest};
use fgit_node::{
    NodeConfig, OneNode, TRUSTED_WORKFLOW_ARTIFACT_TRUST, TrustedWorkflowArtifactConfig,
    TrustedWorkflowArtifactSelection, TrustedWorkflowRetainedArtifactInput, TrustedWorkflowRun,
    active_trusted_shell_reuse_policy, open_output_store_custody, output_store_directory,
    output_store_scope, read_output_store_pin,
};
use fgit_object_fabric::artifact::storage::{ArtifactOperation, ArtifactScope, LocalArtifactStore};
use fgit_object_fabric::artifact::{
    ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile,
};
use fgit_resource::kinds::{NetworkPolicy, SandboxProfile};
use fgit_runner::output_store::{FileOutputStore, OutputStoreLimits, OutputStoreRefusal};
use fgit_runner::workflow::WorkflowLimits;
use fgit_runner::{
    CheckOutcome, DeterminismDeclaration, IsolationPolicyRefusal, ResourceMeasurement,
    ReuseDecision, ReuseMiss, RunnerText, TrustDomain, WorkflowStepDeclaration,
};
use fgit_types::{
    DecisionOutcome, Digest, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId, RefName,
    RepositoryId, TenantId,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x42; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x43; 16]);

struct Fixture {
    root: PathBuf,
    node: Option<OneNode>,
    tip: GitOid,
}

impl Fixture {
    fn new(format: GitHashAlgorithm, workflow: &str) -> Self {
        let root = loop {
            let path = std::env::temp_dir().join(format!(
                "fg-runner-output-store-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create fixture dir: {error}"),
            }
        };
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("runs"))
            .expect("create runs dir");
        let source = root.join("source");
        fs::create_dir_all(source.join("refs/heads")).expect("refs/heads");
        fs::write(source.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        fs::write(
            source.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .expect("config");

        let workflow_oid = loose(
            &source,
            format,
            GitObjectKind::Blob,
            "blob",
            workflow.as_bytes(),
        );
        let input_oid = loose(
            &source,
            format,
            GitObjectKind::Blob,
            "blob",
            b"seed-input\n",
        );
        let mut tree = Vec::new();
        for (mode, name, oid) in [
            (b"100644".as_slice(), b"input.txt".as_slice(), input_oid),
            (
                b"100644".as_slice(),
                b"workflow.yml".as_slice(),
                workflow_oid,
            ),
        ] {
            tree.extend_from_slice(mode);
            tree.push(b' ');
            tree.extend_from_slice(name);
            tree.push(0);
            tree.extend_from_slice(oid.as_bytes());
        }
        let tree_oid = loose(&source, format, GitObjectKind::Tree, "tree", &tree);
        let commit_body = format!(
            "tree {tree_oid}\nauthor Capsule <capsule@frankengit.invalid> 1 +0000\n\
             committer Capsule <capsule@frankengit.invalid> 1 +0000\n\nseed\n"
        );
        let tip = loose(
            &source,
            format,
            GitObjectKind::Commit,
            "commit",
            commit_body.as_bytes(),
        );
        fs::write(source.join("refs/heads/main"), format!("{tip}\n")).expect("write main");

        let cfg = NodeConfig::new(root.join("node"), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).expect("init node");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("auth head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring into service");
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &source,
                OWNER,
                b"seed-import",
            ))
            .expect("import source");
        assert!(matches!(
            imported.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        Self {
            root,
            node: Some(node),
            tip,
        }
    }

    fn node(&self) -> &OneNode {
        self.node.as_ref().expect("active node")
    }

    fn private_dir(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create private dir");
        dir
    }

    fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    fn execute(
        &self,
        contract: &TrustedWorkflowArtifactConfig,
        run_id_byte: u8,
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowRun, fgit_node::TrustedWorkflowFailure> {
        self.node()
            .runtime()
            .block_on(self.node().run_trusted_workflow_with_artifacts_in(
                &self.node().request_context(),
                &RefName::try_new(b"refs/heads/main").expect("main ref"),
                b"workflow.yml",
                [run_id_byte; 16],
                &self.runs_dir(),
                &[b"input.txt".to_vec(), b"workflow.yml".to_vec()],
                (None, Some(self.tip)),
                limits,
                Some(contract),
            ))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            let _ = node.shutdown();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn loose(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("objects dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("write loose");
    id
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&raw).expect("32-byte sha256"),
    )
}

#[test]
fn workflow_persists_real_capsule_check_receipt_and_file_output_store_in_sha1_and_sha256() {
    let workflow = "\
name: runner-output-store
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - name: emit
        run: printf 'capsule-verified-payload\\n' > out.bin; printf 'stdout-ok\\n'
";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, workflow);
        let store_root = fixture.private_dir("artifacts");
        let contract = TrustedWorkflowArtifactConfig::new_with_logs(
            store_root.clone(),
            vec![
                TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin")
                    .unwrap(),
            ],
            4096,
            16_384,
        )
        .unwrap();

        let run = fixture
            .execute(&contract, 0x11, WorkflowLimits::default())
            .expect("workflow run must succeed");
        assert!(run.succeeded());
        assert!(run.workspaces_closed);
        assert_eq!(run.artifacts.len(), 1);
        assert_eq!(run.artifact_logs.len(), 1);

        let art = &run.artifacts[0];
        let logs = &run.artifact_logs[0];
        assert_eq!(art.build_input_capsule_id, logs.build_input_capsule_id);
        let capsule_hex = hex(art.build_input_capsule_id.bytes().as_bytes());
        let receipt_hex = hex(art.check_receipt_id.bytes().as_bytes());
        let log_receipt_hex = hex(logs.check_receipt_id.bytes().as_bytes());
        assert_eq!(capsule_hex.len(), 64);
        assert_eq!(receipt_hex.len(), 64);
        assert_eq!(log_receipt_hex.len(), 64);

        // Verify artifact and log provenance JSON manifests carry real non-null IDs
        // while keeping cache_reuse_authorized = false.
        let art_manifest =
            fs::read_to_string(run.run_directory.join("job-000-artifacts.json")).unwrap();
        assert!(art_manifest.contains(&format!("\"build_input_capsule_id\":\"{capsule_hex}\"")));
        assert!(art_manifest.contains(&format!("\"check_receipt_id\":\"{receipt_hex}\"")));
        assert!(art_manifest.contains("\"cache_reuse_authorized\":false"));
        assert!(!art_manifest.contains("\"build_input_capsule_id\":null"));
        assert!(!art_manifest.contains("\"check_receipt_id\":null"));

        let log_manifest = fs::read_to_string(run.run_directory.join("job-000-logs.json")).unwrap();
        assert!(log_manifest.contains(&format!("\"build_input_capsule_id\":\"{capsule_hex}\"")));
        assert!(log_manifest.contains(&format!("\"check_receipt_id\":\"{log_receipt_hex}\"")));
        assert!(log_manifest.contains("\"cache_reuse_authorized\":false"));

        // Verify LocalArtifactStore identity embeds real capsule & check receipt digests.
        let local_store = LocalArtifactStore::open(
            &store_root,
            ArtifactScope::new(
                run.tenant,
                run.repository,
                run.incarnation,
                TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            )
            .unwrap(),
        )
        .unwrap();
        let live = || true;
        let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &live).unwrap();
        let inspected = local_store
            .inspect(&art.outputs[0].artifact_id, &op)
            .unwrap();
        assert_eq!(
            inspected.build_capsule_id(),
            Some(&art.build_input_capsule_id)
        );
        assert_eq!(inspected.check_receipt_id(), Some(&art.check_receipt_id));

        // Verify durable fgit_runner::output_store::FileOutputStore custody & pin!
        let expected_pin = art.output_store_pin.expect("output_store_pin must be set");
        let saved_pin = read_output_store_pin(
            &store_root,
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        )
        .unwrap()
        .expect("custody.pin sidecar must exist");
        assert_eq!(saved_pin, expected_pin);
        assert!(saved_pin.byte_len() > 72);

        let file_store = open_output_store_custody(
            &store_root,
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            Some(saved_pin),
            &live,
        )
        .expect("FileOutputStore must reopen cleanly against saved pin");
        assert_eq!(file_store.pin(), saved_pin);

        // Active trusted-shell policy MUST deny cache reuse even when a receipt
        // is durably retained in FileOutputStore!
        let trust = TrustDomain::new(
            RunnerText::parse("trust_domain", TRUSTED_WORKFLOW_ARTIFACT_TRUST).unwrap(),
        );
        let step = WorkflowStepDeclaration::new(
            RunnerText::parse("step_id", "build").unwrap(),
            DeterminismDeclaration::DeclaredDeterministic,
        )
        .lower();
        let policy = active_trusted_shell_reuse_policy();

        let decision = file_store
            .decide(
                trust,
                &fgit_runner::BuildInputCapsule::new(
                    fgit_runner::Commitment::of_bytes(b"head"),
                    vec![fgit_runner::SourceObject::new(
                        fgit_runner::Commitment::of_bytes(b"src"),
                        3,
                    )],
                    fgit_runner::Commitment::of_bytes(b"lock"),
                    RunnerText::parse("tc", "fgit-trusted-local/v1").unwrap(),
                    fgit_runner::BuildCommand::new(
                        RunnerText::parse("prog", "trusted-workflow-job").unwrap(),
                        vec![],
                    )
                    .unwrap(),
                    vec![],
                )
                .unwrap(),
                &step,
                &policy,
            )
            .unwrap();
        assert!(matches!(
            decision,
            ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::PolicyDenied)
        ));
        // Release the exclusive advisory flock before running the second attempt.
        drop(file_store);

        // Confirm second identical run keeps the same capsule ID & leaves store healthy.
        let run2 = fixture
            .execute(&contract, 0x22, WorkflowLimits::default())
            .expect("second identical run must succeed without conflicting output store");
        assert!(run2.succeeded());
        assert_eq!(
            run2.artifacts[0].build_input_capsule_id,
            art.build_input_capsule_id
        );
        assert_eq!(run2.artifacts[0].output_store_pin, Some(saved_pin));

        // Verify anti-rollback: truncating custody.fgos back to its 72-byte header
        // MUST fail closed with OutputStoreRefusal::CheckpointMismatch!
        let scope = output_store_scope(
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        );
        let journal_path = output_store_directory(&store_root, scope).join("custody.fgos");
        let original_journal = fs::read(&journal_path).unwrap();
        let meta = fs::metadata(&journal_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        fs::write(&journal_path, &original_journal[..72]).unwrap();
        let rollback = open_output_store_custody(
            &store_root,
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            Some(saved_pin),
            &live,
        );
        assert!(matches!(
            rollback,
            Err(OutputStoreRefusal::CheckpointMismatch)
        ));
        fs::write(&journal_path, &original_journal).unwrap();
    }
}

#[test]
fn fork_and_trusted_branch_trust_domains_are_strictly_isolated_with_clean_same_domain_twin() {
    let producer_wf = "\
name: produce
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'branch-secret-or-fork-data\\n' > artifact.txt
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, producer_wf);
    let store_root = fixture.private_dir("artifacts");

    let fork_cfg = TrustedWorkflowArtifactConfig::new(
        store_root.clone(),
        vec![
            TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"artifact.txt")
                .unwrap(),
        ],
        4096,
        16_384,
    )
    .unwrap()
    .with_trust_domain("fork-pr-untrusted-v1")
    .unwrap();

    let fork_run = fixture
        .execute(&fork_cfg, 0x31, WorkflowLimits::default())
        .expect("fork workflow succeeds in its own isolated trust domain");
    let fork_art = &fork_run.artifacts[0];
    let fork_pin = fork_art.output_store_pin.expect("fork pin");

    // 1. Trusted branch CANNOT open the fork FileOutputStore under its own OutputStoreScope!
    let fork_scope = output_store_scope(
        fork_run.tenant,
        fork_run.repository,
        fork_run.incarnation,
        "fork-pr-untrusted-v1",
    );
    let trusted_scope = output_store_scope(
        fork_run.tenant,
        fork_run.repository,
        fork_run.incarnation,
        "trusted-branch-main-v1",
    );
    assert_ne!(fork_scope, trusted_scope);
    let fork_journal = output_store_directory(&store_root, fork_scope).join("custody.fgos");
    let cross_open = FileOutputStore::open(
        &fork_journal,
        trusted_scope,
        OutputStoreLimits::default(),
        None,
        &|| true,
    );
    assert!(matches!(cross_open, Err(OutputStoreRefusal::ScopeMismatch)));

    // 2. Trusted branch consumer CANNOT read a fork retained artifact input!
    let consumer_wf = "\
name: consume
on: push
jobs:
  verify:
    runs-on: fgit-trusted-local
    steps:
      - run: cat .fgit-artifacts/in.txt > verified.txt
";
    let consumer_fixture = Fixture::new(GitHashAlgorithm::Sha256, consumer_wf);
    // Use the SAME fixture node (same tenant/repo/incarnation) for the retained consumer check!
    drop(consumer_fixture);
    let retained_input = TrustedWorkflowRetainedArtifactInput::new(
        b"workflow.yml",
        "build",
        fork_art.manifest_id,
        fork_art.outputs[0].artifact_id,
        b"artifact.txt",
        b"copied.txt",
    )
    .unwrap();
    let cross_domain_consumer = TrustedWorkflowArtifactConfig::new_with_retained_inputs(
        store_root.clone(),
        vec![],
        4096,
        16_384,
        false,
        vec![retained_input.clone()],
        4096,
    )
    .unwrap()
    .with_trust_domain("trusted-branch-main-v1")
    .unwrap();
    let denied = fixture
        .execute(&cross_domain_consumer, 0x32, WorkflowLimits::default())
        .expect("execution reports job refusal rather than panicking");
    assert!(
        !denied.succeeded(),
        "trusted branch MUST refuse reading fork retained artifact"
    );

    // 3. Paired permitted twin: SAME trust domain succeeds cleanly and preserves exact capsule/receipt!
    let same_domain_consumer = TrustedWorkflowArtifactConfig::new_with_retained_inputs(
        store_root.clone(),
        vec![],
        4096,
        16_384,
        false,
        vec![retained_input],
        4096,
    )
    .unwrap()
    .with_trust_domain("fork-pr-untrusted-v1")
    .unwrap();
    let allowed = fixture
        .execute(&same_domain_consumer, 0x33, WorkflowLimits::default())
        .expect("same-domain retained delivery must succeed");
    assert!(allowed.succeeded());
    let delivered = &allowed.artifact_inputs[0].inputs[0];
    let prov = delivered
        .retained_producer
        .as_ref()
        .expect("retained provenance");
    assert_eq!(prov.build_input_capsule_id, fork_art.build_input_capsule_id);
    assert_eq!(prov.check_receipt_id, fork_art.check_receipt_id);
    assert_eq!(
        read_output_store_pin(
            &store_root,
            fork_run.tenant,
            fork_run.repository,
            fork_run.incarnation,
            "fork-pr-untrusted-v1"
        )
        .unwrap(),
        Some(fork_pin)
    );
}

#[test]
fn tampered_blob_malformed_retained_capsule_symlink_and_over_budget_fail_closed() {
    let workflow = "\
name: tamper-and-refusal
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'authentic-bytes\\n' > out.bin
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, workflow);
    let store_root = fixture.private_dir("artifacts");
    let contract = TrustedWorkflowArtifactConfig::new(
        store_root.clone(),
        vec![TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin").unwrap()],
        4096,
        16_384,
    )
    .unwrap();
    let run = fixture
        .execute(&contract, 0x41, WorkflowLimits::default())
        .expect("baseline run");
    assert!(run.succeeded());
    let produced = &run.artifacts[0];
    let scope = ArtifactScope::new(
        run.tenant,
        run.repository,
        run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
    )
    .unwrap();
    let local_store = LocalArtifactStore::open(&store_root, scope.clone()).unwrap();
    let live = || true;
    let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &live).unwrap();

    // 1. Bit-flipped stored output blob MUST fail closed on read/export!
    let scope_dir = store_root.join(format!(
        "scope-{}",
        hex(scope.commitment().bytes().as_bytes())
    ));
    let blob_path = scope_dir.join(hex(produced.outputs[0].artifact_id.bytes().as_bytes()));
    let original = fs::read(&blob_path).unwrap();
    let mut tampered = original.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    fs::write(&blob_path, &tampered).unwrap();
    assert!(
        local_store
            .read_payload(&produced.outputs[0].artifact_id, &op)
            .is_err(),
        "bit-flipped artifact blob MUST fail closed"
    );
    fs::write(&blob_path, &original).unwrap();
    let (_, clean_bytes) = local_store
        .read_payload(&produced.outputs[0].artifact_id, &op)
        .expect("restored blob succeeds");
    assert_eq!(clean_bytes, b"authentic-bytes\n");

    // 2. Malformed / null build_input_capsule_id in a retained manifest MUST fail closed!
    let bad_manifest = br#"{"type":"trusted_workflow_artifact_provenance","schema_version":1,"producer":{},"attempt_sha256":"0000000000000000000000000000000000000000000000000000000000000000","workflow_source_sha256":"0000000000000000000000000000000000000000000000000000000000000000","workflow_graph_sha256":"0000000000000000000000000000000000000000000000000000000000000000","job_id_hex":"6275696c64","build_input_capsule_id":"NOT-VALID-HEX","check_receipt_id":null,"cache_reuse_authorized":false,"job_success_asserted":false,"outputs":[]}"#;
    let bad_id = ArtifactIdentity::new(
        digest(bad_manifest),
        bad_manifest.len() as u64,
        MediaType::parse("application/json").unwrap(),
        ArtifactPayloadKind::Provenance,
        None,
        None,
        None,
        RetentionProfile::HotEphemeral { ttl_seconds: 86400 },
    );
    let stage_path = fixture.root.join("bad-manifest.stage");
    fs::write(&stage_path, bad_manifest).unwrap();
    let mut stage_file = fs::File::open(&stage_path).unwrap();
    local_store.put(&bad_id, &mut stage_file, &op).unwrap();

    let bad_retained = TrustedWorkflowRetainedArtifactInput::new(
        b"workflow.yml",
        "build",
        *bad_id.artifact_id(),
        produced.outputs[0].artifact_id,
        b"out.bin",
        b"malformed.bin",
    )
    .unwrap();
    let bad_cfg = TrustedWorkflowArtifactConfig::new_with_retained_inputs(
        store_root.clone(),
        vec![],
        4096,
        16_384,
        false,
        vec![bad_retained],
        4096,
    )
    .unwrap();
    let bad_run = fixture
        .execute(&bad_cfg, 0x42, WorkflowLimits::default())
        .expect("run records refusal");
    assert!(
        !bad_run.succeeded(),
        "malformed build_input_capsule_id / null check_receipt_id in retained.rs MUST fail closed"
    );

    // 3. Symlink path traversal in output selection is refused cleanly.
    assert!(TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"../escape").is_err());

    // 4. Over-budget output fails closed and leaves a fresh artifact root completely untouched.
    let tiny_root = fixture.private_dir("tiny-artifacts");
    let over_budget_cfg = TrustedWorkflowArtifactConfig::new(
        tiny_root.clone(),
        vec![TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin").unwrap()],
        4,
        4,
    )
    .unwrap();
    let over_run = fixture
        .execute(&over_budget_cfg, 0x43, WorkflowLimits::default())
        .expect("over-budget execution settles cleanly");
    assert!(!over_run.succeeded());
    assert!(over_run.workspaces_closed);
    assert_eq!(fs::read_dir(&tiny_root).unwrap().count(), 0);

    // 5. Mid-step timeout/cancellation leaves zero orphaned staging files and zero receipts.
    let cancel_wf = "\
name: cancel-cleanup
on: push
jobs:
  slow:
    runs-on: fgit-trusted-local
    steps:
      - run: while true; do true; done
";
    let cancel_fixture = Fixture::new(GitHashAlgorithm::Sha256, cancel_wf);
    let cancel_root = cancel_fixture.private_dir("cancel-artifacts");
    let cancel_cfg = TrustedWorkflowArtifactConfig::new(
        cancel_root.clone(),
        vec![TrustedWorkflowArtifactSelection::new(b"workflow.yml", "slow", b"out.bin").unwrap()],
        4096,
        16_384,
    )
    .unwrap();
    let mut tight = WorkflowLimits::default();
    tight.step_timeout = Duration::from_millis(80);
    tight.run_timeout = Duration::from_secs(30);
    let cancelled = cancel_fixture
        .execute(&cancel_cfg, 0x44, tight)
        .expect("cancelled workflow settles cleanly");
    assert!(!cancelled.succeeded());
    assert!(cancelled.artifacts.is_empty());
    assert!(
        !cancelled
            .run_directory
            .join("job-000-artifacts.json")
            .exists()
    );
    assert!(
        !fs::read_dir(&cancelled.run_directory)
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".pending")
            })
    );
    assert_eq!(fs::read_dir(&cancel_root).unwrap().count(), 0);
}

#[test]
fn trusted_workflow_emits_honest_unsandboxed_receipt_with_real_process_metrics_and_not_measured_fields()
 {
    let workflow = "\
name: receipt-truth
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - name: burn-and-emit
        run: |
          i=0
          while [ \"$i\" -lt 200 ]; do i=$((i + 1)); done
          printf 'tiny-payload-17b!' > out.bin
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha1, workflow);
    let artifact_root = fixture.private_dir("receipt-truth-artifacts");
    let selection =
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin").unwrap();
    let cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        artifact_root.clone(),
        vec![selection],
        16_384,
        65_536,
    )
    .unwrap();
    let run = fixture
        .execute(&cfg, 0x77, WorkflowLimits::default())
        .expect("trusted workflow run completes");
    assert!(run.succeeded());
    assert_eq!(run.artifacts.len(), 1);
    assert_eq!(run.artifacts[0].outputs[0].payload_bytes, 17);

    let store = open_output_store_custody(
        &artifact_root,
        run.tenant,
        run.repository,
        run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        None,
        &|| true,
    )
    .expect("open output store custody with v2 trusted-host receipt");
    let trust = TrustDomain::new(
        RunnerText::parse("trust_domain", TRUSTED_WORKFLOW_ARTIFACT_TRUST).unwrap(),
    );
    let step = WorkflowStepDeclaration::new(
        RunnerText::parse("step_id", "build").unwrap(),
        DeterminismDeclaration::DeclaredDeterministic,
    )
    .lower();
    let capsule_commitment =
        fgit_runner::Commitment::try_from_digest(run.artifacts[0].build_input_capsule_id)
            .expect("sha256 capsule digest");
    let retained = store
        .retained_execution_by_commitment(&trust, capsule_commitment, &step)
        .expect("lookup retained trusted-host execution")
        .expect("retained trusted-host execution present in output store");
    let receipt = retained.receipt();
    assert_eq!(
        receipt.evidence().id().as_internal_object_id().digest(),
        run.artifacts[0].check_receipt_id.bytes()
    );

    // 1. Honest isolation & network declarations — never ProcessIsolated / Denied.
    assert_eq!(
        receipt.sandbox_profile(),
        SandboxProfile::UnsandboxedTrustedHost
    );
    assert_eq!(receipt.network_policy(), NetworkPolicy::Unrestricted);
    assert!(!receipt.is_isolated());

    // 2. Policy requiring isolation refuses this trusted-host receipt.
    assert_eq!(
        receipt.require_isolation(NetworkPolicy::Denied),
        Err(IsolationPolicyRefusal::UnsandboxedExecution {
            profile: SandboxProfile::UnsandboxedTrustedHost,
        })
    );

    // 3. Unmeasured dimensions are NotMeasured — never 0 and never copied from payload bytes.
    let usage = receipt.usage();
    assert_eq!(usage.network_bytes, ResourceMeasurement::NotMeasured);
    assert_eq!(usage.disk_bytes, ResourceMeasurement::NotMeasured);
    assert_eq!(usage.processes, ResourceMeasurement::NotMeasured);

    // 4. Real platform measurements: wall time and kernel child CPU time are measured,
    //    and memory_bytes is either NotMeasured or a real KiB-aligned VmHWM (never 17!).
    assert!(usage.wall_clock_millis.is_measured());
    assert!(usage.cpu_micros.is_measured());
    if let ResourceMeasurement::Measured(mem) = usage.memory_bytes {
        assert_ne!(mem, 17, "memory_bytes must never copy payload disk bytes");
        assert_eq!(mem % 1024, 0, "VmHWM must be KiB-aligned");
    }
}

#[test]
fn output_store_rotates_segments_past_entry_limit_and_keeps_archived_receipts_inspectable() {
    let workflow = "\
name: rotate-segments
on: push
jobs:
  j1:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'payload-1\\n' > out1.txt
  j2:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'payload-2\\n' > out2.txt
  j3:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'payload-3\\n' > out3.txt
  j4:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'payload-4\\n' > out4.txt
  j5:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'payload-5\\n' > out5.txt
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, workflow);
    let selections = vec![
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j1", b"out1.txt").unwrap(),
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j2", b"out2.txt").unwrap(),
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j3", b"out3.txt").unwrap(),
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j4", b"out4.txt").unwrap(),
        TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j5", b"out5.txt").unwrap(),
    ];

    let rotated_root = fixture.private_dir("rotated-artifacts");
    let rotated_cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        rotated_root.clone(),
        selections.clone(),
        4096,
        65_536,
    )
    .unwrap()
    .with_output_store_max_entries(2)
    .unwrap();
    let run = fixture
        .execute(&rotated_cfg, 0x81, WorkflowLimits::default())
        .expect("5-job run crossing entry limit twice must succeed");
    assert!(run.succeeded());
    assert_eq!(run.artifacts.len(), 5);
    for saved in &run.artifacts {
        assert!(saved.output_store_pin.is_some());
        assert!(saved.output_store_omitted_reason.is_none());
    }

    let scope = output_store_scope(
        run.tenant,
        run.repository,
        run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
    );
    let store_dir = output_store_directory(&rotated_root, scope);
    for name in [
        "custody.fgos",
        "custody.pin",
        "custody.chain",
        "custody.seg-000001.fgos",
        "custody.seg-000001.pin",
        "custody.seg-000002.fgos",
        "custody.seg-000002.pin",
    ] {
        let path = store_dir.join(name);
        let meta = fs::metadata(&path).unwrap_or_else(|e| panic!("missing {name}: {e}"));
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{name}");
    }

    // Every job's CheckReceipt (including archived segments 1 and 2 as well as active segment 3)
    // remains verifiable through find_retained_execution_by_receipt_digest.
    for saved in &run.artifacts {
        let found = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &rotated_root,
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            saved.check_receipt_id,
            &|| true,
        )
        .expect("receipt lookup across active + archived segments")
        .expect("receipt must be found");
        assert_eq!(
            found
                .receipt()
                .evidence()
                .id()
                .as_internal_object_id()
                .digest(),
            saved.check_receipt_id.bytes()
        );
    }

    // Tampering with an archived segment fails closed rather than silently skipping it.
    let seg1_path = store_dir.join("custody.seg-000001.fgos");
    let seg1_orig = fs::read(&seg1_path).unwrap();
    let mut seg1_bad = seg1_orig.clone();
    *seg1_bad.last_mut().unwrap() ^= 0x01;
    fs::write(&seg1_path, &seg1_bad).unwrap();
    let tampered = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
        &rotated_root,
        run.tenant,
        run.repository,
        run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        run.artifacts[0].check_receipt_id,
        &|| true,
    );
    assert!(matches!(tampered, Err(OutputStoreRefusal::CorruptJournal)));
    fs::write(&seg1_path, &seg1_orig).unwrap();

    // Paired empty-root twin: exact same workflow succeeds on a clean empty root.
    let twin_root = fixture.private_dir("empty-twin-artifacts");
    let twin_cfg =
        TrustedWorkflowArtifactConfig::new_with_logs(twin_root, selections, 4096, 65_536).unwrap();
    let twin = fixture
        .execute(&twin_cfg, 0x82, WorkflowLimits::default())
        .expect("empty-root twin must succeed");
    assert!(twin.succeeded());
    assert_eq!(twin.artifacts.len(), 5);
    for (rotated_art, twin_art) in run.artifacts.iter().zip(twin.artifacts.iter()) {
        assert_eq!(
            rotated_art.outputs[0].payload_sha256,
            twin_art.outputs[0].payload_sha256
        );
    }
}

#[test]
fn damaged_output_store_omits_record_non_fatally_while_reuse_off_and_quarantine_recovers() {
    let workflow = "\
name: damaged-store-recovery
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'good-output\\n' > out.bin; printf 'good-log\\n'
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, workflow);
    let store_root = fixture.private_dir("damaged-artifacts");
    let artifact_cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        store_root.clone(),
        vec![TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin").unwrap()],
        4096,
        16_384,
    )
    .unwrap();
    let baseline = fixture
        .execute(&artifact_cfg, 0x91, WorkflowLimits::default())
        .expect("baseline run");
    assert!(baseline.succeeded());
    assert!(baseline.artifacts[0].output_store_pin.is_some());

    // Corrupt custody.fgos in place.
    let scope = output_store_scope(
        baseline.tenant,
        baseline.repository,
        baseline.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
    );
    let store_dir = output_store_directory(&store_root, scope);
    let journal_path = store_dir.join("custody.fgos");
    let mut bad_bytes = fs::read(&journal_path).unwrap();
    *bad_bytes.last_mut().unwrap() ^= 0xff;
    fs::write(&journal_path, &bad_bytes).unwrap();

    // 1. Artifact + log run against damaged store MUST STILL SUCCEED while reuse is off,
    //    reporting output_store_record_missing + reason in run JSON and job receipt.
    let degraded = fixture
        .execute(&artifact_cfg, 0x92, WorkflowLimits::default())
        .expect("damaged output store must not turn a successful job into a failed one");
    assert!(degraded.succeeded());
    assert_eq!(degraded.artifacts.len(), 1);
    assert!(degraded.artifacts[0].output_store_pin.is_none());
    let reason = degraded.artifacts[0]
        .output_store_omitted_reason
        .as_deref()
        .expect("omitted reason must be reported");
    assert!(reason.contains("CorruptJournal"), "{reason}");
    assert!(reason.contains("quarantine-output-store"), "{reason}");
    let run_json = degraded.to_json();
    assert!(run_json.contains("\"output_store_record_missing\":true"));
    assert!(run_json.contains("CorruptJournal"));
    let receipt_json =
        fs::read_to_string(degraded.run_directory.join("job-000-artifacts.json")).unwrap();
    assert!(receipt_json.contains("\"output_store_record_missing\":true"));
    assert!(receipt_json.contains("CorruptJournal"));

    // 2. Logs-only run against the same damaged store MUST ALSO SUCCEED and report why.
    let logs_only_cfg =
        TrustedWorkflowArtifactConfig::new_with_logs(store_root.clone(), vec![], 4096, 16_384)
            .unwrap();
    let degraded_logs = fixture
        .execute(&logs_only_cfg, 0x93, WorkflowLimits::default())
        .expect("logs-only run against damaged store must still succeed");
    assert!(degraded_logs.succeeded());
    assert_eq!(degraded_logs.artifact_logs.len(), 1);
    assert!(degraded_logs.artifact_logs[0].output_store_pin.is_none());
    assert!(
        degraded_logs.artifact_logs[0]
            .output_store_omitted_reason
            .as_deref()
            .is_some_and(|r| r.contains("CorruptJournal"))
    );
    let log_receipt_json =
        fs::read_to_string(degraded_logs.run_directory.join("job-000-logs.json")).unwrap();
    assert!(log_receipt_json.contains("\"output_store_record_missing\":true"));

    // 3. Quarantine the damaged store without deleting any files, then recover cleanly.
    let quarantined = TrustedWorkflowArtifactConfig::quarantine_damaged_output_store(
        &store_root,
        baseline.tenant,
        baseline.repository,
        baseline.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
    )
    .expect("quarantine succeeds")
    .expect("damaged store directory was moved aside");
    assert!(!store_dir.exists());
    assert_eq!(
        fs::read(quarantined.join("custody.fgos")).unwrap(),
        bad_bytes
    );

    let recovered = fixture
        .execute(&artifact_cfg, 0x94, WorkflowLimits::default())
        .expect("run after quarantine starts a fresh healthy output store");
    assert!(recovered.succeeded());
    assert!(recovered.artifacts[0].output_store_pin.is_some());
    assert!(recovered.artifacts[0].output_store_omitted_reason.is_none());
    assert!(!recovered.to_json().contains("output_store_record_missing"));
}

#[test]
fn failed_job_with_selected_artifact_reports_failed_not_refused_and_preserves_output() {
    let workflow = "\
name: failed-with-artifact
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'failure-diag\\n' > diag.bin; exit 7
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, workflow);
    let store_root = fixture.private_dir("failed-artifacts");
    let cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        store_root.clone(),
        vec![TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"diag.bin").unwrap()],
        4096,
        16_384,
    )
    .unwrap();
    let run = fixture
        .execute(&cfg, 0x95, WorkflowLimits::default())
        .expect("failed job settles cleanly");
    assert!(!run.succeeded());
    assert_eq!(
        run.execution.jobs[0].outcome,
        fgit_runner::workflow::JobOutcome::Failed
    );
    assert_eq!(run.artifacts.len(), 1);
    assert!(run.artifacts[0].output_store_pin.is_none());
    assert!(run.artifacts[0].output_store_omitted_reason.is_none());
    assert_eq!(run.artifact_logs.len(), 1);

    let local_store = LocalArtifactStore::open(
        &store_root,
        ArtifactScope::new(
            run.tenant,
            run.repository,
            run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        )
        .unwrap(),
    )
    .unwrap();
    let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &|| true).unwrap();
    let (_, bytes) = local_store
        .read_payload(&run.artifacts[0].outputs[0].artifact_id, &op)
        .expect("saved artifact from failed job remains readable");
    assert_eq!(bytes, b"failure-diag\n");
}

#[test]
fn concurrent_long_run_does_not_block_inspect_or_second_run_and_cut_rotation_recovers() {
    // Part 1 (DEFECT 5): a workflow run whose first job finishes quickly and
    // whose second job sleeps releases custody locks between jobs so:
    //  - concurrent find_retained_execution_by_receipt_digest succeeds;
    //  - a second concurrent workflow run succeeds and persists its record;
    //  - both twins after the long run ends also succeed.
    let workflow = "\
name: two-phase
on: push
jobs:
  quick:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'quick-payload\\n' > out.bin
  slow:
    needs: quick
    runs-on: fgit-trusted-local
    steps:
      - run: sleep 2; printf 'slow-payload\\n' > slow.bin
";
    let fixture = Fixture::new(GitHashAlgorithm::Sha256, workflow);
    let store_root = fixture.private_dir("concurrent-artifacts");
    let first_cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        store_root.clone(),
        vec![
            TrustedWorkflowArtifactSelection::new(b"workflow.yml", "quick", b"out.bin").unwrap(),
            TrustedWorkflowArtifactSelection::new(b"workflow.yml", "slow", b"slow.bin").unwrap(),
        ],
        4096,
        32_768,
    )
    .unwrap();
    let baseline = fixture
        .execute(&first_cfg, 0xa1, WorkflowLimits::default())
        .expect("baseline run must succeed");
    assert!(baseline.succeeded());
    let baseline_receipt = baseline.artifacts[0].check_receipt_id;

    // Start a second run on a separate thread while concurrently inspecting and
    // recording a third run against the exact same artifact store root.
    let node_ref = fixture.node();
    let runs_dir = fixture.runs_dir();
    let tip = fixture.tip;
    let tenant = baseline.tenant;
    let repo = baseline.repository;
    let inc = baseline.incarnation;
    let cfg_a = first_cfg.clone();
    let cfg_b =
        TrustedWorkflowArtifactConfig::new_with_logs(store_root.clone(), vec![], 4096, 32_768)
            .unwrap();
    std::thread::scope(|s| {
        let long_handle = s.spawn(|| {
            node_ref
                .runtime()
                .block_on(node_ref.run_trusted_workflow_with_artifacts_in(
                    &node_ref.request_context(),
                    &RefName::try_new(b"refs/heads/main").expect("main ref"),
                    b"workflow.yml",
                    [0xa2; 16],
                    &runs_dir,
                    &[b"input.txt".to_vec(), b"workflow.yml".to_vec()],
                    (None, Some(tip)),
                    WorkflowLimits::default(),
                    Some(&cfg_a),
                ))
        });
        std::thread::sleep(Duration::from_millis(600));
        let inspected = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &store_root,
            tenant,
            repo,
            inc,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            baseline_receipt,
            &|| true,
        )
        .expect("inspect while long run is sleeping must not fail with LockUnavailable");
        assert!(
            inspected.is_some(),
            "older receipt must be found during long run"
        );

        let concurrent = node_ref
            .runtime()
            .block_on(node_ref.run_trusted_workflow_with_artifacts_in(
                &node_ref.request_context(),
                &RefName::try_new(b"refs/heads/main").expect("main ref"),
                b"workflow.yml",
                [0xa3; 16],
                &runs_dir,
                &[b"input.txt".to_vec(), b"workflow.yml".to_vec()],
                (None, Some(tip)),
                WorkflowLimits::default(),
                Some(&cfg_b),
            ))
            .expect("concurrent second run must succeed");
        assert!(concurrent.succeeded());
        for log in &concurrent.artifact_logs {
            assert!(
                log.output_store_omitted_reason.is_none(),
                "concurrent run must not lose its output-store record: {:?}",
                log.output_store_omitted_reason
            );
            assert!(log.output_store_pin.is_some());
        }

        let long_run = long_handle
            .join()
            .expect("long run thread panicked")
            .expect("long run must succeed");
        assert!(long_run.succeeded());
        for art in &long_run.artifacts {
            assert!(
                art.output_store_omitted_reason.is_none(),
                "long run must not lose records: {:?}",
                art.output_store_omitted_reason
            );
        }
    });

    // Part 2 (DEFECT 6): deterministic automatic recovery across Cut A, Cut B,
    // Cut C, and control, while genuine rollback still fails closed.
    let rot_workflow = "\
name: rot-cuts
on: push
jobs:
  j1:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'j1\\n' > j1.bin
  j2:
    needs: j1
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'j2\\n' > j2.bin
";
    let rot_fixture = Fixture::new(GitHashAlgorithm::Sha256, rot_workflow);
    let make_store_with_rotation = |label: &str,
                                    run_byte: u8|
     -> (PathBuf, PathBuf, Digest, TrustedWorkflowRun) {
        let root = rot_fixture.private_dir(label);
        let cfg = TrustedWorkflowArtifactConfig::new_with_logs(
            root.clone(),
            vec![
                TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j1", b"j1.bin").unwrap(),
                TrustedWorkflowArtifactSelection::new(b"workflow.yml", "j2", b"j2.bin").unwrap(),
            ],
            4096,
            32_768,
        )
        .unwrap()
        .with_output_store_max_entries(1)
        .unwrap();
        let r = rot_fixture
            .execute(&cfg, run_byte, WorkflowLimits::default())
            .expect("seed rotation");
        assert!(r.succeeded());
        assert!(
            r.artifacts
                .iter()
                .all(|a| a.output_store_omitted_reason.is_none())
        );
        let scope = output_store_scope(
            r.tenant,
            r.repository,
            r.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        );
        let dir = output_store_directory(&root, scope);
        let first_receipt = r.artifacts[0].check_receipt_id;
        (root, dir, first_receipt, r)
    };

    // Cut A: seg-000001.fgos + seg-000001.pin exist, custody.pin == seg-000001.pin,
    //        custody.chain absent and custody.fgos absent (killed right after rename).
    let (root_a, dir_a, first_rec_a, run_a) = make_store_with_rotation("cut-a", 0xb1);
    fs::remove_file(dir_a.join("custody.fgos")).unwrap();
    fs::remove_file(dir_a.join("custody.chain")).unwrap();
    fs::copy(
        dir_a.join("custody.seg-000001.pin"),
        dir_a.join("custody.pin"),
    )
    .unwrap();
    // Even before a writer runs, read-only inspect finds the archived receipt!
    assert!(
        TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &root_a,
            run_a.tenant,
            run_a.repository,
            run_a.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            first_rec_a,
            &|| true,
        )
        .expect("inspect at Cut A succeeds")
        .is_some()
    );
    let cfg_a2 = TrustedWorkflowArtifactConfig::new_with_logs(root_a.clone(), vec![], 4096, 32_768)
        .unwrap()
        .with_output_store_max_entries(1)
        .unwrap();
    let next_a = rot_fixture
        .execute(&cfg_a2, 0xb2, WorkflowLimits::default())
        .unwrap();
    assert!(next_a.succeeded());
    assert!(
        next_a
            .artifact_logs
            .iter()
            .all(|l| l.output_store_omitted_reason.is_none())
    );
    assert!(dir_a.join("custody.chain").is_file());
    assert!(dir_a.join("custody.fgos").is_file());
    assert!(
        TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &root_a,
            run_a.tenant,
            run_a.repository,
            run_a.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            first_rec_a,
            &|| true,
        )
        .expect("inspect after Cut A recovery succeeds")
        .is_some()
    );

    // Cut B: custody.chain written, fresh 72-byte header-only custody.fgos created,
    //        custody.pin still holds seg-000001.pin (killed before new pin written).
    let (root_b, dir_b, first_rec_b, run_b) = make_store_with_rotation("cut-b", 0xb3);
    let header_only = fs::read(dir_b.join("custody.fgos")).unwrap()[..72].to_vec();
    fs::write(dir_b.join("custody.fgos"), header_only).unwrap();
    fs::copy(
        dir_b.join("custody.seg-000001.pin"),
        dir_b.join("custody.pin"),
    )
    .unwrap();
    assert!(
        TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &root_b,
            run_b.tenant,
            run_b.repository,
            run_b.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            first_rec_b,
            &|| true,
        )
        .expect("inspect at Cut B succeeds")
        .is_some()
    );
    let cfg_b2 = TrustedWorkflowArtifactConfig::new_with_logs(root_b.clone(), vec![], 4096, 32_768)
        .unwrap()
        .with_output_store_max_entries(1)
        .unwrap();
    let next_b = rot_fixture
        .execute(&cfg_b2, 0xb4, WorkflowLimits::default())
        .unwrap();
    assert!(next_b.succeeded());
    assert!(
        next_b
            .artifact_logs
            .iter()
            .all(|l| l.output_store_omitted_reason.is_none())
    );
    assert!(
        TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &root_b,
            run_b.tenant,
            run_b.repository,
            run_b.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            first_rec_b,
            &|| true,
        )
        .expect("inspect after Cut B recovery succeeds")
        .is_some()
    );

    // Negative twin: genuine rollback (custody.fgos truncated to header-only when
    // custody.pin does NOT match custody.chain tip) MUST STILL fail closed!
    let (root_neg, dir_neg, _, _) = make_store_with_rotation("cut-neg", 0xb5);
    let header_only_neg = fs::read(dir_neg.join("custody.fgos")).unwrap()[..72].to_vec();
    fs::write(dir_neg.join("custody.fgos"), header_only_neg).unwrap();
    // custody.pin still points to the NON-EMPTY active segment (not seg-000001.pin)!
    let cfg_neg2 = TrustedWorkflowArtifactConfig::new_with_logs(root_neg, vec![], 4096, 32_768)
        .unwrap()
        .with_output_store_max_entries(1)
        .unwrap();
    let next_neg = rot_fixture
        .execute(&cfg_neg2, 0xb6, WorkflowLimits::default())
        .unwrap();
    assert!(next_neg.succeeded());
    assert!(
        next_neg.artifact_logs[0]
            .output_store_omitted_reason
            .as_deref()
            .is_some_and(|r| r.contains("CheckpointMismatch")),
        "genuine active-journal truncation must still fail closed with CheckpointMismatch: {:?}",
        next_neg.artifact_logs[0].output_store_omitted_reason
    );
}

#[test]
fn companion_log_and_failed_job_check_receipts_are_retained_and_tamper_checked() {
    // 1. Successful job capturing BOTH a selected output and logs (doa10 point 2):
    //    both the artifact receipt and the distinct companion log receipt must be
    //    inspectable through find_retained_execution_by_receipt_digest.
    let ok_workflow = "\
name: artifact-and-log
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'artifact-bytes\\n' > out.bin; printf 'log-bytes\\n'
";
    let ok_fixture = Fixture::new(GitHashAlgorithm::Sha256, ok_workflow);
    let ok_root = ok_fixture.private_dir("ok-both");
    let ok_sel = TrustedWorkflowArtifactSelection::new(b"workflow.yml", "build", b"out.bin")
        .expect("selection");
    let ok_cfg =
        TrustedWorkflowArtifactConfig::new_with_logs(ok_root.clone(), vec![ok_sel], 4096, 32_768)
            .unwrap();
    let ok_run = ok_fixture
        .execute(&ok_cfg, 0xc1, WorkflowLimits::default())
        .expect("successful run with artifact and logs");
    assert!(ok_run.succeeded());
    assert_eq!(ok_run.artifacts.len(), 1);
    assert_eq!(ok_run.artifact_logs.len(), 1);
    assert_ne!(
        ok_run.artifacts[0].check_receipt_id, ok_run.artifact_logs[0].check_receipt_id,
        "artifact and companion log receipts carry distinct output bindings"
    );
    for (label, digest) in [
        ("artifact", ok_run.artifacts[0].check_receipt_id),
        ("companion_log", ok_run.artifact_logs[0].check_receipt_id),
    ] {
        let found = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &ok_root,
            ok_run.tenant,
            ok_run.repository,
            ok_run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            digest,
            &|| true,
        )
        .unwrap_or_else(|e| panic!("{label} receipt lookup failed: {e}"))
        .unwrap_or_else(|| panic!("{label} receipt missing from custody"));
        assert_eq!(
            found.receipt().outcome(),
            CheckOutcome::Succeeded,
            "{label}"
        );
        assert_eq!(
            found.receipt().sandbox_profile(),
            SandboxProfile::UnsandboxedTrustedHost,
            "{label}"
        );
        assert_eq!(
            found.receipt().network_policy(),
            NetworkPolicy::Unrestricted,
            "{label}"
        );
        assert_eq!(
            found.receipt().usage().network_bytes,
            ResourceMeasurement::NotMeasured,
            "{label}"
        );
    }

    // 2. Failed job capturing diagnostic output and logs (doa10 point 3):
    //    both receipts must be inspectable with outcome=Failed without creating
    //    a FileOutputStore reuse journal entry.
    let fail_workflow = "\
name: failed-with-diag
on: push
jobs:
  check:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'diag-bytes\\n' > out.bin; printf 'fail-log\\n'; exit 17
";
    let fail_fixture = Fixture::new(GitHashAlgorithm::Sha1, fail_workflow);
    let fail_root = fail_fixture.private_dir("fail-both");
    let fail_sel = TrustedWorkflowArtifactSelection::new(b"workflow.yml", "check", b"out.bin")
        .expect("selection");
    let fail_cfg = TrustedWorkflowArtifactConfig::new_with_logs(
        fail_root.clone(),
        vec![fail_sel],
        4096,
        32_768,
    )
    .unwrap();
    let fail_run = fail_fixture
        .execute(&fail_cfg, 0xc2, WorkflowLimits::default())
        .expect("failed run completes with diagnostic custody");
    assert!(!fail_run.succeeded());
    assert_eq!(fail_run.artifacts.len(), 1);
    assert_eq!(fail_run.artifact_logs.len(), 1);
    assert!(fail_run.artifacts[0].output_store_pin.is_none());
    assert!(fail_run.artifacts[0].output_store_omitted_reason.is_none());
    assert!(fail_run.artifact_logs[0].output_store_pin.is_none());
    assert!(
        fail_run.artifact_logs[0]
            .output_store_omitted_reason
            .is_none()
    );

    let fail_scope = output_store_scope(
        fail_run.tenant,
        fail_run.repository,
        fail_run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
    );
    let fail_store_dir = output_store_directory(&fail_root, fail_scope);
    assert!(
        !fail_store_dir.join("custody.fgos").exists(),
        "failed job must never populate FileOutputStore cache journal"
    );

    for (label, digest) in [
        ("failed_artifact", fail_run.artifacts[0].check_receipt_id),
        ("failed_log", fail_run.artifact_logs[0].check_receipt_id),
    ] {
        let found = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &fail_root,
            fail_run.tenant,
            fail_run.repository,
            fail_run.incarnation,
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            digest,
            &|| true,
        )
        .unwrap_or_else(|e| panic!("{label} receipt lookup failed: {e}"))
        .unwrap_or_else(|| panic!("{label} receipt missing from sidecar"));
        assert_eq!(found.receipt().outcome(), CheckOutcome::Failed, "{label}");
        assert_eq!(
            found.receipt().sandbox_profile(),
            SandboxProfile::UnsandboxedTrustedHost,
            "{label}"
        );
        assert_eq!(
            found.receipt().network_policy(),
            NetworkPolicy::Unrestricted,
            "{label}"
        );
        assert_eq!(
            found.receipt().usage().network_bytes,
            ResourceMeasurement::NotMeasured,
            "{label}"
        );
    }

    // 3. Tampering with a receipt sidecar fails closed with CorruptJournal.
    let log_digest = fail_run.artifact_logs[0].check_receipt_id;
    let hex_digest: String = log_digest
        .bytes()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sidecar_path = fail_store_dir
        .join("receipts")
        .join(format!("{hex_digest}.fgrc"));
    let orig = fs::read(&sidecar_path).expect("sidecar file exists");
    let mut bad = orig.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    fs::write(&sidecar_path, &bad).unwrap();
    let tampered = TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
        &fail_root,
        fail_run.tenant,
        fail_run.repository,
        fail_run.incarnation,
        TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        log_digest,
        &|| true,
    );
    assert!(matches!(
        tampered,
        Err(OutputStoreRefusal::CorruptJournal | OutputStoreRefusal::ReceiptBindingMismatch)
    ));
    fs::write(&sidecar_path, &orig).unwrap();
}
