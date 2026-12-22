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
    DeterminismDeclaration, IsolationPolicyRefusal, ResourceMeasurement, ReuseDecision, ReuseMiss,
    RunnerText, TrustDomain, WorkflowStepDeclaration,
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
