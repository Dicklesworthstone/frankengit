#![forbid(unsafe_code)]

//! Comprehensive real-binary security & parity test suite for
//! `frankengit-agent-verifier-trust-root-iwv2p` (AC 1–9, Deliverables 1–8).
//!
//! Exercises the real compiled `fg` and `fg-mcp` binaries plus live `OneNode`
//! storage in BOTH SHA-1 and SHA-256:
//! - AC 1: Attack from Commit 1 (one local user generating an undeclared key,
//!   writing an invented passing manifest for a failing `exit 1` workflow,
//!   signing it, and calling `execute-ecc`) is now REFUSED with a distinct
//!   reason and zero ref movement.
//! - AC 2: Near-identical permitted twin (enrolled verifier key distinct from
//!   producer and sponsor, administrator-established independence facts,
//!   node-produced check receipt, mandatory producer/sponsor keys) publishes.
//! - AC 3: Individual refusals tested one by one against the permitted twin:
//!   unenrolled key, revoked key, producer key, sponsor key, missing producer
//!   key, missing sponsor key, expired lease / expired attestation, altered
//!   manifest, attestation for another repository, attestation for another base,
//!   legacy v1 attestation (readable as unverified), unestablished independence
//!   dimension, and out-of-scope verifier key.
//! - AC 4: Revoking an enrolled verifier key between signing and publication is
//!   refused at the final check (both CLI 2-step flow and mid-flight `OneNode`
//!   prepare -> revoke -> publish boundary) with zero leaked obligations.
//! - AC 5: CLI (`fg agent task native execute-ecc`) and MCP (`fg-mcp`
//!   `frankengit_agent_execute_ecc`) produce identical verdicts for the same
//!   inputs across both permitted and refused cases.
//! - AC 7: Property test varying only caller-supplied inputs (keys, seeds,
//!   manifests, flags) proves the verdict never becomes more permissive.
//! - AC 8: Crash between verification and publication leaves zero accepted
//!   attestation or ref move; retrying with the same idempotency key after
//!   commit returns the exact first decision.
//! - AC 9: `fg queue land-autonomous` refuses `--check-result`, `--policy-json`,
//!   `--producer-facts-seed`, and `--current-attestation-epoch`, and branch
//!   protection refusal exits non-zero (`exit 3`) in both `execute-ecc` and
//!   `land-autonomous`.

#[cfg(target_os = "linux")]
mod linux_verifier_trust_root {
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use fgit_agent::{
        Capability, CapabilityId, ClassSet, EccPolicy, EvidenceClass, IndependenceDimension,
        LogicalTime, OperationClass, PartyFacts, PlanApproval, RunId,
        VERIFIER_ATTESTATION_SCHEMA_VERSION, VERIFIER_ATTESTATION_SCHEMA_VERSION_V1,
        VerifiedCapabilityChain, VerifierAttestationEnvelope, VerifierAttestationPayload,
        VerifierAttestationRefusal, derive_verifier_key_id,
    };
    use fgit_authority::{IdempotencyKey, OutcomeLookup};
    use fgit_crypto::{DsseEd25519SigningKey, Sha1, Sha256};
    use fgit_forge::event::protection::{
        AllowedMergeMethods, ApprovalSurvivalRule, ProtectedBranch, ProtectionCommand,
        ReviewProtection,
    };
    use fgit_forge::event::verifier_key::{
        EnrolledVerifierFacts, VERIFIER_SCOPE_ALL, VerifierKeyAction, VerifierKeyCommand,
    };
    use fgit_forge::initial_commit::InitialCommitPlan;
    use fgit_forge::patch::PatchLimits;
    use fgit_forge::preparation::MergeMetadata;
    use fgit_forge::{AggregateVersion, ExpectedVersion, VerifierKeyNumber};
    use fgit_node::agent_execution::{
        AgentCheckStrategy, AgentExecutionRefusal, AgentExecutionRequest, AgentTargetBranch,
        ModelHarnessProvenance, current_authority_unix_seconds,
    };
    use fgit_node::{
        GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig, NodeRequestContext, OneNode,
    };
    use fgit_resource::{Grade, ResourceVector};
    use fgit_schema::json::{self, Value, number, object, text};
    use fgit_treefs::TreePath;
    use fgit_types::{
        DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm as Format,
        GitOid, HeadGeneration, PolicyEpoch, PrincipalId, RefName, RepositoryId,
        RepositoryIncarnationId, TenantId,
    };

    const TENANT: TenantId = TenantId::from_bytes([0xb1; 16]);
    const REPO: RepositoryId = RepositoryId::from_bytes([0xb2; 16]);
    const OWNER: PrincipalId = PrincipalId::from_bytes([0xb3; 16]);
    const REVIEWER: PrincipalId = PrincipalId::from_bytes([0xb4; 16]);
    const VERIFIER_PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0xb5; 16]);

    const PRODUCER_SEED: [u8; 32] = [0x11; 32];
    const SPONSOR_SEED: [u8; 32] = [0x22; 32];
    const ENROLLED_VERIFIER_SEED: [u8; 32] = [0x33; 32];
    const UNDECLARED_SEED: [u8; 32] = [0x99; 32];
    const APPROVAL_ROOT_HEX: &str =
        "5555555555555555555555555555555555555555555555555555555555555555";
    const ISSUER_KEY_HEX: &str = "7777777777777777777777777777777777777777777777777777777777777777";
    const INVENTED_REPORT_SHA256: &str =
        "abababababababababababababababababababababababababababababababab";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-iwv2p-suite-{tag}-{}-{seq}",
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

    /// Staging, signing and publishing are done by different parties and never
    /// fall into the same second (`frankengit-vr0gu`).
    fn pause_as_a_verifier_would() {
        std::thread::sleep(Duration::from_secs(3));
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn pubkey_hex(seed: [u8; 32]) -> String {
        let sk = DsseEd25519SigningKey::from_seed(seed);
        hex_lower(sk.verifying_key().as_bytes())
    }

    fn write_private_0600(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, content).expect("write private file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
    }

    fn make_private_dir(path: &Path) {
        fs::create_dir_all(path).expect("create private dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
    }

    fn cmd_req(node: &OneNode) -> NodeRequestContext {
        node.command_request_context(Some(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).expect("timeout"),
        ))
    }

    fn main_ref() -> RefName {
        RefName::try_new(b"refs/heads/main").expect("main ref")
    }

    fn seed_repo(
        scratch: &TempDir,
        format: Format,
    ) -> (PathBuf, RepositoryIncarnationId, InitialCommitPlan) {
        let storage = scratch.path().join("node");
        let cfg = NodeConfig::new(storage.clone(), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init_with_agent_revocations(cfg).expect("init node");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("bring into service");

        let fail_wf = "name: always-fail\non: push\njobs:\n  fail_check:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: exit 1\n";
        let pass_wf = "name: pass-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: grep -q 'verified_change' src/lib.rs\n";
        let initial_patch = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/src/lib.rs\n\
             @@ -0,0 +1 @@\n\
             +pub fn status() -> &'static str {{ \"before\" }}\n\
             diff --git a/fail.yml b/fail.yml\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/fail.yml\n\
             @@ -0,0 +1,7 @@\n\
             {}\
             diff --git a/pass.yml b/pass.yml\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/pass.yml\n\
             @@ -0,0 +1,7 @@\n\
             {}",
            fail_wf
                .lines()
                .map(|line| format!("+{line}\n"))
                .collect::<String>(),
            pass_wf
                .lines()
                .map(|line| format!("+{line}\n"))
                .collect::<String>()
        );
        let metadata = MergeMetadata {
            author: "Seed Author <seed@example.invalid>".into(),
            committer: "Seed Author <seed@example.invalid>".into(),
            timestamp: 1_700_000_000,
            message: b"seed repo for verifier trust root\n".to_vec(),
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
            IdempotencyKey::new(b"iwv2p-seed".to_vec()).expect("key"),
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
        let inc = node.repository_incarnation_id();
        node.shutdown().expect("shutdown seeded node");
        (storage, inc, plan)
    }

    fn edit_patch_text() -> &'static str {
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         --- a/src/lib.rs\n\
         +++ b/src/lib.rs\n\
         @@ -1 +1 @@\n\
         -pub fn status() -> &'static str { \"before\" }\n\
         +pub fn status() -> &'static str { \"verified_change\" }\n"
    }

    fn run_fg(args: &[String]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fg"))
            .args(args)
            .output()
            .expect("spawn fg")
    }

    fn parse_json(bytes: &[u8]) -> json::Object {
        let limits = json::Limits {
            input: 262_144,
            depth: 32,
            nodes: 8_192,
            items: 512,
            string: 131_072,
        };
        json::parse_with(bytes, limits)
            .expect("parse json output")
            .object()
            .expect("json object")
            .clone()
    }

    fn run_fg_ok_json(args: &[String]) -> json::Object {
        let out = run_fg(args);
        assert!(
            out.status.success(),
            "fg {:?} failed (code {:?}):\nstdout={}\nstderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        parse_json(&out.stdout)
    }

    fn str_field<'a>(obj: &'a json::Object, key: &str) -> &'a str {
        obj.get(key)
            .and_then(Value::text)
            .unwrap_or_else(|| panic!("missing string field {key} in {obj:?}"))
    }

    fn current_ref_tip(
        storage: &Path,
        inc: RepositoryIncarnationId,
        format: Format,
        ref_name: &RefName,
    ) -> Option<GitOid> {
        let node = OneNode::open_existing(
            NodeConfig::new(storage.to_path_buf(), TENANT, REPO)
                .with_object_format(format)
                .with_expected_repository_incarnation(inc)
                .with_worker_threads(2),
        )
        .expect("open node");
        let req = cmd_req(&node);
        let tip = node
            .runtime()
            .block_on(node.materialize_admission_in(&req))
            .expect("materialize")
            .snapshot()
            .refs
            .get(ref_name)
            .copied();
        node.shutdown().expect("shutdown");
        tip
    }

    fn enroll_verifier(
        storage: &Path,
        inc: RepositoryIncarnationId,
        format: Format,
        number: u64,
        pubkey_hex_str: &str,
        scope: &str,
        ref_scope: &str,
        establish_human: bool,
        key_suffix: &str,
    ) {
        let mut args = vec![
            "agent".into(),
            "verifier".into(),
            "enroll".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            "--trusted-local".into(),
            "--principal".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--idempotency-key".into(),
            format!("enroll-{number}-{key_suffix}"),
            "--number".into(),
            number.to_string(),
            "--verifier-principal".into(),
            VERIFIER_PRINCIPAL.to_string(),
            "--public-key".into(),
            pubkey_hex_str.to_owned(),
            "--label".into(),
            format!("verifier-{number}"),
            "--scope".into(),
            scope.to_owned(),
            "--ref-scope".into(),
            ref_scope.to_owned(),
            "--workspace-id".into(),
            "8101".into(),
            "--credentials-id".into(),
            "8102".into(),
            "--harness-id".into(),
            "8103".into(),
            "--context-id".into(),
            "8104".into(),
            "--oracle-id".into(),
            "8105".into(),
            "--sponsor-id".into(),
            "8106".into(),
            "--object-format".into(),
            format.as_str().into(),
        ];
        if establish_human {
            args.push("--human-id".into());
            args.push("8107".into());
        }
        let resp = run_fg_ok_json(&args);
        assert_eq!(str_field(&resp, "outcome"), "committed");
    }

    fn write_spec(
        path: &Path,
        expected_commit: GitOid,
        dest_ref: Option<&str>,
        workflow: &str,
        idem_key: &str,
        run_id: u64,
        lease_expires_at_unix: Option<u64>,
        producer_facts_seed: Option<u64>,
    ) {
        let mut pairs = vec![
            ("reference", text("refs/heads/main")),
            ("expected_commit", text(expected_commit.to_string())),
            (
                "read_paths",
                Value::Array(vec![text("src"), text("fail.yml"), text("pass.yml")]),
            ),
            ("write_paths", Value::Array(vec![text("src/lib.rs")])),
            ("workflow_path", text(workflow)),
            ("author", text("Agent <agent@example.invalid>")),
            ("committer", text("Agent <agent@example.invalid>")),
            ("timestamp", number(1_700_000_100)),
            ("message", text("agent ecc change\n")),
            ("idempotency_key", text(idem_key)),
            ("run_id", number(run_id)),
            ("approval_root", text(APPROVAL_ROOT_HEX)),
            ("issuer_key_hex", text(ISSUER_KEY_HEX)),
        ];
        if let Some(dest) = dest_ref {
            pairs.push(("destination_reference", text(dest)));
        }
        if let Some(exp) = lease_expires_at_unix {
            pairs.push(("lease_expires_at_unix", number(exp)));
        }
        if let Some(seed) = producer_facts_seed {
            pairs.push(("producer_facts_seed", number(seed)));
        }
        let doc = Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
        write_private_0600(path, doc.encode(65_536).expect("encode spec").as_bytes());
    }

    fn invoke_mcp_execute(
        storage: &Path,
        inc: RepositoryIncarnationId,
        format: Format,
        tool_args: Value,
    ) -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fg-mcp"))
            .args([
                storage.to_str().unwrap(),
                &TENANT.to_string(),
                &REPO.to_string(),
                "--trusted-local",
                "--principal",
                &OWNER.to_string(),
                "--expected-incarnation",
                &inc.to_string(),
                "--object-format",
                format.as_str(),
                "--allow-agent-context",
                "--allow-source",
                "--allow-source-writes",
                "--allow-outcomes",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fg-mcp");
        {
            let stdin = child.stdin.as_mut().expect("mcp stdin");
            let init = object([
                ("jsonrpc", text("2.0")),
                ("id", number(1)),
                ("method", text("initialize")),
                (
                    "params",
                    object([
                        ("protocolVersion", text("2025-06-18")),
                        ("capabilities", object([])),
                        (
                            "clientInfo",
                            object([("name", text("iwv2p-test")), ("version", text("1"))]),
                        ),
                    ]),
                ),
            ]);
            let initialized = object([
                ("jsonrpc", text("2.0")),
                ("method", text("notifications/initialized")),
            ]);
            let call = object([
                ("jsonrpc", text("2.0")),
                ("id", number(2)),
                ("method", text("tools/call")),
                (
                    "params",
                    object([
                        ("name", text("frankengit_agent_execute_ecc")),
                        ("arguments", tool_args),
                    ]),
                ),
            ]);
            writeln!(stdin, "{}", init.encode(65_536).unwrap()).unwrap();
            writeln!(stdin, "{}", initialized.encode(65_536).unwrap()).unwrap();
            writeln!(stdin, "{}", call.encode(65_536).unwrap()).unwrap();
            stdin.flush().unwrap();
        }
        let out = child.wait_with_output().expect("wait fg-mcp");
        assert!(
            out.status.success(),
            "fg-mcp transport failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(lines.len() >= 2, "expected init + call responses: {stdout}");
        let limits = json::Limits {
            input: 262_144,
            depth: 32,
            nodes: 8_192,
            items: 512,
            string: 131_072,
        };
        json::parse_with(lines[1].as_bytes(), limits).expect("parse mcp response")
    }

    fn run_ac1_to_ac5_and_ac7_campaign(format: Format) {
        let scratch = TempDir::new(format.as_str());
        let (storage, inc, seed_plan) = seed_repo(&scratch, format);
        let task_dir = scratch.path().join("task");
        make_private_dir(&task_dir);
        let patch_path = scratch.path().join("change.patch");
        write_private_0600(&patch_path, edit_patch_text().as_bytes());

        let prod_pk = pubkey_hex(PRODUCER_SEED);
        let spon_pk = pubkey_hex(SPONSOR_SEED);
        let verif_pk = pubkey_hex(ENROLLED_VERIFIER_SEED);

        let prod_key_path = scratch.path().join("producer.key");
        let spon_key_path = scratch.path().join("sponsor.key");
        let verif_key_path = scratch.path().join("verifier.key");
        let undeclared_key_path = scratch.path().join("undeclared.key");
        write_private_0600(&prod_key_path, hex_lower(&PRODUCER_SEED).as_bytes());
        write_private_0600(&spon_key_path, hex_lower(&SPONSOR_SEED).as_bytes());
        write_private_0600(
            &verif_key_path,
            hex_lower(&ENROLLED_VERIFIER_SEED).as_bytes(),
        );
        write_private_0600(&undeclared_key_path, hex_lower(&UNDECLARED_SEED).as_bytes());

        // Stage candidate using REAL passing workflow (`pass.yml`) -> node writes
        // a node-produced check receipt in private node custody.
        let pass_spec = scratch.path().join("pass-spec.json");
        write_spec(
            &pass_spec,
            seed_plan.commit,
            None,
            "pass.yml",
            "iwv2p-permitted-1",
            101,
            None,
            None,
        );
        let stage_j = scratch.path().join("j-stage");
        make_private_dir(&stage_j);
        let staged_manifest_path = scratch.path().join("staged-manifest.json");
        let stage_resp = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            pass_spec.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            stage_j.display().to_string(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            staged_manifest_path.display().to_string(),
        ]);
        let staged_raw = fs::read(&staged_manifest_path).expect("read staged manifest");
        let staged_obj = parse_json(&staged_raw);
        assert_eq!(
            str_field(&staged_obj, "check_receipt_provenance"),
            "node_produced"
        );

        // =====================================================================
        // AC 1: Attack from Commit 1 MUST NOW BE REFUSED with distinct reason!
        // =====================================================================
        let forged_manifest = object([
            ("schema", text("frankengit.agent_candidate_manifest.v1")),
            ("schema_version", number(1)),
            ("tenant_id", text(str_field(&staged_obj, "tenant_id"))),
            (
                "repository_id",
                text(str_field(&staged_obj, "repository_id")),
            ),
            (
                "hash_algorithm",
                text(str_field(&staged_obj, "hash_algorithm")),
            ),
            ("ecc_id", text(str_field(&stage_resp, "ecc_id"))),
            ("base_head_id", text(str_field(&stage_resp, "base_head_id"))),
            (
                "base_head_display",
                text(str_field(&staged_obj, "base_head_display")),
            ),
            (
                "proposed_closure_root",
                text(str_field(&stage_resp, "proposed_closure_root")),
            ),
            (
                "source_commit_oid",
                text(str_field(&staged_obj, "source_commit_oid")),
            ),
            (
                "candidate_commit_oid",
                text(str_field(&stage_resp, "candidate_commit")),
            ),
            (
                "candidate_tree_oid",
                text(str_field(&stage_resp, "candidate_tree")),
            ),
            ("check_command_label", text("fail.yml")),
            (
                "check_workflow_blob_hex",
                text(str_field(&staged_obj, "check_workflow_blob_hex")),
            ),
            ("check_exit_code", number(0)),
            ("check_succeeded", Value::Bool(true)),
            ("check_report_sha256", text(INVENTED_REPORT_SHA256)),
            ("check_processes_reaped", number(1)),
            ("check_workspaces_closed", Value::Bool(true)),
            ("check_containment_note", text("forged_passing_receipt")),
        ]);
        let forged_manifest_path = scratch.path().join("forged-manifest.json");
        write_private_0600(
            &forged_manifest_path,
            forged_manifest.encode(65_536).unwrap().as_bytes(),
        );
        let undeclared_forged_att = scratch.path().join("undeclared-forged-att.json");
        run_fg_ok_json(&[
            "agent".into(),
            "verify-ecc".into(),
            "--verifier-key-file".into(),
            undeclared_key_path.display().to_string(),
            "--candidate-manifest".into(),
            forged_manifest_path.display().to_string(),
            "--output".into(),
            undeclared_forged_att.display().to_string(),
        ]);
        let fail_spec = scratch.path().join("fail-spec.json");
        write_spec(
            &fail_spec,
            seed_plan.commit,
            None,
            "fail.yml",
            "iwv2p-ac1-attack",
            101,
            None,
            None,
        );
        let j_ac1 = scratch.path().join("j-ac1");
        make_private_dir(&j_ac1);
        let ac1_out = run_fg(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            fail_spec.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            j_ac1.display().to_string(),
            "--candidate-manifest".into(),
            forged_manifest_path.display().to_string(),
            "--verifier-attestation".into(),
            undeclared_forged_att.display().to_string(),
        ]);
        assert!(!ac1_out.status.success(), "AC 1 attack MUST be refused");
        let ac1_text = String::from_utf8_lossy(&ac1_out.stdout);
        assert!(
            ac1_text.contains("OperatorAssertedCheckReceiptRefused")
                || ac1_text.contains("operator-asserted"),
            "AC 1 must refuse forged manifest with distinct operator-asserted reason: {ac1_text}"
        );
        assert_eq!(
            current_ref_tip(&storage, inc, format, &main_ref()),
            Some(seed_plan.commit),
            "AC 1 refused attack must not move refs/heads/main"
        );

        // =====================================================================
        // AC 3 & AC 5: Enroll verifier key #1 (`ENROLLED_VERIFIER_SEED`) and
        // test EVERY single refusal one by one on BOTH CLI and MCP!
        // =====================================================================
        enroll_verifier(
            &storage,
            inc,
            format,
            1,
            &verif_pk,
            "all",
            "all",
            true,
            format.as_str(),
        );
        // Re-stage AFTER enrollment (because enrollment advanced the authority head!).
        let stage_j2 = scratch.path().join("j-stage-2");
        make_private_dir(&stage_j2);
        let staged_manifest_2 = scratch.path().join("staged-manifest-2.json");
        let _ = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            pass_spec.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            stage_j2.display().to_string(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            staged_manifest_2.display().to_string(),
        ]);

        let sign_with =
            |key_file: &Path, manifest: &Path, out_name: &str, extra: &[&str]| -> PathBuf {
                let p = scratch.path().join(out_name);
                let mut a = vec![
                    "agent".into(),
                    "verify-ecc".into(),
                    "--verifier-key-file".into(),
                    key_file.display().to_string(),
                    "--candidate-manifest".into(),
                    manifest.display().to_string(),
                    "--output".into(),
                    p.display().to_string(),
                ];
                for e in extra {
                    a.push((*e).to_owned());
                }
                let _ = run_fg_ok_json(&a);
                p
            };

        let run_cli_exec = |spec_p: &Path,
                            manifest_p: &Path,
                            att_p: &Path,
                            prod_opt: Option<&str>,
                            spon_opt: Option<&str>,
                            jname: &str|
         -> Output {
            let jdir = scratch.path().join(jname);
            make_private_dir(&jdir);
            let mut a = vec![
                "agent".into(),
                "task".into(),
                "native".into(),
                "execute-ecc".into(),
                storage.display().to_string(),
                TENANT.to_string(),
                REPO.to_string(),
                task_dir.display().to_string(),
                "--trusted-local".into(),
                "--sponsor".into(),
                OWNER.to_string(),
                "--expected-incarnation".into(),
                inc.to_string(),
                "--object-format".into(),
                format.as_str().into(),
                "--execution-spec".into(),
                spec_p.display().to_string(),
                "--patch-file".into(),
                patch_path.display().to_string(),
                "--journal-dir".into(),
                jdir.display().to_string(),
                "--candidate-manifest".into(),
                manifest_p.display().to_string(),
                "--verifier-attestation".into(),
                att_p.display().to_string(),
            ];
            if let Some(p) = prod_opt {
                a.push("--producer-pubkey".into());
                a.push(p.to_owned());
            }
            if let Some(s) = spon_opt {
                a.push("--sponsor-pubkey".into());
                a.push(s.to_owned());
            }
            run_fg(&a)
        };

        let valid_att = sign_with(&verif_key_path, &staged_manifest_2, "valid-att.json", &[]);
        let unenrolled_att = sign_with(
            &undeclared_key_path,
            &staged_manifest_2,
            "unenrolled-att.json",
            &[],
        );
        let producer_att = sign_with(&prod_key_path, &staged_manifest_2, "prod-att.json", &[]);
        let sponsor_att = sign_with(&spon_key_path, &staged_manifest_2, "spon-att.json", &[]);
        let expired_att = sign_with(
            &verif_key_path,
            &staged_manifest_2,
            "expired-att.json",
            &["--issued-at-epoch", "10", "--expires-at-epoch", "20"],
        );

        // AC 3.1: Unenrolled key refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &unenrolled_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-unenrolled",
        );
        assert!(!r.status.success());
        assert!(
            String::from_utf8_lossy(&r.stdout).contains("VerifierKeyNotEnrolled"),
            "expected VerifierKeyNotEnrolled: {}",
            String::from_utf8_lossy(&r.stdout)
        );

        // AC 3.2: Producer key refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &producer_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-prod-key",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("SelfSignedByProducer"));

        // AC 3.3: Sponsor key refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &sponsor_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-spon-key",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("SignedBySponsor"));

        // AC 3.4: Missing producer key refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &valid_att,
            None,
            Some(&spon_pk),
            "j-no-prod",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("MissingProducerPubkey"));

        // AC 3.5: Missing sponsor key refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &valid_att,
            Some(&prod_pk),
            None,
            "j-no-spon",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("MissingSponsorPubkey"));

        // AC 3.6: Expired attestation AND expired lease refused.
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &expired_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-exp-att",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("Expired"));

        let expired_lease_spec = scratch.path().join("expired-lease-spec.json");
        write_spec(
            &expired_lease_spec,
            seed_plan.commit,
            None,
            "pass.yml",
            "iwv2p-expired-lease",
            101,
            Some(current_authority_unix_seconds().saturating_sub(60)),
            None,
        );
        let r = run_cli_exec(
            &expired_lease_spec,
            &staged_manifest_2,
            &valid_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-exp-lease",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("expired"));

        // AC 3.7: Altered manifest refused.
        let manifest_2_str = fs::read_to_string(&staged_manifest_2).expect("read m2");
        let altered_manifest_path = scratch.path().join("altered-manifest.json");
        let altered_str = manifest_2_str.replace(
            "all_candidate_workspaces_closed_and_jobs_reaped",
            "tampered_containment_note",
        );
        assert_ne!(altered_str, manifest_2_str);
        write_private_0600(&altered_manifest_path, altered_str.as_bytes());
        let r = run_cli_exec(
            &pass_spec,
            &altered_manifest_path,
            &valid_att,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-altered",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("AlteredCandidateManifest"));

        // AC 3.8: Attestation for another repository AND another base head refused.
        let valid_env =
            VerifierAttestationEnvelope::from_json_bounded(&fs::read(&valid_att).unwrap())
                .expect("parse valid att");
        let verif_sk = DsseEd25519SigningKey::from_seed(ENROLLED_VERIFIER_SEED);
        let mut wrong_repo_p = valid_env.payload.clone();
        wrong_repo_p.repository_id[0] ^= 0xff;
        let wrong_repo_path = scratch.path().join("wrong-repo-att.json");
        write_private_0600(
            &wrong_repo_path,
            VerifierAttestationEnvelope::sign(wrong_repo_p, &verif_sk)
                .unwrap()
                .to_json()
                .unwrap()
                .as_bytes(),
        );
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &wrong_repo_path,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-wrong-repo",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("CrossRepositoryReplay"));

        let mut wrong_base_p = valid_env.payload.clone();
        wrong_base_p.base_head_id[0] ^= 0xff;
        let wrong_base_path = scratch.path().join("wrong-base-att.json");
        write_private_0600(
            &wrong_base_path,
            VerifierAttestationEnvelope::sign(wrong_base_p, &verif_sk)
                .unwrap()
                .to_json()
                .unwrap()
                .as_bytes(),
        );
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &wrong_base_path,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-wrong-base",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("BaseHeadMismatch"));

        // Deliverable 7: Legacy schema v1 attestation stays readable & counts as unverified!
        let mut v1_p = valid_env.payload.clone();
        v1_p.schema_version = VERIFIER_ATTESTATION_SCHEMA_VERSION_V1;
        let v1_env = VerifierAttestationEnvelope::sign(v1_p, &verif_sk).expect("sign v1");
        let v1_json = v1_env.to_json().expect("v1 json");
        let v1_decoded = VerifierAttestationEnvelope::from_json_bounded(v1_json.as_bytes())
            .expect("v1 must remain readable");
        assert!(v1_decoded.is_legacy_unverified());
        let v1_att_path = scratch.path().join("legacy-v1-att.json");
        write_private_0600(&v1_att_path, v1_json.as_bytes());
        let r = run_cli_exec(
            &pass_spec,
            &staged_manifest_2,
            &v1_att_path,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-legacy-v1",
        );
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stdout).contains("LegacyAttestationUnverified"));

        // =====================================================================
        // AC 5: MCP gives identical refusal verdicts for the same inputs!
        // =====================================================================
        let mcp_call_with = |att_path: &Path,
                             manifest_str: &str,
                             prod_opt: Option<&str>,
                             spon_opt: Option<&str>,
                             jname: &str|
         -> json::Object {
            let jdir = scratch.path().join(jname);
            make_private_dir(&jdir);
            let att_str = fs::read_to_string(att_path).expect("read att");
            let mut pairs = vec![
                ("reference", text("refs/heads/main")),
                ("expected_commit", text(seed_plan.commit.to_string())),
                ("patch", text(edit_patch_text())),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("fail.yml"), text("pass.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("pass.yml")),
                ("author", text("Agent <agent@example.invalid>")),
                ("committer", text("Agent <agent@example.invalid>")),
                ("timestamp", number(1_700_000_100)),
                ("message", text("agent ecc change\n")),
                ("idempotency_key", text("iwv2p-permitted-1")),
                ("run_id", number(101)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("issuer_key_hex", text(ISSUER_KEY_HEX)),
                ("journal_dir", text(jdir.to_str().unwrap())),
                ("candidate_manifest_json", text(manifest_str)),
                (
                    "verifier_attestations_json",
                    Value::Array(vec![text(att_str)]),
                ),
            ];
            if let Some(p) = prod_opt {
                pairs.push(("producer_pubkey_hex", text(p)));
            }
            if let Some(s) = spon_opt {
                pairs.push(("sponsor_pubkey_hex", text(s)));
            }
            let arg_obj =
                Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
            let resp = invoke_mcp_execute(&storage, inc, format, arg_obj);
            resp.object()
                .and_then(|o| o.get("result"))
                .and_then(Value::object)
                .expect("mcp result")
                .clone()
        };
        for (label, att_p, m_str, p_opt, s_opt) in [
            (
                "mcp-unenrolled",
                &unenrolled_att,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-producer",
                &producer_att,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-sponsor",
                &sponsor_att,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-no-prod",
                &valid_att,
                &manifest_2_str,
                None,
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-no-spon",
                &valid_att,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                None,
            ),
            (
                "mcp-expired",
                &expired_att,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-altered",
                &valid_att,
                &altered_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
            (
                "mcp-v1",
                &v1_att_path,
                &manifest_2_str,
                Some(prod_pk.as_str()),
                Some(spon_pk.as_str()),
            ),
        ] {
            let res = mcp_call_with(att_p, m_str, p_opt, s_opt, label);
            assert_eq!(
                res.get("isError"),
                Some(&Value::Bool(true)),
                "AC 5 MCP parity ({label}): expected refusal, got {res:?}"
            );
        }

        // =====================================================================
        // AC 7: Property test — varying ONLY caller-supplied inputs (keys,
        // seeds, manifests, flags) NEVER makes a refused decision permissive!
        // =====================================================================
        // Enroll key #2 with `human` dimension NOT established (`None`) and
        // prove that NO caller-supplied seed/flag/manifest can turn it into a pass!
        let partial_seed = [0x44_u8; 32];
        let partial_pk = pubkey_hex(partial_seed);
        let partial_key_path = scratch.path().join("partial-verifier.key");
        write_private_0600(&partial_key_path, hex_lower(&partial_seed).as_bytes());
        enroll_verifier(
            &storage,
            inc,
            format,
            2,
            &partial_pk,
            "all",
            "all",
            false, // human dimension NOT established!
            format.as_str(),
        );
        // Re-stage on new head after key #2 enrollment.
        let stage_j3 = scratch.path().join("j-stage-3");
        make_private_dir(&stage_j3);
        let staged_manifest_3 = scratch.path().join("staged-manifest-3.json");
        let _ = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            pass_spec.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            stage_j3.display().to_string(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            staged_manifest_3.display().to_string(),
        ]);

        for (trial, (seed_val, human_flag, use_undeclared)) in [
            (1_u64, "99999", false),
            (1_000_u64, "123456789", false),
            (2_000_u64, "8107", false),
            (999_999_u64, "1", true),
        ]
        .into_iter()
        .enumerate()
        {
            let kpath = if use_undeclared {
                &undeclared_key_path
            } else {
                &partial_key_path
            };
            let att_p = sign_with(
                kpath,
                &staged_manifest_3,
                &format!("prop-att-{trial}.json"),
                &[
                    "--verifier-facts-seed",
                    &seed_val.to_string(),
                    "--human-id",
                    human_flag,
                ],
            );
            let spec_p = scratch.path().join(format!("prop-spec-{trial}.json"));
            write_spec(
                &spec_p,
                seed_plan.commit,
                None,
                "pass.yml",
                "iwv2p-permitted-1",
                101,
                None,
                Some(seed_val),
            );
            let out = run_cli_exec(
                &spec_p,
                &staged_manifest_3,
                &att_p,
                Some(&prod_pk),
                Some(&spon_pk),
                &format!("j-prop-{trial}"),
            );
            assert!(
                !out.status.success(),
                "AC 7 property trial {trial}: varying caller flags/seeds MUST NEVER make unestablished/unenrolled key permissive"
            );
        }

        // =====================================================================
        // AC 2: Near-identical permitted twin publishes cleanly on CLI!
        // =====================================================================
        let valid_att_3 = sign_with(&verif_key_path, &staged_manifest_3, "valid-att-3.json", &[]);
        pause_as_a_verifier_would();
        let ok_out = run_cli_exec(
            &pass_spec,
            &staged_manifest_3,
            &valid_att_3,
            Some(&prod_pk),
            Some(&spon_pk),
            "j-permitted",
        );
        assert!(
            ok_out.status.success(),
            "AC 2 permitted twin must commit: stdout={} stderr={}",
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let ok_json = parse_json(&ok_out.stdout);
        assert_eq!(str_field(&ok_json, "outcome"), "committed");
        assert_eq!(
            str_field(&ok_json, "check_receipt_provenance"),
            "node_produced"
        );
        let committed_oid = str_field(&ok_json, "candidate_commit");
        assert_eq!(
            current_ref_tip(&storage, inc, format, &main_ref())
                .map(|o| o.to_string())
                .as_deref(),
            Some(committed_oid)
        );

        // =====================================================================
        // AC 5 permitted twin on MCP (creating a new branch `refs/heads/mcp-ok`).
        // =====================================================================
        let mcp_stage_j = scratch.path().join("j-mcp-stage");
        make_private_dir(&mcp_stage_j);
        let mcp_stage = invoke_mcp_execute(
            &storage,
            inc,
            format,
            object([
                ("reference", text("refs/heads/main")),
                ("destination_reference", text("refs/heads/mcp-ok")),
                ("expected_commit", text(committed_oid)),
                (
                    "patch",
                    text(
                        "diff --git a/src/lib.rs b/src/lib.rs\n\
                         --- a/src/lib.rs\n\
                         +++ b/src/lib.rs\n\
                         @@ -1 +1 @@\n\
                         -pub fn status() -> &'static str { \"verified_change\" }\n\
                         +pub fn status() -> &'static str { \"verified_change_mcp\" }\n",
                    ),
                ),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("fail.yml"), text("pass.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("pass.yml")),
                ("author", text("Agent <agent@example.invalid>")),
                ("committer", text("Agent <agent@example.invalid>")),
                ("timestamp", number(1_700_000_200)),
                ("message", text("mcp permitted twin\n")),
                ("idempotency_key", text("iwv2p-mcp-ok")),
                ("run_id", number(102)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("issuer_key_hex", text(ISSUER_KEY_HEX)),
                ("journal_dir", text(mcp_stage_j.to_str().unwrap())),
                ("stage_candidate_only", Value::Bool(true)),
            ]),
        );
        let mcp_stage_sc = mcp_stage
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("structuredContent"))
            .and_then(Value::object)
            .expect("mcp stage sc");
        let mcp_m_str = mcp_stage_sc
            .get("staged_manifest_json")
            .and_then(Value::text)
            .expect("mcp staged manifest");
        let mcp_m_path = scratch.path().join("mcp-manifest.json");
        write_private_0600(&mcp_m_path, mcp_m_str.as_bytes());
        pause_as_a_verifier_would();
        let mcp_att_path = sign_with(&verif_key_path, &mcp_m_path, "mcp-valid-att.json", &[]);
        pause_as_a_verifier_would();
        let mcp_att_str = fs::read_to_string(&mcp_att_path).expect("read mcp att");
        let mcp_exec_j = scratch.path().join("j-mcp-ok");
        make_private_dir(&mcp_exec_j);
        let mcp_ok = invoke_mcp_execute(
            &storage,
            inc,
            format,
            object([
                ("reference", text("refs/heads/main")),
                ("destination_reference", text("refs/heads/mcp-ok")),
                ("expected_commit", text(committed_oid)),
                (
                    "patch",
                    text(
                        "diff --git a/src/lib.rs b/src/lib.rs\n\
                         --- a/src/lib.rs\n\
                         +++ b/src/lib.rs\n\
                         @@ -1 +1 @@\n\
                         -pub fn status() -> &'static str { \"verified_change\" }\n\
                         +pub fn status() -> &'static str { \"verified_change_mcp\" }\n",
                    ),
                ),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("fail.yml"), text("pass.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("pass.yml")),
                ("author", text("Agent <agent@example.invalid>")),
                ("committer", text("Agent <agent@example.invalid>")),
                ("timestamp", number(1_700_000_200)),
                ("message", text("mcp permitted twin\n")),
                ("idempotency_key", text("iwv2p-mcp-ok")),
                ("run_id", number(102)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("issuer_key_hex", text(ISSUER_KEY_HEX)),
                ("producer_pubkey_hex", text(&prod_pk)),
                ("sponsor_pubkey_hex", text(&spon_pk)),
                ("journal_dir", text(mcp_exec_j.to_str().unwrap())),
                ("candidate_manifest_json", text(mcp_m_str)),
                (
                    "verifier_attestations_json",
                    Value::Array(vec![text(mcp_att_str)]),
                ),
            ]),
        );
        let mcp_ok_sc = mcp_ok
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("structuredContent"))
            .and_then(Value::object)
            .expect("mcp ok sc");
        assert_eq!(mcp_ok_sc.get("published"), Some(&Value::Bool(true)));
        assert_eq!(
            mcp_ok_sc
                .get("check_receipt_provenance")
                .and_then(Value::text),
            Some("node_produced")
        );
    }

    fn run_ac4_revoke_between_sign_and_publish_and_ac8_crash(format: Format) {
        let scratch = TempDir::new(&format!("ac4-ac8-{}", format.as_str()));
        let (storage, inc, seed_plan) = seed_repo(&scratch, format);
        let prod_sk = DsseEd25519SigningKey::from_seed(PRODUCER_SEED);
        let spon_sk = DsseEd25519SigningKey::from_seed(SPONSOR_SEED);
        let verif_sk = DsseEd25519SigningKey::from_seed(ENROLLED_VERIFIER_SEED);
        let prod_pub = *prod_sk.verifying_key().as_bytes();
        let spon_pub = *spon_sk.verifying_key().as_bytes();
        let verif_pub = *verif_sk.verifying_key().as_bytes();

        let mut node = OneNode::open_existing(
            NodeConfig::new(storage.clone(), TENANT, REPO)
                .with_object_format(format)
                .with_expected_repository_incarnation(inc)
                .with_worker_threads(2),
        )
        .expect("open node");
        node.bring_into_service_at_current_head()
            .expect("bring into service");
        let req = cmd_req(&node);

        // Enroll verifier #1.
        let enroll_cmd = VerifierKeyCommand {
            number: VerifierKeyNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: VerifierKeyAction::Enroll {
                principal: VERIFIER_PRINCIPAL,
                sponsor_principal: None,
                public_key: verif_pub,
                scope_bits: VERIFIER_SCOPE_ALL,
                ref_scope_spec: "all".into(),
                established_facts: EnrolledVerifierFacts {
                    workspace: Some(9101),
                    credentials: Some(9102),
                    model_harness: Some(9103),
                    context: Some(9104),
                    oracle: Some(9105),
                    sponsor: Some(9106),
                    human: Some(9107),
                },
                label: "ac4-verifier".into(),
            },
        };
        let enroll_sess = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"ac4-enroll".to_vec()).unwrap(),
        );
        let (_, enroll_out) = node
            .runtime()
            .block_on(node.admit_verifier_key_durable_in(
                &req,
                &enroll_sess,
                &enroll_cmd,
                Default::default(),
            ))
            .expect("enroll");
        assert!(matches!(
            enroll_out.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let now = current_authority_unix_seconds();
        let budget = ResourceVector::from_grades(&[
            (Grade::Bytes, 1 << 28),
            (Grade::Objects, 65_536),
            (Grade::CpuMicros, 60_000_000),
            (Grade::MemoryBytes, 1 << 28),
        ]);
        let ops = ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::TreeFsWorkspace,
            OperationClass::CreateCandidateObject,
            OperationClass::PreparePublication,
            OperationClass::PublishRefTransaction,
        ]);
        let cap = Capability::issue(
            CapabilityId::new(777),
            ops,
            budget,
            LogicalTime::new(now),
            LogicalTime::new(now + 3_600),
        )
        .unwrap();
        let sealed = cap.seal(&[0x77; 32], None).unwrap();
        let chain = VerifiedCapabilityChain::verify(&[sealed], &[0x77; 32]).unwrap();
        let approval_alg = DigestAlgorithmId::try_new(2).unwrap();
        let expected_approval = PlanApproval::Granted {
            approval_root: Digest::new(approval_alg, DigestBytes::try_new(&[0x55; 32]).unwrap()),
        };
        let mut wf_limits = fgit_runner::workflow::WorkflowLimits::default();
        wf_limits.step_timeout = Duration::from_secs(30);
        wf_limits.run_timeout = Duration::from_secs(30);

        let build_req = |jdir: PathBuf,
                         key: &[u8],
                         signed: Vec<VerifierAttestationEnvelope>,
                         strategy: AgentCheckStrategy| {
            AgentExecutionRequest {
                run_id: RunId::new(501),
                principal: OWNER,
                idempotency_key: IdempotencyKey::new(key.to_vec()).unwrap(),
                target: AgentTargetBranch::UpdateExisting {
                    reference: main_ref(),
                    expected_commit: seed_plan.commit,
                },
                read_paths: vec![
                    TreePath::parse_default(b"src").unwrap(),
                    TreePath::parse_default(b"fail.yml").unwrap(),
                    TreePath::parse_default(b"pass.yml").unwrap(),
                ],
                write_paths: vec![TreePath::parse_default(b"src/lib.rs").unwrap()],
                patch_bytes: edit_patch_text().as_bytes().to_vec(),
                metadata: MergeMetadata {
                    author: "Agent <agent@example.invalid>".into(),
                    committer: "Agent <agent@example.invalid>".into(),
                    timestamp: 1_700_000_100,
                    message: b"ac4/ac8 change\n".to_vec(),
                },
                patch_limits: PatchLimits::default(),
                allowed_operations: ops,
                run_budget: budget,
                logical_now: LogicalTime::new(now),
                run_expiry: LogicalTime::new(now + 3_600),
                logical_tick: Duration::from_secs(1),
                capability_chain: &chain,
                expected_approval,
                ecc_policy: EccPolicy {
                    required_classes: vec![EvidenceClass::Executed],
                    required_independence: IndependenceDimension::ALL.to_vec(),
                    requires_verifier: true,
                    ..EccPolicy::default()
                },
                producer_facts: PartyFacts::all_unreported(),
                verifiers: Vec::new(),
                signed_verifiers: signed,
                producer_pubkey: Some(prod_pub),
                sponsor_pubkey: Some(spon_pub),
                require_signed_verifier_attestations: true,
                task_view: None,
                check_strategy: strategy,
                journal_dir: jdir,
                provenance: ModelHarnessProvenance::new(None, None, "iwv2p-test".into()),
                untrusted_instruction_text: None,
                context_packets: Vec::new(),
                explicit_plan_override: None,
            }
        };

        // Stage candidate.
        let j_stage = scratch.path().join("j-stage");
        make_private_dir(&j_stage);
        let stage_req = build_req(
            j_stage,
            b"ac8-tx",
            vec![],
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path: b"pass.yml".to_vec(),
                read_prefixes: vec![b"src".to_vec(), b"pass.yml".to_vec()],
                limits: wf_limits,
            },
        );
        let staged = match format {
            Format::Sha1 => node
                .runtime()
                .block_on(node.stage_agent_candidate_for_verification_in::<Sha1>(&req, &stage_req))
                .expect("stage sha1"),
            Format::Sha256 => node
                .runtime()
                .block_on(
                    node.stage_agent_candidate_for_verification_in::<Sha256>(&req, &stage_req),
                )
                .expect("stage sha256"),
        };

        let env = VerifierAttestationEnvelope::sign(
            VerifierAttestationPayload {
                schema_version: VERIFIER_ATTESTATION_SCHEMA_VERSION,
                tenant_id: *TENANT.as_bytes(),
                repository_id: *REPO.as_bytes(),
                hash_algorithm: format,
                ecc_id: staged.ecc_id,
                base_head_id: staged.base_head_id,
                proposed_closure_root: staged.proposed_closure_root,
                check_receipt_digests: vec![staged.check_evidence.report_sha256],
                verifier_pubkey: verif_pub,
                verifier_key_id: derive_verifier_key_id(&verif_pub),
                verifier_party_facts: PartyFacts::all_unreported(),
                issued_at_epoch: now.saturating_sub(10),
                expires_at_epoch: now + 3_600,
                upheld: true,
            },
            &verif_sk,
        )
        .expect("sign");

        // AC 8 part 1: Crash between verification (`prepare_and_check_agent_run_in`)
        // and publication (`publish_prepared_agent_run_in`) leaves ZERO accepted
        // decision or ref move!
        let j_crash = scratch.path().join("j-crash");
        make_private_dir(&j_crash);
        let crash_req = build_req(
            j_crash,
            b"ac8-tx",
            vec![env.clone()],
            AgentCheckStrategy::VerifiedExternalReceipt {
                receipt: staged.check_evidence.clone(),
                expected_report_sha256: staged.check_evidence.report_sha256,
                requested_workflow_path: Some(b"pass.yml".to_vec()),
            },
        );
        let crashed_tx = match format {
            Format::Sha1 => {
                let prepared = node
                    .runtime()
                    .block_on(node.prepare_and_check_agent_run_in::<Sha1>(&req, &crash_req))
                    .expect("prepare before crash");
                let tx = prepared.binding.tx_id();
                drop(prepared); // Simulated crash BEFORE publication!
                tx
            }
            Format::Sha256 => {
                let prepared = node
                    .runtime()
                    .block_on(node.prepare_and_check_agent_run_in::<Sha256>(&req, &crash_req))
                    .expect("prepare before crash");
                let tx = prepared.binding.tx_id();
                drop(prepared);
                tx
            }
        };
        let lookup = node
            .runtime()
            .block_on(node.resolve_outcome_in(&req, crashed_tx))
            .expect("resolve outcome");
        assert!(
            matches!(lookup, OutcomeLookup::Undecided),
            "AC 8: crash before publication must leave no accepted decision"
        );

        // AC 4: Prepare succeeds, THEN admin revokes verifier key #1 BEFORE
        // final publication -> `publish_prepared_agent_run_in` MUST REFUSE!
        let j_ac4 = scratch.path().join("j-ac4");
        make_private_dir(&j_ac4);
        let ac4_req = build_req(
            j_ac4,
            b"ac4-tx",
            vec![env],
            AgentCheckStrategy::VerifiedExternalReceipt {
                receipt: staged.check_evidence.clone(),
                expected_report_sha256: staged.check_evidence.report_sha256,
                requested_workflow_path: Some(b"pass.yml".to_vec()),
            },
        );
        let revoke_verifier = |n: &OneNode, r: &NodeRequestContext| {
            let rev_cmd = VerifierKeyCommand {
                number: VerifierKeyNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: VerifierKeyAction::Revoke {
                    reason: "revoked mid-flight before publication".into(),
                },
            };
            let rev_sess = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"ac4-revoke".to_vec()).unwrap(),
            );
            let (_, rev_out) = n
                .runtime()
                .block_on(n.admit_verifier_key_durable_in(
                    r,
                    &rev_sess,
                    &rev_cmd,
                    Default::default(),
                ))
                .expect("revoke verifier");
            assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));
        };
        match format {
            Format::Sha1 => {
                let prepared = node
                    .runtime()
                    .block_on(node.prepare_and_check_agent_run_in::<Sha1>(&req, &ac4_req))
                    .expect("prepare before revoke");
                revoke_verifier(&node, &req);
                let err = node
                    .runtime()
                    .block_on(node.publish_prepared_agent_run_in::<Sha1>(&req, prepared, &chain))
                    .expect_err("AC 4: final check must refuse revoked verifier");
                assert!(matches!(
                    err,
                    AgentExecutionRefusal::VerifierAttestation(
                        VerifierAttestationRefusal::RevokedVerifierKey { .. }
                    )
                ));
            }
            Format::Sha256 => {
                let prepared = node
                    .runtime()
                    .block_on(node.prepare_and_check_agent_run_in::<Sha256>(&req, &ac4_req))
                    .expect("prepare before revoke");
                revoke_verifier(&node, &req);
                let err = node
                    .runtime()
                    .block_on(node.publish_prepared_agent_run_in::<Sha256>(&req, prepared, &chain))
                    .expect_err("AC 4: final check must refuse revoked verifier");
                assert!(matches!(
                    err,
                    AgentExecutionRefusal::VerifierAttestation(
                        VerifierAttestationRefusal::RevokedVerifierKey { .. }
                    )
                ));
            }
        }
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission_in(&req))
                .unwrap()
                .snapshot()
                .refs
                .get(&main_ref())
                .copied(),
            Some(seed_plan.commit),
            "AC 4: revoked verifier must not move refs/heads/main"
        );
        node.shutdown().expect("shutdown");

        // AC 8 part 2: Re-enroll verifier key #2, publish with key `ac8-commit`,
        // then retry with the EXACT same idempotency key -> recovers the first
        // terminal decision without double-publishing!
        let verif2_seed = [0x66_u8; 32];
        let verif2_pk = pubkey_hex(verif2_seed);
        let verif2_key_path = scratch.path().join("verifier2.key");
        write_private_0600(&verif2_key_path, hex_lower(&verif2_seed).as_bytes());
        enroll_verifier(
            &storage,
            inc,
            format,
            2,
            &verif2_pk,
            "all",
            "all",
            true,
            "ac8-retry",
        );

        let task_dir = scratch.path().join("task-ac8");
        make_private_dir(&task_dir);
        let patch_path = scratch.path().join("patch-ac8.patch");
        write_private_0600(&patch_path, edit_patch_text().as_bytes());
        let spec_path = scratch.path().join("spec-ac8.json");
        write_spec(
            &spec_path,
            seed_plan.commit,
            None,
            "pass.yml",
            "iwv2p-ac8-idem",
            502,
            None,
            None,
        );
        let stage_j = scratch.path().join("j-ac8-stage");
        make_private_dir(&stage_j);
        let m_path = scratch.path().join("m-ac8.json");
        run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            spec_path.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            stage_j.display().to_string(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            m_path.display().to_string(),
        ]);
        let att_path = scratch.path().join("att-ac8.json");
        run_fg_ok_json(&[
            "agent".into(),
            "verify-ecc".into(),
            "--verifier-key-file".into(),
            verif2_key_path.display().to_string(),
            "--candidate-manifest".into(),
            m_path.display().to_string(),
            "--output".into(),
            att_path.display().to_string(),
        ]);
        pause_as_a_verifier_would();
        let exec_j = scratch.path().join("j-ac8-exec");
        make_private_dir(&exec_j);
        let publish_into = |journal: &Path| -> Vec<String> {
            vec![
                "agent".into(),
                "task".into(),
                "native".into(),
                "execute-ecc".into(),
                storage.display().to_string(),
                TENANT.to_string(),
                REPO.to_string(),
                task_dir.display().to_string(),
                "--trusted-local".into(),
                "--sponsor".into(),
                OWNER.to_string(),
                "--expected-incarnation".into(),
                inc.to_string(),
                "--object-format".into(),
                format.as_str().into(),
                "--execution-spec".into(),
                spec_path.display().to_string(),
                "--patch-file".into(),
                patch_path.display().to_string(),
                "--journal-dir".into(),
                journal.display().to_string(),
                "--candidate-manifest".into(),
                m_path.display().to_string(),
                "--verifier-attestation".into(),
                att_path.display().to_string(),
                "--producer-pubkey".into(),
                pubkey_hex(PRODUCER_SEED),
                "--sponsor-pubkey".into(),
                pubkey_hex(SPONSOR_SEED),
            ]
        };
        let first = run_fg_ok_json(&publish_into(&exec_j));
        let first_tx = str_field(&first, "tx_id").to_owned();
        let retry_j = scratch.path().join("j-ac8-retry");
        make_private_dir(&retry_j);
        let retried = run_fg_ok_json(&publish_into(&retry_j));
        assert_eq!(str_field(&retried, "tx_id"), first_tx);
        assert_eq!(str_field(&retried, "outcome"), "committed");
        assert_eq!(
            str_field(&retried, "candidate_commit"),
            str_field(&first, "candidate_commit")
        );
        let recovered = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "recover-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--journal-dir".into(),
            exec_j.display().to_string(),
            "--settle-ack".into(),
        ]);
        assert_eq!(str_field(&recovered, "tx_id"), first_tx);
        assert_eq!(str_field(&recovered, "outcome"), "committed");
    }

    fn run_ac9_protected_branch_exit_nonzero_and_autonomous_refusals(format: Format) {
        let scratch = TempDir::new(&format!("ac9-{}", format.as_str()));
        let (storage, inc, seed_plan) = seed_repo(&scratch, format);
        let verif_pk = pubkey_hex(ENROLLED_VERIFIER_SEED);
        let verif_key_path = scratch.path().join("verif.key");
        write_private_0600(
            &verif_key_path,
            hex_lower(&ENROLLED_VERIFIER_SEED).as_bytes(),
        );

        // Install branch protection requiring REVIEWER approval on refs/heads/main.
        {
            let mut node = OneNode::open_existing(
                NodeConfig::new(storage.clone(), TENANT, REPO)
                    .with_object_format(format)
                    .with_expected_repository_incarnation(inc)
                    .with_worker_threads(2),
            )
            .expect("open node");
            node.bring_into_service_at_current_head().expect("serve");
            let req = cmd_req(&node);
            let prot_cmd = ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: PolicyEpoch::FIRST,
                protection: ReviewProtection {
                    administrators: vec![OWNER],
                    branches: vec![ProtectedBranch {
                        name: main_ref(),
                        reviewers: vec![REVIEWER],
                        required_approvals: 1,
                        required_checks: Vec::new(),
                        required_candidate_checks: Vec::new(),
                        require_merge_queue: false,
                        path_reviews: Vec::new(),
                        allowed_merge_methods: AllowedMergeMethods::ALL,
                        approval_survival: ApprovalSurvivalRule::ExactCandidate,
                        require_authenticated_reviewers: false,
                    }],
                    ref_policy: None,
                },
            };
            let sess = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(b"ac9-protect-main".to_vec()).unwrap(),
            );
            let (_, out) = node
                .runtime()
                .block_on(node.admit_review_protection_durable_in(
                    &req,
                    &sess,
                    &prot_cmd,
                    Default::default(),
                ))
                .expect("protect main");
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
            node.shutdown().expect("shutdown");
        }

        // Enroll verifier key #1 as admin (OWNER).
        enroll_verifier(
            &storage, inc, format, 1, &verif_pk, "all", "all", true, "ac9",
        );

        let task_dir = scratch.path().join("task");
        make_private_dir(&task_dir);
        let patch_path = scratch.path().join("change.patch");
        write_private_0600(&patch_path, edit_patch_text().as_bytes());
        let spec_path = scratch.path().join("spec.json");
        write_spec(
            &spec_path,
            seed_plan.commit,
            None,
            "pass.yml",
            "iwv2p-ac9-prot",
            901,
            None,
            None,
        );
        let stage_j = scratch.path().join("j-stage");
        make_private_dir(&stage_j);
        let m_path = scratch.path().join("manifest.json");
        let staged = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            spec_path.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            stage_j.display().to_string(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            m_path.display().to_string(),
        ]);
        let att_path = scratch.path().join("att.json");
        run_fg_ok_json(&[
            "agent".into(),
            "verify-ecc".into(),
            "--verifier-key-file".into(),
            verif_key_path.display().to_string(),
            "--candidate-manifest".into(),
            m_path.display().to_string(),
            "--output".into(),
            att_path.display().to_string(),
        ]);
        let exec_j = scratch.path().join("j-exec");
        make_private_dir(&exec_j);
        let prot_out = run_fg(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.display().to_string(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            spec_path.display().to_string(),
            "--patch-file".into(),
            patch_path.display().to_string(),
            "--journal-dir".into(),
            exec_j.display().to_string(),
            "--candidate-manifest".into(),
            m_path.display().to_string(),
            "--verifier-attestation".into(),
            att_path.display().to_string(),
            "--producer-pubkey".into(),
            pubkey_hex(PRODUCER_SEED),
            "--sponsor-pubkey".into(),
            pubkey_hex(SPONSOR_SEED),
        ]);
        assert_eq!(
            prot_out.status.code(),
            Some(3),
            "AC 9: protected-branch refusal MUST exit non-zero (3), got {:?}, stdout={}",
            prot_out.status.code(),
            String::from_utf8_lossy(&prot_out.stdout)
        );
        let prot_json = parse_json(&prot_out.stdout);
        assert!(
            str_field(&prot_json, "outcome").contains("ProtectedRefTransitionDenied"),
            "expected ProtectedRefTransitionDenied outcome: {prot_json:?}"
        );

        // AC 9: `fg queue land-autonomous` MUST refuse caller-supplied
        // `--check-result`, `--policy-json`, `--producer-facts-seed`, and
        // `--current-attestation-epoch` with exit 3!
        let fake_policy = scratch.path().join("fake-policy.json");
        fs::write(&fake_policy, b"{\"enabled\":true}").unwrap();
        let base_auto_args = vec![
            "queue".into(),
            "land-autonomous".into(),
            storage.display().to_string(),
            TENANT.to_string(),
            REPO.to_string(),
            "1".into(),
            "--trusted-local".into(),
            "--principal".into(),
            OWNER.to_string(),
            "--sponsor".into(),
            REVIEWER.to_string(),
            "--producer-pubkey".into(),
            pubkey_hex(PRODUCER_SEED),
            "--sponsor-pubkey".into(),
            pubkey_hex(SPONSOR_SEED),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--idempotency-key".into(),
            "auto-refusal-key".into(),
            "--expected-version".into(),
            "1".into(),
            "--expected-policy-epoch".into(),
            "2".into(),
            "--pull-request".into(),
            "1".into(),
            "--expected-pull-version".into(),
            "1".into(),
            "--source-ref".into(),
            "refs/heads/feature".into(),
            "--target-ref".into(),
            "refs/heads/main".into(),
            // The reviewed candidate: nothing merges a commit into itself, and
            // that would be refused before any policy is read.
            "--expected-source-tip".into(),
            str_field(&staged, "candidate_commit").into(),
            "--expected-target-tip".into(),
            seed_plan.commit.to_string(),
            "--verifier-attestation".into(),
            att_path.display().to_string(),
            "--object-format".into(),
            format.as_str().into(),
        ];

        for (flag, val, expected_code) in [
            (
                "--check-result",
                format!("ci={}:success", seed_plan.commit),
                "caller_check_result_refused",
            ),
            (
                "--policy-json",
                fake_policy.display().to_string(),
                "caller_policy_override_refused",
            ),
            (
                "--producer-facts-seed",
                "1000".to_owned(),
                "caller_producer_facts_seed_refused",
            ),
            (
                "--current-attestation-epoch",
                "10".to_owned(),
                "caller_clock_override_refused",
            ),
        ] {
            let mut args = base_auto_args.clone();
            args.push(flag.into());
            args.push(val);
            let out = run_fg(&args);
            assert_eq!(
                out.status.code(),
                Some(3),
                "AC 9: land-autonomous with {flag} must exit 3"
            );
            let obj = parse_json(&out.stdout);
            assert_eq!(str_field(&obj, "refusal_code"), expected_code);
        }

        // Unconfigured canonical autonomous policy also refuses with exit 3 (`DisabledByDefault`).
        let unconf_out = run_fg(&base_auto_args);
        assert_eq!(
            unconf_out.status.code(),
            Some(3),
            "stdout={}, stderr={}",
            String::from_utf8_lossy(&unconf_out.stdout),
            String::from_utf8_lossy(&unconf_out.stderr)
        );
        let unconf_obj = parse_json(&unconf_out.stdout);
        assert_eq!(str_field(&unconf_obj, "status"), "refused");
        assert!(
            str_field(&unconf_obj, "refusal").contains("disabled")
                || str_field(&unconf_obj, "refusal").contains("Disabled"),
            "expected DisabledByDefault refusal: {unconf_obj:?}"
        );
    }

    #[test]
    fn ac1_to_ac5_and_ac7_verifier_trust_root_sha1() {
        run_ac1_to_ac5_and_ac7_campaign(Format::Sha1);
    }

    #[test]
    fn ac1_to_ac5_and_ac7_verifier_trust_root_sha256() {
        run_ac1_to_ac5_and_ac7_campaign(Format::Sha256);
    }

    #[test]
    fn ac4_and_ac8_midflight_revoke_and_crash_recovery_sha1() {
        run_ac4_revoke_between_sign_and_publish_and_ac8_crash(Format::Sha1);
    }

    #[test]
    fn ac4_and_ac8_midflight_revoke_and_crash_recovery_sha256() {
        run_ac4_revoke_between_sign_and_publish_and_ac8_crash(Format::Sha256);
    }

    #[test]
    fn ac9_protected_branch_exit_nonzero_and_autonomous_refusals_sha1_and_sha256() {
        run_ac9_protected_branch_exit_nonzero_and_autonomous_refusals(Format::Sha1);
        run_ac9_protected_branch_exit_nonzero_and_autonomous_refusals(Format::Sha256);
    }
}
