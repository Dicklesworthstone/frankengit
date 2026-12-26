#![forbid(unsafe_code)]

//! Live end-to-end tests proving zero-shared-secret Biscuit-style asymmetric
//! Ed25519 capability-chain admission across BOTH `fg agent task native execute-ecc`
//! and `fg-mcp` `frankengit_agent_execute_ecc` in SHA-1 and SHA-256
//! (`frankengit-8259`, `frankengit-audit-agent-execution-p7sa`).
//!
//! Exercises the real compiled `fg` and `fg-mcp` binaries against live
//! `OneNode::init_with_agent_revocations` storage:
//! 1. `fg agent mint-capability` -> unilateral offline `fg agent attenuate-capability`
//!    (narrowing ref prefix, byte budget, expiry, and requiring an independent
//!    third-party Ed25519 verifier discharge).
//! 2. Stage candidate with `--capability-submission` and ZERO `issuer_key_hex`.
//! 3. External independent verifier signs BOTH `fg agent verify-ecc` attestation
//!    and `fg agent issue-discharge` bound to the staged ECC ID.
//! 4. Producer seals final submission via `fg agent seal-capability`.
//! 5. Refusal twins:
//!    - Anti-downgrade: supplying `issuer_key_hex` alongside `--capability-submission`.
//!    - Ref-prefix boundary: targeting `refs/heads/agent/task-10` under `refs/heads/agent/task-1`.
//!    - Untrusted `--issuer-pubkey`.
//!    - Hierarchical cascade revocation: revoking ONLY the intermediate attenuation
//!      hop via `fg agent revoke-capability` refuses subsequent execution before
//!      workspace mutation or canonical publication.
//! 6. Permitted execution via both `fg` CLI and `fg-mcp` JSON-RPC stdio advances
//!    the canonical target ref and reports `capability_auth_mode = "asymmetric_ed25519_chain"`.

#[cfg(target_os = "linux")]
mod linux_asymmetric_execute_ecc {
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use fgit_authority::IdempotencyKey;
    use fgit_crypto::EphemeralCapabilityKey;
    use fgit_forge::initial_commit::InitialCommitPlan;
    use fgit_forge::patch::PatchLimits;
    use fgit_forge::preparation::MergeMetadata;
    use fgit_node::{
        GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig, NodeRequestContext, OneNode,
    };
    use fgit_schema::json::{self, Value, number, object, text};
    use fgit_types::{
        DecisionOutcome, GitHashAlgorithm as Format, HeadGeneration, PrincipalId, RefName,
        RepositoryId, RepositoryIncarnationId, TenantId,
    };

    const TENANT: TenantId = TenantId::from_bytes([0xa1; 16]);
    const REPO: RepositoryId = RepositoryId::from_bytes([0xa2; 16]);
    const OWNER: PrincipalId = PrincipalId::from_bytes([0xa3; 16]);

    const ISSUER_SEED: [u8; 32] = [0x11; 32];
    const PRODUCER_SEED: [u8; 32] = [0x22; 32];
    const SPONSOR_SEED: [u8; 32] = [0x33; 32];
    const VERIFIER_SEED: [u8; 32] = [0x44; 32];
    const APPROVAL_ROOT_HEX: &str =
        "5555555555555555555555555555555555555555555555555555555555555555";
    const STAGE_BINDING_HEX: &str =
        "6161616161616161616161616161616161616161616161616161616161616161";
    const EXEC_BINDING_HEX: &str =
        "6262626262626262626262626262626262626262626262626262626262626262";
    const MCP_BINDING_HEX: &str =
        "6363636363636363636363636363636363636363636363636363636363636363";
    const OPS_CSV: &str = "read_canonical_object,read_derived_generation,treefs_workspace,create_candidate_object,prepare_publication,publish_ref_transaction";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fgit-asym-ecc-{tag}-{}-{seq}", std::process::id()));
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

        let workflow = "name: asym-ecc-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: grep -q 'after_asym_exec' src/lib.rs\n";
        let initial_patch = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/src/lib.rs\n\
             @@ -0,0 +1 @@\n\
             +pub fn status() -> &'static str {{ \"before_asym_exec\" }}\n\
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
            message: b"seed repo for asymmetric execute-ecc\n".to_vec(),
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
            IdempotencyKey::new(b"asym-ecc-seed".to_vec()).expect("key"),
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
         -pub fn status() -> &'static str { \"before_asym_exec\" }\n\
         +pub fn status() -> &'static str { \"after_asym_exec\" }\n"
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
            String::from_utf8_lossy(&out.stderr),
        );
        parse_json(&out.stdout)
    }

    fn write_spec(
        path: &Path,
        expected_commit: &str,
        destination_ref: &str,
        idempotency_key: &str,
        run_id: u64,
        producer_pubkey_hex: &str,
        sponsor_pubkey_hex: &str,
        optional_issuer_key_hex: Option<&str>,
    ) {
        let mut fields: Vec<(&str, Value)> = vec![
            ("reference", text("refs/heads/main")),
            ("destination_reference", text(destination_ref)),
            ("expected_commit", text(expected_commit)),
            (
                "read_paths",
                Value::Array(vec![text("src"), text("workflow.yml")]),
            ),
            ("write_paths", Value::Array(vec![text("src/lib.rs")])),
            ("workflow_path", text("workflow.yml")),
            ("author", text("Agent Bot <agent@example.invalid>")),
            ("committer", text("Agent Bot <agent@example.invalid>")),
            ("message", text("asymmetric capability execute-ecc\n")),
            ("idempotency_key", text(idempotency_key)),
            ("run_id", number(run_id)),
            ("approval_root", text(APPROVAL_ROOT_HEX)),
            ("budget_bytes", number(134_217_728)),
            ("producer_facts_seed", number(1000)),
            ("producer_pubkey_hex", text(producer_pubkey_hex)),
            ("sponsor_pubkey_hex", text(sponsor_pubkey_hex)),
        ];
        if let Some(sym) = optional_issuer_key_hex {
            fields.push(("issuer_key_hex", text(sym)));
        }
        let doc = Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
        .encode(65_536)
        .expect("encode spec");
        write_private_0600(path, doc.as_bytes());
    }

    fn invoke_mcp_single(
        storage: &Path,
        incarnation: RepositoryIncarnationId,
        format: Format,
        tool_args: Value,
    ) -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fg-mcp"))
            .args([
                storage.to_str().unwrap(),
                &TENANT.to_string(),
                &REPO.to_string(),
                "--trusted-local",
                "--object-format",
                format.as_str(),
                "--principal",
                &OWNER.to_string(),
                "--expected-incarnation",
                &incarnation.to_string(),
                "--allow-agent-context",
                "--allow-source-writes",
                "--max-messages",
                "16",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fg-mcp");
        {
            let mut stdin = child.stdin.take().expect("stdin");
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
                            object([("name", text("asym-test")), ("version", text("1"))]),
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
            "fg-mcp failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(lines.len() >= 2, "expected init + call responses: {stdout}");
        let limits = json::Limits {
            input: 262_144,
            depth: 32,
            nodes: 8_192,
            items: 512,
            string: 131_072,
        };
        json::parse_with(lines[1].as_bytes(), limits).expect("parse call response")
    }

    fn run_asymmetric_campaign(format: Format) {
        let scratch = TempDir::new(format.as_str());
        let (storage, inc, plan) = seed_repo(&scratch, format);
        let base_commit = plan.commit.to_string();

        let task_dir = scratch.path().join("task-dir");
        make_private_dir(&task_dir);

        let issuer_key_path = scratch.path().join("issuer.key");
        let verifier_key_path = scratch.path().join("verifier.key");
        write_private_0600(&issuer_key_path, hex_lower(&ISSUER_SEED).as_bytes());
        write_private_0600(&verifier_key_path, hex_lower(&VERIFIER_SEED).as_bytes());

        let issuer_pubkey_hex =
            hex_lower(&EphemeralCapabilityKey::from_seed(ISSUER_SEED).public_key_bytes());
        let producer_pubkey_hex =
            hex_lower(&EphemeralCapabilityKey::from_seed(PRODUCER_SEED).public_key_bytes());
        let sponsor_pubkey_hex =
            hex_lower(&EphemeralCapabilityKey::from_seed(SPONSOR_SEED).public_key_bytes());
        let verifier_pubkey_hex =
            hex_lower(&EphemeralCapabilityKey::from_seed(VERIFIER_SEED).public_key_bytes());

        let patch_path = scratch.path().join("change.patch");
        fs::write(&patch_path, edit_patch_text()).expect("write patch");

        // Enroll verifier key in canonical repository state with established
        // independence facts so canonical trust-root checks accept it.
        run_fg_ok_json(&[
            "agent".into(),
            "verifier".into(),
            "enroll".into(),
            storage.to_str().unwrap().into(),
            TENANT.to_string(),
            REPO.to_string(),
            "--trusted-local".into(),
            "--principal".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--idempotency-key".into(),
            format!("asym-enroll-verifier-{}", format.as_str()),
            "--number".into(),
            "1".into(),
            "--verifier-principal".into(),
            PrincipalId::from_bytes([0x45; 16]).to_string(),
            "--public-key".into(),
            verifier_pubkey_hex.clone(),
            "--label".into(),
            "asym-independent-verifier".into(),
            "--scope".into(),
            "ecc".into(),
            "--ref-scope".into(),
            "refs/heads/agent/*".into(),
            "--workspace-id".into(),
            "7001".into(),
            "--credentials-id".into(),
            "7002".into(),
            "--harness-id".into(),
            "7003".into(),
            "--context-id".into(),
            "7004".into(),
            "--oracle-id".into(),
            "7005".into(),
            "--sponsor-id".into(),
            "7006".into(),
            "--human-id".into(),
            "7007".into(),
            "--object-format".into(),
            format.as_str().into(),
        ]);

        let now_unix = fgit_node::current_authority_unix_seconds();
        let not_before_str = now_unix.saturating_sub(60).to_string();
        let exp_10k_str = now_unix.saturating_add(10_000).to_string();
        let exp_5k_str = now_unix.saturating_add(5_000).to_string();
        let exp_4500_str = now_unix.saturating_add(4_500).to_string();
        let exp_4k_str = now_unix.saturating_add(4_000).to_string();
        let issued_str = now_unix.saturating_sub(10).to_string();

        // 1. Mint a staging capability token (scoped to refs/heads/agent/task-1) and seal it.
        let stage_tok = scratch.path().join("stage.tok");
        let stage_eph = scratch.path().join("stage.eph");
        let stage_sub = scratch.path().join("stage.sub");
        let minted_stage = run_fg_ok_json(&[
            "agent".into(),
            "mint-capability".into(),
            "--issuer-key-file".into(),
            issuer_key_path.to_str().unwrap().into(),
            "--ephemeral-key-out".into(),
            stage_eph.to_str().unwrap().into(),
            "--token-out".into(),
            stage_tok.to_str().unwrap().into(),
            "--root-token-id".into(),
            "9001".into(),
            "--tenant".into(),
            TENANT.to_string(),
            "--repository".into(),
            REPO.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--not-before-epoch".into(),
            not_before_str.clone(),
            "--expires-epoch".into(),
            exp_10k_str.clone(),
            "--max-bytes".into(),
            "268435456".into(),
            "--ops".into(),
            OPS_CSV.into(),
            "--ref-prefix".into(),
            "refs/heads/agent/task-1".into(),
        ]);
        assert_eq!(
            minted_stage["issuer_pubkey"].text(),
            Some(issuer_pubkey_hex.as_str())
        );
        run_fg_ok_json(&[
            "agent".into(),
            "seal-capability".into(),
            "--token-in".into(),
            stage_tok.to_str().unwrap().into(),
            "--holder-key-file".into(),
            stage_eph.to_str().unwrap().into(),
            "--request-binding".into(),
            STAGE_BINDING_HEX.into(),
            "--submission-out".into(),
            stage_sub.to_str().unwrap().into(),
        ]);

        // 2. Stage candidate with ZERO `issuer_key_hex` in spec JSON!
        let spec_path = scratch.path().join("exec-spec.json");
        write_spec(
            &spec_path,
            &base_commit,
            "refs/heads/agent/task-1/cli",
            &format!("asym-cli-{}", format.as_str()),
            7001,
            &producer_pubkey_hex,
            &sponsor_pubkey_hex,
            None,
        );
        let stage_journal = scratch.path().join("j-stage");
        make_private_dir(&stage_journal);
        let manifest_path = scratch.path().join("candidate-manifest.json");
        let staged_json = run_fg_ok_json(&[
            "agent".into(),
            "task".into(),
            "native".into(),
            "execute-ecc".into(),
            storage.to_str().unwrap().into(),
            TENANT.to_string(),
            REPO.to_string(),
            task_dir.to_str().unwrap().into(),
            "--trusted-local".into(),
            "--sponsor".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--execution-spec".into(),
            spec_path.to_str().unwrap().into(),
            "--patch-file".into(),
            patch_path.to_str().unwrap().into(),
            "--journal-dir".into(),
            stage_journal.to_str().unwrap().into(),
            "--stage-candidate-only".into(),
            "--candidate-manifest-out".into(),
            manifest_path.to_str().unwrap().into(),
            "--capability-submission".into(),
            stage_sub.to_str().unwrap().into(),
            "--issuer-pubkey".into(),
            issuer_pubkey_hex.clone(),
            "--capability-request-binding".into(),
            STAGE_BINDING_HEX.into(),
        ]);
        assert_eq!(staged_json["published"], Value::Bool(false));
        assert_eq!(
            staged_json["capability_auth_mode"].text(),
            Some("asymmetric_ed25519_chain")
        );
        let staged_ecc_id = staged_json["ecc_id"].text().expect("ecc_id").to_owned();
        let staged_commit = staged_json["candidate_commit"]
            .text()
            .expect("candidate_commit")
            .to_owned();

        pause_as_a_verifier_would();

        // 3. Mint root execution token -> attenuate OFFLINE (hop 1: narrow prefix,
        //    max_bytes, expiry, and require independent verifier discharge!).
        let root_tok = scratch.path().join("root.tok");
        let root_eph = scratch.path().join("root.eph");
        let hop1_tok = scratch.path().join("hop1.tok");
        let hop1_eph = scratch.path().join("hop1.eph");
        run_fg_ok_json(&[
            "agent".into(),
            "mint-capability".into(),
            "--issuer-key-file".into(),
            issuer_key_path.to_str().unwrap().into(),
            "--ephemeral-key-out".into(),
            root_eph.to_str().unwrap().into(),
            "--token-out".into(),
            root_tok.to_str().unwrap().into(),
            "--root-token-id".into(),
            "9002".into(),
            "--tenant".into(),
            TENANT.to_string(),
            "--repository".into(),
            REPO.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--not-before-epoch".into(),
            not_before_str.clone(),
            "--expires-epoch".into(),
            exp_10k_str.clone(),
            "--max-bytes".into(),
            "536870912".into(),
            "--ops".into(),
            OPS_CSV.into(),
            "--ref-prefix".into(),
            "refs/heads/agent/".into(),
        ]);
        let atten_json = run_fg_ok_json(&[
            "agent".into(),
            "attenuate-capability".into(),
            "--token-in".into(),
            root_tok.to_str().unwrap().into(),
            "--holder-key-file".into(),
            root_eph.to_str().unwrap().into(),
            "--next-key-out".into(),
            hop1_eph.to_str().unwrap().into(),
            "--token-out".into(),
            hop1_tok.to_str().unwrap().into(),
            "--ref-prefix".into(),
            "refs/heads/agent/task-1".into(),
            "--max-bytes".into(),
            "268435456".into(),
            "--expires-epoch".into(),
            exp_5k_str.clone(),
            "--require-verifier-pubkey".into(),
            verifier_pubkey_hex.clone(),
            "--expected-ecc".into(),
            staged_ecc_id.clone(),
            "--max-discharge-expires".into(),
            exp_4500_str.clone(),
        ]);
        let hop1_cap_id = atten_json["hop_capability_id"]
            .text()
            .expect("hop_capability_id")
            .to_owned();

        // 4. Independent external verifier runs verify-ecc + issue-discharge!
        let verifier_att_path = scratch.path().join("verifier-att.json");
        run_fg_ok_json(&[
            "agent".into(),
            "verify-ecc".into(),
            "--verifier-key-file".into(),
            verifier_key_path.to_str().unwrap().into(),
            "--candidate-manifest".into(),
            manifest_path.to_str().unwrap().into(),
            "--verifier-facts-seed".into(),
            "7000".into(),
            "--output".into(),
            verifier_att_path.to_str().unwrap().into(),
        ]);
        let discharge_path = scratch.path().join("discharge.bin");
        run_fg_ok_json(&[
            "agent".into(),
            "issue-discharge".into(),
            "--token-in".into(),
            hop1_tok.to_str().unwrap().into(),
            "--verifier-key-file".into(),
            verifier_key_path.to_str().unwrap().into(),
            "--discharge-out".into(),
            discharge_path.to_str().unwrap().into(),
            "--ecc-commitment".into(),
            staged_ecc_id.clone(),
            "--tenant".into(),
            TENANT.to_string(),
            "--repository".into(),
            REPO.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--issued-at-epoch".into(),
            issued_str.clone(),
            "--expires-epoch".into(),
            exp_4k_str.clone(),
        ]);

        // 5. Producer seals final possession submission for CLI execution.
        let exec_sub = scratch.path().join("exec.sub");
        run_fg_ok_json(&[
            "agent".into(),
            "seal-capability".into(),
            "--token-in".into(),
            hop1_tok.to_str().unwrap().into(),
            "--holder-key-file".into(),
            hop1_eph.to_str().unwrap().into(),
            "--request-binding".into(),
            EXEC_BINDING_HEX.into(),
            "--discharge".into(),
            discharge_path.to_str().unwrap().into(),
            "--submission-out".into(),
            exec_sub.to_str().unwrap().into(),
        ]);

        pause_as_a_verifier_would();

        let base_exec_args = |spec_p: &Path, jdir: &Path, issuer_pk: &str| -> Vec<String> {
            make_private_dir(jdir);
            vec![
                "agent".into(),
                "task".into(),
                "native".into(),
                "execute-ecc".into(),
                storage.to_str().unwrap().into(),
                TENANT.to_string(),
                REPO.to_string(),
                task_dir.to_str().unwrap().into(),
                "--trusted-local".into(),
                "--sponsor".into(),
                OWNER.to_string(),
                "--expected-incarnation".into(),
                inc.to_string(),
                "--object-format".into(),
                format.as_str().into(),
                "--execution-spec".into(),
                spec_p.to_str().unwrap().into(),
                "--patch-file".into(),
                patch_path.to_str().unwrap().into(),
                "--journal-dir".into(),
                jdir.to_str().unwrap().into(),
                "--candidate-manifest".into(),
                manifest_path.to_str().unwrap().into(),
                "--verifier-attestation".into(),
                verifier_att_path.to_str().unwrap().into(),
                "--capability-submission".into(),
                exec_sub.to_str().unwrap().into(),
                "--issuer-pubkey".into(),
                issuer_pk.into(),
                "--capability-request-binding".into(),
                EXEC_BINDING_HEX.into(),
            ]
        };

        // Refusal Twin 1: Anti-downgrade (issuer_key_hex in spec + --capability-submission).
        let downgrade_spec = scratch.path().join("downgrade-spec.json");
        write_spec(
            &downgrade_spec,
            &base_commit,
            "refs/heads/agent/task-1/cli",
            &format!("asym-downgrade-{}", format.as_str()),
            7002,
            &producer_pubkey_hex,
            &sponsor_pubkey_hex,
            Some(&"99".repeat(32)),
        );
        let downgrade_out = run_fg(&base_exec_args(
            &downgrade_spec,
            &scratch.path().join("j-downgrade"),
            &issuer_pubkey_hex,
        ));
        assert!(
            !downgrade_out.status.success(),
            "downgrade spec with issuer_key_hex must be refused"
        );
        let downgrade_stdout = String::from_utf8_lossy(&downgrade_out.stdout);
        assert!(
            downgrade_stdout.contains("issuer_key_hex"),
            "expected downgrade refusal diagnostic, got: {downgrade_stdout}"
        );

        // Refusal Twin 2: Ref-prefix boundary attack (task-10 vs refs/heads/agent/task-1).
        let prefix_spec = scratch.path().join("prefix-spec.json");
        write_spec(
            &prefix_spec,
            &base_commit,
            "refs/heads/agent/task-10",
            &format!("asym-prefix-{}", format.as_str()),
            7003,
            &producer_pubkey_hex,
            &sponsor_pubkey_hex,
            None,
        );
        let prefix_out = run_fg(&base_exec_args(
            &prefix_spec,
            &scratch.path().join("j-prefix"),
            &issuer_pubkey_hex,
        ));
        assert!(
            !prefix_out.status.success(),
            "ref-prefix boundary widening refs/heads/agent/task-10 must be refused"
        );

        // Refusal Twin 3: Untrusted issuer pubkey.
        let wrong_issuer_pk = hex_lower(&[0xfe; 32]);
        let wrong_pk_out = run_fg(&base_exec_args(
            &spec_path,
            &scratch.path().join("j-wrongpk"),
            &wrong_issuer_pk,
        ));
        assert!(
            !wrong_pk_out.status.success(),
            "wrong trusted --issuer-pubkey must be refused"
        );

        // Permitted Twin: Execute and publish through CLI with ZERO `issuer_key_hex`!
        let exec_json = run_fg_ok_json(&base_exec_args(
            &spec_path,
            &scratch.path().join("j-exec"),
            &issuer_pubkey_hex,
        ));
        assert_eq!(
            exec_json["status"].text(),
            Some("ecc_executed_and_published")
        );
        assert_eq!(
            exec_json["capability_auth_mode"].text(),
            Some("asymmetric_ed25519_chain")
        );
        assert_eq!(exec_json["capability_chain_hop_count"].unsigned(), Some(1));
        assert_eq!(
            exec_json["capability_verified_verifier_count"].unsigned(),
            Some(1)
        );
        assert_eq!(
            exec_json["candidate_commit"].text(),
            Some(staged_commit.as_str())
        );

        // 6. Test MCP `frankengit_agent_execute_ecc` with Biscuit asymmetric chain:
        //    stage candidate via MCP with ZERO `issuer_key_hex`, verify+discharge the
        //    MCP staged ECC against the current post-CLI head, refuse anti-downgrade,
        //    and publish `refs/heads/agent/task-1/mcp`!
        let stage_sub_hex = hex_lower(&fs::read(&stage_sub).expect("read stage.sub"));
        let mcp_j_stage = scratch.path().join("j-mcp-stage");
        make_private_dir(&mcp_j_stage);
        let mcp_stage_resp = invoke_mcp_single(
            &storage,
            inc,
            format,
            object([
                ("reference", text("refs/heads/main")),
                ("destination_reference", text("refs/heads/agent/task-1/mcp")),
                ("expected_commit", text(&base_commit)),
                ("patch", text(edit_patch_text())),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("workflow.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("workflow.yml")),
                ("author", text("Agent Bot <agent@example.invalid>")),
                ("committer", text("Agent Bot <agent@example.invalid>")),
                ("message", text("mcp asymmetric execute-ecc\n")),
                (
                    "idempotency_key",
                    text(format!("asym-mcp-ok-{}", format.as_str())),
                ),
                ("run_id", number(7011)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("budget_bytes", number(134_217_728)),
                ("producer_pubkey_hex", text(&producer_pubkey_hex)),
                ("sponsor_pubkey_hex", text(&sponsor_pubkey_hex)),
                ("capability_submission_hex", text(&stage_sub_hex)),
                ("issuer_pubkey_hex", text(&issuer_pubkey_hex)),
                ("capability_request_binding_hex", text(STAGE_BINDING_HEX)),
                ("journal_dir", text(mcp_j_stage.to_str().unwrap())),
                ("stage_candidate_only", Value::Bool(true)),
            ]),
        );
        let mcp_stage_content = mcp_stage_resp
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("structuredContent"))
            .and_then(Value::object)
            .expect("mcp stage structuredContent");
        assert_eq!(
            mcp_stage_content.get("published"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            mcp_stage_content
                .get("capability_auth_mode")
                .and_then(Value::text),
            Some("asymmetric_ed25519_chain")
        );
        let mcp_manifest_str = mcp_stage_content
            .get("staged_manifest_json")
            .and_then(Value::text)
            .expect("mcp staged_manifest_json")
            .to_owned();
        let mcp_staged_commit = mcp_stage_content
            .get("candidate_commit")
            .and_then(Value::text)
            .expect("mcp candidate_commit")
            .to_owned();
        assert_ne!(mcp_staged_commit, staged_commit);
        let mcp_staged_ecc_id = mcp_stage_content
            .get("ecc_id")
            .and_then(Value::text)
            .expect("mcp ecc_id")
            .to_owned();
        let mcp_manifest_path = scratch.path().join("mcp-candidate-manifest.json");
        fs::write(&mcp_manifest_path, mcp_manifest_str.as_bytes()).expect("write mcp manifest");
        pause_as_a_verifier_would();
        let mcp_verifier_att_path = scratch.path().join("mcp-verifier-att.json");
        run_fg_ok_json(&[
            "agent".into(),
            "verify-ecc".into(),
            "--verifier-key-file".into(),
            verifier_key_path.to_str().unwrap().into(),
            "--candidate-manifest".into(),
            mcp_manifest_path.to_str().unwrap().into(),
            "--verifier-facts-seed".into(),
            "7100".into(),
            "--output".into(),
            mcp_verifier_att_path.to_str().unwrap().into(),
        ]);
        let mcp_verifier_att_str =
            fs::read_to_string(&mcp_verifier_att_path).expect("read mcp verifier att");

        let mcp_root_tok = scratch.path().join("mcp-root.tok");
        let mcp_root_eph = scratch.path().join("mcp-root.eph");
        let mcp_hop1_tok = scratch.path().join("mcp-hop1.tok");
        let mcp_hop1_eph = scratch.path().join("mcp-hop1.eph");
        let mcp_discharge = scratch.path().join("mcp-discharge.bin");
        let mcp_sub = scratch.path().join("mcp.sub");
        run_fg_ok_json(&[
            "agent".into(),
            "mint-capability".into(),
            "--issuer-key-file".into(),
            issuer_key_path.to_str().unwrap().into(),
            "--ephemeral-key-out".into(),
            mcp_root_eph.to_str().unwrap().into(),
            "--token-out".into(),
            mcp_root_tok.to_str().unwrap().into(),
            "--root-token-id".into(),
            "9003".into(),
            "--tenant".into(),
            TENANT.to_string(),
            "--repository".into(),
            REPO.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--not-before-epoch".into(),
            not_before_str,
            "--expires-epoch".into(),
            exp_10k_str,
            "--max-bytes".into(),
            "536870912".into(),
            "--ops".into(),
            OPS_CSV.into(),
            "--ref-prefix".into(),
            "refs/heads/agent/".into(),
        ]);
        run_fg_ok_json(&[
            "agent".into(),
            "attenuate-capability".into(),
            "--token-in".into(),
            mcp_root_tok.to_str().unwrap().into(),
            "--holder-key-file".into(),
            mcp_root_eph.to_str().unwrap().into(),
            "--next-key-out".into(),
            mcp_hop1_eph.to_str().unwrap().into(),
            "--token-out".into(),
            mcp_hop1_tok.to_str().unwrap().into(),
            "--ref-prefix".into(),
            "refs/heads/agent/task-1/mcp".into(),
            "--max-bytes".into(),
            "268435456".into(),
            "--expires-epoch".into(),
            exp_5k_str,
            "--require-verifier-pubkey".into(),
            verifier_pubkey_hex,
            "--expected-ecc".into(),
            mcp_staged_ecc_id.clone(),
            "--max-discharge-expires".into(),
            exp_4500_str,
        ]);
        run_fg_ok_json(&[
            "agent".into(),
            "issue-discharge".into(),
            "--token-in".into(),
            mcp_hop1_tok.to_str().unwrap().into(),
            "--verifier-key-file".into(),
            verifier_key_path.to_str().unwrap().into(),
            "--discharge-out".into(),
            mcp_discharge.to_str().unwrap().into(),
            "--ecc-commitment".into(),
            mcp_staged_ecc_id,
            "--tenant".into(),
            TENANT.to_string(),
            "--repository".into(),
            REPO.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--issued-at-epoch".into(),
            issued_str,
            "--expires-epoch".into(),
            exp_4k_str,
        ]);
        run_fg_ok_json(&[
            "agent".into(),
            "seal-capability".into(),
            "--token-in".into(),
            mcp_hop1_tok.to_str().unwrap().into(),
            "--holder-key-file".into(),
            mcp_hop1_eph.to_str().unwrap().into(),
            "--request-binding".into(),
            MCP_BINDING_HEX.into(),
            "--discharge".into(),
            mcp_discharge.to_str().unwrap().into(),
            "--submission-out".into(),
            mcp_sub.to_str().unwrap().into(),
        ]);
        let mcp_sub_hex = hex_lower(&fs::read(&mcp_sub).expect("read mcp.sub"));
        pause_as_a_verifier_would();

        let mcp_j_down = scratch.path().join("j-mcp-downgrade");
        make_private_dir(&mcp_j_down);
        let mcp_downgrade_resp = invoke_mcp_single(
            &storage,
            inc,
            format,
            object([
                ("reference", text("refs/heads/main")),
                ("destination_reference", text("refs/heads/agent/task-1/mcp")),
                ("expected_commit", text(&base_commit)),
                ("patch", text(edit_patch_text())),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("workflow.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("workflow.yml")),
                ("author", text("Agent Bot <agent@example.invalid>")),
                ("committer", text("Agent Bot <agent@example.invalid>")),
                ("message", text("mcp downgrade attempt\n")),
                (
                    "idempotency_key",
                    text(format!("asym-mcp-down-{}", format.as_str())),
                ),
                ("run_id", number(7010)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("issuer_key_hex", text("99".repeat(32))),
                ("capability_submission_hex", text(&mcp_sub_hex)),
                ("issuer_pubkey_hex", text(&issuer_pubkey_hex)),
                ("capability_request_binding_hex", text(MCP_BINDING_HEX)),
                ("journal_dir", text(mcp_j_down.to_str().unwrap())),
                ("candidate_manifest_json", text(&mcp_manifest_str)),
                (
                    "verifier_attestations_json",
                    Value::Array(vec![text(&mcp_verifier_att_str)]),
                ),
            ]),
        );
        // Arguments that contradict each other make an invalid call: it is answered
        // with a JSON-RPC error whose message is the refusal code, not with a result.
        let mcp_downgrade = mcp_downgrade_resp.object().expect("mcp downgrade answer");
        assert!(!mcp_downgrade.contains_key("result"));
        let mcp_downgrade_error = mcp_downgrade
            .get("error")
            .and_then(Value::object)
            .expect("mcp downgrade error");
        assert_eq!(
            mcp_downgrade_error.get("message").and_then(Value::text),
            Some("asymmetric_capability_downgrade_refused")
        );

        let mcp_j_ok = scratch.path().join("j-mcp-ok");
        make_private_dir(&mcp_j_ok);
        let mcp_ok_resp = invoke_mcp_single(
            &storage,
            inc,
            format,
            object([
                ("reference", text("refs/heads/main")),
                ("destination_reference", text("refs/heads/agent/task-1/mcp")),
                ("expected_commit", text(&base_commit)),
                ("patch", text(edit_patch_text())),
                (
                    "read_paths",
                    Value::Array(vec![text("src"), text("workflow.yml")]),
                ),
                ("write_paths", Value::Array(vec![text("src/lib.rs")])),
                ("workflow_path", text("workflow.yml")),
                ("author", text("Agent Bot <agent@example.invalid>")),
                ("committer", text("Agent Bot <agent@example.invalid>")),
                ("message", text("mcp asymmetric execute-ecc\n")),
                (
                    "idempotency_key",
                    text(format!("asym-mcp-ok-{}", format.as_str())),
                ),
                ("run_id", number(7011)),
                ("approval_root", text(APPROVAL_ROOT_HEX)),
                ("budget_bytes", number(134_217_728)),
                ("producer_pubkey_hex", text(&producer_pubkey_hex)),
                ("sponsor_pubkey_hex", text(&sponsor_pubkey_hex)),
                ("capability_submission_hex", text(&mcp_sub_hex)),
                ("issuer_pubkey_hex", text(&issuer_pubkey_hex)),
                ("capability_request_binding_hex", text(MCP_BINDING_HEX)),
                ("journal_dir", text(mcp_j_ok.to_str().unwrap())),
                ("candidate_manifest_json", text(&mcp_manifest_str)),
                (
                    "verifier_attestations_json",
                    Value::Array(vec![text(&mcp_verifier_att_str)]),
                ),
            ]),
        );
        let mcp_ok_content = mcp_ok_resp
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("structuredContent"))
            .and_then(Value::object)
            .expect("mcp structuredContent");
        assert_eq!(mcp_ok_content.get("published"), Some(&Value::Bool(true)));
        assert_eq!(
            mcp_ok_content
                .get("capability_auth_mode")
                .and_then(Value::text),
            Some("asymmetric_ed25519_chain")
        );
        assert_eq!(
            mcp_ok_content
                .get("capability_chain_hop_count")
                .and_then(Value::unsigned),
            Some(1)
        );

        // 7. Refusal Twin 4 (Hierarchical Cascade Hop Revocation!):
        //    Revoke ONLY intermediate hop 1 (NOT root token 9002!) via
        //    `fg agent revoke-capability`, then re-attempt execution on an
        //    otherwise-valid child branch `refs/heads/agent/task-1/after-revoke`.
        run_fg_ok_json(&[
            "agent".into(),
            "revoke-capability".into(),
            storage.to_str().unwrap().into(),
            TENANT.to_string(),
            REPO.to_string(),
            "--trusted-local".into(),
            "--principal".into(),
            OWNER.to_string(),
            "--expected-incarnation".into(),
            inc.to_string(),
            "--object-format".into(),
            format.as_str().into(),
            "--capability-id".into(),
            hop1_cap_id,
        ]);

        let post_revoke_spec = scratch.path().join("post-revoke-spec.json");
        write_spec(
            &post_revoke_spec,
            &base_commit,
            "refs/heads/agent/task-1/after-revoke",
            &format!("asym-post-revoke-{}", format.as_str()),
            7020,
            &producer_pubkey_hex,
            &sponsor_pubkey_hex,
            None,
        );
        let revoked_out = run_fg(&base_exec_args(
            &post_revoke_spec,
            &scratch.path().join("j-post-revoke"),
            &issuer_pubkey_hex,
        ));
        assert!(
            !revoked_out.status.success(),
            "revoking intermediate hop 1 must cascade-refuse execute-ecc"
        );
        let revoked_stdout = String::from_utf8_lossy(&revoked_out.stdout).to_ascii_lowercase();
        assert!(
            revoked_stdout.contains("revoked"),
            "expected capability revocation diagnostic, got: {revoked_stdout}"
        );

        // 8. Cold reopen verifies BOTH permitted branches published and ALL refused
        //    branches remained absent!
        let reopened = OneNode::open_existing(
            NodeConfig::new(storage, TENANT, REPO)
                .with_object_format(format)
                .with_expected_repository_incarnation(inc)
                .with_worker_threads(2),
        )
        .expect("reopen node");
        let req = cmd_req(&reopened);
        let materialized = reopened
            .runtime()
            .block_on(reopened.materialize_admission_in(&req))
            .expect("materialize admission");
        let refs = &materialized.snapshot().refs;
        let cli_ref = RefName::try_new(b"refs/heads/agent/task-1/cli").unwrap();
        let mcp_ref = RefName::try_new(b"refs/heads/agent/task-1/mcp").unwrap();
        let denied_prefix_ref = RefName::try_new(b"refs/heads/agent/task-10").unwrap();
        let denied_revoked_ref = RefName::try_new(b"refs/heads/agent/task-1/after-revoke").unwrap();
        assert_eq!(
            refs.get(&cli_ref).map(ToString::to_string).as_deref(),
            Some(staged_commit.as_str()),
            "CLI asymmetric execute-ecc must publish refs/heads/agent/task-1/cli"
        );
        assert_eq!(
            refs.get(&mcp_ref).map(ToString::to_string).as_deref(),
            Some(mcp_staged_commit.as_str()),
            "MCP asymmetric execute-ecc must publish refs/heads/agent/task-1/mcp"
        );
        assert!(
            !refs.contains_key(&denied_prefix_ref),
            "ref-prefix boundary refusal must not publish refs/heads/agent/task-10"
        );
        assert!(
            !refs.contains_key(&denied_revoked_ref),
            "hop-revocation refusal must not publish refs/heads/agent/task-1/after-revoke"
        );
        reopened.shutdown().expect("shutdown reopened node");
    }

    #[test]
    fn execute_ecc_cli_and_mcp_enforce_asymmetric_biscuit_chains_in_sha1_and_sha256() {
        run_asymmetric_campaign(Format::Sha1);
        run_asymmetric_campaign(Format::Sha256);
    }
}
