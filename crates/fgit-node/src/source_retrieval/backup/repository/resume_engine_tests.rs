//! Real node/store executions stopped at the production restore boundaries.
//! Returned interruption errors are not an exhaustive process-kill/power-loss lane.
use super::*;
use crate::LoopbackReceiveSession;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::git_object_id;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId,
    TenantId,
};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(1);
#[path = "checkpoint_restore_tests.rs"]
mod checkpoint_restore_tests;
#[cfg(unix)]
#[path = "lfs_restore_tests.rs"]
mod lfs_restore_tests;
#[path = "signed_tests.rs"]
mod signed_tests;
const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const PAYLOAD: &[u8] = b"resume fixture content\n";
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-resume-engine-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn node_config(root: &Path, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(
        root.to_path_buf(),
        TenantId::from_hex(TENANT).unwrap(),
        RepositoryId::from_hex(REPOSITORY).unwrap(),
    )
    .with_object_format(format)
}
fn loose(root: &Path, format: GitHashAlgorithm, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let oid = git_object_id(format, kind, body);
    let id = oid.to_string();
    let path = root.join("objects").join(&id[..2]).join(&id[2..]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);
    let count = u16::try_from(framed.len()).unwrap();
    let mut bytes = vec![0x78, 0x01, 0x01];
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&(!count).to_le_bytes());
    bytes.extend_from_slice(&framed);
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in framed {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    bytes.extend_from_slice(&((b << 16) | a).to_be_bytes());
    fs::write(path, bytes).unwrap();
    oid
}
fn fixture(scratch: &Scratch, format: GitHashAlgorithm) -> (PathBuf, [u8; 32], GitOid) {
    let (input, pin, commit, _) = checkpoint_fixture(scratch, format, false);
    (input, pin, commit)
}
fn checkpoint_fixture(
    scratch: &Scratch,
    format: GitHashAlgorithm,
    retained: bool,
) -> (
    PathBuf,
    [u8; 32],
    GitOid,
    Option<crate::outcome_checkpoint::OutcomeCheckpointReceipt>,
) {
    checkpoint_fixture_with(scratch, format, retained, |_, _| {})
}
fn checkpoint_fixture_with(
    scratch: &Scratch,
    format: GitHashAlgorithm,
    retained: bool,
    after: impl FnOnce(&OneNode, Option<&crate::outcome_checkpoint::OutcomeCheckpointReceipt>),
) -> (
    PathBuf,
    [u8; 32],
    GitOid,
    Option<crate::outcome_checkpoint::OutcomeCheckpointReceipt>,
) {
    let root = scratch.0.join("source-node");
    let git = scratch.0.join("source.git");
    let blob = loose(&git, format, GitObjectKind::Blob, PAYLOAD);
    let mut tree = b"100644 README\0".to_vec();
    tree.extend_from_slice(blob.as_bytes());
    let tree = loose(&git, format, GitObjectKind::Tree, &tree);
    let body = format!(
        "tree {tree}\nauthor Resume <r@example.invalid> 1 +0000\ncommitter Resume <r@example.invalid> 1 +0000\n\nresume\n"
    );
    let commit = loose(&git, format, GitObjectKind::Commit, body.as_bytes());
    fs::create_dir_all(git.join("refs/heads")).unwrap();
    fs::write(git.join("refs/heads/main"), format!("{commit}\n")).unwrap();
    fs::write(git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let git_config = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(git.join("config"), git_config).unwrap();
    let (mut node, _) = OneNode::init(node_config(&root, format)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let request = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            &git,
            PrincipalId::from_bytes([3; 16]),
            b"resume-source",
        ))
        .unwrap();
    assert_eq!(imported.commands.len(), 1);
    assert!(matches!(
        imported.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let checkpoint = retained.then(|| {
        node.runtime()
            .block_on(node.checkpoint_outcomes_in(&request, Default::default()))
            .unwrap()
    });
    after(&node, checkpoint.as_ref());
    node.shutdown().unwrap();
    let backup = scratch.0.join("source.fg");
    let args = vec![
        "export".into(),
        root.to_str().unwrap().into(),
        backup.to_str().unwrap().into(),
        TENANT.into(),
        REPOSITORY.into(),
        "--trusted-local".into(),
        "--object-format".into(),
        format.as_str().into(),
    ];
    super::super::run(&args, &mut Vec::new()).unwrap();
    let pin = super::super::super::sha256(&fs::read(&backup).unwrap());
    // The backup is the only source for every recovery attempt below.
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(git).unwrap();
    (backup, pin, commit, checkpoint)
}
fn options(input: &Path, output: PathBuf, expected: [u8; 32]) -> Options {
    Options {
        input: input.to_path_buf(),
        output,
        expected,
        instance: StoreInstanceId::from_raw(991),
        profile: Profile::default(),
        resume: false,
        approval: None,
        lfs: None,
    }
}
fn snapshot(root: &Path) -> ExportBundle {
    with_store(
        &root.join("authority.fsqlite"),
        StoreInstanceId::from_raw(991),
        true,
        Profile::default().start(),
        |runtime, store, cx| {
            runtime
                .block_on(store.export_portable(cx, Default::default()))
                .map_err(|e| e.to_string())
        },
    )
    .unwrap()
}

#[test]
fn portable_store_open_and_reopen_inherit_the_backup_clock_only() {
    use fgit_runtime::BudgetClass;
    use std::time::Duration;

    let scratch = Scratch::new();
    let path = scratch.0.join("authority.fsqlite");
    let instance = StoreInstanceId::from_raw(991);
    let expired = Profile {
        timeout: Duration::ZERO,
        ..Profile::default()
    };
    let error = with_store(&path, instance, false, expired.start(), |_, _, _| {
        Err::<(), _>("expired callback ran".to_string())
    })
    .unwrap_err();
    assert!(error.contains("deadline exceeded"), "{error}");
    assert!(!path.exists());

    // A slow import needs the command's allowance. A capped verification
    // must also be able to shorten the ordinary Database timeout.
    for (existing, cap) in [(false, None), (true, Some(Duration::from_secs(8)))] {
        let profile = Profile::default().with_timeout_cap(cap).unwrap();
        let deadline = profile.start();
        let before = deadline.remaining().unwrap();
        with_store(&path, instance, existing, deadline, |runtime, store, cx| {
            assert_eq!(store.instance_id(), instance);
            let limits = runtime
                .profile()
                .budgets()
                .limits_for(BudgetClass::Database);
            let budget = cx.attached_native_cx().unwrap().budget();
            let left = budget.remaining(runtime.now()).deadline.unwrap();
            assert!(!left.is_zero() && left <= before, "{left:?} vs {before:?}");
            let ordinary = limits.timeout.unwrap();
            if existing {
                assert!(left < ordinary);
            } else {
                assert!(left > ordinary);
            }
            assert_eq!(budget.poll_quota, limits.poll_quota);
            assert_eq!(budget.cost_quota, limits.cost_quota);
            assert_eq!(
                budget.priority,
                runtime.budget_for(BudgetClass::Database).priority
            );
            Ok(())
        })
        .unwrap();
    }
}

fn stop(options: &Options, stop: Stage) {
    let mut reached = false;
    let error = execute_with_checkpoints(options, |stage| {
        if stage == stop {
            reached = true;
            Err(format!("injected stop at {stage:?}"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(reached, "{stop:?} was not reached: {error}");
    assert!(error.contains("injected stop"), "{error}");
}

#[test]
fn approval_expiring_inside_final_recovery_guard_cannot_publish_authority() {
    use super::super::approval::issuer::{self, Declarations};
    use fgit_crypto::DsseEd25519SigningKey;
    use std::cell::Cell;
    use std::sync::{Arc, atomic::AtomicI64};

    const ISSUED: i64 = 1_893_456_000_000; // 2030-01-01T00:00:00Z
    const EXPIRES: i64 = ISSUED + 1000;
    const PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n";

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (input, pin, _) = fixture(&scratch, format);
        let mut request = options(&input, scratch.0.join("expires-inside-guard"), pin);
        let deadline = request.profile.start();
        let archive = PinnedArchive::open(&input, pin, request.profile.transfer, deadline).unwrap();
        let identity = archive.header().identity;
        let generation = archive.header().authority.head.as_ref().unwrap().generation;
        let clock = Arc::new(AtomicI64::new(ISSUED));
        // Public RFC8032 test material produces a real signature over this
        // native fixture. No ignored JavaScript issuer campaign is required.
        let signer = DsseEd25519SigningKey::from_seed(
            digest("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap(),
        );
        let signed = issuer::issue(
            &Declarations {
                identity,
                generation,
                expires_at: Some("2030-01-01T00:00:01Z".into()),
                clock: Some(Arc::clone(&clock)),
            },
            archive.header(),
            archive.seal(),
            request.profile.transfer.max_archive_bytes,
            &signer,
            deadline,
        )
        .unwrap();
        let approval_path = scratch.0.join("guard-expiry.approval.json");
        let key_path = scratch.0.join("guard-expiry.public.pem");
        fs::write(&approval_path, signed.bytes()).unwrap();
        fs::write(&key_path, PUBLIC_PEM).unwrap();
        let mut flags = ApprovalFlags::default();
        for (flag, value) in [
            ("--approval", approval_path.to_str().unwrap().to_owned()),
            ("--trust-key", key_path.to_str().unwrap().to_owned()),
            ("--tenant-id", identity.tenant.to_string()),
            ("--repository-id", identity.repository.to_string()),
            ("--incarnation-id", identity.incarnation.to_string()),
            ("--object-format", format.as_str().to_owned()),
            ("--minimum-head-generation", generation.to_string()),
        ] {
            flags.set(flag, &value).unwrap();
        }
        let mut approval = flags.finish().unwrap().unwrap();
        approval.set_test_clock(Arc::clone(&clock));
        request.approval = Some(approval);
        let approval = authenticate_approval(&request, deadline).unwrap();
        let data_prepared = Cell::new(false);
        let expired_inside_guard = Cell::new(false);
        let publication_reached = Cell::new(false);
        let error = execute_prepared_in(
            &request,
            archive,
            approval.as_ref(),
            deadline,
            |stage| {
                if stage == Stage::DataPrepared {
                    data_prepared.set(true);
                }
                if stage == Stage::Published {
                    publication_reached.set(true);
                }
                Ok(())
            },
            || {
                // Earlier guard checks leave the approval eligible. Only the
                // guard after data preparation crosses the wall-clock expiry,
                // modelling time spent in witness/path custody I/O.
                if data_prepared.get() && !expired_inside_guard.replace(true) {
                    assert!(!request.output.join("authority.fsqlite").exists());
                    clock.store(EXPIRES, Ordering::SeqCst);
                }
                Ok(())
            },
        )
        .err()
        .expect("expiry during the final guard must prevent authority publication");
        assert!(data_prepared.get(), "{error}");
        assert!(expired_inside_guard.get(), "{error}");
        assert!(error.contains("expired"), "{error}");
        assert!(
            error.contains("destination authority not published"),
            "{error}"
        );
        assert!(!publication_reached.get());
        assert!(!request.output.join("authority.fsqlite").exists());
        assert!(request.output.join(".restore-intent").is_file());
        assert!(
            request
                .output
                .join(".restore-quarantine/authority.fsqlite")
                .is_file()
        );
    }
}

#[test]
fn each_restore_boundary_resumes_in_both_domains_without_new_authority_tokens() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (input, pin, _) = fixture(&scratch, format);
        for (ordinal, stage) in [
            Stage::Intent,
            Stage::Authority,
            Stage::Objects,
            Stage::QuarantineVerified,
            Stage::DataPrepared,
            Stage::Published,
            Stage::FinalVerified,
            Stage::Cleaned,
        ]
        .into_iter()
        .enumerate()
        {
            let mut options = options(&input, scratch.0.join(format!("target-{ordinal}")), pin);
            stop(&options, stage);
            assert_eq!(
                options.output.join("authority.fsqlite").exists(),
                matches!(
                    stage,
                    Stage::Published | Stage::FinalVerified | Stage::Cleaned
                )
            );
            options.resume = true;
            let receipt =
                execute(&options).unwrap_or_else(|error| panic!("resume after {stage:?}: {error}"));
            assert!(receipt.contains("\"objects\":3,"));
            assert!(receipt.contains("\"resume_requested\":true"));
            assert!(!options.output.join(".restore-quarantine").exists());
            let before = snapshot(&options.output);
            let again = execute(&options).unwrap();
            assert!(again.contains("\"already_published\":true"));
            assert_eq!(
                snapshot(&options.output),
                before,
                "retry cannot advance the ledger"
            );
        }
    }
}

#[test]
fn contended_resume_honors_both_timeout_caps_before_normalizing_prepared_data() {
    use std::time::Duration;

    let scratch = Scratch::new();
    let (input, pin, _) = fixture(&scratch, GitHashAlgorithm::Sha1);
    let mut options = options(&input, scratch.0.join("target"), pin);
    stop(&options, Stage::DataPrepared);
    let root = &options.output;
    let owner = resume::Intent::open(root, pin, options.instance).unwrap();
    for (leaf, global) in [("1", 60), ("60", 1)] {
        let args = [
            "restore".into(),
            input.to_str().unwrap().into(),
            root.to_str().unwrap().into(),
            "--trusted-local".into(),
            "--expected-sha256".into(),
            hex(&pin),
            "--destination-instance".into(),
            options.instance.raw().to_string(),
            "--resume".into(),
            "--timeout-secs".into(),
            leaf.into(),
        ];
        let mut output = Vec::new();
        let error = run(&args, &mut output, Some(Duration::from_secs(global))).unwrap_err();
        assert!(error.contains("deadline exceeded"), "{error}");
        assert!(
            error.contains("prior attempt may already have published"),
            "{error}"
        );
        assert!(output.is_empty());
        assert!(!owner.published().unwrap());
        assert!(root.join("objects").is_dir());
        assert!(root.join("manifests").is_dir());
        assert!(!root.join(".restore-quarantine/objects").exists());
    }
    drop(owner);
    options.resume = true;
    let receipt = execute(&options).unwrap();
    assert!(receipt.contains("\"reopened_and_verified\":true"));
    assert!(receipt.contains("\"already_published\":false"));
    assert!(root.join("authority.fsqlite").is_file());
}

#[test]
fn a_partial_object_set_reuses_valid_bytes_and_installs_the_missing_selected_objects() {
    let scratch = Scratch::new();
    let format = GitHashAlgorithm::Sha256;
    let (input, pin, _) = fixture(&scratch, format);
    let mut options = options(&input, scratch.0.join("partial"), pin);
    stop(&options, Stage::Authority);
    let quarantine = options.output.join(".restore-quarantine");
    with_node(node_config(&quarantine, format), |node| {
        node.put_git_object(GitObjectKind::Blob, PAYLOAD.to_vec())
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .unwrap();
    options.resume = true;
    assert!(execute(&options).unwrap().contains("\"objects\":3,"));
    with_node(node_config(&options.output, format), |node| {
        assert_eq!(
            node.read_git_object(git_object_id(format, GitObjectKind::Blob, PAYLOAD))
                .unwrap()
                .payload(),
            PAYLOAD
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn resume_after_first_metadata_link_rechecks_the_partial_batch_before_publication() {
    use fgit_object_fabric::local::{
        LocalCrashPoint, LocalFilesystemConfig, LocalFilesystemFabric,
    };
    use fgit_resource::OpaqueHandle;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (input, pin, commit) = fixture(&scratch, format);
        let mut options = options(&input, scratch.0.join("partial-batch"), pin);
        stop(&options, Stage::Authority);
        let quarantine = options.output.join(".restore-quarantine");
        let before = snapshot(&quarantine);
        let deadline = options.profile.start();
        let mut archive =
            PinnedArchive::open(&input, pin, options.profile.transfer, deadline).unwrap();
        let expected = authority_image(
            &quarantine,
            &archive.header().authority,
            &options,
            true,
            deadline,
        )
        .unwrap();
        let mut node =
            OneNode::open_existing(config(&quarantine, archive.header(), options.profile).unwrap())
                .unwrap();
        node.bring_into_service_at_current_head().unwrap();
        // Preinstall the blob so the first new link belongs to the two-record
        // metadata batch regardless of where the blob sorts in this domain.
        let blob = git_object_id(format, GitObjectKind::Blob, PAYLOAD);
        node.put_git_object(GitObjectKind::Blob, PAYLOAD.to_vec())
            .unwrap();
        let mut tree_body = b"100644 README\0".to_vec();
        tree_body.extend_from_slice(blob.as_bytes());
        let tree = git_object_id(format, GitObjectKind::Tree, &tree_body);
        let mut order = [tree, commit];
        order.sort_unstable();
        let fault = LocalFilesystemConfig::new(
            quarantine.clone(),
            node.namespace.clone(),
            OpaqueHandle::new(b"node-local-filesystem").unwrap(),
            OpaqueHandle::new(b"node-local-key").unwrap(),
            node.service_config.fabric_stored_object_limit(),
            node.segment_limits.clone(),
        )
        .with_crash_injection(LocalCrashPoint::AfterImmutablePublish);
        node.fabric
            .rebind(LocalFilesystemFabric::open(fault).unwrap());
        let error = graph_from_archive(
            &node,
            &mut archive,
            &expected,
            ArchiveGraphMode::Install,
            options.profile,
            deadline,
        )
        .unwrap_err();
        assert!(error.contains("immutable body publication"), "{error}");
        let first = node.read_git_object(order[0]).unwrap();
        assert!(node.read_git_object(order[1]).is_err());
        assert!(node.try_object_gc_lease().is_ok());
        node.shutdown().unwrap();
        assert!(!options.output.join("authority.fsqlite").exists());
        assert_eq!(snapshot(&quarantine), before);

        options.resume = true;
        let receipt = execute(&options).unwrap();
        assert!(receipt.contains("\"already_published\":false"));
        assert!(receipt.contains("\"objects\":3,"));
        assert!(!quarantine.exists());
        with_node(node_config(&options.output, format), |node| {
            assert_eq!(node.read_git_object(order[0]).unwrap(), first);
            assert_eq!(node.read_git_object(tree).unwrap().payload(), tree_body);
            assert_eq!(node.read_git_object(blob).unwrap().payload(), PAYLOAD);
            assert_eq!(node.read_git_object(commit).unwrap().identity(), commit);
            Ok(())
        })
        .unwrap();
        assert_eq!(snapshot(&options.output), before);
        assert!(
            execute(&options)
                .unwrap()
                .contains("\"already_published\":true")
        );
        assert_eq!(snapshot(&options.output), before);
    }
}

#[test]
fn a_published_destination_with_new_work_is_refused_without_rewinding_or_cleanup() {
    let scratch = Scratch::new();
    let format = GitHashAlgorithm::Sha1;
    let (input, pin, commit) = fixture(&scratch, format);
    let mut options = options(&input, scratch.0.join("advanced"), pin);
    execute(&options).unwrap();
    with_node(node_config(&options.output, format), |node| {
        let request = node.request_context();
        let session = LoopbackReceiveSession::authenticated(
            PrincipalId::from_bytes([3; 16]),
            IdempotencyKey::new(b"new-work".to_vec()).unwrap(),
        );
        let command = RefCommand {
            name: RefName::try_new(b"refs/heads/new-work").unwrap(),
            expected_old: ExpectedOld::Absent,
            proposed_new: ProposedNew::Update(commit),
            force: false,
        };
        let result = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &request,
                &session,
                &[command],
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        Ok(())
    })
    .unwrap();
    let before = snapshot(&options.output);
    options.resume = true;
    let error = execute(&options).unwrap_err();
    assert!(error.contains("complete imported snapshot"), "{error}");
    assert_eq!(snapshot(&options.output), before);
    assert!(!options.output.join(".restore-quarantine").exists());
}

/// Test-only fault injection in the isolated object's physical backing file.
fn payload_file(root: &Path, matches: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            payload_file(&entry.path(), matches);
        } else if fs::read(entry.path()).unwrap().ends_with(PAYLOAD) {
            matches.push(entry.path());
        }
    }
}
#[test]
fn corrupt_preexisting_object_is_not_overwritten_and_never_publishes_authority() {
    let scratch = Scratch::new();
    let format = GitHashAlgorithm::Sha1;
    let (input, pin, _) = fixture(&scratch, format);
    let mut options = options(&input, scratch.0.join("corrupt"), pin);
    stop(&options, Stage::Objects);
    let mut matches = Vec::new();
    payload_file(
        &options.output.join(".restore-quarantine/objects"),
        &mut matches,
    );
    assert_eq!(matches.len(), 1);
    let path = &matches[0];
    let original = fs::read(path).unwrap();
    let mut corrupted = original.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    fs::write(path, &corrupted).unwrap();
    options.resume = true;
    assert!(execute(&options).is_err());
    assert!(!options.output.join("authority.fsqlite").exists());
    assert_eq!(fs::read(path).unwrap(), corrupted);
    // Only the test restores its planted bytes; the resume implementation did not.
    fs::write(path, original).unwrap();
    execute(&options).unwrap();
}
