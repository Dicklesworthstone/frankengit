use super::*;

fn reference(value: &str) -> RefName {
    RefName::try_new(value.as_bytes()).unwrap()
}

#[test]
fn service_scope_cannot_widen_or_remove_schedule_bounds() {
    let make = |interval, refs| {
        MaintenanceConfig::try_new(
            IndexKind::Symbols,
            GitHashAlgorithm::Sha256,
            PathBuf::from("/private-progress"),
            false,
            interval,
            refs,
        )
    };
    let allowed = make(
        Duration::from_secs(5),
        vec![reference("refs/heads/z"), reference("refs/heads/a")],
    )
    .unwrap();
    assert_eq!(allowed.kind(), IndexKind::Symbols);
    assert_eq!(allowed.format(), GitHashAlgorithm::Sha256);
    assert_eq!(allowed.directory(), Path::new("/private-progress"));
    assert!(!allowed.initialize());
    assert_eq!(allowed.interval(), Duration::from_secs(5));
    assert_eq!(allowed.refs()[0].as_bytes(), b"refs/heads/a");
    assert_eq!(allowed.attempt_timeout(), Duration::from_secs(300));
    for interval in [
        Duration::ZERO,
        Duration::from_millis(1500),
        Duration::from_secs(3601),
    ] {
        assert!(make(interval, vec![reference("refs/heads/main")]).is_err());
        assert!(allowed.clone().with_attempt_timeout(interval).is_err());
    }
    assert_eq!(
        allowed
            .with_attempt_timeout(Duration::from_secs(1))
            .unwrap()
            .attempt_timeout(),
        Duration::from_secs(1)
    );
    assert!(make(Duration::from_secs(1), Vec::new()).is_err());
    assert!(
        make(
            Duration::from_secs(1),
            vec![reference("refs/heads/main"), reference("refs/heads/main")],
        )
        .is_err()
    );
    if let Ok(head) = RefName::try_new(b"HEAD") {
        assert!(make(Duration::from_secs(1), vec![head]).is_err());
    }
    let refs = (0..32)
        .map(|number| reference(&format!("refs/heads/r{number:02}")))
        .collect::<Vec<_>>();
    assert!(make(Duration::from_secs(3600), refs.clone()).is_ok());
    let mut too_many = refs;
    too_many.push(reference("refs/heads/extra"));
    assert!(make(Duration::from_secs(1), too_many).is_err());
    let too_wide = (0..32)
        .map(|number| reference(&format!("refs/heads/r{number:02}{}", "x".repeat(600))))
        .collect();
    assert!(make(Duration::from_secs(1), too_wide).is_err());
    assert!(
        MaintenanceConfig::try_new(
            IndexKind::Lexical,
            GitHashAlgorithm::Sha1,
            PathBuf::new(),
            true,
            Duration::from_secs(1),
            vec![reference("refs/heads/main")],
        )
        .is_err()
    );
}

#[test]
fn maintenance_groups_keep_independent_profiles_and_refuse_conflicting_owners() {
    let make = |kind, format, directory| {
        MaintenanceConfig::try_new(
            kind,
            format,
            PathBuf::from(directory),
            false,
            Duration::from_secs(1),
            vec![reference("refs/heads/main")],
        )
        .unwrap()
    };
    let lexical = make(IndexKind::Lexical, GitHashAlgorithm::Sha1, "/lexical");
    let symbols = make(IndexKind::Symbols, GitHashAlgorithm::Sha1, "/symbols");
    let group = MaintenanceGroup::try_new(vec![symbols.clone(), lexical.clone()]).unwrap();
    assert_eq!(group.configs().len(), 2);
    assert_eq!(group.configs()[0].kind(), IndexKind::Lexical);
    assert_eq!(group.configs()[0].directory(), Path::new("/lexical"));
    assert_eq!(group.configs()[1].kind(), IndexKind::Symbols);
    assert_eq!(group.configs()[1].directory(), Path::new("/symbols"));
    assert_eq!(MaintenanceGroup::from(lexical.clone()).configs().len(), 1);
    assert!(MaintenanceGroup::try_new(Vec::new()).is_err());
    assert!(MaintenanceGroup::try_new(vec![lexical.clone(), symbols, lexical.clone()]).is_err());
    assert!(
        MaintenanceGroup::try_new(vec![
            lexical.clone(),
            make(IndexKind::Lexical, GitHashAlgorithm::Sha1, "/other"),
        ])
        .is_err()
    );
    assert!(
        MaintenanceGroup::try_new(vec![
            lexical.clone(),
            make(IndexKind::Symbols, GitHashAlgorithm::Sha1, "/lexical"),
        ])
        .is_err()
    );
    assert!(
        MaintenanceGroup::try_new(vec![
            lexical,
            make(IndexKind::Symbols, GitHashAlgorithm::Sha256, "/symbols"),
        ])
        .is_err()
    );
}

#[test]
fn attempt_timeout_meets_inherited_budgets_without_replacing_other_limits() {
    use fgit_runtime::{BudgetPolicy, ClassLimits};
    for inherited_timeout in [
        Some(Duration::from_secs(7)),
        Some(Duration::from_secs(3600)),
        None,
    ] {
        let background = ClassLimits {
            timeout: inherited_timeout,
            poll_quota: 19,
            cost_quota: Some(23),
            priority: 4,
        };
        let inherited = BudgetPolicy::finite_defaults()
            .with_class_limits(BudgetClass::BackgroundController, background)
            .unwrap();
        let node = NodeConfig::new(
            PathBuf::from("/unused-node"),
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
        )
        .with_runtime_budgets(inherited);
        let bounded = bounded_node_config(node, Duration::from_secs(300))
            .unwrap()
            .runtime_budgets();
        let actual = bounded.limits_for(BudgetClass::BackgroundController);
        assert_eq!(
            actual.timeout,
            Some(
                inherited_timeout
                    .unwrap_or(Duration::from_secs(300))
                    .min(Duration::from_secs(300))
            )
        );
        assert_eq!(actual.poll_quota, 19);
        assert_eq!(actual.cost_quota, Some(23));
        assert_eq!(actual.priority, 4);
        for class in BudgetClass::finite_classes()
            .into_iter()
            .chain([BudgetClass::NodeRoot])
        {
            if class != BudgetClass::BackgroundController {
                assert_eq!(bounded.limits_for(class), inherited.limits_for(class));
            }
        }
    }
}

#[cfg(unix)]
mod native {
    use super::super::super::{MaintenanceState, MaintenanceStatus, supervise_service};
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-maintenance-service-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
            NodeConfig::new(
                self.0.join("node"),
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
            )
            .with_object_format(format)
            .with_worker_threads(2)
        }

        fn initialize(&self, format: GitHashAlgorithm) -> NodeConfig {
            let config = self.config(format);
            let (node, _) = OneNode::init(config.clone()).unwrap();
            node.shutdown().unwrap();
            config
        }

        fn progress(&self) -> PathBuf {
            let path = self.0.join("maintenance");
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(
        kind: IndexKind,
        format: GitHashAlgorithm,
        directory: &Path,
        initialize: bool,
    ) -> MaintenanceConfig {
        MaintenanceConfig::try_new(
            kind,
            format,
            directory.to_path_buf(),
            initialize,
            Duration::from_secs(1),
            vec![reference("refs/heads/main")],
        )
        .unwrap()
    }

    #[test]
    fn ready_requires_bound_exclusive_progress_and_stop_prevents_first_attempt() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for kind in [IndexKind::Lexical, IndexKind::Symbols] {
                let root = Scratch::new();
                let node = root.initialize(format);
                let directory = root.progress();
                let control = MaintenanceControl::default();
                let called = Cell::new(false);
                let receipt = run_service_with_ready(
                    node,
                    config(kind, format, &directory, true),
                    control.clone(),
                    || {
                        assert!(directory.join("run.lock").is_file());
                        let checkpoint = fs::read_to_string(directory.join("checkpoint")).unwrap();
                        assert!(checkpoint.contains(format.as_str()));
                        assert_eq!(checkpoint.contains("symbols1"), kind == IndexKind::Symbols);
                        called.set(true);
                        control.request_stop();
                        Ok(())
                    },
                )
                .unwrap();
                assert!(called.get());
                assert_eq!(receipt, MaintenanceReceipt::default());
                assert!(!directory.join("run.lock").exists());
                assert!(directory.join("owner.lock").is_file());
            }
        }
    }

    #[test]
    fn stopped_startup_preserves_pending_recovery_and_releases_healthy_ownership() {
        for kind in [IndexKind::Lexical, IndexKind::Symbols] {
            let root = Scratch::new();
            let node_config = root.initialize(GitHashAlgorithm::Sha1);
            let node = OneNode::open_existing(node_config.clone()).unwrap();
            let binding = kind.bind(
                format!(
                    "{} {} {} sha1",
                    node.tenant_id(),
                    node.repository_id(),
                    node.repository_incarnation_id(),
                ),
                None,
            );
            node.shutdown().unwrap();
            let directory = root.progress();
            let reference = b"refs/heads/main";
            let state = State::new(binding, &[reference.to_vec()]).unwrap();
            let mut progress = ProgressFile::open(&directory, true, state).unwrap();
            progress.state.begin_preparation(reference).unwrap();
            progress.arm(reference, [9; 32]).unwrap();
            progress.release().unwrap();
            let checkpoint = fs::read(directory.join("checkpoint")).unwrap();
            let control = MaintenanceControl::default();
            control.request_stop();
            let called = Cell::new(false);
            let receipt = run_service_with_ready(
                node_config,
                config(kind, GitHashAlgorithm::Sha1, &directory, false),
                control,
                || {
                    called.set(true);
                    Ok(())
                },
            )
            .unwrap();
            assert!(!called.get());
            assert_eq!(receipt.pending, 1);
            assert_eq!(receipt.attempts, 0);
            assert_eq!(fs::read(directory.join("checkpoint")).unwrap(), checkpoint);
            assert!(!directory.join("run.lock").exists());
        }
    }

    #[test]
    fn bad_resume_and_foreign_profile_never_announce_readiness_or_reset_progress() {
        let root = Scratch::new();
        let node = root.initialize(GitHashAlgorithm::Sha1);
        let directory = root.progress();
        let called = Cell::new(false);
        let missing = run_service_with_ready(
            node.clone(),
            config(
                IndexKind::Lexical,
                GitHashAlgorithm::Sha1,
                &directory,
                false,
            ),
            MaintenanceControl::default(),
            || {
                called.set(true);
                Ok(())
            },
        );
        assert!(matches!(missing, Err(MaintenanceError::Progress(_))));
        assert!(!called.get());
        assert!(!directory.join("checkpoint").exists());
        let control = MaintenanceControl::default();
        run_service_with_ready(
            node.clone(),
            config(IndexKind::Lexical, GitHashAlgorithm::Sha1, &directory, true),
            control.clone(),
            || {
                control.request_stop();
                Ok(())
            },
        )
        .unwrap();
        let checkpoint = fs::read(directory.join("checkpoint")).unwrap();
        let foreign = run_service_with_ready(
            node.clone(),
            config(
                IndexKind::Symbols,
                GitHashAlgorithm::Sha1,
                &directory,
                false,
            ),
            MaintenanceControl::default(),
            || {
                called.set(true);
                Ok(())
            },
        );
        assert!(matches!(foreign, Err(MaintenanceError::Progress(_))));
        assert!(!called.get());
        assert_eq!(fs::read(directory.join("checkpoint")).unwrap(), checkpoint);
        let control = MaintenanceControl::default();
        run_service_with_ready(
            node,
            config(
                IndexKind::Lexical,
                GitHashAlgorithm::Sha1,
                &directory,
                false,
            ),
            control.clone(),
            || {
                control.request_stop();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(fs::read(directory.join("checkpoint")).unwrap(), checkpoint);
    }

    #[test]
    fn readiness_failure_and_existing_stop_release_only_after_effect_free_shutdown() {
        let root = Scratch::new();
        let node = root.initialize(GitHashAlgorithm::Sha1);
        let directory = root.progress();
        let failed = run_service_with_ready(
            node.clone(),
            config(IndexKind::Lexical, GitHashAlgorithm::Sha1, &directory, true),
            MaintenanceControl::default(),
            || Err(io::Error::other("listener readiness failed")),
        );
        assert!(matches!(failed, Err(MaintenanceError::Ready(_))));
        assert!(!directory.join("run.lock").exists());
        let checkpoint = fs::read(directory.join("checkpoint")).unwrap();
        fs::write(directory.join("stop"), b"stop before readiness").unwrap();
        let called = Cell::new(false);
        let stopped = run_service_with_ready(
            node.clone(),
            config(
                IndexKind::Lexical,
                GitHashAlgorithm::Sha1,
                &directory,
                false,
            ),
            MaintenanceControl::default(),
            || {
                called.set(true);
                Ok(())
            },
        );
        assert!(matches!(stopped, Err(MaintenanceError::Ready(_))));
        assert!(!called.get());
        assert!(!directory.join("run.lock").exists());
        assert_eq!(fs::read(directory.join("checkpoint")).unwrap(), checkpoint);
        fs::remove_file(directory.join("stop")).unwrap();
        let control = MaintenanceControl::default();
        run_service_with_ready(
            node,
            config(
                IndexKind::Lexical,
                GitHashAlgorithm::Sha1,
                &directory,
                false,
            ),
            control.clone(),
            || {
                control.request_stop();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(fs::read(directory.join("checkpoint")).unwrap(), checkpoint);
    }

    #[test]
    fn external_stop_cancels_original_context_and_keeps_polling_until_owner_returns() {
        let root = Scratch::new();
        let (mut node, _) = OneNode::init(root.config(GitHashAlgorithm::Sha1)).unwrap();
        let generation = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();
        node.bring_into_service(generation).unwrap();
        let directory = root.progress();
        let request = node.outbox_delivery_context();
        let reference = reference("refs/heads/main");
        let control = MaintenanceControl::default();
        let mut stop = Stop {
            control: Some(control.clone()),
            ..Stop::default()
        };
        let started = Cell::new(false);
        let drained = Cell::new(false);
        // This exercises controller ownership, not a simulated publication.
        // The original future returns only after its actual native context has
        // observed cancellation, so timer scheduling cannot fake completion.
        let future = async {
            started.set(true);
            control.request_stop();
            for _ in 0..4 {
                asupersync::time::sleep(node.runtime().now(), TICK).await;
                let result = node
                    .reconcile_source_index_local_in(
                        &request,
                        &reference,
                        None,
                        None,
                        Default::default(),
                        Default::default(),
                    )
                    .await;
                match result {
                    Err(NodeWorkspaceRefusal::Cancelled { .. }) => {
                        drained.set(true);
                        return "original owner drained";
                    }
                    Err(NodeWorkspaceRefusal::RefUnavailable) => {}
                    other => panic!("unexpected native stop observation: {other:?}"),
                }
            }
            panic!("original request did not observe cooperative stop");
        };
        let result = drive(&node, &request, &directory, future, &mut stop);
        assert_eq!(result, "original owner drained");
        assert!(started.get() && drained.get() && stop.requested);

        // The same cancelled context stays cancelled; an independent permitted
        // attempt uses a fresh context and reaches ordinary current-ref checks.
        assert!(matches!(
            node.runtime()
                .block_on(node.reconcile_source_index_local_in(
                    &request,
                    &reference,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )),
            Err(NodeWorkspaceRefusal::Cancelled { .. })
        ));
        let fresh = node.outbox_delivery_context();
        let mut live_stop = Stop::default();
        assert_eq!(
            drive(&node, &fresh, &directory, async { 7 }, &mut live_stop),
            7
        );
        assert!(matches!(
            node.runtime()
                .block_on(node.reconcile_source_index_local_in(
                    &fresh,
                    &reference,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )),
            Err(NodeWorkspaceRefusal::RefUnavailable)
        ));
        node.shutdown().unwrap();
    }

    fn write_loose_object(
        git_dir: &Path,
        format: GitHashAlgorithm,
        kind: fgit_crypto::GitObjectKind,
        name: &str,
        body: &[u8],
    ) -> fgit_types::GitOid {
        let id = fgit_crypto::git_object_id(format, kind, body);
        let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
        let mut encoded = vec![0x78, 0x01];
        let chunks = raw.chunks(usize::from(u16::MAX));
        let count = chunks.len();
        for (ordinal, chunk) in chunks.enumerate() {
            let length = u16::try_from(chunk.len()).unwrap();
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
        let text = id.to_string();
        fs::create_dir_all(git_dir.join("objects").join(&text[..2])).unwrap();
        fs::write(
            git_dir.join("objects").join(&text[..2]).join(&text[2..]),
            encoded,
        )
        .unwrap();
        id
    }

    fn seed_two_ref_repo(
        root: &Scratch,
        format: GitHashAlgorithm,
        over_files: usize,
        small_files: usize,
    ) -> (OneNode, fgit_types::GitOid, fgit_types::GitOid) {
        let config = root.config(format);
        let (mut node, _) = OneNode::init(config).unwrap();
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.bring_into_service(selected.receipt().generation())
            .unwrap();
        let git = root.0.join("git-seed");
        fs::create_dir_all(git.join("refs/heads")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/over\n").unwrap();
        fs::write(
            git.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .unwrap();
        let build_commit = |count: usize, tag: &str| {
            let mut entries = Vec::new();
            for idx in 0..count {
                let name = format!("f{idx:02}.rs");
                let body = format!("pub fn fn_{tag}_{idx}() -> usize {{ {idx} }}\n");
                let blob = write_loose_object(
                    &git,
                    format,
                    fgit_crypto::GitObjectKind::Blob,
                    "blob",
                    body.as_bytes(),
                );
                entries.extend_from_slice(b"100644 ");
                entries.extend_from_slice(name.as_bytes());
                entries.push(0);
                entries.extend_from_slice(blob.as_bytes());
            }
            let tree = write_loose_object(
                &git,
                format,
                fgit_crypto::GitObjectKind::Tree,
                "tree",
                &entries,
            );
            let commit_body = format!(
                "tree {tree}\nauthor Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nseed {tag}\n"
            );
            write_loose_object(
                &git,
                format,
                fgit_crypto::GitObjectKind::Commit,
                "commit",
                commit_body.as_bytes(),
            )
        };
        let over_tip = build_commit(over_files, "over");
        let small_tip = build_commit(small_files, "small");
        fs::write(git.join("refs/heads/over"), format!("{over_tip}\n")).unwrap();
        fs::write(git.join("refs/heads/small"), format!("{small_tip}\n")).unwrap();
        let request = node.import_request_context(None);
        let owner = fgit_types::PrincipalId::from_bytes([0x42; 16]);
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &request,
                &git,
                owner,
                b"suppression-fixture",
            ))
            .unwrap();
        assert!(imported.commands.iter().all(|c| matches!(
            c.terminal.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        )));
        (node, over_tip, small_tip)
    }

    #[test]
    fn permanent_budget_refusal_suppresses_zero_fsync_across_passes_restart_multi_ref_and_invalidates_on_config_or_ref_advance()
     {
        use std::os::unix::fs::MetadataExt;
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for kind in [IndexKind::Lexical, IndexKind::Symbols] {
                let root = Scratch::new();
                let (node, over_tip, _small_tip) = seed_two_ref_repo(&root, format, 8, 2);
                let directory = root.progress();
                let binding = kind.bind(
                    format!(
                        "{} {} {} {}",
                        node.tenant_id(),
                        node.repository_id(),
                        node.repository_incarnation_id(),
                        format.as_str()
                    ),
                    None,
                );
                let over_ref = reference("refs/heads/over");
                let small_ref = reference("refs/heads/small");
                let refs = vec![over_ref.clone(), small_ref.clone()];
                let ref_bytes: Vec<Vec<u8>> = refs.iter().map(|r| r.as_bytes().to_vec()).collect();
                let narrow = SearchLimits {
                    max_files: 4,
                    ..SearchLimits::default()
                };
                let mut progress = ProgressFile::open(
                    &directory,
                    true,
                    State::new(binding.clone(), &ref_bytes).unwrap(),
                )
                .unwrap();

                // Mixed multi-ref pass #1: `over` exceeds max_files=4 (suppressed); `small` (2 files) indexes normally!
                let options = Options {
                    root: PathBuf::new(),
                    tenant: node.tenant_id(),
                    repository: node.repository_id(),
                    format,
                    directory: directory.clone(),
                    initialize: true,
                    passes: 1,
                    interval: Duration::ZERO,
                    refs: refs.clone(),
                    profile: kind,
                    token_profile: None,
                    search_limits: narrow,
                    output: ProgressOutput::Stderr,
                };
                let mut session = ControllerSession::default();
                let mut receipt = MaintenanceReceipt::default();
                let healthy = run_controlled_with_session(
                    &node,
                    &options,
                    &mut progress,
                    None,
                    &mut receipt,
                    &mut session,
                )
                .unwrap();
                assert!(!healthy, "over-budget ref must not claim healthy");
                assert_eq!(receipt.refused, 1);
                assert_eq!(receipt.observed_current, 1);
                assert_eq!(receipt.suppressed_refusals, 0);
                assert!(
                    progress.state.rows[over_ref.as_bytes()]
                        .suppressed_refusal
                        .as_ref()
                        .is_some_and(|w| w.refusal_class == "budget_index_files"
                            && w.tip_commit.as_deref() == Some(over_tip.as_bytes()))
                );
                assert!(progress.state.rows[small_ref.as_bytes()].floor.is_some());
                assert!(
                    progress.state.rows[small_ref.as_bytes()]
                        .suppressed_refusal
                        .is_none()
                );

                // Now focus strictly on `over_ref` across 10 consecutive passes:
                // ZERO tree traversals (`attempts == 0`) and ZERO `progress.save()` calls (identical checkpoint inode!).
                let single_options = Options {
                    passes: 10,
                    refs: vec![over_ref.clone()],
                    ..options
                };
                let checkpoint_path = directory.join("checkpoint");
                let inode_before = fs::metadata(&checkpoint_path).unwrap().ino();
                let bytes_before = fs::read(&checkpoint_path).unwrap();
                let mut pass_receipt = MaintenanceReceipt::default();
                let healthy2 = run_controlled_with_session(
                    &node,
                    &single_options,
                    &mut progress,
                    None,
                    &mut pass_receipt,
                    &mut session,
                )
                .unwrap();
                assert!(!healthy2);
                assert_eq!(pass_receipt.passes, 10);
                assert_eq!(pass_receipt.attempts, 0, "must perform 0 tree traversals");
                assert_eq!(pass_receipt.suppressed_refusals, 10);
                assert_eq!(
                    fs::metadata(&checkpoint_path).unwrap().ino(),
                    inode_before,
                    "must perform 0 progress.save() writes on suppressed passes"
                );
                assert_eq!(fs::read(&checkpoint_path).unwrap(), bytes_before);

                // Restart persistence: release and reopen ProgressFile (resume), run 10 MORE passes -> 0 writes, 0 attempts!
                progress.release().unwrap();
                let mut resumed = ProgressFile::open(
                    &directory,
                    false,
                    State::new(binding.clone(), &ref_bytes).unwrap(),
                )
                .unwrap();
                let mut fresh_session = ControllerSession::default();
                let mut restart_receipt = MaintenanceReceipt::default();
                let _ = run_controlled_with_session(
                    &node,
                    &single_options,
                    &mut resumed,
                    None,
                    &mut restart_receipt,
                    &mut fresh_session,
                )
                .unwrap();
                assert_eq!(restart_receipt.passes, 10);
                assert_eq!(restart_receipt.attempts, 0);
                assert_eq!(restart_receipt.suppressed_refusals, 10);
                assert_eq!(
                    fs::metadata(&checkpoint_path).unwrap().ino(),
                    inode_before,
                    "restarted passes on unchanged head must perform 0 progress.save() writes"
                );

                // Config digest invalidation: widening max_files from 4 -> 12 immediately clears suppression and indexes!
                let widened_options = Options {
                    passes: 1,
                    search_limits: SearchLimits {
                        max_files: 12,
                        ..SearchLimits::default()
                    },
                    ..single_options
                };
                let mut widen_receipt = MaintenanceReceipt::default();
                let healthy_widened = run_controlled_with_session(
                    &node,
                    &widened_options,
                    &mut resumed,
                    None,
                    &mut widen_receipt,
                    &mut fresh_session,
                )
                .unwrap();
                assert!(
                    healthy_widened,
                    "widening config_digest must index immediately"
                );
                assert_eq!(widen_receipt.observed_current, 1);
                assert_eq!(widen_receipt.suppressed_refusals, 0);
                assert!(
                    resumed.state.rows[over_ref.as_bytes()]
                        .suppressed_refusal
                        .is_none()
                );
                assert!(
                    fs::read(&checkpoint_path)
                        .unwrap()
                        .starts_with(b"frankengit-index-worker-v2 ")
                );

                resumed.release().unwrap();
                node.shutdown().unwrap();
            }
        }
    }

    #[test]
    fn advancing_ref_clears_suppression_and_armed_pending_takes_precedence() {
        let root = Scratch::new();
        let (node, over_tip, _small_tip) = seed_two_ref_repo(&root, GitHashAlgorithm::Sha1, 8, 2);
        let directory = root.progress();
        let binding = IndexKind::Lexical.bind(
            format!(
                "{} {} {} sha1",
                node.tenant_id(),
                node.repository_id(),
                node.repository_incarnation_id(),
            ),
            None,
        );
        let over_ref = reference("refs/heads/over");
        let ref_bytes = vec![over_ref.as_bytes().to_vec()];
        let narrow = SearchLimits {
            max_files: 4,
            ..SearchLimits::default()
        };
        let mut progress =
            ProgressFile::open(&directory, true, State::new(binding, &ref_bytes).unwrap()).unwrap();
        let options = Options {
            root: PathBuf::new(),
            tenant: node.tenant_id(),
            repository: node.repository_id(),
            format: GitHashAlgorithm::Sha1,
            directory: directory.clone(),
            initialize: true,
            passes: 1,
            interval: Duration::ZERO,
            refs: vec![over_ref.clone()],
            profile: IndexKind::Lexical,
            token_profile: None,
            search_limits: narrow,
            output: ProgressOutput::Stderr,
        };
        let mut session = ControllerSession::default();
        let mut r1 = MaintenanceReceipt::default();
        let _ = run_controlled_with_session(
            &node,
            &options,
            &mut progress,
            None,
            &mut r1,
            &mut session,
        )
        .unwrap();
        assert_eq!(r1.refused, 1);
        assert!(
            progress.state.rows[over_ref.as_bytes()]
                .suppressed_refusal
                .is_some()
        );

        // Advance `refs/heads/over` by deleting 6 files (leaving 2 <= 4) via real native workspace patch.
        let mut patch = String::new();
        for idx in 2..8 {
            patch.push_str(&format!(
                "diff --git a/f{idx:02}.rs b/f{idx:02}.rs\ndeleted file mode 100644\n--- a/f{idx:02}.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-pub fn fn_over_{idx}() -> usize {{ {idx} }}\n"
            ));
        }
        let metadata = fgit_forge::preparation::MergeMetadata {
            author: "Fixture <fixture@example.invalid>".into(),
            committer: "Fixture <fixture@example.invalid>".into(),
            timestamp: 2,
            message: b"trim files within budget\n".to_vec(),
        };
        let req = node.request_context();
        let candidate = node
            .runtime()
            .block_on(node.prepare_trusted_patch_in(
                &req,
                &over_ref,
                over_tip,
                [0x55; 16],
                patch.as_bytes(),
                &metadata,
                Default::default(),
            ))
            .unwrap();
        let applied = node
            .runtime()
            .block_on(node.apply_workspace_bundle_durable_in(
                &req,
                fgit_types::PrincipalId::from_bytes([0x42; 16]),
                b"trim-over-ref",
                &over_ref,
                over_tip,
                candidate.candidate_commit,
                candidate.bundle_bytes(),
            ))
            .unwrap();
        assert!(applied.commands.iter().all(|c| matches!(
            c.terminal.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        )));

        // Next pass immediately detects head/tip change, clears suppression, and indexes!
        let mut r2 = MaintenanceReceipt::default();
        let healthy = run_controlled_with_session(
            &node,
            &options,
            &mut progress,
            None,
            &mut r2,
            &mut session,
        )
        .unwrap();
        assert!(healthy);
        assert_eq!(r2.observed_current, 1);
        assert_eq!(r2.suppressed_refusals, 0);
        assert!(
            progress.state.rows[over_ref.as_bytes()]
                .suppressed_refusal
                .is_none()
        );

        // Armed pending candidate strictly takes precedence over suppression (runs recovery, never suppressed).
        progress
            .state
            .begin_preparation(over_ref.as_bytes())
            .unwrap();
        progress.arm(over_ref.as_bytes(), [0x99; 32]).unwrap();
        let mut r3 = MaintenanceReceipt::default();
        let healthy_pending = run_controlled_with_session(
            &node,
            &options,
            &mut progress,
            None,
            &mut r3,
            &mut session,
        )
        .unwrap();
        assert!(!healthy_pending);
        assert_eq!(
            r3.attempts, 1,
            "pending recovery must run, not be suppressed"
        );
        assert_eq!(r3.suppressed_refusals, 0);
        assert_eq!(
            progress.state.rows[over_ref.as_bytes()].pending,
            Some([0x99; 32])
        );

        progress.release().unwrap();
        node.shutdown().unwrap();
    }

    #[test]
    fn backoff_wait_drains_stop_file_under_100ms() {
        let root = Scratch::new();
        let (node, _) = OneNode::init(root.config(GitHashAlgorithm::Sha1)).unwrap();
        let directory = root.progress();
        let stop_path = directory.join("stop");
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            fs::write(&stop_path, b"drain").unwrap();
        });
        let started = std::time::Instant::now();
        let mut stop = Stop::default();
        wait(&node, &directory, Duration::from_secs(60), &mut stop);
        let elapsed = started.elapsed();
        handle.join().unwrap();
        assert!(stop.requested, "stop file must wake backoff wait");
        assert!(
            elapsed < Duration::from_millis(100),
            "stop-file drain exceeded 100ms: {elapsed:?}"
        );
        node.shutdown().unwrap();
    }

    fn binding(kind: IndexKind, format: GitHashAlgorithm, node: &OneNode) -> String {
        kind.bind(
            format!(
                "{} {} {} {}",
                node.tenant_id(),
                node.repository_id(),
                node.repository_incarnation_id(),
                format.as_str()
            ),
            None,
        )
    }

    #[test]
    fn an_inherited_candidate_is_settled_by_its_outcome_and_the_floor_stays() {
        for (kind, format) in [
            (IndexKind::Lexical, GitHashAlgorithm::Sha1),
            (IndexKind::Symbols, GitHashAlgorithm::Sha256),
        ] {
            let root = Scratch::new();
            let (node, _, _) = seed_two_ref_repo(&root, format, 1, 2);
            let directory = root.progress();
            let small = reference("refs/heads/small");
            let row = small.as_bytes();
            let state = State::new(binding(kind, format, &node), &[row.to_vec()]).unwrap();
            let options = Options {
                root: PathBuf::new(),
                tenant: node.tenant_id(),
                repository: node.repository_id(),
                format,
                directory: directory.clone(),
                initialize: true,
                passes: 1,
                interval: Duration::ZERO,
                refs: vec![small.clone()],
                profile: kind,
                token_profile: None,
                search_limits: SearchLimits::default(),
                output: ProgressOutput::Stderr,
            };
            let pass = |progress: &mut ProgressFile| {
                let mut receipt = MaintenanceReceipt::default();
                let mut session = ControllerSession::default();
                let healthy = run_controlled_with_session(
                    &node,
                    &options,
                    progress,
                    None,
                    &mut receipt,
                    &mut session,
                )
                .unwrap();
                (healthy, receipt)
            };
            let record = |mut progress: ProgressFile, candidate| {
                progress.state.begin_preparation(row).unwrap();
                progress.arm(row, candidate).unwrap();
                progress
            };
            let reopen = |progress: ProgressFile| {
                progress.release().unwrap();
                ProgressFile::open(&directory, false, state.clone()).unwrap()
            };
            let mut progress = ProgressFile::open(&directory, true, state.clone()).unwrap();
            let (healthy, receipt) = pass(&mut progress);
            assert!(healthy, "{receipt:?}");
            let floor = progress.state.rows[row].floor.clone().unwrap();

            // Never published, and recorded by this owner: nothing is decided.
            let mut progress = record(progress, [9; 32]);
            let (healthy, receipt) = pass(&mut progress);
            assert!(!healthy);
            assert_eq!(receipt.cleared, 0);
            assert_eq!(progress.state.rows[row].pending, Some([9; 32]));

            // The same candidate, inherited: cleared, and the next pass goes on.
            let mut progress = reopen(progress);
            let (healthy, receipt) = pass(&mut progress);
            assert!(!healthy, "a pass that only cleared has built nothing");
            assert_eq!((receipt.cleared, receipt.observed_current), (1, 0));
            assert_eq!(progress.state.rows[row].pending, None);
            assert_eq!(progress.state.rows[row].floor.as_ref(), Some(&floor));
            let (healthy, receipt) = pass(&mut progress);
            assert!(healthy, "{receipt:?}");
            assert_eq!((receipt.cleared, receipt.observed_current), (0, 1));
            assert_eq!(progress.state.rows[row].floor.as_ref(), Some(&floor));

            // Published, and inherited: acknowledged as before, not built again.
            let mut progress = reopen(record(progress, floor.digest));
            let (healthy, receipt) = pass(&mut progress);
            assert!(healthy, "{receipt:?}");
            assert_eq!((receipt.recovered, receipt.cleared), (1, 0));
            assert_eq!(receipt.observed_current, 0);
            assert_eq!(progress.state.rows[row].floor.as_ref(), Some(&floor));
            assert_eq!(progress.state.rows[row].pending, None);
            progress.release().unwrap();
            node.shutdown().unwrap();
        }
    }

    /// A build that records its candidate and then cannot store its files. The
    /// index used to stay out of date from then on, also after every restart.
    #[test]
    fn a_running_service_builds_again_after_a_publication_failed_half_way() {
        for (kind, format) in [
            (IndexKind::Lexical, GitHashAlgorithm::Sha1),
            (IndexKind::Lexical, GitHashAlgorithm::Sha256),
            (IndexKind::Symbols, GitHashAlgorithm::Sha1),
            (IndexKind::Symbols, GitHashAlgorithm::Sha256),
        ] {
            let root = Scratch::new();
            let (node, _, _) = seed_two_ref_repo(&root, format, 1, 2);
            let directory = root.progress();
            let small = reference("refs/heads/small");
            let row = small.as_bytes();
            let state = State::new(binding(kind, format, &node), &[row.to_vec()]).unwrap();
            node.shutdown().unwrap();
            let saved = || {
                let bytes = fs::read(directory.join("checkpoint")).unwrap();
                State::decode(&bytes, &state).unwrap().rows[row].clone()
            };
            // A file where the folder for index files belongs stops root as well.
            let files = root.0.join("node/derived-index-store/bodies");
            fs::create_dir_all(files.parent().unwrap()).unwrap();
            fs::write(&files, b"").unwrap();
            let control = MaintenanceControl::default();
            let status = MaintenanceStatus::new(kind);
            let service = std::thread::spawn({
                let (control, status) = (control.clone(), status.clone());
                let maintenance = MaintenanceConfig::try_new(
                    kind,
                    format,
                    directory.clone(),
                    true,
                    Duration::from_secs(1),
                    vec![small.clone()],
                )
                .unwrap();
                let node = root.config(format);
                move || supervise_service(node, maintenance, control, status, || Ok(()))
            });
            let wait = |what: &str, reached: &dyn Fn() -> bool| {
                let begun = std::time::Instant::now();
                while !reached() {
                    assert!(!service.is_finished(), "{what}: the service ended");
                    assert!(begun.elapsed() < Duration::from_secs(120), "{what}");
                    std::thread::sleep(Duration::from_millis(5));
                }
            };
            // The second run has cleared the first candidate and failed again.
            wait("two failed runs", &|| status.interruptions() >= 2);
            assert_eq!(status.state(), MaintenanceState::Interrupted);
            assert!(saved().pending.is_some());
            assert!(saved().floor.is_none());
            fs::remove_file(&files).unwrap();
            wait("a current index", &|| {
                status.state() == MaintenanceState::Running
            });
            assert!(saved().floor.is_some());
            control.request_stop();
            let receipt = service.join().unwrap().unwrap();
            assert!(receipt.cleared >= 2, "{receipt:?}");
            assert!(receipt.observed_current >= 1, "{receipt:?}");
            assert_eq!(receipt.pending, 0);
        }
    }
}
