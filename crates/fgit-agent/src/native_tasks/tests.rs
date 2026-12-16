use super::*;
use crate::{
    AuthorityReadReceipt, ClassSet, IntentRun, LogicalTime, OperationClass, RunId,
    TaskClaimPersistenceOutcome, TaskProjectionStoreExecution, TaskProjectionStoreWriteDisposition,
    TaskReleaseDisposition,
};
use fgit_authority::{
    AuthenticatedHead, AuthorityStore, HeadInit, HeadKey, MemoryAuthorityStore, StoreInstanceId,
    initialize_repository, outcome_index_root,
};
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_resource::{Grade, ResourceVector};
use fgit_types::{HeadGeneration, PolicyEpoch, PrincipalId, RegistryEpoch, RepositoryId};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    path: PathBuf,
    store: MemoryAuthorityStore,
    key: HeadKey,
    authenticated: AuthenticatedHead,
    authority: AuthorityReadReceipt,
    sponsor: PrincipalId,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fgit-native-task-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self::at(path)
    }
    fn at(path: PathBuf) -> Self {
        let root = outcome_index_root(&[]).unwrap();
        let body = RepositoryAuthorityHeadBody {
            repository_id: RepositoryId::from_bytes([0x27; 16]),
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root: root,
            forge_position_root: root,
            outcome_index_root: root,
            retention_root: root,
            outbox_root: root,
            configuration_root: digest(b"native-task-test-configuration"),
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        };
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(919));
        let key = HeadKey::new(b"native-task-test".to_vec()).unwrap();
        let read = match initialize_repository(&store, &key, &body).unwrap() {
            HeadInit::Created(read) => read,
            _ => panic!("fresh authority"),
        };
        let authenticated = store.authenticate_head_receipt(&read).unwrap();
        let authority = AuthorityReadReceipt::from_authenticated_head(
            &authenticated,
            LogicalTime::new(10),
            [0x71; 32],
        )
        .unwrap();
        Self {
            path,
            store,
            key,
            authenticated,
            authority,
            sponsor: PrincipalId::from_bytes([0x28; 16]),
        }
    }
    fn run(&self, id: u128) -> IntentRun {
        IntentRun::new_authenticated(
            RunId::new(id),
            self.authority.clone(),
            ClassSet::from_classes(&[
                OperationClass::TreeFsWorkspace,
                OperationClass::SubmitEvidence,
                OperationClass::ConsumeBudget,
            ]),
            ResourceVector::from_grades(&[(Grade::Bytes, 16_384), (Grade::CpuMicros, 20_000)]),
            LogicalTime::new(100),
        )
        .unwrap()
    }
    fn create<'a>(&self, clock: Clock<'a>) -> NativeTaskStore<'a> {
        NativeTaskStore::create(
            &self.path,
            &self.authority,
            self.sponsor,
            definition(),
            clock,
        )
        .unwrap()
    }
    fn open<'a>(
        &self,
        anchor: Option<NativeTaskPosition>,
        clock: Clock<'a>,
    ) -> Result<NativeTaskStore<'a>, NativeTaskRefusal> {
        NativeTaskStore::open(&self.path, &self.authority, self.sponsor, anchor, clock)
    }
    fn prepare(&self, store: &mut NativeTaskStore<'_>, run: &IntentRun) -> NativeTaskClaimRequest {
        let generation = *store.view().unwrap().snapshot.generation();
        store
            .prepare_claim(
                run,
                &self.authenticated,
                generation,
                digest(b"explicit operator approval"),
                LogicalTime::new(80),
            )
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn definition() -> NativeTaskDefinition {
    NativeTaskDefinition::parse(br#"{"name":"fix-feed","objective":"Bound event append work","acceptance":"Preserve canonical pages","paths":["crates/feed.rs"],"checks":["cargo test event_feed"]}"#).unwrap()
}

#[test]
fn native_claim_reopens_activates_and_release_retries_without_another_transition() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = f.run(1);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    assert_eq!(store.position(), request.before_position());
    let encoded = request.encode().unwrap();
    let decoded = NativeTaskClaimRequest::decode(&encoded).unwrap();
    assert_eq!(request, decoded);
    let restored = decoded
        .checkpoint()
        .restore(&f.store, &f.key, &request.expected_run())
        .unwrap();
    assert_eq!(restored.commitment().unwrap(), run.commitment().unwrap());
    drop(store);
    at.store(30, Ordering::Relaxed);
    let mut store = f.open(Some(request.before_position()), &clock).unwrap();
    let result = store.persist_claim(&decoded, &restored).unwrap();
    assert!(matches!(
        result.persistence,
        TaskClaimPersistenceOutcome::Persisted(_)
    ));
    assert!(result.activation.is_some());
    assert_eq!(result.position, request.claimed_position());
    let retry = store.persist_claim(&decoded, &restored).unwrap();
    assert_eq!(retry.position, result.position);
    let TaskClaimPersistenceOutcome::Persisted(persisted) = retry.persistence else {
        panic!("confirmed retry")
    };
    assert_eq!(
        persisted.write_disposition(),
        TaskProjectionStoreWriteDisposition::NotAttempted
    );
    drop(store);
    at.store(200, Ordering::Relaxed);
    let mut store = f.open(Some(request.claimed_position()), &clock).unwrap();
    let released = store
        .release_claim(&request, &restored, TaskReleaseDisposition::ReturnToOpen)
        .unwrap();
    assert!(matches!(
        released.persistence,
        TaskProjectionStoreExecution::Confirmed { .. }
    ));
    let release_position = released.position;
    assert_eq!(release_position.entries, 2);
    let retry = store
        .release_claim(&request, &restored, TaskReleaseDisposition::ReturnToOpen)
        .unwrap();
    assert_eq!(retry.position, release_position);
    assert!(matches!(
        retry.persistence,
        TaskProjectionStoreExecution::Confirmed {
            write: TaskProjectionStoreWriteDisposition::NotAttempted,
            ..
        }
    ));
    assert!(store.view().unwrap().snapshot.lease().is_none());
    assert!(matches!(
        store.release_claim(&request, &restored, TaskReleaseDisposition::RequireRework),
        Err(NativeTaskRefusal::Generation)
    ));
}

#[test]
fn crash_after_confirmed_claim_before_activation_can_be_cleaned_up_after_expiry() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = f.run(2);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    let control = super::control::build(&request, &run).unwrap();
    let persisted = crate::persist_task_claim(
        &mut store,
        control.application,
        &control.pulse,
        &control.plan,
        &run,
    )
    .unwrap();
    assert!(matches!(
        persisted,
        TaskClaimPersistenceOutcome::Persisted(_)
    ));
    // No activate() call happened before the writer disappeared.
    drop(store);
    at.store(200, Ordering::Relaxed);
    let mut store = f.open(Some(request.claimed_position()), &clock).unwrap();
    let retry = store.persist_claim(&request, &run).unwrap();
    assert!(matches!(
        retry.persistence,
        TaskClaimPersistenceOutcome::Persisted(_)
    ));
    assert!(retry.activation.is_none());
    assert!(retry.activation_refusal.is_some());
    let released = store
        .release_claim(&request, &run, TaskReleaseDisposition::RequireRework)
        .unwrap();
    assert!(matches!(
        released.persistence,
        TaskProjectionStoreExecution::Confirmed { .. }
    ));
    assert_eq!(
        store.view().unwrap().snapshot.phase(),
        crate::TaskPhase::Rework
    );
}

#[test]
fn stale_generation_competing_run_and_mutated_request_cannot_replace_a_lease() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let first = f.run(10);
    let other = f.run(11);
    let mut store = f.create(&clock);
    let one = f.prepare(&mut store, &first);
    let two = f.prepare(&mut store, &other);
    assert!(
        store
            .persist_claim(&one, &first)
            .unwrap()
            .activation
            .is_some()
    );
    let position = store.position();
    let loser = store.persist_claim(&two, &other).unwrap();
    assert!(matches!(
        loser.persistence,
        TaskClaimPersistenceOutcome::Conflict { .. }
    ));
    assert!(loser.activation.is_none());
    assert_eq!(store.position(), position);
    assert!(matches!(
        store.persist_claim(&one, &other),
        Err(NativeTaskRefusal::Binding)
    ));
    let mut bytes = one.encode().unwrap();
    bytes[40] ^= 1;
    let mutated = NativeTaskClaimRequest::decode(&bytes).unwrap();
    assert!(matches!(
        store.persist_claim(&mutated, &first),
        Err(NativeTaskRefusal::Binding)
    ));
    assert_eq!(store.position(), position);
    assert!(matches!(
        store.prepare_claim(
            &first,
            &f.authenticated,
            [0x55; 32],
            digest(b"approval"),
            LogicalTime::new(80)
        ),
        Err(NativeTaskRefusal::Generation)
    ));
}

#[test]
fn new_claim_refuses_expiry_but_confirmed_cleanup_rejects_substituted_lease_fields() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = f.run(4);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    at.store(100, Ordering::Relaxed);
    assert!(matches!(
        store.persist_claim(&request, &run),
        Err(NativeTaskRefusal::Expired)
    ));
    assert_eq!(store.position(), request.before_position());
    at.store(30, Ordering::Relaxed);
    let result = store.persist_claim(&request, &run).unwrap();
    let TaskClaimPersistenceOutcome::Persisted(persisted) = result.persistence else {
        panic!("persisted")
    };
    let snapshot = persisted.snapshot();
    let lease = snapshot.lease().unwrap();
    for field in 0..4 {
        let mut previous = *lease.previous_generation();
        if field == 0 {
            previous[0] ^= 1;
        }
        let mut surfaces = lease.reserved_surfaces().to_vec();
        if field == 1 {
            surfaces.push(crate::PlanSurface::new(
                crate::PlanSurfaceKind::RepositoryPath,
                digest(b"other/path"),
            ));
        }
        let changed = crate::TaskProjectionLease::observed(
            lease.plan_id(),
            lease.assignee(),
            lease.run_commitment(),
            previous,
            *lease.claimed_generation(),
            surfaces,
            LogicalTime::new(lease.claimed_at().value() + u64::from(field == 2)),
            LogicalTime::new(lease.expires_at().value() + u64::from(field == 3)),
        )
        .unwrap();
        let replaced = crate::AuthorityBoundTaskProjectionSnapshot::observed_with_lease(
            &f.authority,
            snapshot.task_id(),
            *snapshot.generation(),
            snapshot.phase(),
            changed,
            LogicalTime::new(200),
        )
        .unwrap();
        assert!(
            replaced
                .release_confirmed_claim(
                    persisted.claim_receipt(),
                    &run,
                    TaskReleaseDisposition::ReturnToOpen,
                    LogicalTime::new(200),
                    adapter_identity(),
                    digest(b"cleanup")
                )
                .is_err()
        );
    }
    let later = AuthorityReadReceipt::from_authenticated_head(
        &f.authenticated,
        LogicalTime::new(11),
        [0x71; 32],
    )
    .unwrap();
    let substituted = IntentRun::new_authenticated(
        run.run_id(),
        later,
        run.allowed_operation_classes(),
        run.resource_budget(),
        run.expiry(),
    )
    .unwrap();
    assert!(
        snapshot
            .release_confirmed_claim(
                persisted.claim_receipt(),
                &substituted,
                TaskReleaseDisposition::ReturnToOpen,
                LogicalTime::new(200),
                adapter_identity(),
                digest(b"cleanup")
            )
            .is_err()
    );
}

#[test]
fn cancellation_after_durable_write_remains_reconciliation_debt_and_exact_retry_recovers() {
    let f = Fixture::new();
    let live = || Ok(LogicalTime::new(20));
    let run = f.run(8);
    let mut store = f.create(&live);
    let request = f.prepare(&mut store, &run);
    drop(store);
    let clock = || {
        if fs::metadata(f.path.join(JOURNAL_NAME)).unwrap().len() > request.before_position().bytes
        {
            Err(NativeTaskRefusal::Cancelled)
        } else {
            Ok(LogicalTime::new(30))
        }
    };
    let mut store = f.open(Some(request.before_position()), &clock).unwrap();
    let result = store.persist_claim(&request, &run).unwrap();
    assert!(matches!(
        result.persistence,
        TaskClaimPersistenceOutcome::NeedsReconciliation { .. }
    ));
    assert!(result.activation.is_none());
    drop(store);
    let mut store = f.open(Some(request.claimed_position()), &live).unwrap();
    assert!(
        store
            .persist_claim(&request, &run)
            .unwrap()
            .activation
            .is_some()
    );
}

#[test]
fn interrupted_reads_torn_writes_bad_anchors_and_resource_exhaustion_fail_closed() {
    let f = Fixture::new();
    let live = || Ok(LogicalTime::new(20));
    let mut store = f.create(&live);
    let position = store.position();
    let request = f.prepare(&mut store, &f.run(9));
    drop(store);
    let cancelled = || Err(NativeTaskRefusal::Cancelled);
    assert!(matches!(
        f.open(None, &cancelled),
        Err(NativeTaskRefusal::Cancelled)
    ));
    assert_eq!(
        fs::metadata(f.path.join(JOURNAL_NAME)).unwrap().len(),
        position.bytes
    );
    let mut wrong = position;
    wrong.digest[0] ^= 1;
    assert!(matches!(
        f.open(Some(wrong), &live),
        Err(NativeTaskRefusal::Anchor)
    ));
    assert!(matches!(
        f.open(Some(request.claimed_position()), &live),
        Err(NativeTaskRefusal::Anchor)
    ));
    let path = f.path.join(JOURNAL_NAME);
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0, 0]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        f.open(None, &live),
        Err(NativeTaskRefusal::Corrupt)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), position.bytes + 2);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_JOURNAL_BYTES as u64 + 1)
        .unwrap();
    assert!(matches!(f.open(None, &live), Err(NativeTaskRefusal::Limit)));
}

#[test]
fn documents_are_bounded_exact_and_cannot_add_permissions() {
    for bytes in [
        br#"{"name":"x","name":"y","objective":"x","acceptance":"x","paths":["a"],"checks":["b"]}"#.as_slice(),
        br#"{"name":"x","objective":"x","acceptance":"x","paths":["../a"],"checks":["b"]}"#.as_slice(),
        br#"{"name":"x","objective":"x","acceptance":"x","paths":["a"],"checks":["b"],"allow":"everything"}"#.as_slice(),
    ]{assert!(NativeTaskDefinition::parse(bytes).is_err());}
    assert!(NativeTaskDefinition::parse(&vec![b' '; MAX_DEFINITION_BYTES + 1]).is_err());
    let good = definition();
    assert_eq!(NativeTaskDefinition::parse(good.encode()).unwrap(), good);
}

#[cfg(unix)]
#[test]
fn separate_process_cannot_enter_while_native_writer_holds_the_lock() {
    let f = Fixture::new();
    let live = || Ok(LogicalTime::new(20));
    let store = f.create(&live);
    let run_child = |busy: bool| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_tasks::tests::native_lock_child",
                "--nocapture",
            ])
            .env("FGIT_NATIVE_TASK_TEST_PATH", &f.path)
            .env("FGIT_NATIVE_TASK_TEST_BUSY", if busy { "1" } else { "0" })
            .status()
            .unwrap()
    };
    assert!(run_child(true).success());
    drop(store);
    assert!(run_child(false).success());
}
#[cfg(unix)]
#[test]
fn native_lock_child() {
    let Some(path) = std::env::var_os("FGIT_NATIVE_TASK_TEST_PATH") else {
        return;
    };
    let f = Fixture::at(path.into());
    let live = || Ok(LogicalTime::new(20));
    let expected_busy = std::env::var_os("FGIT_NATIVE_TASK_TEST_BUSY").unwrap() == "1";
    let result = f.open(None, &live);
    if expected_busy {
        assert!(matches!(result, Err(NativeTaskRefusal::Busy)));
    } else {
        assert!(result.is_ok());
    }
    drop(result);
    std::mem::forget(f); // The parent owns this temporary directory.
}

#[cfg(unix)]
#[test]
fn releasing_writer_custody_does_not_wait_for_a_childs_inherited_descriptor() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let f = Fixture::new();
    let live = || Ok(LogicalTime::new(20));
    let store = f.create(&live);
    let inherited = store.duplicate_descriptor_for_test();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "native_tasks::tests::native_inherited_descriptor_child",
            "--nocapture",
        ])
        .env("FGIT_NATIVE_TASK_INHERITED_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // This child never writes stderr. Passing a real duplicate preserves
        // the open-file description across exec without unsafe pre_exec code.
        .stderr(Stdio::from(inherited))
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ready = false;
    loop {
        let mut line = String::new();
        if stdout.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.contains("native task descriptor ready") {
            ready = true;
            break;
        }
    }
    drop(store);
    // The child still owns its duplicate here. Closing the parent's File alone
    // leaves flock held; explicit guard unlock makes this immediate reopen work.
    let reopened = f.open(None, &live);
    let delivered = child.stdin.take().unwrap().write_all(b"x");
    let status = child.wait().unwrap();
    assert!(ready && delivered.is_ok() && status.success());
    assert!(
        reopened.is_ok(),
        "local custody must end independently of inherited handles"
    );
}

#[cfg(unix)]
#[test]
fn native_inherited_descriptor_child() {
    use std::io::Read;
    if std::env::var_os("FGIT_NATIVE_TASK_INHERITED_CHILD").is_none() {
        return;
    }
    // No assertion, panic, or diagnostic writes can touch the journal-backed
    // stderr. The parent joins us before inspecting its captured reopen result.
    let result = (|| -> std::io::Result<()> {
        std::io::stdout().write_all(b"native task descriptor ready\n")?;
        std::io::stdout().flush()?;
        std::io::stdin().read_exact(&mut [0u8; 1])
    })();
    std::process::exit(i32::from(result.is_err()));
}

#[cfg(unix)]
mod directory_binding {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::sync::atomic::AtomicBool;

    fn private_directory(path: &std::path::Path) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn assert_no_claim_write(
        store: &mut NativeTaskStore<'_>,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        paths: &[PathBuf],
        before: &[u8],
    ) {
        assert!(matches!(
            store.view(),
            Err(NativeTaskRefusal::Path | NativeTaskRefusal::Binding)
        ));
        assert!(matches!(
            store.persist_claim(request, run),
            Err(NativeTaskRefusal::Path | NativeTaskRefusal::Binding)
        ));
        assert_eq!(store.position(), request.before_position());
        for path in paths {
            assert_eq!(
                fs::read(path).unwrap(),
                before,
                "binding refusal must not append at {path:?}"
            );
        }
    }

    fn claim_after_restoring_binding(
        f: &Fixture,
        store: &mut NativeTaskStore<'_>,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
    ) {
        store.verify_directory_binding(&f.path).unwrap();
        let result = store.persist_claim(request, run).unwrap();
        assert!(matches!(
            result.persistence,
            TaskClaimPersistenceOutcome::Persisted(_)
        ));
        assert!(result.activation.is_some());
        assert_eq!(store.position(), request.claimed_position());
    }

    #[test]
    fn unchanged_directory_binding_preserves_the_real_lock_and_exact_retry() {
        let f = Fixture::new();
        let live = || Ok(LogicalTime::new(20));
        let run = f.run(71);
        let mut store = f.create(&live);
        let request = f.prepare(&mut store, &run);
        store.verify_directory_binding(&f.path).unwrap();
        assert_eq!(store.view().unwrap().position, request.before_position());
        assert!(matches!(f.open(None, &live), Err(NativeTaskRefusal::Busy)));
        claim_after_restoring_binding(&f, &mut store, &request, &run);
        let original = fs::read(f.path.join(JOURNAL_NAME)).unwrap();
        let repeated = store.persist_claim(&request, &run).unwrap();
        assert_eq!(repeated.position, request.claimed_position());
        assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), original);
        drop(store);
        let mut reopened = f.open(Some(request.claimed_position()), &live).unwrap();
        reopened.verify_directory_binding(&f.path).unwrap();
        assert!(
            reopened
                .persist_claim(&request, &run)
                .unwrap()
                .activation
                .is_some()
        );
        assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), original);
    }

    #[test]
    fn moved_replaced_and_symlinked_directories_cannot_append_through_the_old_lock() {
        for replacement in 0..3 {
            let f = Fixture::new();
            // This fixture owns cleanup of the physically moved original even
            // if an assertion fails before its name is restored.
            let moved = Fixture::new();
            fs::remove_dir(&moved.path).unwrap();
            let live = || Ok(LogicalTime::new(20));
            let run = f.run(72 + replacement);
            let mut store = f.create(&live);
            let request = f.prepare(&mut store, &run);
            let before = fs::read(f.path.join(JOURNAL_NAME)).unwrap();
            let original_inode = fs::metadata(&f.path).unwrap().ino();
            fs::rename(&f.path, &moved.path).unwrap();
            let mut named_journals = vec![moved.path.join(JOURNAL_NAME)];
            match replacement {
                0 => {}
                1 => {
                    private_directory(&f.path);
                    fs::copy(moved.path.join(JOURNAL_NAME), f.path.join(JOURNAL_NAME)).unwrap();
                    assert_ne!(fs::metadata(&f.path).unwrap().ino(), original_inode);
                    named_journals.push(f.path.join(JOURNAL_NAME));
                }
                2 => symlink(&moved.path, &f.path).unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(
                store.verify_directory_binding(&f.path),
                Err(NativeTaskRefusal::Path)
            );
            assert_eq!(
                store.verify_directory_binding(&moved.path),
                Err(NativeTaskRefusal::Binding)
            );
            assert_no_claim_write(&mut store, &request, &run, &named_journals, &before);
            match replacement {
                1 => fs::remove_dir_all(&f.path).unwrap(),
                2 => fs::remove_file(&f.path).unwrap(),
                _ => {}
            }
            fs::rename(&moved.path, &f.path).unwrap();
            claim_after_restoring_binding(&f, &mut store, &request, &run);
        }
    }

    #[test]
    fn identical_replaced_journals_and_file_aliases_cannot_borrow_the_original_lock() {
        for replacement in 0..3 {
            let f = Fixture::new();
            let live = || Ok(LogicalTime::new(20));
            let run = f.run(81 + replacement);
            let mut store = f.create(&live);
            let request = f.prepare(&mut store, &run);
            let named = f.path.join(JOURNAL_NAME);
            let held = f.path.join("held-original.journal");
            let before = fs::read(&named).unwrap();
            fs::rename(&named, &held).unwrap();
            match replacement {
                0 => {
                    fs::copy(&held, &named).unwrap();
                    assert_ne!(
                        fs::metadata(&held).unwrap().ino(),
                        fs::metadata(&named).unwrap().ino()
                    );
                }
                1 => symlink(&held, &named).unwrap(),
                2 => {
                    fs::hard_link(&held, &named).unwrap();
                    assert_eq!(fs::metadata(&held).unwrap().nlink(), 2);
                }
                _ => unreachable!(),
            }
            assert_eq!(fs::read(&named).unwrap(), before);
            assert_eq!(
                store.verify_directory_binding(&f.path),
                Err(NativeTaskRefusal::Path)
            );
            assert_no_claim_write(
                &mut store,
                &request,
                &run,
                &[held.clone(), named.clone()],
                &before,
            );
            fs::remove_file(&named).unwrap();
            fs::rename(&held, &named).unwrap();
            claim_after_restoring_binding(&f, &mut store, &request, &run);
        }
    }

    #[test]
    fn directory_and_journal_mode_drift_refuse_before_a_claim_write() {
        for directory in [false, true] {
            let f = Fixture::new();
            let live = || Ok(LogicalTime::new(20));
            let run = f.run(91 + u128::from(directory));
            let mut store = f.create(&live);
            let request = f.prepare(&mut store, &run);
            let journal = f.path.join(JOURNAL_NAME);
            let before = fs::read(&journal).unwrap();
            let target = if directory { &f.path } else { &journal };
            fs::set_permissions(
                target,
                fs::Permissions::from_mode(if directory { 0o750 } else { 0o640 }),
            )
            .unwrap();
            assert_eq!(
                store.verify_directory_binding(&f.path),
                Err(NativeTaskRefusal::Path)
            );
            assert_no_claim_write(
                &mut store,
                &request,
                &run,
                std::slice::from_ref(&journal),
                &before,
            );
            fs::set_permissions(
                target,
                fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
            )
            .unwrap();
            claim_after_restoring_binding(&f, &mut store, &request, &run);
        }
    }

    #[test]
    fn binding_loss_after_durable_append_preserves_debt_until_a_pinned_reopen() {
        let f = Fixture::new();
        let live = || Ok(LogicalTime::new(20));
        let run = f.run(99);
        let mut store = f.create(&live);
        let request = f.prepare(&mut store, &run);
        drop(store);
        let named = f.path.join(JOURNAL_NAME);
        let held = f.path.join("persisted-original.journal");
        let replaced = AtomicBool::new(false);
        let clock = || {
            // The actual append has completed before this clock checkpoint.
            // Replace only the name; retain the durable original descriptor.
            if fs::metadata(&named).unwrap().len() > request.before_position().bytes
                && !replaced.swap(true, Ordering::Relaxed)
            {
                fs::rename(&named, &held).unwrap();
                fs::copy(&held, &named).unwrap();
            }
            Ok(LogicalTime::new(30))
        };
        let mut store = f.open(Some(request.before_position()), &clock).unwrap();
        let result = store.persist_claim(&request, &run).unwrap();
        assert!(replaced.load(Ordering::Relaxed));
        assert!(matches!(
            result.persistence,
            TaskClaimPersistenceOutcome::NeedsReconciliation { .. }
        ));
        assert!(result.activation.is_none());
        assert_eq!(store.position(), request.claimed_position());
        assert!(matches!(
            store.view(),
            Err(NativeTaskRefusal::OutcomeUnknown)
        ));
        let persisted = fs::read(&held).unwrap();
        assert_eq!(persisted.len() as u64, request.claimed_position().bytes);
        assert_eq!(fs::read(&named).unwrap(), persisted);
        assert!(store.persist_claim(&request, &run).is_err());
        assert_eq!(fs::read(&held).unwrap(), persisted);
        assert_eq!(fs::read(&named).unwrap(), persisted);
        drop(store);
        // The independently pinned complete record may be reauthenticated by a
        // new owner; it must not be appended a second time during recovery.
        let mut reopened = f.open(Some(request.claimed_position()), &live).unwrap();
        let recovered = reopened.persist_claim(&request, &run).unwrap();
        assert!(matches!(
            recovered.persistence,
            TaskClaimPersistenceOutcome::Persisted(_)
        ));
        assert!(recovered.activation.is_some());
        assert_eq!(recovered.position, request.claimed_position());
        assert_eq!(fs::read(&named).unwrap(), persisted);
    }
}

mod historical_recovery {
    use super::*;

    fn claim(
        store: &mut NativeTaskStore<'_>,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
    ) -> Result<NativeTaskClaimRecovery, NativeTaskRefusal> {
        store.recover_claim(request, run, &request.request_id(), &request.expected_run())
    }

    fn release(
        store: &mut NativeTaskStore<'_>,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        disposition: TaskReleaseDisposition,
    ) -> Result<NativeTaskReleaseRecovery, NativeTaskRefusal> {
        store.recover_release(
            request,
            run,
            &request.request_id(),
            &request.expected_run(),
            disposition,
        )
    }

    #[test]
    fn original_outcomes_survive_later_owners_restart_and_expiry_without_writes() {
        let f = Fixture::new();
        let at = AtomicU64::new(20);
        let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
        let first = f.run(31);
        let second = f.run(32);
        let mut store = f.create(&clock);
        let request = f.prepare(&mut store, &first);
        let path = f.path.join(JOURNAL_NAME);

        at.store(30, Ordering::Relaxed);
        let TaskClaimPersistenceOutcome::Persisted(persisted) =
            store.persist_claim(&request, &first).unwrap().persistence
        else {
            panic!("first claim must persist");
        };
        let original_claim = persisted.envelope().clone();
        let current = claim(&mut store, &request, &first).unwrap();
        assert!(current.claim_is_current);
        assert_eq!(current.original.envelope, original_claim);
        assert_eq!(current.original.position, request.claimed_position());
        let claimed_bytes = fs::read(&path).unwrap();
        assert!(matches!(
            release(
                &mut store,
                &request,
                &first,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert_eq!(fs::read(&path).unwrap(), claimed_bytes);

        at.store(40, Ordering::Relaxed);
        let released = store
            .release_claim(&request, &first, TaskReleaseDisposition::ReturnToOpen)
            .unwrap();
        let original_release = released.envelope.clone();
        let release_position = released.position;
        let recovered = release(
            &mut store,
            &request,
            &first,
            TaskReleaseDisposition::ReturnToOpen,
        )
        .unwrap();
        assert!(recovered.release_is_current);
        assert_eq!(recovered.original.envelope, original_release);
        assert_eq!(recovered.original.position, release_position);
        assert!(
            !claim(&mut store, &request, &first)
                .unwrap()
                .claim_is_current
        );

        at.store(50, Ordering::Relaxed);
        let successor = f.prepare(&mut store, &second);
        assert!(
            store
                .persist_claim(&successor, &second)
                .unwrap()
                .activation
                .is_some()
        );
        let current_position = store.position();
        assert_eq!(current_position.entries, 3);
        let original_bytes = request.encode().unwrap();
        drop(store);

        // Restore the original request/run through authority after the original
        // run expired. The native journal itself is reopened from its saved pin.
        at.store(200, Ordering::Relaxed);
        let request = NativeTaskClaimRequest::decode(&original_bytes).unwrap();
        let restored = request
            .checkpoint()
            .restore(&f.store, &f.key, &request.expected_run())
            .unwrap();
        let mut store = f.open(Some(request.before_position()), &clock).unwrap();
        let before = fs::read(&path).unwrap();
        let recovered_claim = claim(&mut store, &request, &restored).unwrap();
        assert_eq!(recovered_claim.original.envelope, original_claim);
        assert_eq!(
            recovered_claim.original.position,
            request.claimed_position()
        );
        assert!(!recovered_claim.claim_is_current);
        assert_eq!(recovered_claim.current.position, current_position);
        assert_eq!(
            recovered_claim.current.snapshot.lease().unwrap().assignee(),
            second.run_id()
        );
        let recovered_release = release(
            &mut store,
            &request,
            &restored,
            TaskReleaseDisposition::ReturnToOpen,
        )
        .unwrap();
        assert_eq!(recovered_release.original_claim.envelope, original_claim);
        assert_eq!(recovered_release.original.envelope, original_release);
        assert_eq!(recovered_release.original.position, release_position);
        assert!(!recovered_release.release_is_current);
        assert_eq!(recovered_release.current.position, current_position);
        let expired_current = claim(&mut store, &successor, &second).unwrap();
        assert!(expired_current.claim_is_current);
        assert!(clock().unwrap() >= second.expiry());
        assert!(matches!(
            release(
                &mut store,
                &successor,
                &second,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert_eq!(store.position(), current_position);
        assert_eq!(fs::read(&path).unwrap(), before);

        // A later release with the same unassigned phase must not masquerade
        // as the original release's current generation.
        at.store(210, Ordering::Relaxed);
        store
            .release_claim(&successor, &second, TaskReleaseDisposition::ReturnToOpen)
            .unwrap();
        let after_second_release = fs::read(&path).unwrap();
        let recovered = release(
            &mut store,
            &request,
            &restored,
            TaskReleaseDisposition::ReturnToOpen,
        )
        .unwrap();
        assert!(!recovered.release_is_current);
        assert_eq!(recovered.original.envelope, original_release);
        assert_eq!(recovered.original.position, release_position);
        assert_eq!(recovered.current.position.entries, 4);
        assert!(recovered.current.snapshot.lease().is_none());
        assert_ne!(
            recovered.current.snapshot.generation(),
            recovered.original.envelope.after_snapshot().generation()
        );
        assert_eq!(fs::read(&path).unwrap(), after_second_release);
    }

    #[test]
    fn missing_competing_and_wrong_disposition_outcomes_never_mutate_the_task() {
        let f = Fixture::new();
        let at = AtomicU64::new(20);
        let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
        let first = f.run(41);
        let second = f.run(42);
        let mut store = f.create(&clock);
        let original = f.prepare(&mut store, &first);
        let competing = f.prepare(&mut store, &second);
        let path = f.path.join(JOURNAL_NAME);
        let initial = fs::read(&path).unwrap();
        assert!(matches!(
            claim(&mut store, &original, &first),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert!(matches!(
            release(
                &mut store,
                &original,
                &first,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert_eq!(fs::read(&path).unwrap(), initial);

        at.store(30, Ordering::Relaxed);
        assert!(
            store
                .persist_claim(&competing, &second)
                .unwrap()
                .activation
                .is_some()
        );
        let claimed = fs::read(&path).unwrap();
        assert!(matches!(
            claim(&mut store, &original, &first),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert!(matches!(
            release(
                &mut store,
                &original,
                &first,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert!(
            claim(&mut store, &competing, &second)
                .unwrap()
                .claim_is_current
        );
        assert_eq!(fs::read(&path).unwrap(), claimed);

        at.store(40, Ordering::Relaxed);
        store
            .release_claim(&competing, &second, TaskReleaseDisposition::RequireRework)
            .unwrap();
        let released = fs::read(&path).unwrap();
        assert!(matches!(
            release(
                &mut store,
                &competing,
                &second,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        let recovered = release(
            &mut store,
            &competing,
            &second,
            TaskReleaseDisposition::RequireRework,
        )
        .unwrap();
        assert!(recovered.release_is_current);
        assert_eq!(recovered.disposition, TaskReleaseDisposition::RequireRework);
        assert_eq!(recovered.current.snapshot.phase(), crate::TaskPhase::Rework);
        assert!(matches!(
            claim(&mut store, &original, &first),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert_eq!(fs::read(&path).unwrap(), released);
    }

    #[test]
    fn recovery_checks_independent_pins_original_body_and_complete_run_before_disclosure() {
        let f = Fixture::new();
        let clock = || Ok(LogicalTime::new(20));
        let run = f.run(51);
        let mut store = f.create(&clock);
        let request = f.prepare(&mut store, &run);
        store.persist_claim(&request, &run).unwrap();
        let original = fs::read(f.path.join(JOURNAL_NAME)).unwrap();
        let mut wrong_request = request.request_id();
        wrong_request[0] ^= 1;
        let mut wrong_run = request.expected_run();
        wrong_run[0] ^= 1;
        for (request_pin, run_pin) in [
            (wrong_request, request.expected_run()),
            (request.request_id(), wrong_run),
        ] {
            assert!(matches!(
                store.recover_claim(&request, &run, &request_pin, &run_pin),
                Err(NativeTaskRefusal::Binding)
            ));
            assert!(matches!(
                store.recover_release(
                    &request,
                    &run,
                    &request_pin,
                    &run_pin,
                    TaskReleaseDisposition::ReturnToOpen,
                ),
                Err(NativeTaskRefusal::Binding)
            ));
        }
        let changed_run = IntentRun::new_authenticated(
            run.run_id(),
            f.authority.clone(),
            run.allowed_operation_classes(),
            ResourceVector::single(Grade::Bytes, 1),
            run.expiry(),
        )
        .unwrap();
        assert!(matches!(
            claim(&mut store, &request, &changed_run),
            Err(NativeTaskRefusal::Binding)
        ));
        assert!(matches!(
            release(
                &mut store,
                &request,
                &changed_run,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::Binding)
        ));
        let mut altered = request.clone();
        altered.expires_at = LogicalTime::new(79);
        assert!(matches!(
            claim(&mut store, &altered, &run),
            Err(NativeTaskRefusal::Binding)
        ));
        let decoded = NativeTaskClaimRequest::decode(&altered.encode().unwrap()).unwrap();
        assert!(matches!(
            store.recover_claim(
                &decoded,
                &run,
                &request.request_id(),
                &request.expected_run(),
            ),
            Err(NativeTaskRefusal::Binding)
        ));
        assert!(claim(&mut store, &request, &run).unwrap().claim_is_current);
        assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), original);
        drop(store);

        // Even another authenticated read of the same repository head cannot
        // substitute for the original authority event committed by this run.
        let later_authority = AuthorityReadReceipt::from_authenticated_head(
            &f.authenticated,
            LogicalTime::new(11),
            [0x72; 32],
        )
        .unwrap();
        let mut rebound = NativeTaskStore::open(
            &f.path,
            &later_authority,
            f.sponsor,
            Some(request.before_position()),
            &clock,
        )
        .unwrap();
        assert!(matches!(
            claim(&mut rebound, &request, &run),
            Err(NativeTaskRefusal::Binding)
        ));
        assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), original);
    }

    #[test]
    fn historical_receipt_tampering_refuses_even_with_a_valid_frame_checksum() {
        for recover_release in [false, true] {
            for field in 0..3 {
                let f = Fixture::new();
                let clock = || Ok(LogicalTime::new(20));
                let run = f.run(61);
                let mut store = f.create(&clock);
                let request = f.prepare(&mut store, &run);
                store.persist_claim(&request, &run).unwrap();
                let prefix = if recover_release {
                    store
                        .release_claim(&request, &run, TaskReleaseDisposition::ReturnToOpen)
                        .unwrap();
                    request.claimed_position()
                } else {
                    request.before_position()
                };
                let mut recorded = store.entries.last().unwrap().clone();
                match field {
                    0 => recorded.transition[0] ^= 1,
                    1 => recorded.inner_transition[0] ^= 1,
                    _ => recorded.evidence = digest(b"substituted recovery evidence"),
                }
                let (frame, _) = codec::frame(prefix, &recorded.encode().unwrap()).unwrap();
                let path = f.path.join(JOURNAL_NAME);
                let mut changed = fs::read(&path).unwrap();
                changed.truncate(usize::try_from(prefix.bytes).unwrap());
                changed.extend_from_slice(&frame);
                drop(store);
                fs::write(&path, &changed).unwrap();

                // Structural checksums alone accept this well-framed history.
                // Recovery must compare all original semantic commitments.
                let mut reopened = f.open(Some(prefix), &clock).unwrap();
                let result = if recover_release {
                    release(
                        &mut reopened,
                        &request,
                        &run,
                        TaskReleaseDisposition::ReturnToOpen,
                    )
                    .map(|_| ())
                } else {
                    claim(&mut reopened, &request, &run).map(|_| ())
                };
                assert!(
                    matches!(result, Err(NativeTaskRefusal::Binding)),
                    "changed field {field}, release={recover_release}: {result:?}"
                );
                assert_eq!(fs::read(&path).unwrap(), changed);
            }
        }
    }

    #[test]
    fn cancelled_or_truncated_recovery_never_synthesizes_a_release() {
        let f = Fixture::new();
        let at = AtomicU64::new(20);
        let clock = || {
            let value = at.load(Ordering::Relaxed);
            if value == 0 {
                Err(NativeTaskRefusal::Cancelled)
            } else {
                Ok(LogicalTime::new(value))
            }
        };
        let run = f.run(71);
        let mut store = f.create(&clock);
        let request = f.prepare(&mut store, &run);
        store.persist_claim(&request, &run).unwrap();
        let path = f.path.join(JOURNAL_NAME);
        let claimed = fs::read(&path).unwrap();

        at.store(0, Ordering::Relaxed);
        assert!(matches!(
            claim(&mut store, &request, &run),
            Err(NativeTaskRefusal::Cancelled)
        ));
        assert!(matches!(
            release(
                &mut store,
                &request,
                &run,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::Cancelled)
        ));
        assert_eq!(fs::read(&path).unwrap(), claimed);
        at.store(30, Ordering::Relaxed);
        assert!(claim(&mut store, &request, &run).unwrap().claim_is_current);
        let released = store
            .release_claim(&request, &run, TaskReleaseDisposition::ReturnToOpen)
            .unwrap();
        drop(store);

        // An independently retained later anchor detects a removed complete
        // release. With only the preparation anchor, recovery reports absence
        // from the selected journal and never fabricates a released result.
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(request.claimed_position().bytes)
            .unwrap();
        assert!(matches!(
            f.open(Some(released.position), &clock),
            Err(NativeTaskRefusal::Anchor)
        ));
        let mut reopened = f.open(Some(request.before_position()), &clock).unwrap();
        assert!(matches!(
            release(
                &mut reopened,
                &request,
                &run,
                TaskReleaseDisposition::ReturnToOpen,
            ),
            Err(NativeTaskRefusal::NotObserved)
        ));
        assert!(
            claim(&mut reopened, &request, &run)
                .unwrap()
                .claim_is_current
        );
        assert_eq!(fs::read(&path).unwrap(), claimed);
    }
}

#[path = "tests/situation.rs"]
mod situation;
#[path = "tests/transfer.rs"]
mod transfer;

mod context;
