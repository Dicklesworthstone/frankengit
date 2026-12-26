//! Real nodes and real progress files; only the trouble is staged. A directory
//! under the name of the next checkpoint fails every save, also for root.
use super::*;
use fgit_node::OneNode;
use fgit_types::{GitHashAlgorithm, RefName, RepositoryId, TenantId};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;
use std::time::Instant;

static NEXT: AtomicU64 = AtomicU64::new(0);
const PATIENCE: Duration = Duration::from_secs(60);

struct Scratch(PathBuf);
impl Scratch {
    fn new(format: GitHashAlgorithm) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-supervision-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let scratch = Self(path);
        let (node, _) = OneNode::init(scratch.node(format)).unwrap();
        node.shutdown().unwrap();
        fs::create_dir(scratch.progress()).unwrap();
        scratch.set_mode(0o700);
        scratch
    }
    fn node(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
    fn progress(&self) -> PathBuf {
        self.0.join("progress")
    }
    fn file(&self, name: &str) -> PathBuf {
        self.progress().join(name)
    }
    fn set_mode(&self, mode: u32) {
        fs::set_permissions(self.progress(), fs::Permissions::from_mode(mode)).unwrap();
    }
}
impl Drop for Scratch {
    /// Must not panic: after a failed setup that would end the whole test
    /// program and hide the results of all other tests.
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.progress(), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(
    scratch: &Scratch,
    kind: IndexKind,
    format: GitHashAlgorithm,
    initialize: bool,
    seconds: u64,
) -> MaintenanceConfig {
    MaintenanceConfig::try_new(
        kind,
        format,
        scratch.progress(),
        initialize,
        Duration::from_secs(seconds),
        vec![RefName::try_new(b"refs/heads/main").unwrap()],
    )
    .unwrap()
}

/// One supervised profile on its own thread, as a service runs it.
struct Supervised {
    control: MaintenanceControl,
    status: MaintenanceStatus,
    ready: Arc<AtomicBool>,
    thread: JoinHandle<Result<MaintenanceReceipt, MaintenanceError>>,
}
impl Supervised {
    fn start(
        node: NodeConfig,
        config: MaintenanceConfig,
        at_ready: impl FnOnce() + Send + 'static,
    ) -> Self {
        let control = MaintenanceControl::default();
        let status = MaintenanceStatus::new(config.kind());
        let ready = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (control, status, ready) = (control.clone(), status.clone(), Arc::clone(&ready));
            move || {
                supervise_service(node, config, control, status, || {
                    at_ready();
                    assert!(!ready.swap(true, Ordering::SeqCst), "ready twice");
                    Ok(())
                })
            }
        });
        Self {
            control,
            status,
            ready,
            thread,
        }
    }
    fn wait(&self, what: &str, reached: impl Fn(&MaintenanceStatus) -> bool) {
        let started = Instant::now();
        while !reached(&self.status) {
            assert!(!self.thread.is_finished(), "{what}: supervision ended");
            assert!(started.elapsed() < PATIENCE, "{what}: {:?}", self.status);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn stop(self) -> MaintenanceReceipt {
        self.control.request_stop();
        let receipt = self.thread.join().unwrap().unwrap();
        assert_eq!(self.status.state(), MaintenanceState::Stopped);
        receipt
    }
}

#[test]
fn a_failing_save_interrupts_maintenance_until_a_pass_completes_again() {
    for (kind, format) in [
        (IndexKind::Lexical, GitHashAlgorithm::Sha1),
        (IndexKind::Symbols, GitHashAlgorithm::Sha256),
    ] {
        let scratch = Scratch::new(format);
        let blocker = scratch.file("checkpoint.next");
        // `init` on purpose: later runs must resume what the first one created.
        let supervised = Supervised::start(
            scratch.node(format),
            config(&scratch, kind, format, true, 1),
            {
                let blocker = blocker.clone();
                move || fs::create_dir(blocker).unwrap()
            },
        );
        supervised.wait("two failed runs", |status| status.interruptions() >= 2);
        assert_eq!(supervised.status.state(), MaintenanceState::Interrupted);
        assert!(supervised.status.notice().unwrap().contains("interrupted"));
        let kept = fs::read(scratch.file("checkpoint")).unwrap();
        fs::remove_dir(&blocker).unwrap();
        supervised.wait("recovery", |status| {
            status.state() == MaintenanceState::Running
        });
        assert_eq!(supervised.status.notice(), None);
        // The branch does not exist, and the recovered run has recorded that.
        assert_ne!(fs::read(scratch.file("checkpoint")).unwrap(), kept);
        let receipt = supervised.stop();
        assert_eq!(receipt.pending, 0);
        // One before the trouble was noticed and one after it. A run that was
        // already refused at its start made none.
        assert!(receipt.passes >= 2, "{receipt:?}");
        assert!(!scratch.file("run.lock").exists());
    }
}

#[test]
fn a_start_during_storage_trouble_serves_at_once_and_catches_up_later() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new(format);
    let (store, away) = (scratch.0.join("node"), scratch.0.join("away"));
    let trouble: [(&str, &dyn Fn(bool)); 2] = [
        ("store out of reach", &|on| {
            let (from, to) = if on { (&store, &away) } else { (&away, &store) };
            fs::rename(from, to).unwrap();
        }),
        ("read-only folder", &|on| {
            scratch.set_mode(if on { 0o500 } else { 0o700 });
        }),
    ];
    for (round, (name, set)) in trouble.into_iter().enumerate() {
        set(true);
        if round == 1 && fs::write(scratch.file("probe"), b"").is_ok() {
            eprintln!("{name}: not tested, file modes do not bind this user");
            set(false);
            continue;
        }
        let supervised = Supervised::start(
            scratch.node(format),
            // The first start creates the progress, the second one resumes it.
            config(&scratch, IndexKind::Lexical, format, round == 0, 1),
            || {},
        );
        supervised.wait(name, |status| {
            status.interruptions() >= 1 && supervised.ready.load(Ordering::SeqCst)
        });
        assert_eq!(supervised.status.state(), MaintenanceState::Interrupted);
        set(false);
        supervised.wait(name, |status| status.state() == MaintenanceState::Running);
        assert!(supervised.stop().passes >= 1, "{name}");
        assert!(scratch.file("checkpoint").is_file(), "{name}");
    }
}

#[test]
fn a_start_that_waiting_cannot_repair_is_refused_before_readiness() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new(format);
    let refused = |what: &str, kind: IndexKind, initialize: bool| {
        let status = MaintenanceStatus::new(kind);
        let result = supervise_service(
            scratch.node(format),
            config(&scratch, kind, format, initialize, 1),
            MaintenanceControl::default(),
            status.clone(),
            || panic!("{what}: announced"),
        );
        assert!(result.is_err(), "{what}");
        assert_eq!(status.interruptions(), 0, "{what}");
    };
    refused("missing progress", IndexKind::Lexical, false);
    scratch.set_mode(0o755);
    refused("folder open to others", IndexKind::Lexical, true);
    scratch.set_mode(0o700);
    assert!(!scratch.file("checkpoint").exists());
    let owner = Supervised::start(
        scratch.node(format),
        config(&scratch, IndexKind::Lexical, format, true, 1),
        || {},
    );
    owner.wait("first owner", |_| owner.ready.load(Ordering::SeqCst));
    refused("second live owner", IndexKind::Lexical, false);
    owner.stop();
    let checkpoint = fs::read(scratch.file("checkpoint")).unwrap();
    refused("existing progress", IndexKind::Lexical, true);
    refused("progress of another index", IndexKind::Symbols, false);
    fs::write(scratch.file("stop"), b"").unwrap();
    refused("existing stop file", IndexKind::Lexical, false);
    assert_eq!(fs::read(scratch.file("checkpoint")).unwrap(), checkpoint);
}

#[test]
fn a_stop_ends_even_a_long_pause_between_two_runs() {
    let format = GitHashAlgorithm::Sha1;
    for through_file in [false, true] {
        let scratch = Scratch::new(format);
        let blocker = scratch.file("checkpoint.next");
        let supervised = Supervised::start(
            scratch.node(format),
            config(&scratch, IndexKind::Lexical, format, true, 3600),
            move || fs::create_dir(blocker).unwrap(),
        );
        supervised.wait("failed run", |status| status.interruptions() == 1);
        let asked = Instant::now();
        if through_file {
            fs::write(scratch.file("stop"), b"").unwrap();
        } else {
            supervised.control.request_stop();
        }
        while !supervised.thread.is_finished() {
            assert!(asked.elapsed() < Duration::from_secs(10), "stop ignored");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(supervised.control.is_stop_requested(), !through_file);
        assert_eq!(supervised.stop().passes, 1);
    }
}

#[test]
fn only_storage_trouble_counts_as_passing() {
    use io::ErrorKind as Kind;
    let progress = |kind: Kind| MaintenanceError::Progress(io::Error::new(kind, "test"));
    for kind in [
        Kind::StorageFull,
        Kind::QuotaExceeded,
        Kind::ReadOnlyFilesystem,
        Kind::PermissionDenied,
        Kind::StaleNetworkFileHandle,
        Kind::Other,
    ] {
        assert!(progress(kind).may_pass(), "{kind:?}");
    }
    assert!(MaintenanceError::Progress(io::Error::from_raw_os_error(5)).may_pass());
    for kind in [
        Kind::NotFound,
        Kind::AlreadyExists,
        Kind::InvalidData,
        Kind::InvalidInput,
        Kind::NotADirectory,
        Kind::WouldBlock,
        Kind::Unsupported,
    ] {
        assert!(!progress(kind).may_pass(), "{kind:?}");
    }
    let other = || io::Error::other("test");
    assert!(MaintenanceError::Open(String::new()).may_pass());
    assert!(MaintenanceError::Authority(String::new()).may_pass());
    assert!(!MaintenanceError::Configuration(other()).may_pass());
    assert!(!MaintenanceError::Ready(other()).may_pass());
    assert!(!MaintenanceError::Controller(other()).may_pass());
}

#[test]
fn a_notice_belongs_to_the_index_that_was_refused() {
    let [lexical, symbols] = [IndexKind::Lexical, IndexKind::Symbols].map(MaintenanceStatus::new);
    symbols.interrupted();
    let both = [lexical, symbols];
    for code in ["symbol_index_stale", "symbol_index_uninitialized"] {
        assert!(maintenance_notice(&both, code).is_some());
        assert_eq!(maintenance_notice(&both[..1], code), None);
    }
    for code in [
        "source_index_stale",
        "source_index_uninitialized",
        "forbidden",
    ] {
        assert_eq!(maintenance_notice(&both, code), None);
    }
    both[1].set(MaintenanceState::Failed);
    let notice = maintenance_notice(&both, "symbol_index_stale").unwrap();
    assert!(notice.contains("operator"));
}
