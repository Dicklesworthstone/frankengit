//! A supervised service beside a node that keeps answering, as in the server.
use super::super::super::Owner;
use super::super::super::events::tests::Watch;
use super::super::WorkflowWatchFlags;
use super::*;
use fgit_types::{GitHashAlgorithm, PrincipalId};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Instant;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];

type Outcome = Result<WorkflowWatchReceipt, WorkflowWatchError>;

struct Service {
    control: WorkflowWatchControl,
    status: WorkflowServiceStatus,
    ready: mpsc::Receiver<()>,
    thread: JoinHandle<Outcome>,
}

fn selection(watch: &Watch, format: GitHashAlgorithm) -> WorkflowWatchConfig {
    WorkflowWatchConfig::try_new(
        format,
        watch.reference.clone(),
        b"ci".to_vec(),
        watch.parent.clone(),
        vec![b"ci".to_vec()],
        Duration::from_millis(20),
    )
    .unwrap()
}

impl Service {
    fn start(watch: &Watch, selection: WorkflowWatchConfig) -> Self {
        let control = WorkflowWatchControl::default();
        let status = WorkflowServiceStatus::default();
        let (sender, ready) = mpsc::channel();
        let (node, own_control, own_status) =
            (watch.config.clone(), control.clone(), status.clone());
        let thread = std::thread::spawn(move || {
            supervise_service(node, selection, own_control, own_status, || {
                sender.send(()).map_err(io::Error::other)
            })
        });
        Self {
            control,
            status,
            ready,
            thread,
        }
    }

    fn until(&self, what: &str, done: impl Fn(&WorkflowServiceStatus) -> bool) {
        let started = Instant::now();
        while !done(&self.status) {
            assert!(
                started.elapsed() < Duration::from_secs(120) && !self.thread.is_finished(),
                "{what}: {:?}",
                self.status
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn stop(self) -> Outcome {
        self.control.request_stop();
        self.thread.join().unwrap()
    }
}

#[test]
fn an_event_without_result_interrupts_only_the_workflows_until_it_is_settled() {
    for format in FORMATS {
        let watch = Watch::finished(format);
        watch.cut_in_second();
        let service = Service::start(&watch, selection(&watch, format));
        // The server may start although the event is unresolved.
        service.ready.recv().unwrap();
        service.until("several attempts", |status| status.interruptions() > 2);
        assert_eq!(service.status.state(), WorkflowServiceState::Interrupted);

        // Between two attempts the stored events are free for an operator.
        watch.settle().unwrap();
        service.until("own recovery", |status| {
            status.state() == WorkflowServiceState::Running
        });
        let status = service.status.clone();
        let receipt = service.stop().unwrap();
        assert_eq!(status.state(), WorkflowServiceState::Stopped);
        assert!(receipt.polls > 0, "{receipt:?}");
        assert_eq!(receipt.dispatched, 0, "{receipt:?}");
        assert!(!receipt.requires_reconciliation(), "{receipt:?}");
        assert!(!receipt.service_failed(), "{receipt:?}");
        assert!(receipt.node_closed(), "{receipt:?}");
        watch.finish();
    }
}

#[test]
fn a_stop_reports_an_event_that_is_still_unresolved() {
    let watch = Watch::finished(GitHashAlgorithm::Sha1);
    watch.cut_in_second();
    let service = Service::start(&watch, selection(&watch, GitHashAlgorithm::Sha1));
    service.ready.recv().unwrap();
    service.until("one attempt", |status| status.interruptions() > 0);
    let receipt = service.stop().unwrap();
    assert!(receipt.requires_reconciliation(), "{receipt:?}");
    assert!(receipt.service_failed(), "{receipt:?}");
    assert_eq!((receipt.polls, receipt.dispatched), (0, 0), "{receipt:?}");
    watch.finish();
}

/// The server ends with an error for as long as no pass has succeeded again. The
/// moment of the stop must not decide it: a stop can meet the pause between two
/// attempts or an attempt.
#[test]
fn a_stop_during_a_retry_still_reports_the_failure() {
    let watch = Watch::finished(GitHashAlgorithm::Sha1);
    let scope = super::super::reporting::scope(&watch.node, &watch.reference, b"ci");
    let folder = watch
        .parent
        .join(format!("watch-{}", super::super::hex(&scope)));
    let events = Owner::open(&folder).unwrap();
    for wait in [0, 7, 21, 34, 55] {
        let service = Service::start(&watch, selection(&watch, GitHashAlgorithm::Sha1));
        service.ready.recv().unwrap();
        service.until("one attempt", |status| status.interruptions() > 0);
        std::thread::sleep(Duration::from_millis(wait));
        let receipt = service.stop().unwrap();
        assert!(receipt.service_failed(), "after {wait} ms: {receipt:?}");
        assert!(receipt.node_closed(), "after {wait} ms: {receipt:?}");
    }
    drop(events);
    watch.finish();
}

#[test]
fn a_busy_event_lock_passes_and_a_second_service_is_refused() {
    let format = GitHashAlgorithm::Sha1;
    let watch = Watch::finished(format);
    let scope = |prefix: &str| {
        let scope = super::super::reporting::scope(&watch.node, &watch.reference, b"ci");
        watch
            .parent
            .join(format!("{prefix}-{}", super::super::hex(&scope)))
    };
    let events = Owner::open(&scope("watch")).unwrap();
    let service = Service::start(&watch, selection(&watch, format));
    service.ready.recv().unwrap();
    service.until("one attempt", |status| status.interruptions() > 0);
    drop(events);
    service.until("own recovery", |status| {
        status.state() == WorkflowServiceState::Running
    });

    let second = Service::start(&watch, selection(&watch, format));
    let error = second.thread.join().unwrap().unwrap_err();
    assert!(
        matches!(error.cause(), WorkflowWatchError::Custody(_)),
        "{error}"
    );
    assert!(second.ready.recv().is_err());
    let receipt = service.stop().unwrap();
    assert!(!receipt.requires_reconciliation(), "{receipt:?}");
    assert!(!receipt.service_failed(), "{receipt:?}");
    watch.finish();
}

#[test]
fn wrong_options_and_folders_are_refused_before_readiness() {
    let format = GitHashAlgorithm::Sha1;
    let watch = Watch::finished(format);
    let publisher =
        |byte| selection(&watch, format).with_publisher(PrincipalId::from_bytes([byte; 16]));
    let first = Service::start(&watch, publisher(0x43));
    first.ready.recv().unwrap();
    first.stop().unwrap();
    let mode = |mode| {
        std::fs::set_permissions(
            &watch.parent,
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .unwrap();
    };
    for (name, change) in [
        ("another publisher", publisher(0x44)),
        ("open folder", publisher(0x43)),
    ] {
        if name == "open folder" {
            mode(0o755);
        }
        let refused = Service::start(&watch, change);
        let error = refused.thread.join().unwrap().unwrap_err();
        assert!(
            matches!(error.cause(), WorkflowWatchError::Custody(_)),
            "{name}: {error}"
        );
        assert!(refused.ready.recv().is_err(), "{name}");
        assert_eq!(refused.status.interruptions(), 0, "{name}");
    }
    mode(0o700);
    let refused = Service::start(&watch, selection(&watch, GitHashAlgorithm::Sha256));
    let error = refused.thread.join().unwrap().unwrap_err();
    assert!(
        matches!(error, WorkflowWatchError::Configuration(_)),
        "another object format: {error}"
    );
    assert!(refused.ready.recv().is_err());
    assert_eq!(refused.status.interruptions(), 0);
    let again = Service::start(&watch, publisher(0x43));
    again.ready.recv().unwrap();
    again.stop().unwrap();
    watch.finish();
}

#[test]
fn an_unfinished_run_cannot_clear_what_an_earlier_run_left_open() {
    let open = WorkflowWatchFlags(
        WorkflowWatchFlags::REQUIRES_RECONCILIATION
            | WorkflowWatchFlags::PUBLICATION_PENDING
            | WorkflowWatchFlags::NON_GREEN
            | WorkflowWatchFlags::SERVICE_FAILED,
    );
    let earlier = WorkflowWatchReceipt {
        polls: 3,
        checks_committed: u64::MAX,
        pending_execution: 2,
        flags: open,
        ..Default::default()
    };
    let later = WorkflowWatchReceipt {
        polls: 4,
        checks_committed: 1,
        pending_execution: 1,
        flags: WorkflowWatchFlags(WorkflowWatchFlags::NODE_CLOSED),
        ..Default::default()
    };
    let mut unfinished = earlier.clone();
    unfinished.follow(&later, false);
    assert_eq!(unfinished.polls, 7);
    assert_eq!(unfinished.checks_committed, u64::MAX);
    assert_eq!(unfinished.pending_execution, 2);
    assert!(unfinished.requires_reconciliation() && unfinished.publication_pending());
    assert!(unfinished.node_closed() && unfinished.service_failed());

    let mut complete = earlier;
    complete.follow(&later, true);
    assert_eq!(complete.pending_execution, 1);
    assert!(!complete.requires_reconciliation() && !complete.publication_pending());
    assert!(!complete.service_failed());
    // A result that was not green stays visible until the service ends.
    assert!(complete.non_green() && complete.node_closed());
}
