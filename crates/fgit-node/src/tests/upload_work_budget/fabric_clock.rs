//! Verified fabric work preserves both clocks and every remaining non-time limit.
use super::*;
use crate::{FabricReadCeiling, VerifiedFabricBlobReader, VerifiedFabricPackSource};
use fgit_pack::CanonicalBlobReader;

fn wall_time(node: &OneNode, context: &FsqliteCx) -> Duration {
    context
        .attached_native_cx()
        .unwrap()
        .budget()
        .remaining(node.runtime.now())
        .deadline
        .unwrap()
}

#[test]
fn verified_fabric_credit_cannot_exceed_the_original_transport_allowance() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    let session = session_deadline();
    let request = node.upload_request_context(&session);
    let before = request.authority().attached_native_cx().unwrap().budget();
    let ceiling = FabricReadCeiling::for_upload(&node, request.authority(), &session).unwrap();

    // The class can earn more time than the transport allows. This credit
    // cannot extend the outer session or the native request past its clock.
    ceiling.note_read(request.authority(), 40_000);
    ceiling.rearm(request.authority());
    assert_eq!(session.budget(), Duration::from_secs(10));
    assert_eq!(
        request
            .authority()
            .attached_native_cx()
            .unwrap()
            .budget()
            .deadline,
        before.deadline
    );

    // A real selected-work allowance can raise the outer ceiling. Database
    // credit is still capped there, including in a newly minted read phase.
    assert!(session.note_selected_upload_work(10_000));
    // An independent upper bound projects the wall deadline using the
    // opposite sample order, allowing preemption in either measurement.
    let wall_lower = Instant::now();
    let native_upper = node.runtime.now();
    let remaining_cap = (session.started + session.budget()).saturating_duration_since(wall_lower);
    let absolute_cap = before.with_timeout(native_upper, remaining_cap).deadline;
    ceiling.rearm(request.authority());
    assert_eq!(session.budget(), Duration::from_secs(20));
    assert_eq!(
        session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
        40_000
    );
    let left = wall_time(&node, request.authority());
    assert!(left > Duration::from_secs(15) && left <= Duration::from_secs(20));
    let after = request.authority().attached_native_cx().unwrap().budget();
    assert!(after.deadline <= absolute_cap);
    assert_eq!(after.poll_quota, before.poll_quota);
    assert_eq!(after.cost_quota, before.cost_quota);
    assert_eq!(after.priority, before.priority);

    // More verified bytes cannot compound the already capped allowance.
    ceiling.note_read(request.authority(), usize::MAX);
    for _ in 0..2 {
        ceiling.rearm(request.authority());
        assert_eq!(
            request
                .authority()
                .attached_native_cx()
                .unwrap()
                .budget()
                .deadline,
            after.deadline
        );
    }
    let resumed = node.upload_request_context(&session);
    let left = wall_time(&node, resumed.authority());
    assert!(left > Duration::from_secs(15) && left <= Duration::from_secs(20));
    assert_eq!(session.budget(), Duration::from_secs(20));
    node.shutdown().unwrap();
}

#[test]
fn header_work_shares_the_database_cap_and_cannot_extend_a_flat_or_short_session() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    for session in [
        session_deadline(),
        GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::FLAT,
        ),
    ] {
        let flat = session.scaling == GitDaemonSessionWorkScaling::FLAT;
        let request = node.upload_request_context(&session);
        let before = request.authority().attached_native_cx().unwrap().budget();
        let ceiling = FabricReadCeiling::for_upload(&node, request.authority(), &session).unwrap();
        ceiling.note_disclosure_header(request.authority());
        assert_eq!(
            session.fabric_extension(),
            if flat {
                Duration::ZERO
            } else {
                Duration::from_millis(1024)
            }
        );
        ceiling.note_read(request.authority(), 29_500);
        ceiling.rearm(request.authority());
        assert_eq!(session.fabric_extension(), session.scaling.max_extension());
        assert_eq!(
            request.authority().attached_native_cx().unwrap().budget(),
            before
        );
    }
    node.shutdown().unwrap();
}

#[test]
fn upload_database_clock_shares_actual_verified_reads_across_phases_with_one_cap() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let policy = BudgetPolicy::finite_defaults()
            .with_class_limits(
                BudgetClass::Database,
                ClassLimits::finite(Duration::from_secs(5), 1_000_000, 50_000_000),
            )
            .unwrap();
        let (node, _) = OneNode::init(
            test_config(scratch.path().to_path_buf())
                .with_object_format(format)
                .with_runtime_budgets(policy),
        )
        .unwrap();
        let small = vec![b's'; 2_000];
        let large = vec![b'l'; 40_000];
        let small_id = put_object(&node, ObjectType::Blob, small.clone());
        let large_id = put_object(&node, ObjectType::Blob, large.clone());
        let session = session_deadline();
        session.note_admitted(5_000);
        assert!(session.note_selected_upload_work(40_000));
        let request = node.upload_request_context(&session);
        let ceiling = FabricReadCeiling::for_upload(&node, request.authority(), &session).unwrap();
        let exhaustion = Cell::new(None);
        let live = || !session.expired();
        let source = VerifiedFabricPackSource {
            fabric: &node.fabric,
            object_format: format,
            maximum_object_bytes: large.len(),
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: Some(&live),
        };

        // Ingress and selected lengths extended the transport to its cap, but
        // only this successful native-verified body read earns Database time.
        assert_eq!(session.budget(), Duration::from_secs(40));
        assert!(wall_time(&node, request.authority()) <= Duration::from_secs(5));
        assert_eq!(
            source
                .read_object_within(&small_id, Some(&ceiling))
                .unwrap(),
            (ObjectType::Blob, small)
        );
        assert_eq!(
            session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
            2_000
        );
        let left = wall_time(&node, request.authority());
        assert!(left > Duration::from_secs(5) && left <= Duration::from_secs(7));

        let resumed = node.upload_request_context(&session);
        let resumed_ceiling =
            FabricReadCeiling::for_upload(&node, resumed.authority(), &session).unwrap();
        resumed_ceiling.rearm(resumed.authority());
        let left = wall_time(&node, resumed.authority());
        assert!(left > Duration::from_secs(5) && left <= Duration::from_secs(7));
        assert_eq!(
            session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
            2_000
        );

        let next_source = VerifiedFabricPackSource {
            database_context: resumed.authority(),
            ..source
        };
        assert_eq!(
            next_source
                .read_object_within(&large_id, Some(&resumed_ceiling))
                .unwrap(),
            (ObjectType::Blob, large)
        );
        assert_eq!(
            session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
            42_000
        );
        let capped = resumed.authority().attached_native_cx().unwrap().budget();
        let left = wall_time(&node, resumed.authority());
        assert!(left > Duration::from_secs(30) && left <= Duration::from_secs(35));
        resumed_ceiling.rearm(resumed.authority());
        assert_eq!(
            resumed
                .authority()
                .attached_native_cx()
                .unwrap()
                .budget()
                .deadline,
            capped.deadline
        );
        assert!(exhaustion.get().is_none());
        node.shutdown().unwrap();
    }
}

#[test]
fn fabric_clock_extension_preserves_remaining_quotas_and_caller_priority() {
    let scratch = ScratchDirectory::new();
    let policy = BudgetPolicy::finite_defaults();
    let (node, _) =
        OneNode::init(test_config(scratch.path().to_path_buf()).with_runtime_budgets(policy))
            .unwrap();
    let base = policy.limits_for(BudgetClass::Database).timeout.unwrap();
    let session = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::try_new(base + Duration::from_secs(60)).unwrap(),
        GitDaemonSessionWorkScaling::try_new(Duration::from_millis(1), Duration::from_secs(30))
            .unwrap(),
    );
    let context = FsqliteCx::new();
    let mut residual = ClassLimits {
        timeout: Some(base),
        poll_quota: 81,
        cost_quota: Some(47),
        priority: 255,
    }
    .at(node.runtime.now());
    for _ in 0..3 {
        let _ = residual.consume_poll();
    }
    assert!(residual.consume_cost(7));
    context.set_native_cx(node.runtime.request_cx_with_budget(residual));
    let before = context.attached_native_cx().unwrap().budget();
    // Asupersync meets priority using max: this caller explicitly chose more
    // urgent work than the class/root default. Rearming cannot reset it.
    assert_eq!(before.priority, 255);
    assert!(
        node.request_context()
            .authority()
            .attached_native_cx()
            .unwrap()
            .budget()
            .priority
            < before.priority
    );
    let ceiling = FabricReadCeiling::for_upload(&node, &context, &session).unwrap();
    ceiling.note_read(&context, 2_000);
    ceiling.rearm(&context);
    let after = context.attached_native_cx().unwrap().budget();
    assert!(wall_time(&node, &context) > base);
    assert_eq!(after.poll_quota, before.poll_quota);
    assert_eq!(after.cost_quota, before.cost_quota);
    assert_eq!(after.priority, before.priority);
    assert_eq!(after.poll_quota, 78);
    assert_eq!(after.cost_quota, Some(40));
    node.shutdown().unwrap();
}

#[test]
fn fabric_credit_cannot_revive_a_cancelled_or_exhausted_native_context() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(
        test_config(scratch.path().to_path_buf())
            .with_runtime_budgets(BudgetPolicy::finite_defaults()),
    )
    .unwrap();
    let expired = FsqliteCx::new();
    expired.set_native_cx(node.runtime.request_cx_with_budget(
        ClassLimits::finite(Duration::ZERO, 100, 100).at(node.runtime.now()),
    ));
    assert!(FabricReadCeiling::for_upload(&node, &expired, &session_deadline()).is_none());
    assert!(matches!(
        checkpoint_pack_context(&expired),
        PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(Exhaustion::Deadline)
        }
    ));

    for (polls, cost, dimension) in [
        (100, 100, Exhaustion::Deadline),
        (0, 100, Exhaustion::PollQuota),
        (100, 0, Exhaustion::CostQuota),
    ] {
        let context = FsqliteCx::new();
        let limits = ClassLimits::finite(Duration::from_secs(2), polls, cost);
        context.set_native_cx(
            node.runtime
                .request_cx_with_budget(limits.at(node.runtime.now())),
        );
        let session = session_deadline();
        assert!(session.note_selected_upload_work(10_000));
        let ceiling = FabricReadCeiling::for_upload(&node, &context, &session).unwrap();
        let before = context.attached_native_cx().unwrap().budget();
        if dimension == Exhaustion::Deadline {
            // Let the originally attached deadline expire without a checkpoint
            // setting its cancellation bit before the verified read returns.
            std::thread::sleep(
                before
                    .remaining_time(node.runtime.now())
                    .unwrap_or_default(),
            );
            assert!(before.is_past_deadline(node.runtime.now()));
        }
        ceiling.note_disclosure_header(&context);
        assert_eq!(session.fabric_extension(), Duration::ZERO);
        ceiling.note_read(&context, usize::MAX);
        ceiling.rearm(&context);
        assert_eq!(
            context.attached_native_cx().unwrap().budget(),
            before,
            "{dimension:?}"
        );
        assert_eq!(
            session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
            0
        );
        assert!(matches!(
            checkpoint_pack_context(&context),
            PackContextCheckpoint::Stopped { budget_exhaustion: Some(found) } if found == dimension
        ));
    }
    let session = session_deadline();
    let request = node.upload_request_context(&session);
    let ceiling = FabricReadCeiling::for_upload(&node, request.authority(), &session).unwrap();
    request.cancel();
    let before = request.authority().attached_native_cx().unwrap().budget();
    ceiling.note_disclosure_header(request.authority());
    assert_eq!(session.fabric_extension(), Duration::ZERO);
    ceiling.note_read(request.authority(), usize::MAX);
    ceiling.rearm(request.authority());
    assert_eq!(
        request
            .authority()
            .attached_native_cx()
            .unwrap()
            .budget()
            .deadline,
        before.deadline
    );
    assert_eq!(
        session.shared.verified_fabric_bytes.load(Ordering::Relaxed),
        0
    );
    assert!(request.authority().is_cancel_requested());
    node.shutdown().unwrap();
}

/// What happens to a blob of three pieces when the pack writer needs a second for each of them and
/// the Database class allows two seconds.
struct Slow {
    format: GitHashAlgorithm,
    session: GitDaemonSessionDeadline,
    /// Time that passes before the first read.
    idle: Duration,
    /// A caller without a session has counters of its own.
    network: bool,
}

/// The bytes that arrived, the exhausted dimension, and whether the reader gave up.
fn read_slowly(case: Slow) -> (usize, Option<Exhaustion>, bool) {
    let scratch = ScratchDirectory::new();
    let policy = BudgetPolicy::finite_defaults()
        .with_class_limits(
            BudgetClass::Database,
            ClassLimits::finite(Duration::from_secs(2), 1_000_000, 50_000_000),
        )
        .unwrap();
    let (node, _) = OneNode::init(
        test_config(scratch.path().to_path_buf())
            .with_object_format(case.format)
            .with_runtime_budgets(policy),
    )
    .unwrap();
    let id = put_object(&node, ObjectType::Blob, vec![b'b'; 40_000]);
    let mut session = case.session;
    session.started = Instant::now();
    let request = node.upload_request_context(&session);
    let ceiling = if case.network {
        FabricReadCeiling::for_upload(&node, request.authority(), &session)
    } else {
        FabricReadCeiling::new(&node, request.authority(), session.scaling)
    }
    .unwrap();
    let exhaustion = Cell::new(None);
    let live = || !session.expired();
    let source = VerifiedFabricPackSource {
        fabric: &node.fabric,
        object_format: case.format,
        maximum_object_bytes: 40_000,
        database_context: request.authority(),
        database_exhaustion: &exhaustion,
        session_is_live: Some(&live),
    };
    let mut reader = VerifiedFabricBlobReader {
        source: &source,
        stream: node.fabric.open_blob_stream_bounded(id, u64::MAX).unwrap(),
        ceiling: Some(&ceiling),
        credited: false,
        handed_over: None,
    };
    std::thread::sleep(case.idle);
    let mut piece = [0; 16_384];
    let mut arrived = 0;
    let stopped = loop {
        match reader.read(&mut piece) {
            Ok(0) => break false,
            Ok(count) => arrived += count,
            Err(_) => break true,
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    if !stopped && case.network {
        assert!(session.shared.encoding_nanos.load(Ordering::Relaxed) >= 3_000_000_000);
        // A later phase of the same upload keeps the time that was given back.
        let resumed = node.upload_request_context(&session);
        assert!(!wall_time(&node, resumed.authority()).is_zero());
    }
    node.shutdown().unwrap();
    (arrived, exhaustion.get(), stopped)
}

#[test]
fn compressing_a_streamed_blob_is_not_database_time() {
    let session = |seconds, scaling| {
        GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(seconds)).unwrap(),
            scaling,
        )
    };
    let usual = GitDaemonSessionWorkScaling::DEFAULT;
    let short_cap =
        GitDaemonSessionWorkScaling::try_new(Duration::from_nanos(1), Duration::from_millis(500))
            .unwrap();
    let case = |format, session, idle, network| Slow {
        format,
        session,
        idle: Duration::from_millis(idle),
        network,
    };
    let (sha1, sha256) = (GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256);
    let deadline = Some(Exhaustion::Deadline);
    let cases = [
        // Three seconds of compression do not use up the two seconds for reads.
        (case(sha1, session(60, usual), 0, true), (None, false)),
        (case(sha256, session(60, usual), 0, true), (None, false)),
        (case(sha1, session(60, usual), 0, false), (None, false)),
        // Time in which nothing was read or compressed still counts.
        (
            case(sha1, session(60, usual), 2_100, true),
            (deadline, true),
        ),
        // The hard ceiling holds, and a flat envelope gives nothing back.
        (
            case(sha1, session(60, short_cap), 0, true),
            (deadline, true),
        ),
        (
            case(
                sha1,
                session(60, GitDaemonSessionWorkScaling::FLAT),
                0,
                true,
            ),
            (deadline, true),
        ),
        (
            case(
                sha1,
                session(60, GitDaemonSessionWorkScaling::FLAT),
                0,
                false,
            ),
            (deadline, true),
        ),
        // The session itself is over after two seconds.
        (case(sha1, session(2, usual), 0, true), (None, true)),
    ];
    std::thread::scope(|scope| {
        let running: Vec<_> = cases
            .into_iter()
            .enumerate()
            .map(|(number, (case, expected))| {
                (number, expected, scope.spawn(move || read_slowly(case)))
            })
            .collect();
        for (number, (exhausted, stops), thread) in running {
            let (arrived, found, stopped) = thread.join().expect("the case ran");
            assert_eq!((found, stopped), (exhausted, stops), "case {number}");
            // A stop may come as late as the last read, the one that confirms
            // the end, so it says nothing about the bytes before it.
            assert!(stops || arrived == 40_000, "case {number}: {arrived} bytes");
        }
    });
}
