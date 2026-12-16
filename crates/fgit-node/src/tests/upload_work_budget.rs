//! Upload work and terminal reporting have distinct, finite clocks.
use super::*;
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling};
use std::time::Instant;

mod fabric_clock;

fn session_deadline() -> GitDaemonSessionDeadline {
    GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::try_new(Duration::from_secs(10)).unwrap(),
        GitDaemonSessionWorkScaling::try_new(Duration::from_millis(1), Duration::from_secs(30))
            .unwrap(),
    )
}

#[test]
fn upload_fabric_time_is_greeting_anchored_and_bounded_by_both_clocks() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    let database = BudgetPolicy::finite_defaults().limits_for(BudgetClass::Database);
    let base = database.timeout.unwrap();
    let mut deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::try_new(base + Duration::from_secs(60)).unwrap(),
        GitDaemonSessionWorkScaling::DEFAULT,
    );
    // Reading a slow greeting consumed all but two seconds of the Database
    // allowance before the first context is minted. Transport ingress and
    // selected bytes never count as delivered canonical reads.
    deadline.started = deadline
        .started
        .checked_sub(base.checked_sub(Duration::from_secs(2)).unwrap())
        .unwrap();
    deadline.note_admitted(1_000_000);
    assert!(deadline.note_selected_upload_work(20_000_000));
    let request = node.upload_request_context(&deadline);
    let native = request.authority().attached_native_cx().unwrap();
    let left = native.budget().remaining(node.runtime.now());
    assert!(
        left.deadline
            .is_some_and(|t| !t.is_zero() && t <= Duration::from_secs(2)),
        "{left:?}"
    );
    assert_eq!(native.budget().poll_quota, database.poll_quota);
    assert_eq!(native.budget().cost_quota, database.cost_quota);
    // Compare to an ordinary Database request after the runtime has applied
    // the node root and the scheduling priority of its finite timeout.
    let baseline = node.request_context();
    let baseline = baseline.authority().attached_native_cx().unwrap().budget();
    assert_eq!(native.budget().priority, baseline.priority);
    assert!(
        node.runtime()
            .block_on(node.read_authority_head_in(&request))
            .is_ok()
    );

    deadline.started -= Duration::from_secs(3);
    let idle = node.upload_request_context(&deadline);
    assert!(!deadline.expired());
    assert!(matches!(
        checkpoint_pack_context(idle.authority()),
        PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(Exhaustion::Deadline)
        }
    ));
    let mut short = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::try_new(Duration::from_secs(2)).unwrap(),
        GitDaemonSessionWorkScaling::FLAT,
    );
    let short_request = node.upload_request_context(&short);
    let wall = short_request
        .authority()
        .attached_native_cx()
        .unwrap()
        .budget()
        .remaining(node.runtime.now())
        .deadline
        .unwrap();
    assert!(!wall.is_zero() && wall <= Duration::from_secs(2));
    short.started -= Duration::from_secs(3);
    assert!(
        node.upload_request_context(&short)
            .authority()
            .is_cancel_requested()
    );
    node.shutdown().unwrap();
}

#[test]
fn selected_upload_allowance_is_shared_bounded_and_never_added_twice() {
    let deadline = session_deadline();
    let twin = deadline.clone();
    deadline.note_admitted(1000);
    assert_eq!(deadline.budget(), Duration::from_secs(11));
    assert!(deadline.note_selected_upload_work(2000));
    assert_eq!(twin.budget(), Duration::from_secs(13));
    assert!(twin.note_selected_upload_work(2000));
    assert!(twin.note_selected_upload_work(1000));
    assert_eq!(deadline.budget(), Duration::from_secs(13));
    assert!(deadline.note_selected_upload_work(usize::MAX));
    deadline.note_admitted(usize::MAX);
    assert_eq!(deadline.budget(), Duration::from_secs(40));
    let flat = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );
    assert!(flat.note_selected_upload_work(usize::MAX));
    assert_eq!(flat.budget(), GitDaemonSessionTimeout::DEFAULT.duration());
}

#[test]
fn terminal_upload_report_never_revives_work_and_is_only_armed_once() {
    let mut deadline = session_deadline();
    deadline.started = Instant::now()
        .checked_sub(Duration::from_secs(11))
        .expect("test clock supports a past deadline");
    assert!(deadline.expired());
    assert!(!deadline.note_selected_upload_work(usize::MAX));
    assert!(deadline.remaining_write().is_err());
    deadline.begin_terminal_response();
    let expiry = *deadline.shared.terminal_response.get().unwrap();
    assert!(deadline.remaining_write().is_ok());
    assert!(deadline.remaining().is_err());
    assert!(!deadline.note_selected_upload_work(usize::MAX));
    deadline.begin_terminal_response();
    assert_eq!(deadline.shared.terminal_response.get(), Some(&expiry));
    // A terminal phase already in the past cannot be replaced by retrying.
    let stopped = session_deadline();
    stopped
        .shared
        .terminal_response
        .set(
            Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("test clock supports a past deadline"),
        )
        .unwrap();
    stopped.begin_terminal_response();
    assert!(stopped.remaining_write().is_err());
    assert!(!stopped.note_selected_upload_work(1000));
}

#[test]
fn expired_visibility_discovery_reports_a_terminal_error_before_advertisement() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    let request = node.request_context();
    let head = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    let limits = WireLimits::default();
    let mut deadline = session_deadline();
    let mut output = Vec::new();
    node.prepare_visible_upload_pack_or_report(&request, &head, &limits, &deadline, &mut output)
        .expect("a live discovery can proceed to advertisement");
    assert!(output.is_empty());
    deadline.started -= Duration::from_secs(11);
    let result = node.prepare_visible_upload_pack_or_report(
        &request,
        &head,
        &limits,
        &deadline,
        &mut output,
    );
    assert!(
        matches!(result, Err(NodeGitDaemonServeRefusal::Transport(error))
        if matches!(*error, GitDaemonTransportRefusal::SessionDeadlineExceeded { .. }))
    );
    assert!(deadline.expired());
    assert!(deadline.remaining_write().is_ok());
    let (prefix, message) = output.split_at(4);
    assert_eq!(
        usize::from_str_radix(std::str::from_utf8(prefix).unwrap(), 16).unwrap(),
        output.len()
    );
    let message = std::str::from_utf8(message).unwrap();
    assert!(message.starts_with("ERR "));
    assert!(message.contains("--session-timeout-secs"));
    node.shutdown().unwrap();
}

#[test]
fn raw_upload_timeout_writes_an_actionable_err_after_its_work_clock_expires() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let mut deadline = session_deadline();
    deadline.started = Instant::now()
        .checked_sub(Duration::from_secs(11))
        .expect("test clock supports a past deadline");
    {
        let mut writer = crate::DeadlineTcpStream::new(&mut stream, deadline.clone());
        assert!(matches!(
            crate::check_selected_pack_deadline(
                &mut writer,
                &WireLimits::default(),
                Some(&deadline),
            ),
            Err(GitDaemonTransportRefusal::SessionDeadlineExceeded { .. })
        ));
        assert!(writer.prepare_read().is_err(), "Git input remains expired");
    }
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    peer.read_to_end(&mut response).unwrap();
    let packet_len =
        usize::from_str_radix(std::str::from_utf8(&response[..4]).unwrap(), 16).unwrap();
    let text = std::str::from_utf8(&response[4..packet_len]).unwrap();
    assert!(
        text.starts_with("ERR "),
        "terminal diagnostics precede pack negotiation"
    );
    for flag in [
        "--session-timeout-secs",
        "--session-secs-per-mib",
        "--session-max-extension-secs",
    ] {
        assert!(text.contains(flag), "{text}");
    }
    assert_eq!(
        response.len(),
        packet_len,
        "one error packet, no pack prefix or flush"
    );
    assert!(deadline.expired());
}

#[test]
fn selected_upload_rearming_keeps_remaining_transfer_quotas_and_priority() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    let context = FsqliteCx::new();
    let limits = ClassLimits {
        timeout: Some(Duration::from_secs(5)),
        poll_quota: 81,
        cost_quota: Some(47),
        priority: 17,
    };
    let mut residual = limits.at(node.runtime.now());
    for _ in 0..3 {
        let _ = residual.consume_poll();
    }
    assert!(residual.consume_cost(7));
    context.set_native_cx(node.runtime.request_cx_with_budget(residual));
    let before = context.attached_native_cx().unwrap().budget();
    let deadline = session_deadline();
    node.rearm_session_pack_materialization_context(&context, &deadline, 2000)
        .unwrap();
    let after = context.attached_native_cx().unwrap().budget();
    let remaining = after.remaining(node.runtime.now());
    assert!(remaining.deadline.unwrap() > Duration::from_secs(11));
    assert_eq!(after.priority, before.priority);
    // Native checkpoints observe these quotas; synchronous checkpoints do not
    // spend scheduler polls. Rearming must carry the exact current values.
    assert_eq!(after.poll_quota, before.poll_quota);
    assert_eq!(after.cost_quota, before.cost_quota);
    assert_eq!(after.poll_quota, 78);
    assert_eq!(after.cost_quota, Some(40));
    assert_eq!(deadline.budget(), Duration::from_secs(12));
    let second = after.poll_quota;
    node.rearm_session_pack_materialization_context(&context, &deadline, 2000)
        .unwrap();
    assert_eq!(deadline.budget(), Duration::from_secs(12));
    assert_eq!(
        context.attached_native_cx().unwrap().budget().poll_quota,
        second
    );
    node.shutdown().unwrap();
}

#[test]
fn stopped_transfer_contexts_earn_no_upload_allowance_or_replacement() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(test_config(scratch.path().to_path_buf())).unwrap();
    for limits in [
        ClassLimits::finite(Duration::ZERO, 100, 100),
        ClassLimits::finite(Duration::from_secs(30), 0, 100),
        ClassLimits::finite(Duration::from_secs(30), 100, 0),
    ] {
        let context = FsqliteCx::new();
        context.set_native_cx(
            node.runtime
                .request_cx_with_budget(limits.at(node.runtime.now())),
        );
        let deadline = session_deadline();
        assert!(
            node.rearm_session_pack_materialization_context(&context, &deadline, usize::MAX)
                .is_err()
        );
        assert_eq!(
            deadline
                .shared
                .selected_upload_bytes
                .load(Ordering::Relaxed),
            0
        );
        assert!(matches!(
            checkpoint_pack_context(&context),
            PackContextCheckpoint::Stopped { .. }
        ));
    }
    let context = node.session_pack_materialization_context(&session_deadline());
    context.cancel();
    let deadline = session_deadline();
    assert!(
        node.rearm_session_pack_materialization_context(&context, &deadline, 2000)
            .is_err()
    );
    assert_eq!(
        deadline
            .shared
            .selected_upload_bytes
            .load(Ordering::Relaxed),
        0
    );
    assert!(context.is_cancel_requested());
    node.shutdown().unwrap();
}

/// A clock stopped the pack only for a Deadline exhaustion or the writer's own
/// deadline; size, quota and content refusals are not clock refusals, so a
/// command does not tell the operator to raise its clock for them
/// (frankengit-oyq1).
#[test]
fn only_deadline_refusals_report_that_a_clock_stopped_the_pack() {
    use crate::NodePackMaterializationRefusal;
    use fgit_pack::{PackError, PackWriteError};

    let budget = |class, dimension| NodePackMaterializationRefusal::BudgetClassExhausted {
        class,
        dimension,
        operation: crate::SELECTED_PACK_MATERIALIZATION_OPERATION,
    };
    let pack = |error| NodePackMaterializationRefusal::Pack(Box::new(error));
    for clock in [
        budget(BudgetClass::Transfer, Exhaustion::Deadline),
        budget(BudgetClass::Database, Exhaustion::Deadline),
        pack(PackWriteError::Pack(PackError::DeadlineExceeded)),
    ] {
        assert!(clock.ended_at_deadline(), "{clock}");
    }
    for other in [
        budget(BudgetClass::Transfer, Exhaustion::PollQuota),
        budget(BudgetClass::Database, Exhaustion::CostQuota),
        pack(PackWriteError::Pack(PackError::TotalExpandedLimit {
            actual: 2,
            limit: 1,
        })),
        NodePackMaterializationRefusal::UnsupportedFetch("filter"),
    ] {
        assert!(!other.ended_at_deadline(), "{other}");
    }
}

/// An envelope refusal names the flag of the command that hit it: a served
/// clone keeps `fg serve --pack-max-expanded-mib` byte for byte, a local export
/// names `fg export`. Every other refusal reads the same for both
/// (frankengit-oyq1).
#[test]
fn envelope_refusals_name_the_command_that_hit_them() {
    use crate::{NodePackMaterializationRefusal, PackEnvelopeCommand};
    use fgit_pack::{PackError, PackWriteError};

    let pack = |error| NodePackMaterializationRefusal::Pack(Box::new(error));
    // Each limit refusal, as a served clone and as a local export report it.
    // The served text is what the Git ERR packet has always carried.
    for (refusal, served, exported) in [
        (
            pack(PackWriteError::Pack(PackError::TotalExpandedLimit {
                actual: 2 << 20,
                limit: 1 << 20,
            })),
            "pack needs 2 MiB of objects, over this server's upload envelope (1 MiB of objects); \
             the operator can raise it with fg serve --pack-max-expanded-mib",
            "pack needs 2 MiB of objects, over this export's pack envelope (1 MiB of objects); \
             the operator can raise it with fg export ... --pack-max-expanded-mib <MiB>",
        ),
        (
            pack(PackWriteError::OutputLimit {
                attempted: 3 << 20,
                limit: 2 << 20,
            }),
            "pack needs 3 MiB of pack output, over this server's upload envelope (2 MiB of pack \
             output); the operator can raise it with fg serve --pack-max-expanded-mib",
            "pack needs 3 MiB of pack output, over this export's pack envelope (2 MiB of pack \
             output); the operator can raise it with fg export ... --pack-max-expanded-mib <MiB>",
        ),
        (
            pack(PackWriteError::Pack(PackError::ObjectSizeLimit {
                actual: 4096,
                limit: 4095,
            })),
            "an object of 4096 bytes is over this server's per-object limit (4095 bytes); the \
             operator can raise the blob limit with fg serve --pack-max-blob-mib",
            "an object of 4096 bytes is over this export's per-object limit (4095 bytes); the \
             operator can raise the blob limit with fg export ... --pack-max-blob-mib <MiB>",
        ),
        (
            pack(PackWriteError::WindowCacheLimit {
                resident: 5 << 20,
                limit: 4 << 20,
            }),
            "pack delta window needs 5 MiB of objects, over this server's 4 MiB window",
            "pack delta window needs 5 MiB of objects, over this export's 4 MiB window",
        ),
    ] {
        assert_eq!(refusal.to_string(), served);
        assert_eq!(
            refusal.display_for(PackEnvelopeCommand::Serve).to_string(),
            served
        );
        assert_eq!(
            refusal.display_for(PackEnvelopeCommand::Export).to_string(),
            exported
        );
    }
    for other in [
        pack(PackWriteError::Pack(PackError::DeadlineExceeded)),
        NodePackMaterializationRefusal::UnsupportedFetch("filter"),
    ] {
        assert_eq!(
            other.display_for(PackEnvelopeCommand::Export).to_string(),
            other.to_string()
        );
    }
}
