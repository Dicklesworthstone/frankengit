//! Native transport regressions for structural work outside writer admission.

use std::io::Read;
use std::sync::mpsc;

use fgit_git_object::ObjectType;
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, ObjectId, PackError, PackLimits, PackPlanner,
    PackWriteError, PackWriteProfile, PackWriter,
};
use fgit_wire::receive::ReceiveError;
use fgit_wire::smart_http::rpc::RpcError;

use super::*;
use crate::{GitDaemonReceiveProcessingTimeout, NodeReceiveTransportRefusal};

#[derive(Default)]
struct Output(Vec<u8>);

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ReceiveResponseWriter for Output {
    fn restart_deadline(&mut self, _: GitDaemonSessionDeadline) {}
}

fn set_timeouts(node: &mut OneNode, timeout: Duration) {
    node.git_daemon_session_timeout = GitDaemonSessionTimeout::try_new(timeout).unwrap();
    node.git_daemon_receive_processing_timeout =
        GitDaemonReceiveProcessingTimeout::try_new(timeout).unwrap();
}

fn http_receive(
    node: &OneNode,
    bytes: &[u8],
    session: &LoopbackReceiveSession,
    gate: Option<&WriterGate>,
) -> Result<AdmissionResult, NodeSmartHttpRefusal> {
    http_receive_to(node, bytes, session, gate, &mut Output::default())
}

fn http_receive_to(
    node: &OneNode,
    bytes: &[u8],
    session: &LoopbackReceiveSession,
    gate: Option<&WriterGate>,
    output: &mut Output,
) -> Result<AdmissionResult, NodeSmartHttpRefusal> {
    let route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes()).unwrap();
    let header = format!(
        "POST {route}/git-receive-pack HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    );
    let request = parse_head(header.as_bytes(), HttpLimits::default())
        .unwrap()
        .unwrap();
    node.smart_http_receive_stream_gated_in(
        &request,
        session,
        &mut Cursor::new(bytes),
        HttpLimits::default(),
        AdmissionLimits::default(),
        gate,
        &mut || true,
        output,
    )
}

/// One receive of `bytes` through HTTP or the raw/SSH guarded session, and
/// the bytes the client was sent.
fn receive(
    node: &OneNode,
    http: bool,
    bytes: &[u8],
    key: &[u8],
    gate: Option<&WriterGate>,
) -> (Result<AdmissionResult, NodeSmartHttpRefusal>, Vec<u8>) {
    let mut output = Output::default();
    let result = if http {
        http_receive_to(node, bytes, &session(key), gate, &mut output)
    } else {
        let route = node.git_daemon_repository_path().as_bytes().to_vec();
        node.serve_guarded_receive_session(
            &mut Cursor::new(bytes),
            &mut output,
            Some(PRINCIPAL),
            fgit_admission::evidence::AdmissionAuthentication::OperatorAssertion,
            None,
            &deadline(Duration::from_secs(30)),
            None,
            gate,
            None,
            &WireLimits::default(),
            |_| Ok(route),
            |request, selected, validated, staging, live| {
                node.admit_guarded_receive(request, selected, validated, staging, live)
            },
        )
        .map(|result| result.expect("a nonempty receive has an outcome"))
    };
    (result, output.0)
}

fn session(key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(PRINCIPAL, IdempotencyKey::new(key.to_vec()).unwrap())
}

fn command(old: &str, new: &str, format: GitHashAlgorithm, name: &str) -> Vec<u8> {
    encode_packets(
        &[
            Packet::Data(
                format!(
                    "{old} {new} {name}\0report-status delete-refs object-format={}",
                    format.as_str()
                )
                .into_bytes(),
            ),
            Packet::Flush,
        ],
        &WireLimits::default(),
    )
    .unwrap()
}

fn empty_pack(format: GitHashAlgorithm) -> Vec<u8> {
    let mut pack = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
    let trailer = match format {
        GitHashAlgorithm::Sha1 => fgit_crypto::sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => fgit_crypto::sha256_digest(&pack).to_vec(),
    };
    pack.extend_from_slice(&trailer);
    pack
}

#[test]
fn corrupt_packs_are_refused_while_another_writer_holds_the_only_permit() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut node, _scratch) = node(format);
        // An implementation that waits for the occupied gate returns a
        // capacity refusal instead of the pack's own checksum error. Keep
        // that planted regression finite without a timing-based assertion.
        set_timeouts(&mut node, Duration::from_millis(500));
        let gate = WriterGate::new(1);
        let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
        let zero = "00".repeat(format.digest_len());
        let target = "11".repeat(format.digest_len());
        let mut pack = empty_pack(format);
        *pack.last_mut().unwrap() ^= 1;
        let mut body = command(&zero, &target, format, "refs/tags/corrupt");
        body.extend_from_slice(&pack);
        let before = generation(&node);
        let selected_session = session(b"corrupt-before-writer");
        let result = http_receive(&node, &body, &selected_session, Some(&gate));
        assert!(matches!(
            result,
            Err(NodeSmartHttpRefusal::Rpc(error))
                if matches!(*error, RpcError::Receive(ReceiveError::Pack(PackError::TrailerChecksumMismatch)))
        ));
        let route = node.git_daemon_repository_path().as_bytes().to_vec();
        let result = node.serve_guarded_receive_session(
            &mut Cursor::new(&body),
            &mut Output::default(),
            Some(PRINCIPAL),
            fgit_admission::evidence::AdmissionAuthentication::OperatorAssertion,
            None,
            &deadline(Duration::from_secs(30)),
            None,
            Some(&gate),
            None,
            &WireLimits::default(),
            |_| Ok(route),
            |_, _, _, _, _| panic!("structural corruption cannot reach admission"),
        );
        assert!(matches!(
            result,
            Err(NodeSmartHttpRefusal::Receive(error))
                if matches!(*error, ReceiveError::Pack(PackError::TrailerChecksumMismatch))
        ));
        assert_eq!(generation(&node), before);
        assert!(matches!(
            node.runtime()
                .block_on(
                    node.recover_receive_session_in(&node.request_context(), &selected_session)
                )
                .unwrap(),
            SessionRecovery::NotObserved
        ));
        drop(held);
        set_timeouts(&mut node, Duration::from_secs(30));
        let zero_body = command(&zero, &zero, format, "refs/tags/permitted");
        let accepted = http_receive(
            &node,
            &zero_body,
            &session(b"valid-after-corrupt"),
            Some(&gate),
        )
        .unwrap();
        assert!(matches!(
            accepted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(generation(&node), before + 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn valid_quarantine_waits_for_capacity_and_an_identical_retry_still_publishes_once() {
    let (mut node, _scratch) = node(GitHashAlgorithm::Sha1);
    set_timeouts(&mut node, Duration::from_millis(500));
    let gate = WriterGate::new(1);
    let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
    let selected_session = session(b"prepared-writer-capacity");
    let bytes = commands(GitHashAlgorithm::Sha1, "prepared-wait");
    let before = generation(&node);
    assert!(matches!(
        http_receive(&node, &bytes, &selected_session, Some(&gate)),
        Err(NodeSmartHttpRefusal::ReceiveTransport(error))
            if matches!(*error, NodeReceiveTransportRefusal::QuotaContained { code: "writer_capacity", .. })
    ));
    assert_eq!(generation(&node), before);
    assert!(matches!(
        node.runtime()
            .block_on(node.recover_receive_session_in(&node.request_context(), &selected_session))
            .unwrap(),
        SessionRecovery::NotObserved
    ));
    drop(held);
    // The in-memory HTTP body has already arrived. A much shorter socket
    // allowance must not cut off processing or its authority operations.
    node.git_daemon_session_timeout =
        GitDaemonSessionTimeout::try_new(Duration::from_nanos(1)).unwrap();
    node.git_daemon_receive_processing_timeout =
        GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(30)).unwrap();
    let expected = terminal(
        http_receive(&node, &bytes, &selected_session, Some(&gate)),
        false,
    );
    assert_eq!(generation(&node), before + 1);
    let retry = terminal(
        http_receive(&node, &bytes, &selected_session, Some(&gate)),
        false,
    );
    assert_eq!(retry.commands, expected.commands);
    assert_eq!(generation(&node), before + 1);
    recover(&node, &selected_session, &expected);
    node.shutdown().unwrap();
}

struct Blob(CanonicalPackObject);

impl CanonicalObjectSource for Blob {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        assert_eq!(*id, self.0.id());
        Ok(self.0.clone())
    }
}

fn blob_push(format: GitHashAlgorithm, name: &str) -> (ObjectId, Vec<u8>) {
    let body = b"the predecessor changes while another request waits for a writer".to_vec();
    let id = fgit_crypto::git_object_id(format, fgit_crypto::GitObjectKind::Blob, &body);
    let source = Blob(CanonicalPackObject::new(
        id,
        ObjectType::Blob,
        body,
        Vec::new(),
        0,
        0,
    ));
    let plan = PackPlanner::new(format, PackWriteProfile::STORED_V1, PackLimits::default())
        .plan(&source, &[id], &mut || true)
        .unwrap();
    let (pack, _) = PackWriter::new(PackLimits::default())
        .write(&plan, &mut || true)
        .unwrap();
    let mut bytes = command(
        &"00".repeat(format.digest_len()),
        &id.to_string(),
        format,
        name,
    );
    bytes.extend_from_slice(&pack);
    (id, bytes)
}

struct IngressSignal {
    bytes: Cursor<Vec<u8>>,
    finished: Option<mpsc::SyncSender<()>>,
}

impl Read for IngressSignal {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.bytes.read(buffer)?;
        if self.bytes.position() == self.bytes.get_ref().len() as u64
            && let Some(finished) = self.finished.take()
        {
            finished.send(()).unwrap();
        }
        Ok(count)
    }
}

#[test]
fn authority_is_selected_after_waiting_for_a_writer_and_observes_a_new_ref() {
    let format = GitHashAlgorithm::Sha1;
    let (node, _scratch) = node(format);
    let (mut child, _) = OneNode::init(node.service_config.clone()).unwrap();
    let authenticated = child
        .runtime()
        .block_on(child.authenticate_authority_head())
        .unwrap();
    child
        .bring_into_service(authenticated.receipt().generation())
        .unwrap();
    let name = "refs/tags/arrives-during-wait";
    let (id, publish) = blob_push(format, name);
    let deleting = command(
        &id.to_string(),
        &"00".repeat(format.digest_len()),
        format,
        name,
    );
    let gate = WriterGate::new(1);
    let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    let before = generation(&node);
    let (result, response) = std::thread::scope(|scope| {
        let gate = &gate;
        let worker = scope.spawn(move || {
            let route = std::str::from_utf8(child.git_daemon_repository_path().as_bytes()).unwrap();
            let header = format!(
                "POST {route}/git-receive-pack HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
                deleting.len()
            );
            let request = parse_head(header.as_bytes(), HttpLimits::default()).unwrap().unwrap();
            let mut reader = IngressSignal { bytes: Cursor::new(deleting), finished: Some(tx) };
            let mut response = Output::default();
            let result = child.smart_http_receive_stream_gated_in(
                &request,
                &session(b"delete-after-writer-wait"),
                &mut reader,
                HttpLimits::default(),
                AdmissionLimits::default(),
                Some(gate),
                &mut || true,
                &mut response,
            );
            child.shutdown().unwrap();
            (result, response.0)
        });
        rx.recv_timeout(Duration::from_secs(30)).unwrap();
        // This caller owns the sole writer permit. The waiting request's
        // expected-old value does not exist until this real publication.
        let created =
            http_receive(&node, &publish, &session(b"writer-before-delete"), None).unwrap();
        assert!(matches!(
            created.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        drop(held);
        worker.join().unwrap()
    });
    let result = result.unwrap();
    assert!(matches!(
        result.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert!(String::from_utf8_lossy(&response).contains("ok refs/tags/arrives-during-wait"));
    assert_eq!(generation(&node), before + 2);
    assert!(
        node.runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .is_empty()
    );
    node.shutdown().unwrap();
}

/// Starts `child` on a receive of `bytes` through HTTP or the raw/SSH guarded
/// session, behind `gate`, on a scoped worker that shuts `child` down.
fn gated_receive<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    child: OneNode,
    http: bool,
    bytes: Vec<u8>,
    key: Vec<u8>,
    gate: &'scope WriterGate,
) -> std::thread::ScopedJoinHandle<'scope, Result<AdmissionResult, NodeSmartHttpRefusal>> {
    scope.spawn(move || {
        let (result, _) = receive(&child, http, &bytes, &key, Some(gate));
        child.shutdown().unwrap();
        result
    })
}

fn second_service(node: &OneNode) -> OneNode {
    let (mut child, _) = OneNode::init(node.service_config.clone()).unwrap();
    let authenticated = child
        .runtime()
        .block_on(child.authenticate_authority_head())
        .unwrap();
    child
        .bring_into_service(authenticated.receipt().generation())
        .unwrap();
    child
}

/// Waits (bounded) until waiting receives have staged and synced `count`
/// objects under `root`'s `staging/` while `held` keeps the only writer
/// permit; none of `ids` is linked yet (frankengit-tz5z).
fn wait_until_staged(node: &OneNode, root: &std::path::Path, count: usize, ids: &[ObjectId]) {
    let staging = root.join("staging");
    let waited = std::time::Instant::now();
    while std::fs::read_dir(&staging).map_or(0, Iterator::count) < count {
        assert!(
            waited.elapsed() < Duration::from_secs(30),
            "the waiting receives never staged their objects"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    for id in ids {
        assert!(
            node.read_git_object(*id).is_err(),
            "{id} is staged, not published, before its receive commits"
        );
    }
}

/// A receive that finds the writer busy stages its verified objects while it
/// waits, publishes nothing before it holds the writer, and is then decided
/// once, on raw/SSH and HTTP alike (frankengit-root-doctrine-x2mv.4.9).
#[test]
fn a_waiting_receive_stages_its_objects_before_it_holds_the_writer() {
    for http in [true, false] {
        let format = GitHashAlgorithm::Sha1;
        let (node, scratch) = node(format);
        let child = second_service(&node);
        let name = "refs/tags/placed-while-waiting";
        let (id, bytes) = blob_push(format, name);
        let gate = WriterGate::new(1);
        let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
        let before = generation(&node);
        let result = std::thread::scope(|scope| {
            let worker = gated_receive(
                scope,
                child,
                http,
                bytes,
                b"placed-while-waiting".to_vec(),
                &gate,
            );
            wait_until_staged(&node, &scratch.0, 1, &[id]);
            assert_eq!(
                generation(&node),
                before,
                "nothing publishes before the writer"
            );
            assert!(
                node.runtime()
                    .block_on(node.materialize_admission())
                    .unwrap()
                    .snapshot()
                    .refs
                    .is_empty()
            );
            drop(held);
            worker.join().unwrap()
        });
        let result = result.unwrap();
        assert!(matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(generation(&node), before + 1);
        let refs = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        assert_eq!(
            refs.get(&fgit_types::RefName::try_new(name.as_bytes()).unwrap()),
            Some(&id)
        );
        // The commit published the staged object and left no staged file.
        assert!(node.read_git_object(id).is_ok());
        assert_eq!(
            std::fs::read_dir(scratch.0.join("staging"))
                .unwrap()
                .count(),
            0
        );
        node.shutdown().unwrap();
    }
}

/// Objects placed at an older basis do not decide a receive. Another writer
/// creates the same ref while this one waits, so the waiting create is
/// refused at the basis selected after its wait, as serial admission refuses
/// it (frankengit-root-doctrine-x2mv.4.9).
#[test]
fn a_prestaged_receive_is_decided_at_the_basis_selected_after_its_wait() {
    for http in [true, false] {
        let format = GitHashAlgorithm::Sha1;
        let (node, scratch) = node(format);
        let child = second_service(&node);
        let name = "refs/tags/contested-while-waiting";
        let (id, bytes) = blob_push(format, name);
        let gate = WriterGate::new(1);
        let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
        let result = std::thread::scope(|scope| {
            let worker = gated_receive(
                scope,
                child,
                http,
                bytes.clone(),
                b"contested-waiting".to_vec(),
                &gate,
            );
            wait_until_staged(&node, &scratch.0, 1, &[id]);
            // This caller owns the sole permit; this real publication creates
            // the ref the waiting request expects to be absent.
            let first = http_receive(&node, &bytes, &session(b"contested-first"), None).unwrap();
            assert!(matches!(
                first.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
            drop(held);
            worker.join().unwrap()
        });
        let result = result.unwrap();
        assert!(
            matches!(
                result.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            ),
            "{:?}",
            result.commands[0].terminal.outcome
        );
        let refs = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        assert_eq!(refs.len(), 1);
        assert_eq!(
            refs.get(&fgit_types::RefName::try_new(name.as_bytes()).unwrap()),
            Some(&id)
        );
        node.shutdown().unwrap();
    }
}

/// A receive that placed its objects and then ran out of server time while
/// waiting is contained as writer capacity, like any receive that waited: no
/// decision is observable and an identical retry publishes once
/// (frankengit-root-doctrine-x2mv.4.9).
#[test]
fn a_prestaged_receive_whose_wait_expires_is_contained_and_its_retry_publishes_once() {
    let format = GitHashAlgorithm::Sha1;
    let (mut node, _scratch) = node(format);
    set_timeouts(&mut node, Duration::from_millis(500));
    let gate = WriterGate::new(1);
    let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
    let (_, bytes) = blob_push(format, "refs/tags/expired-while-waiting");
    let selected = session(b"prestaged-expiry");
    let before = generation(&node);
    assert!(matches!(
        http_receive(&node, &bytes, &selected, Some(&gate)),
        Err(NodeSmartHttpRefusal::ReceiveTransport(error))
            if matches!(*error, NodeReceiveTransportRefusal::QuotaContained { code: "writer_capacity", .. })
    ));
    assert_eq!(generation(&node), before);
    assert!(matches!(
        node.runtime()
            .block_on(node.recover_receive_session_in(&node.request_context(), &selected))
            .unwrap(),
        SessionRecovery::NotObserved
    ));
    drop(held);
    set_timeouts(&mut node, Duration::from_secs(30));
    let committed = http_receive(&node, &bytes, &selected, Some(&gate)).unwrap();
    assert!(matches!(
        committed.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert_eq!(generation(&node), before + 1);
    let retry = http_receive(&node, &bytes, &selected, Some(&gate)).unwrap();
    assert_eq!(retry.commands, committed.commands);
    assert_eq!(generation(&node), before + 1);
    node.shutdown().unwrap();
}

/// A free slot is taken without waiting; a busy gate is not waited on, and
/// a dropped permit frees its slot (frankengit-root-doctrine-x2mv.4.9).
#[test]
fn try_acquire_takes_only_a_free_slot_and_its_drop_frees_it() {
    let gate = WriterGate::new(1);
    let live = deadline(Duration::from_secs(30));
    let first = gate.try_acquire(&live).expect("a free slot is taken");
    assert!(
        gate.try_acquire(&live).is_none(),
        "a busy gate is not waited on"
    );
    drop(first);
    let second = gate
        .try_acquire(&live)
        .expect("the dropped permit freed its slot");
    drop(second);
}

#[test]
fn expired_receives_never_take_a_free_writer_or_start_speculation() {
    let histogram = std::sync::Arc::new(crate::WriterWaitHistogram::new());
    let gate = WriterGate::with_wait_histogram(1, histogram.clone());
    let expired = GitDaemonSessionDeadline::ending_at(std::time::Instant::now());
    let live = deadline(Duration::from_secs(30));
    for occupied in [false, true] {
        let held = occupied.then(|| gate.acquire(&live).unwrap());
        assert!(gate.acquire(&expired).is_none());
        assert!(matches!(
            crate::admit_writer_prestaging(Some(&gate), &expired, || panic!("expired prestage")),
            Err(NodeReceiveTransportRefusal::QuotaContained {
                code: "writer_capacity",
                expires_secs: 1,
            })
        ));
        drop(held);
    }
    assert_eq!(histogram.snapshot().1, 1);
    let retry = crate::admit_writer_prestaging(Some(&gate), &live, || panic!("free slot"))
        .unwrap()
        .unwrap();
    assert_eq!(histogram.snapshot().1, 2);
    drop(retry);
}

#[test]
fn a_writer_released_during_prestaging_only_admits_a_live_request() {
    for abandoned in [true, false] {
        let histogram = std::sync::Arc::new(crate::WriterWaitHistogram::new());
        let gate = WriterGate::with_wait_histogram(1, histogram.clone());
        let clock = deadline(Duration::from_secs(30));
        let held = gate.acquire(&clock).unwrap();
        let mut prepared = false;
        let admission = crate::admit_writer_prestaging(Some(&gate), &clock, || {
            prepared = true;
            if abandoned {
                clock.abandon();
            }
            // The previous writer finishes before the waiter enters acquire.
            // No timeout or scheduler race is necessary to exercise this cut.
            drop(held);
        });
        assert!(prepared);
        if abandoned {
            assert!(matches!(
                admission,
                Err(NodeReceiveTransportRefusal::QuotaContained {
                    code: "writer_capacity",
                    expires_secs: 1,
                })
            ));
            assert_eq!(histogram.snapshot().1, 1);
            let retry = deadline(Duration::from_secs(30));
            assert!(gate.try_acquire(&retry).is_some());
        } else {
            let admitted = admission.unwrap().unwrap();
            assert!(gate.try_acquire(&clock).is_none());
            drop(admitted);
        }
        assert_eq!(histogram.snapshot().1, 2);
    }
}

fn distinct_blob_push(format: GitHashAlgorithm, name: &str, body: Vec<u8>) -> (ObjectId, Vec<u8>) {
    let id = fgit_crypto::git_object_id(format, fgit_crypto::GitObjectKind::Blob, &body);
    let source = Blob(CanonicalPackObject::new(
        id,
        ObjectType::Blob,
        body,
        Vec::new(),
        0,
        0,
    ));
    let plan = PackPlanner::new(format, PackWriteProfile::STORED_V1, PackLimits::default())
        .plan(&source, &[id], &mut || true)
        .unwrap();
    let (pack, _) = PackWriter::new(PackLimits::default())
        .write(&plan, &mut || true)
        .unwrap();
    let mut bytes = command(
        &"00".repeat(format.digest_len()),
        &id.to_string(),
        format,
        name,
    );
    bytes.extend_from_slice(&pack);
    (id, bytes)
}

/// Seeded concurrent creates through one writer gate, where every waiting
/// receive pre-stages, decide exactly as serial single-decision admission:
/// per targeted ref one committed create holds the ref, every other create of
/// it is refused ExpectedOldRefMismatch, no outcome is unknown, and untouched
/// refs stay absent (frankengit-root-doctrine-x2mv.4.9 acceptance 1).
#[test]
fn seeded_concurrent_creates_decide_as_serial_admission_does() {
    const CLIENTS: usize = 6;
    const REFS: u64 = 3;
    for seed in [1_u64, 7, 42] {
        let format = GitHashAlgorithm::Sha1;
        let (node, scratch) = node(format);
        let mut state = seed;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        let pushes: Vec<(String, ObjectId, Vec<u8>)> = (0..CLIENTS)
            .map(|client| {
                let name = format!("refs/tags/r{}", next() % REFS);
                let body = format!("seed {seed} client {client}\n").into_bytes();
                let (id, bytes) = distinct_blob_push(format, &name, body);
                (name, id, bytes)
            })
            .collect();
        let gate = WriterGate::new(1);
        let held = gate.acquire(&deadline(Duration::from_secs(30))).unwrap();
        let results = std::thread::scope(|scope| {
            let workers: Vec<_> = pushes
                .iter()
                .enumerate()
                .map(|(client, (_, _, bytes))| {
                    let child = second_service(&node);
                    let key = format!("seeded-{seed}-{client}").into_bytes();
                    gated_receive(scope, child, client % 2 == 0, bytes.clone(), key, &gate)
                })
                .collect();
            // Every waiting receive pre-stages before it is admitted.
            let ids: Vec<ObjectId> = pushes.iter().map(|push| push.1).collect();
            wait_until_staged(&node, &scratch.0, CLIENTS, &ids);
            drop(held);
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap().unwrap())
                .collect::<Vec<_>>()
        });
        let refs = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        for target in 0..REFS {
            let name = format!("refs/tags/r{target}");
            let contenders: Vec<usize> = (0..CLIENTS).filter(|c| pushes[*c].0 == name).collect();
            let winners: Vec<usize> = contenders
                .iter()
                .copied()
                .filter(|c| {
                    matches!(
                        results[*c].commands[0].terminal.outcome,
                        DecisionOutcome::Committed { .. }
                    )
                })
                .collect();
            let held_value = refs.get(&fgit_types::RefName::try_new(name.as_bytes()).unwrap());
            if contenders.is_empty() {
                assert_eq!(held_value, None, "seed {seed}: {name} was never pushed");
                continue;
            }
            assert_eq!(
                winners.len(),
                1,
                "seed {seed}: one create of {name} commits"
            );
            assert_eq!(
                held_value,
                Some(&pushes[winners[0]].1),
                "seed {seed}: {name} is the winner's"
            );
            for loser in contenders.iter().filter(|c| **c != winners[0]) {
                // A refused create publishes nothing: its distinct blob never
                // reaches the object store (frankengit-tz5z).
                assert!(
                    node.read_git_object(pushes[*loser].1).is_err(),
                    "seed {seed}: client {loser}'s refused object was published"
                );
                assert!(
                    matches!(
                        results[*loser].commands[0].terminal.outcome,
                        DecisionOutcome::Refused {
                            code: RefusalCode::ExpectedOldRefMismatch,
                            ..
                        }
                    ),
                    "seed {seed}: client {loser} {:?}",
                    results[*loser].commands[0].terminal.outcome
                );
            }
        }
        assert_eq!(
            refs.len() as u64,
            (0..REFS)
                .filter(|t| pushes.iter().any(|p| p.0 == format!("refs/tags/r{t}")))
                .count() as u64
        );
        // Winners published, losers abandoned: no staged file remains.
        assert_eq!(
            std::fs::read_dir(scratch.0.join("staging"))
                .unwrap()
                .count(),
            0
        );
        node.shutdown().unwrap();
    }
}

/// A refused command, whether for a stale old value, a refname conflict or a
/// ref policy, leaves none of its receive's objects in the store and nothing
/// staged, on raw/SSH and HTTP alike, while its canonical decision is
/// unchanged: the client is sent the same report-status bytes and a retry
/// replays the same refused terminal. The permitted twin publishes
/// (frankengit-tz5z acceptance 1 and 2).
///
/// HTTP names a retry by its key. Raw Git has none: when the advertisement
/// still shows the old value, the same bytes ask for the change again and are
/// decided again (frankengit-repeated-push-ignored-aep8k).
#[test]
fn a_refused_receive_publishes_none_of_its_objects_and_its_permitted_twin_does() {
    for http in [true, false] {
        let format = GitHashAlgorithm::Sha1;
        let (node, scratch) = node(format);
        let staged = || {
            std::fs::read_dir(scratch.0.join("staging"))
                .unwrap()
                .count()
        };
        let (_, existing) =
            distinct_blob_push(format, "refs/tags/conflict", b"the existing tag\n".to_vec());
        let (created, _) = receive(&node, http, &existing, b"existing-tag", None);
        assert!(matches!(
            created.unwrap().commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        freeze_tags(&node);
        for (name, body, key, code, report) in [
            (
                "refs/tags/conflict/child",
                &b"a conflicting object\n"[..],
                &b"refused-conflict"[..],
                RefusalCode::RefNameConflict,
                &b"ng refs/tags/conflict/child refname conflict\n"[..],
            ),
            (
                "refs/tags/conflict",
                b"a stale object\n",
                b"refused-stale",
                RefusalCode::ExpectedOldRefMismatch,
                b"ng refs/tags/conflict stale info\n",
            ),
            (
                "refs/tags/frozen/release",
                b"a denied object\n",
                b"refused-policy",
                RefusalCode::ProtectedRefTransitionDenied,
                b"ng refs/tags/frozen/release protected ref denied\n",
            ),
        ] {
            let (id, bytes) = distinct_blob_push(format, name, body.to_vec());
            let (result, sent) = receive(&node, http, &bytes, key, None);
            let terminal = result.unwrap().commands[0].terminal;
            assert!(
                matches!(terminal.outcome, DecisionOutcome::Refused { code: refused, .. } if refused == code),
                "{name}: {terminal:?}"
            );
            assert!(
                sent.windows(report.len()).any(|window| window == report),
                "{name}: {}",
                String::from_utf8_lossy(&sent)
            );
            assert!(
                node.read_git_object(id).is_err(),
                "{name}: the refused receive published its object"
            );
            assert_eq!(staged(), 0, "{name}: the refused receive left staged files");
            // The refusal is a recorded decision: a retry replays its terminal
            // without a new decision, and still publishes nothing. The stale
            // push is a retry on raw Git too, since its old value is not shown.
            let before = generation(&node);
            let (retried, resent) = receive(&node, http, &bytes, key, None);
            let retried = retried.unwrap().commands[0].terminal;
            if http || code == RefusalCode::ExpectedOldRefMismatch {
                assert_eq!(retried, terminal, "{name}");
                assert_eq!(generation(&node), before, "{name}: the retry decided again");
            } else {
                assert!(
                    matches!(retried.outcome, DecisionOutcome::Refused { code: refused, .. } if refused == code),
                    "{name}: {retried:?}"
                );
                assert!(
                    retried.decision_sequence > terminal.decision_sequence,
                    "{name}: the new request got the earlier decision"
                );
                assert_ne!(generation(&node), before, "{name}: nothing was decided");
            }
            assert!(
                resent.windows(report.len()).any(|window| window == report),
                "{name}: {}",
                String::from_utf8_lossy(&resent)
            );
            assert!(node.read_git_object(id).is_err(), "{name}");
            assert_eq!(staged(), 0, "{name}");
        }
        let (permitted, bytes) = distinct_blob_push(
            format,
            "refs/tags/permitted",
            b"a permitted object\n".to_vec(),
        );
        let (result, _) = receive(&node, http, &bytes, b"permitted-twin", None);
        assert!(matches!(
            result.unwrap().commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(node.read_git_object(permitted).is_ok());
        assert_eq!(staged(), 0);
        node.shutdown().unwrap();
    }
}

struct Blobs(Vec<CanonicalPackObject>);

impl CanonicalObjectSource for Blobs {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        Ok(self
            .0
            .iter()
            .find(|object| object.id() == *id)
            .expect("the plan names only this source's objects")
            .clone())
    }
}

/// A non-atomic two-command HTTP push whose commands are both refused (a
/// stale old value and a ref-policy deny) publishes neither object, and its
/// original key recovers the complete session with both refused terminals
/// (frankengit-tz5z acceptance 2).
#[test]
fn a_refused_two_command_session_recovers_both_refusals_and_publishes_nothing() {
    let format = GitHashAlgorithm::Sha1;
    let (node, scratch) = node(format);
    let (_, existing) =
        distinct_blob_push(format, "refs/tags/conflict", b"the existing tag\n".to_vec());
    let (created, _) = receive(&node, true, &existing, b"existing-tag", None);
    assert!(matches!(
        created.unwrap().commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    freeze_tags(&node);
    let objects: Vec<CanonicalPackObject> = [&b"a stale object\n"[..], b"a denied object\n"]
        .iter()
        .map(|body| {
            let id = fgit_crypto::git_object_id(format, fgit_crypto::GitObjectKind::Blob, body);
            CanonicalPackObject::new(id, ObjectType::Blob, body.to_vec(), Vec::new(), 0, 0)
        })
        .collect();
    let ids: Vec<ObjectId> = objects.iter().map(CanonicalPackObject::id).collect();
    let plan = PackPlanner::new(format, PackWriteProfile::STORED_V1, PackLimits::default())
        .plan(&Blobs(objects), &ids, &mut || true)
        .unwrap();
    let (pack, _) = PackWriter::new(PackLimits::default())
        .write(&plan, &mut || true)
        .unwrap();
    let zero = "00".repeat(format.digest_len());
    let mut bytes = encode_packets(
        &[
            Packet::Data(
                format!(
                    "{zero} {} refs/tags/conflict\0report-status delete-refs object-format={}",
                    ids[0],
                    format.as_str()
                )
                .into_bytes(),
            ),
            Packet::Data(format!("{zero} {} refs/tags/frozen/release", ids[1]).into_bytes()),
            Packet::Flush,
        ],
        &WireLimits::default(),
    )
    .unwrap();
    bytes.extend_from_slice(&pack);
    let key = b"refused-two-command-session";
    let (result, _) = receive(&node, true, &bytes, key, None);
    let result = result.unwrap();
    assert!(!result.session.atomic);
    let codes: Vec<_> = result
        .commands
        .iter()
        .map(|command| match command.terminal.outcome {
            DecisionOutcome::Refused { code, .. } => code,
            outcome => panic!("both commands must be refused, got {outcome:?}"),
        })
        .collect();
    assert_eq!(
        codes,
        [
            RefusalCode::ExpectedOldRefMismatch,
            RefusalCode::ProtectedRefTransitionDenied
        ]
    );
    for id in &ids {
        assert!(node.read_git_object(*id).is_err(), "{id} was published");
    }
    assert_eq!(
        std::fs::read_dir(scratch.0.join("staging"))
            .unwrap()
            .count(),
        0
    );
    let SessionRecovery::Recovered(recovered) = node
        .runtime()
        .block_on(node.recover_receive_session_in(&node.request_context(), &session(key)))
        .unwrap()
    else {
        panic!("the refused session must be recoverable by its original key");
    };
    assert!(recovered.all_terminal());
    assert_eq!(recovered.commands().len(), 2);
    for (command, expected) in recovered.commands().iter().zip(&result.commands) {
        assert_eq!(command.recovery().terminal(), Some(expected.terminal));
    }
    node.shutdown().unwrap();
}

/// Installs a ref policy that denies every update beneath `refs/tags/frozen/`.
fn freeze_tags(node: &OneNode) {
    use fgit_forge::ExpectedVersion;
    use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection, compile_ref_policy};

    let request = node.request_context();
    let before = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let source = "policy freeze_tags { rule freeze { when ref.name matches \"refs/tags/frozen/**\" then deny \"frozen\" } default allow }";
    let command = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: before.policy_epoch,
        protection: ReviewProtection {
            administrators: vec![PRINCIPAL],
            branches: Vec::new(),
            ref_policy: Some(compile_ref_policy(source).unwrap()),
        },
    };
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &session(b"install-freeze-tags"),
            &command,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

struct FragmentedProbe<'a> {
    bytes: &'a [u8],
    width: usize,
}

impl Read for FragmentedProbe<'_> {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        let count = self.width.min(self.bytes.len()).min(target.len());
        target[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..];
        Ok(count)
    }
}

/// git's postBuffer probe, a lone flush packet, is answered 200 with an empty
/// receive-pack result and admits, binds and records nothing. The real
/// request that follows on the same session then commits once
/// (frankengit-wh86).
#[test]
fn the_post_buffer_probe_is_answered_200_and_the_following_request_commits() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for width in 1..=4 {
            let (mut node, _scratch) = node(format);
            // A probing Git client gets the same push allowance as a client
            // sending its request in one RPC.
            node.push_quota.limit.max_events = 1;
            let route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes()).unwrap();
            let selected = session(b"probe-then-push");
            let before = generation(&node);
            let gate = WriterGate::new(1);
            for (framing, body) in [
                ("Content-Length: 4", b"0000".as_slice()),
                (
                    "Transfer-Encoding: chunked",
                    b"1\r\n0\r\n3\r\n000\r\n0\r\n\r\n".as_slice(),
                ),
            ] {
                let header = format!(
                    "POST {route}/git-receive-pack HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-git-receive-pack-request\r\n{framing}\r\n\r\n"
                );
                let request = parse_head(header.as_bytes(), HttpLimits::default())
                    .unwrap()
                    .unwrap();
                let mut response = Output::default();
                let probed = node
                    .smart_http_receive_stream_gated_in(
                        &request,
                        &selected,
                        &mut FragmentedProbe { bytes: body, width },
                        HttpLimits::default(),
                        AdmissionLimits::default(),
                        Some(&gate),
                        &mut || true,
                        &mut response,
                    )
                    .unwrap();
                assert!(probed.commands.is_empty() && probed.session.tx_ids.is_empty());
                let text = String::from_utf8(response.0).unwrap();
                assert!(text.starts_with("HTTP/1.1 200"), "{text}");
                assert!(text.contains("Content-Length: 0\r\n"), "{text}");
                assert!(text.ends_with("\r\n\r\n"), "an empty body: {text}");
            }
            assert_eq!(generation(&node), before, "a probe decides nothing");
            assert!(matches!(
                node.runtime()
                    .block_on(node.recover_receive_session_in(&node.request_context(), &selected))
                    .unwrap(),
                SessionRecovery::NotObserved
            ));
            let (id, bytes) = blob_push(format, "refs/tags/after-probe");
            let pushed = http_receive(&node, &bytes, &selected, Some(&gate)).unwrap();
            assert!(matches!(
                pushed.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
            assert_eq!(generation(&node), before + 1);
            assert!(node.read_git_object(id).is_ok());
            assert!(matches!(
                node.push_quota.evaluate(&PRINCIPAL),
                Err(crate::NodeReceiveTransportRefusal::QuotaContained { .. })
            ));
            node.shutdown().unwrap();
        }
    }
}
