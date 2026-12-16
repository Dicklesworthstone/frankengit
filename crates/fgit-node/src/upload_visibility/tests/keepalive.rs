//! frankengit-bqhn: an HTTP upload whose pack preparation outlasts the
//! keepalive interval releases its negotiation prefix early and then writes
//! empty band-1 packets, so a proxy's idle timeout does not cut it. These run
//! the real node, admission and pack builder; only the clock is slowed, by a
//! cancellation checkpoint that pauses before it answers.

use super::unreachable_wants::{fetch_body, http_head, response_body};
use super::*;
use crate::{
    GitDaemonSessionTimeout, GitDaemonSessionWorkScaling, GitDaemonTransportRefusal,
    NodeGitDaemonServeRefusal, NodeSmartHttpRefusal, NodeSmartHttpUploadReceipt, UploadKeepalive,
};
use fgit_wire::PktLineDecoder;
use fgit_wire::smart_http::{HttpLimits, parse_head};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAXIMUM_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Every checkpoint pauses this long, until the run's pause budget is spent.
const PAUSE: Duration = Duration::from_millis(15);
const PAUSE_BUDGET: Duration = Duration::from_millis(600);

/// The fetch requests every case serves: protocol version, HTTP version, and
/// whether the client asked for a sideband pack.
const CASES: [(u8, &str, bool); 5] = [
    (2, "HTTP/1.1", true),
    (2, "HTTP/1.0", true),
    (0, "HTTP/1.1", true),
    (0, "HTTP/1.0", true),
    (0, "HTTP/1.1", false),
];

fn keepalive_packet() -> Packet {
    Packet::Data(vec![1])
}

/// The deferred negotiation packet a keepalive may only follow.
fn prefix_packet(version: u8) -> Packet {
    if version == 2 {
        Packet::Data(b"packfile\n".to_vec())
    } else {
        Packet::Data(b"NAK\n".to_vec())
    }
}

/// Counts checkpoints and pauses in each until the budget is spent.
struct SlowClock {
    paused: Duration,
    calls: usize,
}

impl SlowClock {
    fn new() -> Self {
        Self {
            paused: Duration::ZERO,
            calls: 0,
        }
    }

    fn tick(&mut self, pause: bool) -> bool {
        self.calls += 1;
        if pause && self.paused < PAUSE_BUDGET {
            std::thread::sleep(PAUSE);
            self.paused += PAUSE;
        }
        true
    }
}

fn serve(
    node: &OneNode,
    format: GitHashAlgorithm,
    (version, http, sideband): (u8, &str, bool),
    want: GitOid,
    mut clock: &mut dyn FnMut() -> bool,
    writer: &mut impl crate::UploadResponseWriter,
) -> Result<NodeSmartHttpUploadReceipt, NodeSmartHttpRefusal> {
    // A v0/v1 client names its capabilities on the first want line.
    let want = if sideband && version != 2 {
        format!("{want} side-band-64k")
    } else {
        want.to_string()
    };
    let body = fetch_body(format, version, &want);
    let head = http_head(node, version, body.len(), http);
    let request = parse_head(&head, HttpLimits::default()).unwrap().unwrap();
    node.smart_http_upload_rpc_in(
        &request,
        &body,
        WireLimits::default(),
        HttpLimits::default(),
        MAXIMUM_RESPONSE_BYTES,
        &mut clock,
        writer,
    )
}

fn packets(body: &[u8]) -> Vec<Packet> {
    let mut decoder = PktLineDecoder::new(WireLimits::default()).unwrap();
    let packets = decoder.push(body).unwrap();
    decoder.finish().unwrap();
    packets
}

fn head(response: &[u8]) -> &[u8] {
    let end = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap();
    &response[..end + 4]
}

fn reopen(config: NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    node
}

#[test]
fn a_slow_preparation_keeps_the_connection_alive_and_serves_the_same_pack() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            public,
            ..
        } = fixture(format);
        node.shutdown().unwrap();

        // Keepalives off (the library default): the slow baseline, and the
        // fast response a long interval must leave byte-identical.
        let quiet = reopen(config.clone());
        let mut slow_baseline = BTreeMap::new();
        let mut fast_baseline = BTreeMap::new();
        for case in CASES {
            let mut clock = SlowClock::new();
            let mut response = Vec::new();
            serve(
                &quiet,
                format,
                case,
                public,
                &mut || clock.tick(true),
                &mut response,
            )
            .unwrap();
            slow_baseline.insert(case, response);
            let mut response = Vec::new();
            serve(&quiet, format, case, public, &mut || true, &mut response).unwrap();
            fast_baseline.insert(case, response);
        }
        quiet.shutdown().unwrap();

        let patient = reopen(
            config
                .clone()
                .with_upload_keepalive(UploadKeepalive::from_secs(300)),
        );
        for case in CASES {
            let mut response = Vec::new();
            serve(&patient, format, case, public, &mut || true, &mut response).unwrap();
            assert_eq!(
                response, fast_baseline[&case],
                "a preparation within the interval writes the same bytes: {case:?}"
            );
        }
        patient.shutdown().unwrap();

        let eager = reopen(
            config
                .clone()
                .with_upload_keepalive(UploadKeepalive::from_interval(Duration::from_millis(5))),
        );
        for case in CASES {
            let (version, http, sideband) = case;
            let mut clock = SlowClock::new();
            let mut response = Vec::new();
            let receipt = serve(
                &eager,
                format,
                case,
                public,
                &mut || clock.tick(true),
                &mut response,
            )
            .unwrap();
            let baseline = &slow_baseline[&case];
            assert_eq!(head(&response), head(baseline), "{case:?}");
            if !sideband {
                // Without sideband nothing may precede the pack (upstream
                // shape), whose raw bytes follow the NAK: the slow response
                // is the quiet one.
                assert_eq!(response, *baseline, "{case:?}");
                continue;
            }
            let expected = packets(&response_body(baseline, http));
            let observed = packets(&response_body(&response, http));
            let keepalives = observed
                .iter()
                .filter(|packet| **packet == keepalive_packet())
                .count();
            assert!(
                keepalives >= 1,
                "a slow preparation writes keepalives: {case:?}"
            );
            let without: Vec<Packet> = observed
                .iter()
                .filter(|packet| **packet != keepalive_packet())
                .cloned()
                .collect();
            assert_eq!(without, expected, "the same prefix and pack: {case:?}");
            let prefix = observed
                .iter()
                .position(|packet| *packet == prefix_packet(version))
                .unwrap();
            let first = observed
                .iter()
                .position(|packet| *packet == keepalive_packet())
                .unwrap();
            assert!(
                prefix < first,
                "keepalives follow the whole prefix: {case:?}"
            );
            assert!(receipt.pack_requested());
        }
        eager.shutdown().unwrap();
        drop(scratch);
    }
}

/// A clone's discovery request: it computes the authenticated visibility
/// proof the fetch then reuses, as `git clone` does before its POST.
fn discover(node: &OneNode) {
    let route = String::from_utf8_lossy(node.git_daemon_repository_path().as_bytes()).into_owned();
    let bytes = format!(
        "GET {route}/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: loopback\r\nGit-Protocol: version=2\r\n\r\n"
    );
    let head = parse_head(bytes.as_bytes(), HttpLimits::default())
        .unwrap()
        .unwrap();
    node.smart_http_upload_discovery_in(&head, WireLimits::default())
        .unwrap();
}

// The peer checkpoint also runs during admission and negotiation, on a
// different clock. Slowing every call can exhaust that clock before we
// even have a pack request. Only stall the real preparation's first poll.
struct TimedResponse<'a> {
    preparing: &'a AtomicBool,
    bytes: Vec<u8>,
}

impl io::Write for TimedResponse<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.bytes.flush()
    }
}

impl crate::UploadResponseWriter for TimedResponse<'_> {
    fn observe_pack_preparation(&mut self) {
        self.preparing.store(true, Ordering::Release);
    }
}

fn refused_during_preparation(
    node: &OneNode,
    format: GitHashAlgorithm,
    case: (u8, &str, bool),
    public: GitOid,
) -> (NodeSmartHttpRefusal, Vec<u8>) {
    let preparing = AtomicBool::new(false);
    let mut response = TimedResponse {
        preparing: &preparing,
        bytes: Vec::new(),
    };
    let mut paused = false;
    let refusal = serve(
        node,
        format,
        case,
        public,
        &mut || {
            if !paused && preparing.load(Ordering::Acquire) {
                paused = true;
                std::thread::sleep(PAUSE_BUDGET);
            }
            true
        },
        &mut response,
    )
    .unwrap_err();
    assert!(
        paused,
        "refused before pack preparation: {format:?} {case:?} {refusal:?}"
    );
    (refusal, response.bytes)
}

type RefusedTwiceEntry = (
    (u8, &'static str, bool),
    NodeSmartHttpRefusal,
    Vec<u8>,
    NodeSmartHttpRefusal,
    Vec<u8>,
);

/// Serves the two sideband fetches once with keepalives off and once with an
/// eager interval, under a configuration whose preparation is refused.
fn refused_twice(
    config: &NodeConfig,
    format: GitHashAlgorithm,
    public: GitOid,
) -> Vec<RefusedTwiceEntry> {
    let cases = [(2, "HTTP/1.1", true), (0, "HTTP/1.1", true)];
    let quiet = reopen(config.clone());
    discover(&quiet);
    let mut refused_quietly = Vec::new();
    for case in cases {
        refused_quietly.push(refused_during_preparation(&quiet, format, case, public));
    }
    quiet.shutdown().unwrap();

    let eager = reopen(
        config
            .clone()
            .with_upload_keepalive(UploadKeepalive::from_interval(Duration::from_millis(5))),
    );
    discover(&eager);
    let mut outcomes = Vec::new();
    for (case, (quiet_refusal, quiet_response)) in cases.into_iter().zip(refused_quietly) {
        let (refusal, response) = refused_during_preparation(&eager, format, case, public);
        outcomes.push((case, quiet_refusal, quiet_response, refusal, response));
    }
    eager.shutdown().unwrap();
    outcomes
}

/// The released prefix, only keepalives, one band-3 `text`, and the flush.
fn assert_band_three_after_prefix(version: u8, observed: &[Packet], text: &[u8]) {
    let mut fatal = vec![3];
    fatal.extend_from_slice(text);
    assert!(
        observed.ends_with(&[Packet::Data(fatal), Packet::Flush]),
        "{observed:?}"
    );
    assert_eq!(observed[0], prefix_packet(version), "{observed:?}");
    assert!(observed.len() >= 4, "missing keepalive: {observed:?}");
    assert!(
        observed[1..observed.len() - 2]
            .iter()
            .all(|packet| *packet == keepalive_packet()),
        "only keepalives between the prefix and the refusal: {observed:?}"
    );
}

#[test]
fn a_public_refusal_after_the_released_prefix_is_one_band_three_message() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            public,
            ..
        } = fixture(format);
        node.shutdown().unwrap();
        // The stalled preparation outlasts a short flat session clock: the refusal a
        // long preparation meets in production.
        let short = config
            .with_git_daemon_session_timeout(
                GitDaemonSessionTimeout::try_new(Duration::from_millis(300)).unwrap(),
            )
            .with_git_daemon_session_work_scaling(GitDaemonSessionWorkScaling::FLAT);
        for (case, quiet_refusal, quiet_response, refusal, response) in
            refused_twice(&short, format, public)
        {
            let (version, http, _) = case;
            // The same typed refusal either way.
            assert_eq!(
                refusal.to_string(),
                quiet_refusal.to_string(),
                "{format:?} {case:?} eager {refusal:?} quiet {quiet_refusal:?}"
            );
            for observed in [&quiet_refusal, &refusal] {
                assert!(
                    matches!(observed, NodeSmartHttpRefusal::Serve(serve)
                    if matches!(serve.as_ref(), NodeGitDaemonServeRefusal::Transport(transport)
                        if matches!(transport.as_ref(),
                            GitDaemonTransportRefusal::SessionDeadlineExceeded {
                                operation: crate::SELECTED_PACK_MATERIALIZATION_OPERATION
                            }))),
                    "{format:?} {case:?} {observed:?}"
                );
            }
            // Before the prefix it is one ERR packet; after it, band 3 carries
            // the same public text, then the closing flush.
            let quiet_packets = packets(&response_body(&quiet_response, http));
            let [Packet::Data(line)] = quiet_packets.as_slice() else {
                panic!("a quiet refusal is one ERR packet: {quiet_packets:?}");
            };
            let text = line
                .strip_prefix(b"ERR ")
                .and_then(|text| text.strip_suffix(b"\n"))
                .expect("the public refusal line");
            assert_band_three_after_prefix(
                version,
                &packets(&response_body(&response, http)),
                text,
            );
        }
        drop(scratch);
    }
}

/// Fails every write, remembering when the first one failed.
struct GoneClient(Arc<Mutex<Option<Instant>>>);

impl io::Write for GoneClient {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().get_or_insert_with(Instant::now);
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl crate::UploadResponseWriter for GoneClient {}

#[test]
fn a_failed_keepalive_write_stops_the_preparation() {
    let format = GitHashAlgorithm::Sha1;
    let Fixture {
        scratch,
        node,
        config,
        public,
        ..
    } = fixture(format);
    node.shutdown().unwrap();
    let case = (2, "HTTP/1.1", true);

    // The same slow preparation with nobody to tell: how much work it does.
    let quiet = reopen(config.clone());
    discover(&quiet);
    let mut clock = SlowClock::new();
    serve(
        &quiet,
        format,
        case,
        public,
        &mut || clock.tick(true),
        &mut Vec::new(),
    )
    .unwrap();
    let complete = clock.calls;
    quiet.shutdown().unwrap();
    assert!(
        complete > 4,
        "the fixture must poll often enough to observe: {complete}"
    );

    let eager = reopen(
        config.with_upload_keepalive(UploadKeepalive::from_interval(Duration::from_millis(5))),
    );
    discover(&eager);
    let failed = Arc::new(Mutex::new(None));
    let mut after_failure = 0;
    let mut clock = SlowClock::new();
    let refusal = serve(
        &eager,
        format,
        case,
        public,
        &mut || {
            if failed.lock().unwrap().is_some() {
                after_failure += 1;
            }
            clock.tick(true)
        },
        &mut GoneClient(Arc::clone(&failed)),
    )
    .unwrap_err();
    assert!(
        matches!(
            refusal,
            NodeSmartHttpRefusal::Io {
                operation: "write smart HTTP head",
                ..
            }
        ),
        "{refusal:?}"
    );
    assert!(failed.lock().unwrap().is_some());
    // The abandoned work clock stops the walk at its next liveness check.
    assert!(
        after_failure <= 2,
        "{after_failure} checkpoints ran after the client was gone (complete run: {complete})"
    );
    eager.shutdown().unwrap();
    drop(scratch);
}
