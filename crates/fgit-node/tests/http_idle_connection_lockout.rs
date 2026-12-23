#![forbid(unsafe_code)]
//! Live loopback Smart HTTP tests proving `frankengit-http-idle-connection-lockout-sd5kt`:
//!
//! 1. Four (and more, overflowing per-peer pre-head limits) idle unauthenticated
//!    TCP connections never stop `fg serve-http` (`max_in_flight = 4`) from
//!    answering a valid authenticated client promptly.
//! 2. Slow honest clients sending a fragmented HTTP head across multiple pieces
//!    within `head_timeout` still succeed (`200 OK`).
//! 3. A request whose body takes longer than `head_timeout` (within `session_timeout`)
//!    is not killed by `head_timeout`.
//! 4. Idle connections exceeding `head_timeout` receive `408 Request Timeout`,
//!    close cleanly, and increment `frankengit_http_head_timeouts_total` +
//!    `frankengit_http_pre_request_refusals_total` in `/metrics`.
//! 5. Per-peer failed authentication rate limiting returns `429 Too Many Requests`
//!    for refused credentials, and requests without credentials never count
//!    after the configured failure ceiling and increments
//!    `frankengit_http_auth_rate_limited_total`.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fgit_crypto::sha256_digest;
use fgit_node::{
    GitDaemonSessionTimeout, HttpIngressPolicy, HttpMetricsConfig, NodeConfig, OneNode,
};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x63; 16]);
const TOKEN: &str = "5d5a7f0e5d5a7f0e5d5a7f0e5d5a7f0e5d5a7f0e5d5a7f0e5d5a7f0e5d5a7f0e";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("fgit-sd5kt-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_http_response(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn send_http(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream.write_all(request).unwrap();
    read_http_response(&mut stream)
}

fn start_server(
    dir: &Path,
    ingress_policy: HttpIngressPolicy,
    session_timeout: Duration,
) -> (
    SocketAddr,
    SocketAddr,
    Arc<AtomicBool>,
    thread::JoinHandle<fgit_node::GitDaemonServerReceipt>,
) {
    let metrics_bound: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let metrics_cfg = HttpMetricsConfig {
        listen_address: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        bound_address: Some(Arc::clone(&metrics_bound)),
        ..HttpMetricsConfig::default()
    };
    let config = NodeConfig::new(dir.to_path_buf(), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_http_ingress_policy(ingress_policy)
        .with_http_metrics(metrics_cfg)
        .with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(session_timeout).unwrap(),
        );
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let digest = sha256_digest(TOKEN.as_bytes());

    let handle = thread::spawn(move || {
        let receipt = node
            .serve_smart_http_until_stopped(&listener, 4, digest, PRINCIPAL, true, &|| {
                Ok(stop_flag.load(Ordering::Acquire))
            })
            .unwrap();
        node.shutdown().unwrap();
        receipt
    });

    // Wait for metrics listener address to publish.
    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics_addr = loop {
        if let Some(bound) = *metrics_bound.lock().unwrap() {
            break bound;
        }
        assert!(Instant::now() < deadline, "metrics listener did not start");
        thread::sleep(Duration::from_millis(10));
    };

    (addr, metrics_addr, stop, handle)
}

#[test]
fn idle_unauthenticated_connections_cannot_lock_out_honest_clients_and_metrics_record_timeouts() {
    let tmp = TempDir::new("idle-lockout");
    let policy = HttpIngressPolicy::new()
        .with_head_timeout(Duration::from_millis(600))
        .unwrap()
        .with_max_pre_head_per_peer(4)
        .unwrap()
        .with_max_pre_head_total(8)
        .unwrap();
    let (addr, metrics_addr, stop, handle) =
        start_server(tmp.path(), policy, Duration::from_secs(10));

    // Open 10 idle unauthenticated TCP connections (> max_in_flight=4 AND > per-peer=4).
    // Oldest idle sockets are evicted cleanly; zero worker slots are consumed.
    let mut idle_sockets = Vec::new();
    for _ in 0..10 {
        idle_sockets.push(TcpStream::connect(addr).unwrap());
    }
    thread::sleep(Duration::from_millis(50));

    // Valid authenticated client MUST get a 200 OK well under 2 s while idle sockets sit open!
    let started = Instant::now();
    let valid_req = format!(
        "GET /{REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    let reply = send_http(addr, valid_req.as_bytes());
    assert!(
        reply.starts_with("HTTP/1.1 200 OK\r\n"),
        "honest client must succeed despite 10 idle connections, got: {reply}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "honest client stalled behind idle connections: {:?}",
        started.elapsed()
    );

    // Wait past head_timeout so remaining idle connections time out cleanly with 408.
    thread::sleep(Duration::from_millis(800));
    let mut saw_408 = false;
    for sock in &mut idle_sockets {
        let text = read_http_response(sock);
        if text.contains("408 Request Timeout") {
            saw_408 = true;
        }
    }
    assert!(
        saw_408,
        "at least one remaining idle socket must receive 408 Request Timeout"
    );

    // Prometheus /metrics must expose non-zero head_timeouts and pre_request_refusals.
    let metrics_reply = send_http(
        metrics_addr,
        format!("GET /metrics HTTP/1.1\r\nHost: {metrics_addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    assert!(metrics_reply.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        metrics_reply.contains("frankengit_http_head_timeouts_total "),
        "missing head_timeouts metric: {metrics_reply}"
    );
    assert!(
        !metrics_reply.contains("frankengit_http_head_timeouts_total 0\n"),
        "head_timeouts must be non-zero: {metrics_reply}"
    );
    assert!(
        !metrics_reply.contains("frankengit_http_pre_request_refusals_total 0\n"),
        "pre_request_refusals must count evicted idle peers: {metrics_reply}"
    );
    assert!(
        metrics_reply.contains("frankengit_http_transient_accept_errors_total "),
        "missing transient_accept_errors metric: {metrics_reply}"
    );

    drop(idle_sockets);
    stop.store(true, Ordering::Release);
    let receipt = handle.join().unwrap();
    assert_eq!(
        receipt.accepted_sessions(),
        receipt.completed_sessions() + receipt.refused_sessions()
    );
    assert!(receipt.completed_sessions() >= 1);
}

/// frankengit-82bb7: with the default limits, clients behind one address that
/// all connect at the same moment each get an answer.
#[test]
fn a_burst_of_complete_requests_from_one_address_is_answered_completely() {
    burst("burst", 100, None);
}

/// The same when all are connected before the first of them sends anything, as
/// it happens when the clients share one busy machine.
#[test]
fn a_burst_of_clients_that_send_after_connecting_is_answered_completely() {
    burst("late-burst", 48, Some(Duration::from_millis(100)));
}

/// And when there are more of them than the pool may hold: those that do not
/// fit wait in the kernel's queue until others have sent their request.
#[test]
fn more_clients_than_the_pool_holds_are_answered_completely() {
    let clients = 2 * HttpIngressPolicy::DEFAULT_MAX_PRE_HEAD_TOTAL + 20;
    let tmp = TempDir::new("crowd");
    let (addr, _, stop, handle) = start_server(
        tmp.path(),
        HttpIngressPolicy::new(),
        Duration::from_secs(60),
    );
    // Each client sends its own request soon after connecting. If one thread
    // connected them all first, a busy machine could keep the first ones silent
    // longer than a full pool allows, and closing those is correct.
    let crowd: Vec<_> = (0..clients)
        .map(|_| {
            thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                thread::sleep(Duration::from_millis(20));
                // A closed connection shows below as one without an answer.
                let _ = stream.write_all(info_refs_request(addr).as_bytes());
                answered(&mut stream)
            })
        })
        .collect();
    let unanswered = crowd
        .into_iter()
        .map(|client| client.join().unwrap())
        .filter(|answered| !answered)
        .count();
    finish_burst(unanswered, clients, &stop, handle);
}

fn burst(name: &str, clients: usize, pause: Option<Duration>) {
    let tmp = TempDir::new(name);
    let (addr, _, stop, handle) = start_server(
        tmp.path(),
        HttpIngressPolicy::new(),
        Duration::from_secs(60),
    );
    let request = info_refs_request(addr);
    let mut streams = Vec::new();
    for _ in 0..clients {
        let mut stream = TcpStream::connect(addr).unwrap();
        if pause.is_none() {
            stream.write_all(request.as_bytes()).unwrap();
        }
        streams.push(stream);
    }
    if let Some(pause) = pause {
        thread::sleep(pause);
        for stream in &mut streams {
            // A closed connection shows below as one without an answer.
            let _ = stream.write_all(request.as_bytes());
        }
    }
    let unanswered = streams
        .iter_mut()
        .map(answered)
        .filter(|answered| !answered)
        .count();
    finish_burst(unanswered, clients, &stop, handle);
}

fn info_refs_request(addr: SocketAddr) -> String {
    format!(
        "GET /{REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    )
}

fn answered(stream: &mut TcpStream) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    reply.starts_with(b"HTTP/1.1 200 OK\r\n")
}

fn finish_burst(
    unanswered: usize,
    clients: usize,
    stop: &AtomicBool,
    server: thread::JoinHandle<fgit_node::GitDaemonServerReceipt>,
) {
    assert_eq!(unanswered, 0, "of {clients} clients");
    stop.store(true, Ordering::Release);
    let receipt = server.join().unwrap();
    assert_eq!(receipt.completed_sessions(), clients);
    assert_eq!(receipt.refused_sessions(), 0);
}

#[test]
fn fragmented_honest_head_and_slow_body_beyond_head_timeout_both_succeed_without_spurious_timeout()
{
    let tmp = TempDir::new("compat-slow");
    let policy = HttpIngressPolicy::new()
        .with_head_timeout(Duration::from_millis(400))
        .unwrap();
    let (addr, _metrics_addr, stop, handle) =
        start_server(tmp.path(), policy, Duration::from_secs(10));

    // 1. Slow honest client sending HTTP head in 5 pieces within head_timeout (400 ms).
    let mut frag = TcpStream::connect(addr).unwrap();
    let full_head = format!(
        "GET /{REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    for chunk in full_head.as_bytes().chunks(28) {
        frag.write_all(chunk).unwrap();
        frag.flush().unwrap();
        thread::sleep(Duration::from_millis(25));
    }
    let frag_reply = read_http_response(&mut frag);
    assert!(
        frag_reply.starts_with("HTTP/1.1 200 OK\r\n"),
        "fragmented honest head within deadline must succeed, got: {frag_reply}"
    );

    // 2. Request whose body arrives AFTER head_timeout (400 ms) but well within
    //    session_timeout (10 s) must NOT receive 408 Request Timeout.
    let mut slow_body = TcpStream::connect(addr).unwrap();
    let body = b"0000";
    let post_head = format!(
        "POST /{REPO}.git/git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    slow_body.write_all(post_head.as_bytes()).unwrap();
    slow_body.flush().unwrap();
    // Sleep longer than head_timeout (600 ms > 400 ms) before sending the body!
    thread::sleep(Duration::from_millis(600));
    slow_body.write_all(body).unwrap();
    slow_body.flush().unwrap();
    let body_reply = read_http_response(&mut slow_body);
    assert!(
        !body_reply.contains("408 Request Timeout"),
        "body exceeding head_timeout within session_timeout must not 408, got: {body_reply}"
    );
    assert!(
        body_reply.starts_with("HTTP/1.1 200 OK\r\n"),
        "valid upload-pack flush after slow body delay must succeed, got: {body_reply}"
    );

    stop.store(true, Ordering::Release);
    let receipt = handle.join().unwrap();
    assert_eq!(receipt.completed_sessions(), 2);
}

/// Git sends its first request without credentials and repeats it with them
/// after the 401, so every normal command brings one such request
/// (frankengit-normal-sign-in-hits-limit-77i0x).
#[test]
fn requests_without_credentials_never_use_up_the_failed_sign_in_limit() {
    let tmp = TempDir::new("normal-sign-in");
    let policy = HttpIngressPolicy::new()
        .with_auth_failure_limit(3, Duration::from_secs(60))
        .unwrap();
    let (addr, metrics_addr, stop, handle) =
        start_server(tmp.path(), policy, Duration::from_secs(10));
    let status = |authorization: &str| {
        let reply = send_http(
            addr,
            format!(
                "GET /{REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\n{authorization}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        reply.lines().next().unwrap_or_default().to_owned()
    };
    let correct = format!("Authorization: Bearer {TOKEN}\r\n");
    let wrong = format!("Authorization: Bearer {}\r\n", "0".repeat(64));

    for command in 1..=10 {
        assert_eq!(status(""), "HTTP/1.1 401 Unauthorized", "command {command}");
        assert_eq!(status(&correct), "HTTP/1.1 200 OK", "command {command}");
    }
    // The limit is still there, and all of it is left for refused credentials.
    for attempt in 1..=3 {
        assert_eq!(
            status(&wrong),
            "HTTP/1.1 401 Unauthorized",
            "attempt {attempt}"
        );
    }
    assert_eq!(status(&wrong), "HTTP/1.1 429 Too Many Requests");
    // A client that has not signed in yet still learns how to.
    assert_eq!(status(""), "HTTP/1.1 401 Unauthorized");

    let metrics = send_http(
        metrics_addr,
        format!("GET /metrics HTTP/1.1\r\nHost: {metrics_addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    assert!(
        metrics.contains("frankengit_http_auth_rate_limited_total 1\n"),
        "only the refused credential is limited: {metrics}"
    );
    stop.store(true, Ordering::Release);
    let _ = handle.join().unwrap();
}

#[test]
fn per_peer_failed_authentication_rate_limit_returns_429_and_records_metric() {
    let tmp = TempDir::new("auth-rate-limit");
    let policy = HttpIngressPolicy::new()
        .with_auth_failure_limit(3, Duration::from_secs(60))
        .unwrap();
    let (addr, metrics_addr, stop, handle) =
        start_server(tmp.path(), policy, Duration::from_secs(10));

    let bad_req = format!(
        "GET /{REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong-secret-token\r\nConnection: close\r\n\r\n"
    );
    for attempt in 1..=3 {
        let reply = send_http(addr, bad_req.as_bytes());
        assert!(
            reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "attempt {attempt} must return 401, got: {reply}"
        );
    }
    let limited = send_http(addr, bad_req.as_bytes());
    assert!(
        limited.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
        "4th failed auth from same peer must return 429, got: {limited}"
    );
    assert!(
        limited.contains("Retry-After: 60\r\n"),
        "429 response must include Retry-After header: {limited}"
    );

    let metrics_reply = send_http(
        metrics_addr,
        format!("GET /metrics HTTP/1.1\r\nHost: {metrics_addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    assert!(
        metrics_reply.contains("frankengit_http_auth_rate_limited_total 1\n"),
        "auth_rate_limited metric must equal 1: {metrics_reply}"
    );

    stop.store(true, Ordering::Release);
    let _ = handle.join().unwrap();
}
