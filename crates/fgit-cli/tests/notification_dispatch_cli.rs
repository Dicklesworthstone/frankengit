#![forbid(unsafe_code)]
//! Real `fg notification` CLI binary tests driving actual persisted authority
//! and loopback TCP SMTP + HTTP push-digest receivers (`frankengit-fg045-issues-notifications-n70.1`).
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fgit_authority::IdempotencyKey;
use fgit_crypto::lowercase_hex;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::webhook::SsrfPolicy;
use fgit_forge::{ExpectedVersion, IssueNumber};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    AsciiSlug, DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryId,
    TenantId,
};

const TENANT: &str = "11111111111111111111111111111111";
const REPO: &str = "22222222222222222222222222222222";
const ALICE: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const BOB: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const OPERATOR: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct CliFixture {
    root: PathBuf,
    node_dir: PathBuf,
    comment_key: AsciiSlug,
    destination: AsciiSlug,
}

impl CliFixture {
    fn new(format: GitHashAlgorithm) -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-notif-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let node_dir = root.join("node");
        let cfg = NodeConfig::new(
            node_dir.clone(),
            TenantId::from_hex(TENANT).unwrap(),
            RepositoryId::from_hex(REPO).unwrap(),
        )
        .with_object_format(format)
        .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let req = node.request_context();
        let (_, open_out) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &LoopbackReceiveSession::authenticated(
                    PrincipalId::from_hex(ALICE).unwrap(),
                    IdempotencyKey::new(b"cli-open-1".to_vec()).unwrap(),
                ),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: "CLI Notification Thread".into(),
                        body: "Initial body".into(),
                        labels: vec![],
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            open_out.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let (_, comment_out) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &LoopbackReceiveSession::authenticated(
                    PrincipalId::from_hex(BOB).unwrap(),
                    IdempotencyKey::new(b"cli-comment-1".to_vec()).unwrap(),
                ),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
                    action: IssueAction::Comment {
                        body: "Live CLI comment delivered".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            comment_out.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let outbox = node
            .runtime()
            .block_on(node.read_forge_outbox_snapshot_in(&req, 100, None))
            .unwrap();
        let entry = outbox
            .entries
            .iter()
            .find(|e| {
                node.runtime()
                    .block_on(node.select_forge_delivery_in(
                        &req,
                        e.delivery_key(),
                        e.destination(),
                        None,
                    ))
                    .unwrap()
                    .as_request()
                    .events
                    .events
                    .iter()
                    .any(|ev| ev.version.get() == 2)
            })
            .copied()
            .unwrap();
        node.shutdown().unwrap();
        Self {
            root,
            node_dir,
            comment_key: entry.delivery_key(),
            destination: entry.destination(),
        }
    }

    fn fg(args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_fg"))
            .args(args)
            .output()
            .unwrap()
    }

    fn notification(&self, verb: &str, flags: &[&str], exit: i32) -> String {
        let mut args = vec![
            "notification",
            verb,
            self.node_dir.to_str().unwrap(),
            TENANT,
            REPO,
            "--trusted-local",
        ];
        args.extend_from_slice(flags);
        let output = Self::fg(&args);
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{verb}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if exit == 2 {
            assert!(output.stdout.is_empty());
            return String::from_utf8(output.stderr).unwrap();
        }
        String::from_utf8(output.stdout).unwrap()
    }

    fn register_push(&self, id: &str, addr: SocketAddr) {
        self.notification(
            "register-push",
            &[
                "--id",
                id,
                "--recipient",
                ALICE,
                "--url",
                &format!("http://{addr}/digest"),
                "--secret",
                &"42".repeat(32),
                "--permissive-for-tests",
            ],
            0,
        );
    }

    fn sweep(&self, format: &str, owner: &str, options: &[&str], exit: i32) -> String {
        let mut flags = vec![
            "--canonical-principal",
            owner,
            "--object-format",
            format,
            "--permissive-for-tests",
        ];
        flags.extend_from_slice(options);
        self.notification("dispatch", &flags, exit)
    }

    fn receipt(&self, format: &str, exit: i32) -> String {
        self.notification(
            "receipt",
            &[
                "--delivery-id",
                self.comment_key.as_str(),
                "--destination",
                self.destination.as_str(),
                "--object-format",
                format,
            ],
            exit,
        )
    }
}

impl Drop for CliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct MiniSmtp {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    bodies: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl MiniSmtp {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let bodies_bg = Arc::clone(&bodies);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut writer = stream.try_clone().unwrap();
                        let mut reader = BufReader::new(stream);
                        let _ = writer.write_all(b"220 cli.test ESMTP\r\n");
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let u = line.trim().to_ascii_uppercase();
                            if u.starts_with("EHLO") {
                                let _ = writer.write_all(b"250-cli.test\r\n250 AUTH PLAIN\r\n");
                            } else if u.starts_with("AUTH PLAIN") {
                                let _ = writer.write_all(b"235 OK\r\n");
                            } else if u.starts_with("MAIL FROM") || u.starts_with("RCPT TO") {
                                let _ = writer.write_all(b"250 OK\r\n");
                            } else if u == "DATA" {
                                let _ = writer.write_all(b"354 Go\r\n");
                                let mut body = String::new();
                                loop {
                                    let mut dl = String::new();
                                    if reader.read_line(&mut dl).unwrap_or(0) == 0 {
                                        break;
                                    }
                                    if dl == ".\r\n" || dl == ".\n" {
                                        break;
                                    }
                                    body.push_str(&dl);
                                }
                                bodies_bg.lock().unwrap().push(body);
                                let _ = writer.write_all(b"250 Queued\r\n");
                            } else if u == "QUIT" {
                                let _ = writer.write_all(b"221 Bye\r\n");
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            bodies,
            handle: Some(handle),
        }
    }
}

impl Drop for MiniSmtp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct MiniHttp {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    bodies: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl MiniHttp {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let bodies_bg = Arc::clone(&bodies);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        // TCP can split a signed request between the headers and body.
                        // Ignore the empty connection used to wake the listener on shutdown.
                        let mut reader = BufReader::new((&stream).take(8192));
                        let mut text = String::new();
                        while let Ok(n) = reader.read_line(&mut text) {
                            if n == 0 || text.ends_with("\r\n\r\n") {
                                break;
                            }
                        }
                        let Some(size) = text
                            .lines()
                            .find_map(|line| line.strip_prefix("Content-Length: "))
                            .and_then(|value| value.parse::<usize>().ok())
                            .filter(|&n| n <= 8192 && text.ends_with("\r\n\r\n"))
                        else {
                            continue;
                        };
                        let mut body = vec![0; size];
                        if reader.read_exact(&mut body).is_err() {
                            continue;
                        }
                        text.push_str(std::str::from_utf8(&body).unwrap());
                        bodies_bg.lock().unwrap().push(text);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            bodies,
            handle: Some(handle),
        }
    }
}

impl Drop for MiniHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn notification_cli_registers_dispatches_settles_and_refuses_tls_without_fallback() {
    let fixture = CliFixture::new(GitHashAlgorithm::Sha1);
    let smtp = MiniSmtp::start();
    let http = MiniHttp::start();
    let storage = fixture.node_dir.to_str().unwrap();
    let smtp_url = format!("smtp://{}", smtp.addr);
    let push_url = format!("http://{}/digest", http.addr);
    let secret_hex = "42".repeat(32);

    // 1. smtps:// registration fails closed with exit 2 (TlsTransportNotAdmitted).
    let tls_refused = CliFixture::fg(&[
        "notification",
        "register-smtp",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
        "--id",
        "99",
        "--recipient",
        ALICE,
        "--relay",
        "smtps://mail.example.org:465",
        "--from",
        "noreply@frankengit.example",
        "--to",
        "alice@example.org",
        "--auth-user",
        "fg",
        "--auth-secret",
        "top-secret-password",
    ]);
    assert_eq!(tls_refused.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&tls_refused.stderr).contains("not admitted"),
        "{}",
        String::from_utf8_lossy(&tls_refused.stderr)
    );

    // 2. Register authenticated SMTP route and signed HTTP push-digest route.
    let register_smtp = |relay: &str| {
        CliFixture::fg(&[
            "notification",
            "register-smtp",
            storage,
            TENANT,
            REPO,
            "--trusted-local",
            "--id",
            "1",
            "--recipient",
            ALICE,
            "--relay",
            relay,
            "--from",
            "noreply@frankengit.example",
            "--to",
            "alice@example.org",
            "--auth-user",
            "fg",
            "--auth-secret",
            "top-secret-password",
            "--permissive-for-tests",
        ])
    };
    let reg_smtp = register_smtp(&smtp_url);
    assert!(
        reg_smtp.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&reg_smtp.stderr)
    );
    let reg_push = CliFixture::fg(&[
        "notification",
        "register-push",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
        "--id",
        "2",
        "--recipient",
        ALICE,
        "--url",
        &push_url,
        "--secret",
        &secret_hex,
        "--permissive-for-tests",
    ]);
    assert!(
        reg_push.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&reg_push.stderr)
    );

    // A failed replacement must leave both routes intact. Even the loopback
    // test profile requires the canonical address used by the live receiver.
    let routes = fixture.node_dir.join("notifications/routes.v1");
    let before = fs::read(&routes).unwrap();
    for (relay, reason) in [
        (format!("smtp://127.1:{}", smtp.addr.port()), "SSRF blocked"),
        (format!("\t{smtp_url}"), "control characters"),
        (format!("{smtp_url}\r\n"), "control characters"),
    ] {
        let refused = register_smtp(&relay);
        assert_eq!(refused.status.code(), Some(2), "relay {relay:?}");
        assert!(refused.stdout.is_empty());
        let diagnostic = String::from_utf8_lossy(&refused.stderr);
        assert!(diagnostic.contains(reason), "relay {relay:?}");
        assert!(!diagnostic.contains("top-secret-password"));
        // Avoid printing the credential-bearing store if this assertion fails.
        assert!(fs::read(&routes).unwrap() == before, "relay {relay:?}");
    }

    // Simulate an older v1 registration with an ambiguous relay. A filter for
    // the healthy push route must not enable partial delivery. The operator
    // can still repair route 1 without editing the credential file by hand.
    let blocked = std::str::from_utf8(&before).unwrap().replace(
        &lowercase_hex(smtp_url.as_bytes()),
        &lowercase_hex(format!("smtp://127.1:{}", smtp.addr.port()).as_bytes()),
    );
    fs::write(&routes, &blocked).unwrap();
    let blocked_dispatch = CliFixture::fg(&[
        "notification",
        "dispatch",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
        "--canonical-principal",
        OPERATOR,
        "--route-id",
        "2",
        "--permissive-for-tests",
    ]);
    assert_eq!(blocked_dispatch.status.code(), Some(2));
    assert!(blocked_dispatch.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&blocked_dispatch.stderr);
    assert!(diagnostic.contains("SMTP route 1"));
    assert!(!diagnostic.contains("top-secret-password"));
    assert!(!diagnostic.contains(&secret_hex));
    assert!(smtp.bodies.lock().unwrap().is_empty());
    assert!(http.bodies.lock().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&routes).unwrap(), blocked);
    assert!(register_smtp(&smtp_url).status.success());
    assert_eq!(fs::read(&routes).unwrap(), before);

    // 3. `fg notification list` redacts both secrets!
    let list_out = CliFixture::fg(&[
        "notification",
        "list",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
    ]);
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert_eq!(list_stdout.lines().count(), 2);
    assert!(list_stdout.contains(&smtp_url));
    assert!(list_stdout.contains("\"channel\":\"smtp_email\""));
    assert!(list_stdout.contains("\"channel\":\"push_digest_http\""));
    assert!(!list_stdout.contains("top-secret-password"));
    assert!(!list_stdout.contains(&secret_hex));

    // 4. `fg notification dispatch` settles canonical outbox across both routes.
    let disp = CliFixture::fg(&[
        "notification",
        "dispatch",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
        "--canonical-principal",
        OPERATOR,
        "--permissive-for-tests",
    ]);
    assert!(
        disp.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&disp.stdout),
        String::from_utf8_lossy(&disp.stderr)
    );
    let disp_stdout = String::from_utf8_lossy(&disp.stdout);
    assert!(disp_stdout.contains("\"canonical_settled\":true"));
    assert!(disp_stdout.contains("\"notification_dispatch_sweep\""));

    // Both loopback SMTP and loopback Push Digest receivers got Bob's comment!
    let smtp_bodies = smtp.bodies.lock().unwrap().clone();
    assert_eq!(smtp_bodies.len(), 1);
    assert!(smtp_bodies[0].contains("Live CLI comment delivered"));
    let http_bodies = http.bodies.lock().unwrap().clone();
    assert_eq!(http_bodies.len(), 1);
    assert!(http_bodies[0].contains("Live CLI comment delivered"));
    assert!(http_bodies[0].contains("X-FrankenGit-Notification-Signature-256: sha256="));

    // 5. `fg notification receipt` reads the settled canonical receipt from authority.
    let rec = CliFixture::fg(&[
        "notification",
        "receipt",
        storage,
        TENANT,
        REPO,
        "--trusted-local",
        "--delivery-id",
        fixture.comment_key.as_str(),
        "--destination",
        fixture.destination.as_str(),
    ]);
    assert!(
        rec.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_stdout = String::from_utf8_lossy(&rec.stdout);
    assert!(rec_stdout.contains("\"state\":\"Acknowledged\""));
}

#[test]
fn filtered_notification_sweeps_resume_the_same_plan_across_processes() {
    const FIRST: &[&str] = &["--route-id", "1"];
    const SECOND: &[&str] = &["--route-id", "2"];
    for (algorithm, format) in [
        (GitHashAlgorithm::Sha1, "sha1"),
        (GitHashAlgorithm::Sha256, "sha256"),
    ] {
        for limited_first in [false, true] {
            let fixture = CliFixture::new(algorithm);
            let smtp = MiniSmtp::start();
            let http = MiniHttp::start();
            fixture.register_push("2", http.addr);
            fixture.notification(
                "register-smtp",
                &[
                    "--id",
                    "1",
                    "--recipient",
                    ALICE,
                    "--relay",
                    &format!("smtp://{}", smtp.addr),
                    "--from",
                    "notify@example.org",
                    "--to",
                    "alice@example.org",
                    "--auth-user",
                    "fg",
                    "--auth-secret",
                    "local-test-only",
                    "--permissive-for-tests",
                ],
                0,
            );
            let missing = fixture.sweep(format, OPERATOR, &["--route-id", "3"], 2);
            assert!(missing.contains("no active notification routes matched"));

            // Two outbox entries. Alice's own open is suppressed and Bob's
            // comment is sent. Never assume which delivery key sorts first.
            if limited_first {
                let first = fixture.sweep(format, OPERATOR, &["--max-deliveries", "1"], 1);
                assert!(first.contains("\"attempts\":1"));
                assert!(first.contains("\"canonical_settled\":false"));
                assert!(http.bodies.lock().unwrap().is_empty());
            }
            let selected = fixture.sweep(format, OPERATOR, SECOND, 1);
            assert_eq!(
                selected.matches("\"canonical_settled\":false").count(),
                if limited_first { 1 } else { 2 }
            );
            assert!(selected.contains("\"attempts\":2"));
            assert_eq!(http.bodies.lock().unwrap().len(), 1);
            if !limited_first {
                assert!(smtp.bodies.lock().unwrap().is_empty());
                assert!(
                    fixture
                        .receipt(format, 2)
                        .contains("cannot read canonical notification receipt")
                );
                // Changing even the already delivered sibling cannot grant
                // permission to finish the original plan with different inputs.
                let other = MiniHttp::start();
                fixture.register_push("2", other.addr);
                assert!(
                    fixture
                        .sweep(format, OPERATOR, FIRST, 2)
                        .contains("PublicationPolicyRefused")
                );
                assert!(other.bodies.lock().unwrap().is_empty());
                fixture.register_push("2", http.addr);
                assert!(
                    fixture
                        .sweep(format, BOB, FIRST, 2)
                        .contains("PublicationPolicyRefused")
                );
                assert!(smtp.bodies.lock().unwrap().is_empty());
            }
            let repeat = fixture.sweep(format, OPERATOR, SECOND, 1);
            assert!(repeat.contains("\"attempts\":0"));
            assert!(!repeat.contains("\"canonical_settled\":true"));
            let finish =
                fixture.sweep(format, OPERATOR, if limited_first { &[] } else { FIRST }, 0);
            assert!(finish.contains("\"canonical_settled\":true"));
            assert!(finish.contains("\"pending_routes\":0"));
            let receipt = fixture.receipt(format, 0);
            assert!(receipt.contains("\"state\":\"Acknowledged\""));
            assert!(
                fixture
                    .sweep(format, OPERATOR, &[], 0)
                    .contains("\"attempts\":0")
            );
            assert_eq!(fixture.receipt(format, 0), receipt);
            for bodies in [&http.bodies, &smtp.bodies] {
                let captured = bodies.lock().unwrap();
                assert_eq!(captured.len(), 1);
                assert!(captured[0].contains("Live CLI comment delivered"));
            }
        }
    }
}

fn reopen(fixture: &CliFixture, format: GitHashAlgorithm) -> OneNode {
    let mut node = OneNode::open_existing(
        NodeConfig::new(
            fixture.node_dir.clone(),
            TenantId::from_hex(TENANT).unwrap(),
            RepositoryId::from_hex(REPO).unwrap(),
        )
        .with_object_format(format)
        .with_worker_threads(2),
    )
    .unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn defer_single_route(fixture: &CliFixture, format: GitHashAlgorithm, policy: SsrfPolicy) {
    // A zero send allowance records the immutable deferral without transport I/O.
    let node = reopen(fixture, format);
    let request = node.outbox_delivery_context();
    let entries = node
        .runtime()
        .block_on(node.read_forge_outbox_snapshot_in(&request, 100, None))
        .unwrap()
        .entries;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let report = node
            .runtime()
            .block_on(
                node.dispatch_notification_outbox_in(
                    &request,
                    &LoopbackReceiveSession::authenticated(
                        PrincipalId::from_hex(OPERATOR).unwrap(),
                        IdempotencyKey::new(
                            format!("canonical-notification/{}", entry.delivery_key().as_str())
                                .into_bytes(),
                        )
                        .unwrap(),
                    ),
                    entry.delivery_key(),
                    entry.destination(),
                    node.notification_route_store().unwrap().list().unwrap(),
                    fgit_node::notification_delivery::NotificationDispatchConfig {
                        ssrf_policy: policy,
                        send_allowance: 0,
                        ..Default::default()
                    },
                    Default::default(),
                    &|| Ok(1_700_000_000_000),
                ),
            )
            .unwrap();
        assert_eq!(report.dispatch.sends, 0);
        assert!(report.dispatch.effect.is_none());
        assert_eq!(report.dispatch.progress.routes().len(), 1);
    }
    node.shutdown().unwrap();
}

#[test]
fn filtered_notification_recovery_preserves_an_existing_single_route_claim() {
    let fixture = CliFixture::new(GitHashAlgorithm::Sha1);
    let original = MiniHttp::start();
    let later = MiniHttp::start();
    fixture.register_push("2", original.addr);
    defer_single_route(
        &fixture,
        GitHashAlgorithm::Sha1,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
    );
    fixture.register_push("1", later.addr);
    for selection in [&[][..], &["--route-id", "1"][..]] {
        assert!(
            fixture
                .sweep("sha1", OPERATOR, selection, 2)
                .contains("PublicationPolicyRefused")
        );
    }
    assert!(original.bodies.lock().unwrap().is_empty());
    assert!(
        fixture
            .sweep("sha1", OPERATOR, &["--route-id", "2"], 0)
            .contains("\"pending_routes\":0")
    );
    assert!(
        fixture
            .receipt("sha1", 0)
            .contains("\"state\":\"Acknowledged\"")
    );
    assert_eq!(original.bodies.lock().unwrap().len(), 1);
    assert!(later.bodies.lock().unwrap().is_empty());
}

#[test]
fn notification_reopen_requires_the_original_network_policy_in_both_directions() {
    for (algorithm, format) in [
        (GitHashAlgorithm::Sha1, "sha1"),
        (GitHashAlgorithm::Sha256, "sha256"),
    ] {
        for original in [SsrfPolicy::STRICT, SsrfPolicy::PERMISSIVE_FOR_TESTS] {
            let fixture = CliFixture::new(algorithm);
            let receiver = MiniHttp::start();
            fixture.register_push("2", receiver.addr);
            defer_single_route(&fixture, algorithm, original);
            let snapshot = || {
                let node = reopen(&fixture, algorithm);
                let request = node.outbox_delivery_context();
                let page = node
                    .runtime()
                    .block_on(node.read_forge_outbox_snapshot_in(&request, 2, None))
                    .unwrap();
                let plan = node
                    .runtime()
                    .block_on(node.read_forge_dispatch_in(
                        &request,
                        fixture.comment_key,
                        Some(page.source_head),
                    ))
                    .unwrap()
                    .unwrap();
                assert!(
                    node.notification_route_store()
                        .unwrap()
                        .dead_letters()
                        .list()
                        .unwrap()
                        .is_empty()
                );
                node.shutdown().unwrap();
                (page.source_head, plan)
            };
            let before = snapshot();
            let dispatch = |policy: SsrfPolicy, exit| {
                let mut args = vec![
                    "--canonical-principal",
                    OPERATOR,
                    "--object-format",
                    format,
                    "--route-id",
                    "2",
                ];
                if policy.allows_loopback() {
                    args.push("--permissive-for-tests");
                }
                fixture.notification("dispatch", &args, exit)
            };
            let other = if original.allows_loopback() {
                SsrfPolicy::STRICT
            } else {
                SsrfPolicy::PERMISSIVE_FOR_TESTS
            };
            assert!(dispatch(other, 2).contains("PublicationPolicyRefused"));
            assert_eq!(snapshot(), before);
            assert!(receiver.bodies.lock().unwrap().is_empty());
            assert!(dispatch(original, 0).contains("\"pending_routes\":0"));
            let receipt = fixture.receipt(format, 0);
            if original.allows_loopback() {
                assert!(receipt.contains("\"state\":\"Acknowledged\""));
                assert_eq!(receiver.bodies.lock().unwrap().len(), 1);
            } else {
                assert!(receipt.contains("\"state\":\"TerminallyFailed\""));
                assert!(receiver.bodies.lock().unwrap().is_empty());
            }
        }
    }
}
