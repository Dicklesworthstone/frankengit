#![forbid(unsafe_code)]
//! Real `OneNode` + real TCP loopback SMTP and HTTP push-digest integration tests
//! for Plan §24.4 outbound notification obligations (`frankengit-fg045-issues-notifications-n70.1`).
//!
//! Zero mocks of `OneNode`, authority storage, outbox settlement, or network transport.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fgit_authority::{AuthorityLimits, HeadKey, HeadRead, IdempotencyKey, StoreInstanceId};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::{HiddenRefPolicyBody, RepositoryAuthorityHeadBody};
use fgit_crypto::{GitObjectKind, git_object_id, hmac_sha256, lowercase_hex};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::notification::{
    NotificationAction, NotificationCommand, NotificationMode, NotificationTarget,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::notification_delivery::{
    NotificationChannel, NotificationDeliveryMode, NotificationRouteId,
    NotificationRouteRegistration, NotificationSuppressionReason, PushDigestConfig,
    SmtpAuthCredentials, SmtpRelayConfig, SmtpRelayParams, ValidatedEmailAddress,
};
use fgit_forge::webhook::{SsrfPolicy, WebhookRetrySchedule, WebhookSecret};
use fgit_forge::{ExpectedVersion, IssueNumber, PullRequestNumber};
use fgit_node::notification_delivery::{NotificationDispatchConfig, NotificationRouteStore};
use fgit_node::webhook::{DeliveryVerdict, ObligationState};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::{
    DecisionOutcome, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, HeadGeneration,
    PrincipalId, RefName, RepositoryId, TenantId, TxId,
};
use fsqlite_types::cx::Cx as FsqliteCx;

const TENANT: TenantId = TenantId::from_bytes([0x41; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x42; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xA1; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0xB2; 16]);
const OPERATOR: PrincipalId = PrincipalId::from_bytes([0xC3; 16]);
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-nb09-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn node_config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(self.0.join("node"), TENANT, REPO)
            .with_object_format(format)
            .with_worker_threads(2)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn blocked_legacy_relays_require_explicit_replacement_before_routes_can_load() {
    let root = TempRoot::new("legacy-relay");
    let open = || NotificationRouteStore::open(root.0.join("notifications")).unwrap();
    let path = root.0.join("notifications/routes.v1");
    let route = |id, relay_url: &str| NotificationRouteRegistration {
        id: NotificationRouteId(id),
        recipient: ALICE,
        channel: NotificationChannel::SmtpEmail(
            SmtpRelayConfig::new(SmtpRelayParams {
                relay_url,
                ssrf_policy: SsrfPolicy::STRICT,
                ehlo_domain: "frankengit.test".to_owned(),
                from_address: ValidatedEmailAddress::parse("sender@example.org").unwrap(),
                recipient_address: ValidatedEmailAddress::parse("alice@example.org").unwrap(),
                auth: SmtpAuthCredentials::new("fg", b"local-test-only".to_vec()).unwrap(),
                require_starttls: false,
            })
            .unwrap(),
        ),
        mode: NotificationDeliveryMode::Immediate,
        active: true,
        retry_schedule: WebhookRetrySchedule::default(),
    };
    let first = route(1, "smtp://93.184.216.34");
    let second = route(2, "smtp://relay.example.org");
    let other = route(3, "smtp://other.example.org");
    for reg in [&other, &first, &second] {
        open().register(reg.clone()).unwrap();
    }
    let canonical = fs::read_to_string(&path).unwrap();
    // Earlier versions wrote the normalized port but retained numeric aliases.
    let replace_url = |data: &str, from: &str, to: &str| {
        data.replace(
            &lowercase_hex(from.as_bytes()),
            &lowercase_hex(to.as_bytes()),
        )
    };
    let one_blocked = replace_url(
        &canonical,
        "smtp://93.184.216.34:587",
        "smtp://93.184.55330:587",
    );
    let both_blocked = replace_url(
        &one_blocked,
        "smtp://relay.example.org:587",
        "smtp://93.184.0xd8.34:587",
    );
    fs::write(&path, &both_blocked).unwrap();
    let error = open().list().unwrap_err();
    assert!(error.contains("SMTP route 1"));
    assert!(!error.contains("local-test-only"));
    assert!(open().get(other.id).is_err());
    let mut wrong_recipient = first.clone();
    wrong_recipient.recipient = BOB;
    assert!(open().register(wrong_recipient).is_err());
    let mut wrong_channel = first.clone();
    wrong_channel.channel = NotificationChannel::PushDigestHttp(
        PushDigestConfig::new(
            "http://push.example.org/digest",
            SsrfPolicy::STRICT,
            WebhookSecret::new(vec![42; 32]).unwrap(),
        )
        .unwrap(),
    );
    assert!(open().register(wrong_channel).is_err());
    assert!(open().register(other.clone()).is_err());
    let mut invalid = first.clone();
    invalid.retry_schedule.max_attempts = 0;
    assert!(open().register(invalid).is_err());
    assert!(fs::read_to_string(&path).unwrap() == both_blocked);

    // Replacing either route first must preserve the other blocked record.
    open().register(second.clone()).unwrap();
    assert!(fs::read_to_string(&path).unwrap() == one_blocked);
    assert!(open().list().is_err());
    open().register(first.clone()).unwrap();
    assert!(fs::read_to_string(&path).unwrap() == canonical);
    assert!(open().list().unwrap() == [first.clone(), second, other]);
    open().register(first.clone()).unwrap();
    assert!(fs::read_to_string(&path).unwrap() == canonical);

    // A genuinely corrupt sibling or ambiguous ID still forbids any rewrite.
    for suffix in ["malformed", canonical.lines().next().unwrap()] {
        let corrupt = format!("{one_blocked}{suffix}\n");
        fs::write(&path, &corrupt).unwrap();
        assert!(open().register(first.clone()).is_err());
        assert!(open().list().is_err());
        assert!(fs::read_to_string(&path).unwrap() == corrupt);
    }
    let invalid_url = replace_url(
        &canonical,
        "smtp://93.184.216.34:587",
        "smtp://mail.example.org:587\r\n",
    );
    fs::write(&path, &invalid_url).unwrap();
    assert!(open().register(first).is_err());
    assert!(fs::read_to_string(&path).unwrap() == invalid_url);
}

fn session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

#[derive(Clone, Debug)]
struct CapturedEmail {
    auth_line: String,
    mail_from: String,
    rcpt_to: String,
    body: String,
}

enum SmtpBehavior {
    /// Reject first `fail_count` DATA submissions with `451`, then accept with `250`.
    TransientThenAccept { fail_count: usize },
    /// Always reject `AUTH PLAIN` with `535`.
    RejectAuth535,
}

struct LoopbackSmtpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<CapturedEmail>>>,
    connections: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackSmtpServer {
    fn start(expected_auth_b64: String, behavior: SmtpBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);
        let connections = Arc::new(AtomicUsize::new(0));
        let connections_bg = Arc::clone(&connections);
        let behavior = Arc::new(behavior);

        let handle = thread::spawn(move || {
            let mut data_attempts = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        connections_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        handle_smtp_conn(
                            stream,
                            &expected_auth_b64,
                            &behavior,
                            &mut data_attempts,
                            &captured_bg,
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
            captured,
            connections,
            handle: Some(handle),
        }
    }

    fn relay_url(&self) -> String {
        format!("smtp://{}", self.addr)
    }

    fn emails(&self) -> Vec<CapturedEmail> {
        self.captured.lock().unwrap().clone()
    }
}

impl Drop for LoopbackSmtpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_smtp_conn(
    stream: TcpStream,
    expected_auth_b64: &str,
    behavior: &SmtpBehavior,
    data_attempts: &mut usize,
    captured: &Mutex<Vec<CapturedEmail>>,
) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let _ = writer.write_all(b"220 loopback.frankengit ESMTP ready\r\n");
    let mut auth_line = String::new();
    let mut mail_from = String::new();
    let mut rcpt_to = String::new();
    let mut authed = false;

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO ") {
            let _ = writer
                .write_all(b"250-loopback.frankengit\r\n250-SIZE 10485760\r\n250 AUTH PLAIN\r\n");
        } else if upper.starts_with("AUTH PLAIN ") {
            auth_line = trimmed.to_owned();
            match behavior {
                SmtpBehavior::RejectAuth535 => {
                    let _ = writer.write_all(b"535 5.7.8 Authentication credentials invalid\r\n");
                }
                SmtpBehavior::TransientThenAccept { .. } => {
                    let token = &trimmed["AUTH PLAIN ".len()..];
                    if token == expected_auth_b64 {
                        authed = true;
                        let _ = writer.write_all(b"235 2.7.0 Authentication successful\r\n");
                    } else {
                        let _ = writer.write_all(b"535 5.7.8 Bad credentials\r\n");
                    }
                }
            }
        } else if upper.starts_with("MAIL FROM:") {
            if !authed {
                let _ = writer.write_all(b"530 5.7.0 Authentication required\r\n");
            } else {
                mail_from = trimmed.to_owned();
                let _ = writer.write_all(b"250 2.1.0 OK\r\n");
            }
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to = trimmed.to_owned();
            let _ = writer.write_all(b"250 2.1.5 OK\r\n");
        } else if upper == "DATA" {
            let _ = writer.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n");
            let mut body = String::new();
            loop {
                let mut data_line = String::new();
                match reader.read_line(&mut data_line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if data_line == ".\r\n" || data_line == ".\n" {
                            break;
                        }
                        body.push_str(&data_line);
                    }
                }
            }
            *data_attempts += 1;
            captured.lock().unwrap().push(CapturedEmail {
                auth_line: auth_line.clone(),
                mail_from: mail_from.clone(),
                rcpt_to: rcpt_to.clone(),
                body,
            });
            match behavior {
                SmtpBehavior::TransientThenAccept { fail_count }
                    if *data_attempts <= *fail_count =>
                {
                    let _ = writer.write_all(b"451 4.3.0 Temporary local problem, try again\r\n");
                }
                _ => {
                    let _ = writer.write_all(b"250 2.0.0 Queued for delivery\r\n");
                }
            }
        } else if upper == "QUIT" {
            let _ = writer.write_all(b"221 2.0.0 Bye\r\n");
            break;
        } else {
            let _ = writer.write_all(b"500 Unrecognized command\r\n");
        }
    }
}

#[derive(Clone, Debug)]
struct CapturedHttpRequest {
    headers: String,
    body: String,
}

struct LoopbackPushServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<CapturedHttpRequest>>>,
    connections: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackPushServer {
    fn start(status_sequence: Vec<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_bg = Arc::clone(&requests);
        let connections = Arc::new(AtomicUsize::new(0));
        let connections_bg = Arc::clone(&connections);

        let handle = thread::spawn(move || {
            let mut idx = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        connections_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            let Ok(n) = stream.read(&mut buf) else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let head = String::from_utf8_lossy(&raw[..pos]);
                                    for line in head.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("Content-Length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(end) = header_end {
                                if raw.len() >= end + content_len {
                                    break;
                                }
                            }
                        }
                        if let Some(end) = header_end {
                            let headers = String::from_utf8_lossy(&raw[..end]).into_owned();
                            let body = String::from_utf8_lossy(&raw[end..]).into_owned();
                            requests_bg
                                .lock()
                                .unwrap()
                                .push(CapturedHttpRequest { headers, body });
                        }
                        let code = status_sequence
                            .get(idx)
                            .copied()
                            .or_else(|| status_sequence.last().copied())
                            .unwrap_or(200);
                        idx += 1;
                        let resp = format!(
                            "HTTP/1.1 {code} Status\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        );
                        let _ = stream.write_all(resp.as_bytes());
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
            requests,
            connections,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/notifications/digest", self.addr)
    }

    fn requests(&self) -> Vec<CapturedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

impl Drop for LoopbackPushServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn extract_header(headers: &str, name: &str) -> Option<String> {
    headers.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

fn loose_git_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend(length.to_le_bytes());
    encoded.extend((!length).to_le_bytes());
    encoded.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let directory = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&hex[2..]), encoded).unwrap();
    id
}

fn git_commit_bytes(tree: GitOid, parent: Option<GitOid>, msg: &str) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    if let Some(p) = parent {
        writeln!(body, "parent {p}").unwrap();
    }
    body.push_str(
        "author Fixture <fixture@example.invalid> 1 +0000\n\
         committer Fixture <fixture@example.invalid> 1 +0000\n\n",
    );
    body.push_str(msg);
    body.push('\n');
    body.into_bytes()
}

fn publish_hidden_ref_policy(node_dir: &Path, rules: &[&[u8]]) {
    let runtime = RuntimeProfile::production(1).build().unwrap();
    {
        let cx = FsqliteCx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                node_dir
                    .join("authority.fsqlite")
                    .to_str()
                    .unwrap()
                    .to_owned(),
                StoreInstanceId::from_raw(1),
                AuthorityLimits::default(),
            ))
            .unwrap();
        let mut head_bytes = b"frankengit/node/head/".to_vec();
        head_bytes.extend_from_slice(REPO.as_bytes());
        let head_key = HeadKey::new(head_bytes).unwrap();
        let HeadRead::Present(receipt) = runtime.block_on(store.read_head(&cx, &head_key)).unwrap()
        else {
            panic!("missing authority head");
        };
        let _: RepositoryAuthorityHeadBody =
            fgit_codec::decode_body(receipt.body(), fgit_codec::DecodeLimits::DEFAULT).unwrap();
        let policy = HiddenRefPolicyBody {
            rules: rules.iter().map(|r| r.to_vec()).collect(),
        };
        let tx_id = TxId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            fgit_types::CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x77; 32]).unwrap(),
        );
        runtime
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &store,
                    &cx,
                    &head_key,
                    TENANT,
                    Some(&policy),
                    tx_id,
                ),
            )
            .unwrap();
        runtime.block_on(store.close(&cx)).unwrap();
    }
    assert!(runtime.join_root(Duration::from_secs(5)));
}

#[test]
fn notification_selection_preflights_then_defers_every_unscheduled_member() {
    let root = TempRoot::new("selected");
    let (mut node, _) = OneNode::init(root.node_config(GitHashAlgorithm::Sha256)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let request = node.outbox_delivery_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &request,
            &session(ALICE, "selected-open"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Skip my own event".into(),
                    body: "body".into(),
                    labels: vec![],
                },
            },
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    let page = node
        .runtime()
        .block_on(node.read_forge_outbox_snapshot_in(&request, 1, None))
        .unwrap();
    let entry = page.entries[0];
    let server = LoopbackPushServer::start(vec![200]);
    let route = |id| NotificationRouteRegistration {
        id: NotificationRouteId(id),
        recipient: ALICE,
        channel: NotificationChannel::PushDigestHttp(
            PushDigestConfig::new(
                &server.url(),
                SsrfPolicy::PERMISSIVE_FOR_TESTS,
                WebhookSecret::new(vec![0x42; 32]).unwrap(),
            )
            .unwrap(),
        ),
        mode: NotificationDeliveryMode::PushDigest,
        active: true,
        retry_schedule: WebhookRetrySchedule {
            initial_delay: Duration::from_nanos(1),
            max_delay: Duration::from_nanos(1_000_001),
            ..Default::default()
        },
    };
    let dispatch = |context: &fgit_node::NodeRequestContext, routes, selected| {
        node.runtime()
            .block_on(node.dispatch_notification_outbox_filtered_in(
                context,
                &session(OPERATOR, "select-route"),
                entry.delivery_key(),
                entry.destination(),
                routes,
                Some(NotificationRouteId(selected)),
                NotificationDispatchConfig {
                    ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
                    ..Default::default()
                },
                Default::default(),
                &|| Ok(1_700_000_000_000),
            ))
    };
    let cancelled = node.outbox_delivery_context();
    cancelled.cancel();
    assert!(dispatch(&cancelled, vec![route(2), route(1)], 2).is_err());
    assert!(dispatch(&request, vec![route(1), route(2)], 3).is_err());
    assert!(dispatch(&request, vec![route(2), route(2)], 2).is_err());
    assert!(dispatch(&request, (1..=33).map(route).collect(), 2).is_err());
    let mut inactive = route(1);
    inactive.active = false;
    assert!(dispatch(&request, vec![inactive, route(2)], 2).is_err());
    assert!(
        node.runtime()
            .block_on(node.read_forge_dispatch_in(
                &request,
                entry.delivery_key(),
                Some(page.source_head),
            ))
            .unwrap()
            .is_none()
    );
    let first = dispatch(&request, vec![route(2), route(1)], 2).unwrap();
    assert_eq!(first.dispatch.sends, 1);
    assert_eq!(first.observations[0].route_id, NotificationRouteId(2));
    assert!(first.dispatch.effect.is_none());
    let plan = first.dispatch.progress.routes();
    assert_eq!(plan.len(), 2);
    assert_eq!((plan[0].route.id, plan[1].route.id), (1, 2));
    for member in plan {
        assert_eq!(member.route.initial_delay_millis, 1);
        assert_eq!(member.route.max_delay_millis, 2);
        let scope =
            route(member.route.id).non_secret_binding(node.repository_incarnation_id().as_bytes());
        let mut expected = b"frankengit/canonical-http-route/v1\0".to_vec();
        expected.extend_from_slice(&scope);
        expected.push(1);
        assert_eq!(
            member.route.binding.bytes().as_bytes(),
            fgit_crypto::sha256_digest(&expected)
        );
    }
    assert!(!plan[0].in_flight);
    assert!(matches!(
        plan[0].state,
        fgit_node::webhook::ReconcileState::Pending { .. }
    ));
    // A direct plan must still match after the operator persists its routes.
    let store = node.notification_route_store().unwrap();
    store.register(route(2)).unwrap();
    store.register(route(1)).unwrap();
    let persisted = node.notification_route_store().unwrap().list().unwrap();
    assert_eq!(persisted.len(), 2);
    for reg in &persisted {
        assert_eq!(reg.retry_schedule.initial_delay, Duration::from_millis(1));
        assert_eq!(reg.retry_schedule.max_delay, Duration::from_millis(2));
    }
    let mut invalid = route(1);
    invalid.retry_schedule.initial_delay = Duration::from_nanos(1_000_002);
    assert!(store.register(invalid.clone()).is_err());
    invalid.retry_schedule.max_delay = Duration::from_secs(86_400) + Duration::from_nanos(1);
    assert!(store.register(invalid).is_err());
    let reopened = node.notification_route_store().unwrap().list().unwrap();
    assert_eq!(reopened, persisted);
    let repeated = dispatch(&request, reopened, 2).unwrap();
    assert_eq!(repeated.dispatch.sends, 0);
    assert_eq!(repeated.dispatch.progress, first.dispatch.progress);
    let last = dispatch(&request, persisted, 1).unwrap();
    assert_eq!(last.dispatch.sends, 1);
    assert_eq!(last.observations[0].route_id, NotificationRouteId(1));
    assert_eq!(
        last.dispatch.effect.unwrap().state(),
        ObligationState::Acknowledged
    );
    assert_eq!(server.connection_count(), 0);
    node.shutdown().unwrap();
}

#[test]
fn loopback_authenticated_smtp_retry_idempotency_and_canonical_settlement_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = TempRoot::new("smtp-retry");
        let auth = SmtpAuthCredentials::new("fg-notifier", b"hunter2-secret".to_vec()).unwrap();
        let server = LoopbackSmtpServer::start(
            auth.encode_auth_plain_base64(),
            SmtpBehavior::TransientThenAccept { fail_count: 1 },
        );

        let (mut node, _) = OneNode::init(root.node_config(format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let req = node.request_context();

        // Alice opens Issue #1 (becomes author); Bob comments on Issue #1 (emits outbox obligation).
        let open_issue = IssueCommand {
            number: IssueNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Build pipeline stall".into(),
                body: "Tracking root cause".into(),
                labels: vec![],
            },
        };
        let (_, opened) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(ALICE, "open-issue-1"),
                &open_issue,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(opened.outcome, DecisionOutcome::Committed { .. }));

        let bob_comment = IssueCommand {
            number: IssueNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
            action: IssueAction::Comment {
                body: "Patch ready for review".into(),
            },
        };
        let (_, commented) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(BOB, "comment-issue-1"),
                &bob_comment,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            commented.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let outbox = node
            .runtime()
            .block_on(node.read_forge_outbox_snapshot_in(&req, 100, None))
            .unwrap();
        assert_eq!(outbox.entries.len(), 2);
        // Locate Bob's comment outbox entry (latest entry).
        let comment_entry = outbox
            .entries
            .iter()
            .find(|e| {
                let sel = node
                    .runtime()
                    .block_on(node.select_forge_delivery_in(
                        &req,
                        e.delivery_key(),
                        e.destination(),
                        None,
                    ))
                    .unwrap();
                sel.as_request()
                    .events
                    .events
                    .iter()
                    .any(|ev| ev.version.get() == 2)
            })
            .copied()
            .expect("comment outbox entry");

        let route = NotificationRouteRegistration {
            id: NotificationRouteId(11),
            recipient: ALICE,
            channel: NotificationChannel::SmtpEmail(
                SmtpRelayConfig::new(SmtpRelayParams {
                    relay_url: &server.relay_url(),
                    ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
                    ehlo_domain: "frankengit.test".to_owned(),
                    from_address: ValidatedEmailAddress::parse("noreply@frankengit.test").unwrap(),
                    recipient_address: ValidatedEmailAddress::parse("alice@example.org").unwrap(),
                    auth: auth.clone(),
                    require_starttls: false,
                })
                .unwrap(),
            ),
            mode: NotificationDeliveryMode::Immediate,
            active: true,
            retry_schedule: WebhookRetrySchedule {
                max_attempts: 3,
                initial_delay: Duration::from_nanos(4_999_999),
                max_delay: Duration::from_millis(5),
            },
        };

        node.notification_route_store()
            .unwrap()
            .register(route.clone())
            .unwrap();
        let saved = node
            .notification_route_store()
            .unwrap()
            .get(route.id)
            .unwrap()
            .unwrap();
        assert_eq!(saved.retry_schedule.initial_delay, Duration::from_millis(5));
        assert_eq!(saved.retry_schedule.max_delay, Duration::from_millis(5));
        let outbox_req = node.outbox_delivery_context();
        let dispatch_session = session(OPERATOR, "dispatch-smtp-retry-1");
        let cfg = NotificationDispatchConfig {
            ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
            attempt_timeout: Duration::from_secs(5),
            send_allowance: 1,
        };

        // Attempt 1 at t = 1_700_000_000_000 ms -> SMTP returns 451 TransientFailure.
        let t1 = 1_700_000_000_000_u64;
        let report1 = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &dispatch_session,
                comment_entry.delivery_key(),
                comment_entry.destination(),
                vec![route.clone()],
                cfg.clone(),
                Default::default(),
                &|| Ok(t1),
            ))
            .unwrap();
        assert_eq!(report1.dispatch.sends, 1);
        assert!(report1.dispatch.effect.is_none());
        assert_eq!(
            report1.observations[0].verdict,
            DeliveryVerdict::TransientFailure
        );

        // A change of policy cannot spend the owed retry, even after its
        // backoff elapsed. A legacy commitment lacking the policy is distinct.
        let progress = &report1.dispatch.progress;
        let scope = route.non_secret_binding(node.repository_incarnation_id().as_bytes());
        let mut legacy = progress.routes()[0].route.clone();
        let mut expected = b"frankengit/canonical-smtp-route/v1\0".to_vec();
        expected.extend_from_slice(&scope);
        expected.push(1);
        assert_eq!(
            legacy.binding.bytes().as_bytes(),
            fgit_crypto::sha256_digest(&expected)
        );
        legacy.binding = fgit_types::Digest::new(
            legacy.binding.algorithm(),
            DigestBytes::try_new(&scope).unwrap(),
        );
        let old_plan = fgit_node::webhook::CanonicalDispatchProgress::start(
            REPO,
            comment_entry.delivery_key(),
            comment_entry.destination(),
            comment_entry.payload_root(),
            progress.origin_effect_root(),
            OPERATOR,
            vec![legacy.clone()],
        )
        .unwrap();
        assert!(old_plan.matches_plan(OPERATOR, &[legacy]));
        assert!(
            !old_plan.matches_plan(OPERATOR, std::slice::from_ref(&progress.routes()[0].route))
        );
        let before = node
            .runtime()
            .block_on(node.read_forge_outbox_snapshot_in(&req, 100, None))
            .unwrap();
        let refused = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &dispatch_session,
                comment_entry.delivery_key(),
                comment_entry.destination(),
                vec![route.clone()],
                NotificationDispatchConfig {
                    ssrf_policy: SsrfPolicy::STRICT,
                    ..cfg.clone()
                },
                Default::default(),
                &|| Ok(t1 + 10_000),
            ));
        assert!(
            matches!(refused, Err(fgit_node::NodeReceiveTransportRefusal::Admission(error))
            if matches!(*error, fgit_admission::AdmissionError::AsyncProjectionUnavailable(fgit_types::RefusalCode::PublicationPolicyRefused)))
        );
        let after = node
            .runtime()
            .block_on(node.read_forge_dispatch_in(
                &req,
                comment_entry.delivery_key(),
                Some(before.source_head),
            ))
            .unwrap()
            .unwrap();
        assert_eq!(&after, progress);
        assert_eq!(server.emails().len(), 1);

        // Attempt 2 after retry backoff elapses -> SMTP returns 250 Accepted and settles canonically!
        let t2 = t1 + 10_000;
        let report2 = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &dispatch_session,
                comment_entry.delivery_key(),
                comment_entry.destination(),
                vec![saved],
                cfg,
                Default::default(),
                &|| Ok(t2),
            ))
            .unwrap();
        assert_eq!(report2.dispatch.sends, 1);
        assert_eq!(report2.observations[0].verdict, DeliveryVerdict::Accepted);
        assert_eq!(
            report2.dispatch.effect.as_ref().unwrap().state(),
            ObligationState::Acknowledged
        );

        // Active outbox slot is retired and canonical receipt is persisted in repository authority.
        let after_outbox = node
            .runtime()
            .block_on(node.read_forge_outbox_snapshot_in(&req, 100, None))
            .unwrap();
        assert!(
            after_outbox
                .entries
                .iter()
                .all(|e| e.delivery_key() != comment_entry.delivery_key()),
            "settled delivery must retire from active outbox"
        );
        let receipt = node
            .runtime()
            .block_on(node.read_retired_forge_receipt_in(
                &outbox_req,
                comment_entry.delivery_key(),
                comment_entry.destination(),
                None,
            ))
            .unwrap();
        assert_eq!(receipt.effect().state(), ObligationState::Acknowledged);
        assert!(
            node.notification_route_store()
                .unwrap()
                .dead_letters()
                .list()
                .unwrap()
                .is_empty()
        );

        // Loopback SMTP server received 2 authenticated attempts carrying the EXACT same
        // Message-ID and X-FrankenGit-Idempotency-Key!
        let emails = server.emails();
        assert_eq!(emails.len(), 2);
        assert_eq!(
            emails[0].auth_line,
            format!("AUTH PLAIN {}", auth.encode_auth_plain_base64())
        );
        assert_eq!(emails[0].mail_from, "MAIL FROM:<noreply@frankengit.test>");
        assert_eq!(emails[0].rcpt_to, "RCPT TO:<alice@example.org>");
        assert_eq!(emails[0].auth_line, emails[1].auth_line);
        let key0 = extract_header(&emails[0].body, "X-FrankenGit-Idempotency-Key").unwrap();
        let key1 = extract_header(&emails[1].body, "X-FrankenGit-Idempotency-Key").unwrap();
        assert_eq!(key0, key1);
        assert_eq!(
            extract_header(&emails[0].body, "Message-ID"),
            extract_header(&emails[1].body, "Message-ID")
        );
        assert!(emails[1].body.contains("Patch ready for review"));
        node.shutdown().unwrap();
    }
}

#[test]
fn loopback_smtp_auth_failure_and_transient_exhaustion_record_dead_letters_and_settle_terminally() {
    // Part A: SMTP 535 auth rejection -> immediate PermanentRejection, 0 DATA bytes, dead letter, canonical settlement.
    {
        let root = TempRoot::new("smtp-535");
        let auth = SmtpAuthCredentials::new("fg-notifier", b"wrong-pass".to_vec()).unwrap();
        let server = LoopbackSmtpServer::start("unused".to_owned(), SmtpBehavior::RejectAuth535);
        let (mut node, _) = OneNode::init(root.node_config(GitHashAlgorithm::Sha1)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let req = node.request_context();
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(ALICE, "open-535"),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: "Auth test".into(),
                        body: "body".into(),
                        labels: vec![],
                    },
                },
                Default::default(),
            ))
            .unwrap();
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(BOB, "comment-535"),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
                    action: IssueAction::Comment {
                        body: "should never be sent unauthenticated".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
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

        let route = NotificationRouteRegistration {
            id: NotificationRouteId(21),
            recipient: ALICE,
            channel: NotificationChannel::SmtpEmail(
                SmtpRelayConfig::new(SmtpRelayParams {
                    relay_url: &server.relay_url(),
                    ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
                    ehlo_domain: "frankengit.test".to_owned(),
                    from_address: ValidatedEmailAddress::parse("noreply@frankengit.test").unwrap(),
                    recipient_address: ValidatedEmailAddress::parse("alice@example.org").unwrap(),
                    auth,
                    require_starttls: false,
                })
                .unwrap(),
            ),
            mode: NotificationDeliveryMode::Immediate,
            active: true,
            retry_schedule: WebhookRetrySchedule {
                max_attempts: 3,
                initial_delay: Duration::from_millis(1),
                max_delay: Duration::from_millis(1),
            },
        };
        let outbox_req = node.outbox_delivery_context();
        let report = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &session(OPERATOR, "dispatch-535"),
                entry.delivery_key(),
                entry.destination(),
                vec![route],
                NotificationDispatchConfig {
                    ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
                    attempt_timeout: Duration::from_secs(5),
                    send_allowance: 4,
                },
                Default::default(),
                &|| Ok(1_700_000_000_000),
            ))
            .unwrap();
        assert_eq!(
            report.observations[0].verdict,
            DeliveryVerdict::PermanentRejection
        );
        assert_eq!(
            report.dispatch.effect.as_ref().unwrap().state(),
            ObligationState::TerminallyFailed
        );
        // Zero DATA submissions when AUTH PLAIN failed!
        assert!(server.emails().is_empty());
        assert!(server.connections.load(Ordering::Relaxed) >= 1);
        let dlq = node
            .notification_route_store()
            .unwrap()
            .dead_letters()
            .list()
            .unwrap();
        assert_eq!(dlq.len(), 1);
        assert_eq!(dlq[0].route_id, NotificationRouteId(21));
        assert!(dlq[0].terminal_reason.contains("auth_535"));
        assert!(!dlq[0].terminal_reason.contains("wrong-pass"));
        node.shutdown().unwrap();
    }

    // Part B: Loopback Push Digest 503 exhaustion across max_attempts = 2 -> dead letter + canonical settlement.
    {
        let root = TempRoot::new("push-503");
        let server = LoopbackPushServer::start(vec![503, 503]);
        let secret = WebhookSecret::new(vec![0x33; 32]).unwrap();
        let (mut node, _) = OneNode::init(root.node_config(GitHashAlgorithm::Sha1)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let req = node.request_context();
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(ALICE, "open-503"),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: "Exhaustion test".into(),
                        body: "body".into(),
                        labels: vec![],
                    },
                },
                Default::default(),
            ))
            .unwrap();
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(BOB, "comment-503"),
                &IssueCommand {
                    number: IssueNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
                    action: IssueAction::Comment {
                        body: "trigger push digest".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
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

        let route = NotificationRouteRegistration {
            id: NotificationRouteId(22),
            recipient: ALICE,
            channel: NotificationChannel::PushDigestHttp(
                PushDigestConfig::new(
                    &server.url(),
                    SsrfPolicy::PERMISSIVE_FOR_TESTS,
                    secret.clone(),
                )
                .unwrap(),
            ),
            mode: NotificationDeliveryMode::PushDigest,
            active: true,
            retry_schedule: WebhookRetrySchedule {
                max_attempts: 2,
                initial_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(5),
            },
        };
        let outbox_req = node.outbox_delivery_context();
        let clock = AtomicU64::new(1_700_000_000_000);
        let cfg = NotificationDispatchConfig {
            ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
            attempt_timeout: Duration::from_secs(5),
            send_allowance: 1,
        };
        let r1 = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &session(OPERATOR, "dispatch-503"),
                entry.delivery_key(),
                entry.destination(),
                vec![route.clone()],
                cfg.clone(),
                Default::default(),
                &|| Ok(clock.load(Ordering::Relaxed)),
            ))
            .unwrap();
        assert!(r1.dispatch.effect.is_none());
        clock.fetch_add(10_000, Ordering::Relaxed);
        let r2 = node
            .runtime()
            .block_on(node.dispatch_notification_outbox_in(
                &outbox_req,
                &session(OPERATOR, "dispatch-503"),
                entry.delivery_key(),
                entry.destination(),
                vec![route],
                cfg,
                Default::default(),
                &|| Ok(clock.load(Ordering::Relaxed)),
            ))
            .unwrap();
        assert_eq!(
            r2.dispatch.effect.as_ref().unwrap().state(),
            ObligationState::Escalated
        );

        let reqs = server.requests();
        assert_eq!(reqs.len(), 2);
        let k0 = extract_header(&reqs[0].headers, "X-FrankenGit-Idempotency-Key").unwrap();
        let k1 = extract_header(&reqs[1].headers, "X-FrankenGit-Idempotency-Key").unwrap();
        assert_eq!(k0, k1);
        // Verify HMAC-SHA256 signature on incoming push digest request.
        let ts = extract_header(&reqs[0].headers, "X-FrankenGit-Notification-Timestamp").unwrap();
        let sig =
            extract_header(&reqs[0].headers, "X-FrankenGit-Notification-Signature-256").unwrap();
        let expected_mac = hmac_sha256(
            secret.as_bytes(),
            format!("{ts}.{}", reqs[0].body).as_bytes(),
        );
        assert_eq!(sig, format!("sha256={}", lowercase_hex(&expected_mac)));

        let dlq = node
            .notification_route_store()
            .unwrap()
            .dead_letters()
            .list()
            .unwrap();
        assert_eq!(dlq.len(), 1);
        assert_eq!(dlq[0].attempts, 2);
        assert!(dlq[0].terminal_reason.contains("503"));
        node.shutdown().unwrap();
    }
}

#[test]
fn hidden_ref_redaction_refusal_twin_and_recipient_preference_evaluation_before_render() {
    let root = TempRoot::new("hidden-ref-twin");
    let server = LoopbackPushServer::start(vec![200, 200]);
    let secret = WebhookSecret::new(vec![0x55; 32]).unwrap();

    // 1. Initialize node and import three branches: main, embargo-secret, public-feature.
    let (mut node, _) = OneNode::init(root.node_config(GitHashAlgorithm::Sha1)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let source = root.0.join("source");
    fs::create_dir_all(source.join("refs/heads")).unwrap();
    fs::write(source.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        source.join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let tree = loose_git_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Tree,
        "tree",
        &[],
    );
    let main_oid = loose_git_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        "commit",
        &git_commit_bytes(tree, None, "base"),
    );
    let embargo_oid = loose_git_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        "commit",
        &git_commit_bytes(tree, Some(main_oid), "embargo"),
    );
    let public_oid = loose_git_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        "commit",
        &git_commit_bytes(tree, Some(main_oid), "public"),
    );
    fs::write(source.join("refs/heads/main"), format!("{main_oid}\n")).unwrap();
    fs::write(
        source.join("refs/heads/embargo-secret"),
        format!("{embargo_oid}\n"),
    )
    .unwrap();
    fs::write(
        source.join("refs/heads/public-feature"),
        format!("{public_oid}\n"),
    )
    .unwrap();
    let req = node.request_context();
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &source,
            OPERATOR,
            b"nb09-branches",
        ))
        .unwrap();

    // 2. Bob opens PR #1 on embargo-secret (will be hidden) and PR #2 on public-feature (visible twin).
    let open_pr1 = PullRequestCommand {
        number: PullRequestNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: PullRequestAction::Open,
        data: PullRequestData {
            source_ref: RefName::try_new(b"refs/heads/embargo-secret").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: embargo_oid,
            target_tip: main_oid,
            title: "EMB-SECRET-TOKEN-999".into(),
            body: "Confidential security advisory".into(),
        },
    };
    let open_pr2 = PullRequestCommand {
        number: PullRequestNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: PullRequestAction::Open,
        data: PullRequestData {
            source_ref: RefName::try_new(b"refs/heads/public-feature").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: public_oid,
            target_tip: main_oid,
            title: "PUBLIC-FEATURE-OK-111".into(),
            body: "Public improvement".into(),
        },
    };
    node.runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &session(BOB, "open-pr-1"),
            &open_pr1,
            Default::default(),
        ))
        .unwrap();
    node.runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &session(BOB, "open-pr-2"),
            &open_pr2,
            Default::default(),
        ))
        .unwrap();

    // 3. Alice subscribes to BOTH PR #1 and PR #2 BEFORE hidden-ref policy is applied.
    for pr_num in [1_u64, 2] {
        let cmd = NotificationCommand {
            target: NotificationTarget::PullRequest(PullRequestNumber::try_new(pr_num).unwrap()),
            expected_version: ExpectedVersion::NewStream,
            action: NotificationAction::SetMode(NotificationMode::Subscribed),
        };
        node.runtime()
            .block_on(node.admit_notification_durable_in(
                &req,
                &session(ALICE, &format!("sub-pr-{pr_num}")),
                &cmd,
                Default::default(),
            ))
            .unwrap();
    }

    // 4. Also create Issue #1 opened by Alice, muted by Alice, then commented on by Bob.
    node.runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &session(ALICE, "open-muted-issue"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Muted thread".into(),
                    body: "body".into(),
                    labels: vec![],
                },
            },
            Default::default(),
        ))
        .unwrap();
    node.runtime()
        .block_on(node.admit_notification_durable_in(
            &req,
            &session(ALICE, "mute-issue-1"),
            &NotificationCommand {
                target: NotificationTarget::Issue(IssueNumber::try_new(1).unwrap()),
                expected_version: ExpectedVersion::NewStream,
                action: NotificationAction::SetMode(NotificationMode::Muted),
            },
            Default::default(),
        ))
        .unwrap();
    node.runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &session(BOB, "comment-muted-issue"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
                action: IssueAction::Comment {
                    body: "SHOULD-NOT-SEND-MUTED".into(),
                },
            },
            Default::default(),
        ))
        .unwrap();

    // Shut down node cleanly, publish CURRENT HiddenRefPolicy hiding refs/heads/embargo-secret, and reopen!
    node.shutdown().unwrap();
    publish_hidden_ref_policy(&root.0.join("node"), &[b"refs/heads/embargo-secret"]);
    let mut node = OneNode::open_existing(root.node_config(GitHashAlgorithm::Sha1)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let req = node.request_context();
    let outbox_req = node.outbox_delivery_context();

    let outbox = node
        .runtime()
        .block_on(node.read_forge_outbox_snapshot_in(&req, 100, None))
        .unwrap();
    let find_entry = |needle: &str| {
        outbox
            .entries
            .iter()
            .find(|e| {
                let sel = node
                    .runtime()
                    .block_on(node.select_forge_delivery_in(
                        &req,
                        e.delivery_key(),
                        e.destination(),
                        None,
                    ))
                    .unwrap();
                format!("{:?}", sel.as_request().events).contains(needle)
            })
            .copied()
            .unwrap_or_else(|| panic!("missing outbox entry containing {needle}"))
    };
    let pr1_entry = find_entry("EMB-SECRET-TOKEN-999");
    let pr2_entry = find_entry("PUBLIC-FEATURE-OK-111");
    let muted_entry = find_entry("SHOULD-NOT-SEND-MUTED");

    let route = NotificationRouteRegistration {
        id: NotificationRouteId(31),
        recipient: ALICE,
        channel: NotificationChannel::PushDigestHttp(
            PushDigestConfig::new(&server.url(), SsrfPolicy::PERMISSIVE_FOR_TESTS, secret).unwrap(),
        ),
        mode: NotificationDeliveryMode::PushDigest,
        active: true,
        retry_schedule: WebhookRetrySchedule {
            max_attempts: 2,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
        },
    };
    let cfg = NotificationDispatchConfig {
        ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
        attempt_timeout: Duration::from_secs(5),
        send_allowance: 4,
    };

    // Verify current canonical hidden-ref policy is active after reopen BEFORE dispatching.
    let mat = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("materialize_admission_in after hidden-ref policy");
    assert!(
        mat.snapshot()
            .hidden_refs
            .hides(b"refs/heads/embargo-secret"),
        "reopened node must enforce stored HiddenRefPolicy"
    );

    // (a) Dispatch hidden-ref PR #1 -> MUST redact before render, 0 HTTP connections, canonical TerminallyFailed!
    let sel_pr1 = node
        .runtime()
        .block_on(node.select_forge_delivery_in(
            &req,
            pr1_entry.delivery_key(),
            pr1_entry.destination(),
            None,
        ))
        .expect("select pr1 delivery");
    let pre_eval = node
        .runtime()
        .block_on(node.evaluate_notification_for_route_in(
            &outbox_req,
            &route,
            &sel_pr1.as_request(),
            &|| Ok(()),
        ))
        .expect("evaluate_notification_for_route_in for hidden PR #1");
    assert!(matches!(
        pre_eval,
        fgit_forge::notification_delivery::OutboundEvaluation::Suppressed {
            reason: NotificationSuppressionReason::HiddenRefRedacted,
            ..
        }
    ));

    let r_hidden = node
        .runtime()
        .block_on(node.dispatch_notification_outbox_in(
            &outbox_req,
            &session(OPERATOR, "dispatch-hidden-pr1"),
            pr1_entry.delivery_key(),
            pr1_entry.destination(),
            vec![route.clone()],
            cfg.clone(),
            Default::default(),
            &|| Ok(1_700_000_000_000),
        ))
        .unwrap();
    assert_eq!(
        r_hidden.observations[0].suppressed,
        Some(NotificationSuppressionReason::HiddenRefRedacted)
    );
    assert_eq!(
        r_hidden.dispatch.effect.as_ref().unwrap().state(),
        ObligationState::TerminallyFailed
    );
    assert_eq!(
        server.connection_count(),
        0,
        "hidden-ref notification must NEVER open a socket or transmit bytes"
    );

    // (b) Dispatch muted Issue #1 -> MUST suppress before render, 0 HTTP connections, 0 extra dead letters!
    let r_muted = node
        .runtime()
        .block_on(node.dispatch_notification_outbox_in(
            &outbox_req,
            &session(OPERATOR, "dispatch-muted-issue1"),
            muted_entry.delivery_key(),
            muted_entry.destination(),
            vec![route.clone()],
            cfg.clone(),
            Default::default(),
            &|| Ok(1_700_000_001_000),
        ))
        .unwrap();
    assert_eq!(
        r_muted.observations[0].suppressed,
        Some(NotificationSuppressionReason::RecipientMuted)
    );
    assert_eq!(
        r_muted.dispatch.effect.as_ref().unwrap().state(),
        ObligationState::Acknowledged
    );
    assert_eq!(
        server.connection_count(),
        0,
        "muted recipient notification must NEVER open a socket or transmit bytes"
    );

    // (c) Dispatch near-identical visible PR #2 twin -> MUST deliver signed digest and settle Acknowledged!
    let r_visible = node
        .runtime()
        .block_on(node.dispatch_notification_outbox_in(
            &outbox_req,
            &session(OPERATOR, "dispatch-visible-pr2"),
            pr2_entry.delivery_key(),
            pr2_entry.destination(),
            vec![route],
            cfg,
            Default::default(),
            &|| Ok(1_700_000_002_000),
        ))
        .unwrap();
    assert_eq!(r_visible.observations[0].suppressed, None);
    assert_eq!(r_visible.observations[0].verdict, DeliveryVerdict::Accepted);
    assert_eq!(
        r_visible.dispatch.effect.as_ref().unwrap().state(),
        ObligationState::Acknowledged
    );
    let captured = server.requests();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].body.contains("PUBLIC-FEATURE-OK-111"));
    assert!(!captured[0].body.contains("EMB-SECRET-TOKEN-999"));
    assert!(!captured[0].body.contains("SHOULD-NOT-SEND-MUTED"));

    // Verify dead-letter entry for hidden ref never leaks the redacted title.
    let dlq = node
        .notification_route_store()
        .unwrap()
        .dead_letters()
        .list()
        .unwrap();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].terminal_reason, "hidden_ref_redacted");
    assert!(!dlq[0].terminal_reason.contains("EMB-SECRET-TOKEN-999"));
    node.shutdown().unwrap();
}
