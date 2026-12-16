#![forbid(unsafe_code)]
//! Live `OneNode` + TCP Smart HTTP V2 forge-position proofs pinned to an
//! independently authenticated authority head.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fgit_authority::{
    AuthorityLimits, HeadKey, IdempotencyKey, StoreInstanceId, authority_head_identity,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::HiddenRefPolicyBody;
use fgit_crypto::sha256_digest;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::{ExpectedVersion, IssueNumber};
use fgit_node::{
    GitDaemonServerLimits, GitDaemonServerReceipt, GitDaemonSessionTimeout, LoopbackReceiveSession,
    NodeConfig, OneNode, VerifiedForgePositionReadRefusal,
};
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::{
    AsciiSlug, DecisionOutcome, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, HeadGeneration,
    PrincipalId, RepositoryAuthorityHeadId, RepositoryId, RootLayoutVersion, TenantId, TxId,
};
use fgit_verified_read::{
    decode_verified_read_envelope_v2,
    forge_position::{
        MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES, verify_forge_position_against_head_while,
    },
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;
use fsqlite_types::cx::Cx as FsqliteCx;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const FOREIGN: PrincipalId = PrincipalId::from_bytes([0x52; 16]);
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-verified-forge-pos-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("scratch dir");
        Self(path)
    }

    fn config(&self, layout: RootLayoutVersion) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0x53; 16]),
            RepositoryId::from_bytes([0x54; 16]),
        )
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_root_layout(layout)
        .with_worker_threads(2)
        .with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(30)).expect("timeout"),
        )
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pin(node: &OneNode) -> RepositoryAuthorityHeadId {
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head authenticates");
    authority_head_identity(&selected.body().expect("head body")).expect("head id")
}

fn generation(node: &OneNode) -> u64 {
    node.runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head authenticates")
        .receipt()
        .generation()
        .get()
}

fn reopen(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).expect("reopen existing");
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head authenticates");
    node.bring_into_service(selected.receipt().generation())
        .expect("enters active service");
    node
}

fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}

fn query(head: RepositoryAuthorityHeadId, stream: AsciiSlug) -> String {
    format!(
        "/api/v1/source/verified-forge-position?stream_hex={}&expected_head={}",
        hex(stream.as_bytes()),
        head_token(head)
    )
}

fn write_credentials(node: &OneNode, path: &Path) {
    let token_row = |ch: char, principal: PrincipalId, scopes: &str| -> String {
        format!(
            "{} {principal} {scopes}\n",
            hex(&sha256_digest(ch.to_string().repeat(64).as_bytes()))
        )
    };
    let text = format!(
        "frankengit-http-credentials-v1 {} {} {}\n{}{}",
        TenantId::from_bytes([0x53; 16]),
        RepositoryId::from_bytes([0x54; 16]),
        node.repository_incarnation_id(),
        token_row('a', OWNER, "read"),
        token_row('b', FOREIGN, "receive,issues-read,issues-write"),
    );
    let tmp = path.with_extension("next");
    fs::write(&tmp, text).expect("write creds");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    fs::rename(tmp, path).expect("rename creds");
}

struct Endpoint {
    address: SocketAddr,
    route: String,
}

struct Server {
    client: Endpoint,
    worker: Option<JoinHandle<GitDaemonServerReceipt>>,
}

impl Server {
    fn start(node: OneNode, creds: &Path, count: usize, allow_source: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let client = Endpoint {
            address: listener.local_addr().expect("local addr"),
            route: String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec())
                .expect("utf8 route"),
        };
        let creds = creds.to_path_buf();
        let worker = thread::spawn(move || {
            let limits = GitDaemonServerLimits::try_new(count, 2).expect("limits");
            let receipt = if allow_source {
                node.serve_repository_http_with_source_bounded(
                    &listener,
                    limits,
                    &creds,
                    false,
                    false,
                    true,
                    false,
                    Duration::from_secs(5),
                )
            } else {
                node.serve_repository_http_with_credentials_file_bounded(
                    &listener,
                    limits,
                    &creds,
                    false,
                    false,
                    true,
                    Duration::from_secs(5),
                )
            };
            node.shutdown().expect("shutdown");
            receipt.expect("server receipt")
        });
        Self {
            client,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> GitDaemonServerReceipt {
        self.worker.take().expect("worker").join().expect("join")
    }
}

fn send_http(
    client: &Endpoint,
    target: &str,
    credential: char,
    extra: &str,
    method: &str,
) -> (u16, String, Vec<u8>) {
    let mut socket = TcpStream::connect(client.address).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    socket
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("write timeout");
    write!(
        socket,
        "{method} {}{target} HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {}\r\nConnection: close\r\n{extra}\r\n",
        client.route,
        credential.to_string().repeat(64)
    )
    .expect("write request");
    let mut bytes = Vec::new();
    socket
        .take(512 * 1024)
        .read_to_end(&mut bytes)
        .expect("read response");
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header split")
        + 4;
    let headers = String::from_utf8(bytes[..split].to_vec()).expect("utf8 headers");
    let status = headers
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("status u16");
    let length: usize = headers
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("content-length")
        .parse()
        .expect("content-length usize");
    assert_eq!(length, bytes.len() - split);
    (status, headers, bytes[split..].to_vec())
}

fn open_issue(node: &OneNode, number: u64, key: &[u8]) {
    let session = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(key.to_vec()).expect("idempotency key"),
    );
    let command = IssueCommand {
        number: IssueNumber::try_new(number).expect("issue number"),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: format!("Issue {number}"),
            body: format!("Body {number}"),
            labels: Vec::new(),
        },
    };
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &node.request_context(),
            &session,
            &command,
            Default::default(),
        ))
        .expect("issue admission succeeds");
    assert!(matches!(
        terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

#[test]
fn tcp_forge_position_membership_absence_hidden_gate_and_reopen_verify_against_pinned_head() {
    let scratch = Scratch::new();
    let config = scratch.config(RootLayoutVersion::AuthorityBoundForgePositionMerkleV2);
    let (mut node, _) = OneNode::init(config.clone()).expect("init node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("active");

    open_issue(&node, 1, b"http-fp-issue-1");
    open_issue(&node, 3, b"http-fp-issue-3");

    let expected = pin(&node);
    let before = generation(&node);
    let issue_1 = AsciiSlug::from_static("issue/1");
    let issue_3 = AsciiSlug::from_static("issue/3");
    let issue_0 = AsciiSlug::from_static("issue/0");
    let issue_2 = AsciiSlug::from_static("issue/2");
    let issue_9 = AsciiSlug::from_static("issue/9");

    // Direct OneNode API refuses nonempty RefVisibility BEFORE lookup.
    let mut hidden = RefVisibility::new();
    hidden
        .push_rule(b"refs/heads/private", &WireLimits::default())
        .expect("rule");
    assert!(matches!(
        node.runtime().block_on(node.verified_forge_position_in(
            &node.request_context(),
            &hidden,
            issue_1,
            expected,
        )),
        Err(VerifiedForgePositionReadRefusal::ForgePositionUnavailable)
    ));

    let creds = scratch.0.join("credentials");
    write_credentials(&node, &creds);
    let server = Server::start(node, &creds, 13, true);
    let mut retained = None;
    for (stream, expected_present) in [
        (issue_1, true),
        (issue_3, true),
        (issue_0, false),
        (issue_2, false),
        (issue_9, false),
    ] {
        let (status, headers, bytes) =
            send_http(&server.client, &query(expected, stream), 'a', "", "GET");
        assert_eq!(status, 200, "{headers} {}", String::from_utf8_lossy(&bytes));
        assert!(headers.contains("Content-Type: application/vnd.frankengit.verified-read-v2\r\n"));
        assert!(headers.contains("Cache-Control: no-store\r\n"));
        assert!(bytes.len() <= MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES);
        let decoded = decode_verified_read_envelope_v2(&bytes, Default::default()).expect("decode");
        let verified =
            verify_forge_position_against_head_while(expected, stream, &decoded, &|| true)
                .expect("offline verification succeeds");
        assert_eq!(verified.stream, stream);
        assert_eq!(verified.entry.is_some(), expected_present);
        if let Some(entry) = verified.entry {
            assert_eq!(entry.successor_position(), 1);
            assert_eq!(entry.event_count(), 1);
        }
        if stream == issue_1 {
            retained = Some(bytes.clone());
        }
        let mut tampered = bytes;
        *tampered.last_mut().expect("non-empty frame") ^= 1;
        assert!(
            decode_verified_read_envelope_v2(&tampered, Default::default())
                .ok()
                .and_then(|env| {
                    verify_forge_position_against_head_while(expected, stream, &env, &|| true).ok()
                })
                .is_none(),
            "flipped wire bit must never verify"
        );
    }

    let target = query(expected, issue_1);
    // Token without read grant is forbidden (403).
    let denied = send_http(&server.client, &target, 'b', "", "GET");
    assert_eq!(denied.0, 403);
    assert!(decode_verified_read_envelope_v2(&denied.2, Default::default()).is_err());

    // Wrong expected_head -> 409 Conflict.
    let wrong_head = target.replace(
        &head_token(expected),
        &format!(
            "alg:{}:{}",
            expected.as_internal_object_id().algorithm().code_point(),
            "00".repeat(32)
        ),
    );
    assert_eq!(
        send_http(&server.client, &wrong_head, 'a', "", "GET").0,
        409
    );

    // Invalid stream (uppercase rejected by AsciiSlug) -> 400.
    let bad_stream = format!(
        "/api/v1/source/verified-forge-position?stream_hex={}&expected_head={}",
        hex(b"ISSUE/1"),
        head_token(expected)
    );
    assert_eq!(
        send_http(&server.client, &bad_stream, 'a', "", "GET").0,
        400
    );

    // Idempotency-Key on read -> 400.
    assert_eq!(
        send_http(
            &server.client,
            &target,
            'a',
            "Idempotency-Key: no-write\r\n",
            "GET"
        )
        .0,
        400
    );

    // POST -> 405.
    assert_eq!(send_http(&server.client, &target, 'a', "", "POST").0, 405);

    // Unknown field -> 400.
    assert_eq!(
        send_http(
            &server.client,
            &(target.clone() + "&extra=1"),
            'a',
            "",
            "GET"
        )
        .0,
        400
    );

    // Non-canonical uppercase hex -> 400.
    let upper_hex = format!(
        "/api/v1/source/verified-forge-position?stream_hex=69737375652F31&expected_head={}",
        head_token(expected)
    );
    assert_eq!(send_http(&server.client, &upper_hex, 'a', "", "GET").0, 400);

    // Missing expected_head -> 400.
    let missing_head = target.split("&expected_head=").next().expect("prefix");
    assert_eq!(
        send_http(&server.client, missing_head, 'a', "", "GET").0,
        400
    );

    server.finish();

    // Reopen preserves generation, head pin, and exact canonical proof bytes.
    let node = reopen(&config);
    assert_eq!(generation(&node), before);
    assert_eq!(pin(&node), expected);
    let reopened = Server::start(node, &creds, 1, true);
    let reply = send_http(&reopened.client, &target, 'a', "", "GET");
    assert_eq!(reply.0, 200);
    assert_eq!(reply.2, retained.expect("retained bytes"));
    reopened.finish();
}

#[test]
fn unsupported_layouts_and_disabled_source_refuse_verified_forge_position_without_migration() {
    let stream = AsciiSlug::from_static("issue/1");
    for (layout, allow_source) in [
        (RootLayoutVersion::LegacyWholeBody, true),
        (RootLayoutVersion::RefStateMerkleV2, true),
        (RootLayoutVersion::RefStateAndObjectClosureMerkleV2, true),
        (RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2, true),
        (
            RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
            false,
        ),
    ] {
        let scratch = Scratch::new();
        let config = scratch.config(layout);
        let (mut node, _) = OneNode::init(config.clone()).expect("init node");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("active");
        let expected = pin(&node);
        let before = generation(&node);
        let creds = scratch.0.join("credentials");
        write_credentials(&node, &creds);
        let server = Server::start(node, &creds, 1, allow_source);
        let (status, _, bytes) =
            send_http(&server.client, &query(expected, stream), 'a', "", "GET");
        assert_eq!(status, if allow_source { 409 } else { 403 });
        assert!(decode_verified_read_envelope_v2(&bytes, Default::default()).is_err());
        server.finish();

        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        assert_eq!(pin(&node), expected);
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn canonical_hidden_ref_policy_and_cancelled_request_refuse_forge_position_proofs_uniformly() {
    let scratch = Scratch::new();
    let config = scratch.config(RootLayoutVersion::AuthorityBoundForgePositionMerkleV2);
    let (mut node, _) = OneNode::init(config.clone()).expect("init node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("active");

    open_issue(&node, 1, b"http-fp-hidden-issue-1");
    let prior = pin(&node);
    let issue_1 = AsciiSlug::from_static("issue/1");
    let issue_2 = AsciiSlug::from_static("issue/2");

    // Cooperative cancellation before lookup returns Cancelled.
    let cancelled_ctx = node.request_context();
    cancelled_ctx.cancel();
    assert!(matches!(
        node.runtime().block_on(node.verified_forge_position_in(
            &cancelled_ctx,
            &RefVisibility::new(),
            issue_1,
            prior,
        )),
        Err(VerifiedForgePositionReadRefusal::Cancelled)
    ));

    // Publish a canonical hidden-ref policy (even one matching no current ref).
    node.shutdown().expect("shutdown before policy publication");
    {
        let runtime = RuntimeProfile::production(1).build().expect("runtime");
        {
            let cx = FsqliteCx::new();
            cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
            let mut store = runtime
                .block_on(FsqliteAuthorityStore::open(
                    &cx,
                    scratch
                        .0
                        .join("node")
                        .join("authority.fsqlite")
                        .to_str()
                        .expect("utf8 path")
                        .to_owned(),
                    StoreInstanceId::from_raw(1),
                    AuthorityLimits::default(),
                ))
                .expect("open authority store");
            let mut head_bytes = b"frankengit/node/head/".to_vec();
            head_bytes.extend_from_slice(RepositoryId::from_bytes([0x54; 16]).as_bytes());
            let head_key = HeadKey::new(head_bytes).expect("head key");
            let policy = HiddenRefPolicyBody {
                rules: vec![b"refs/private/nonexistent".to_vec()],
            };
            let tx_id = TxId::from_digest(
                DigestAlgorithmId::try_new(2).expect("sha256"),
                fgit_types::CANONICAL_CODEC_VERSION,
                DigestBytes::try_new(&[0x79; 32]).expect("tx digest"),
            );
            runtime
                .block_on(
                    fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                        &store,
                        &cx,
                        &head_key,
                        TenantId::from_bytes([0x53; 16]),
                        Some(&policy),
                        tx_id,
                    ),
                )
                .expect("publish hidden ref policy");
            runtime.block_on(store.close(&cx)).expect("close store");
        }
        assert!(runtime.join_root(Duration::from_secs(5)));
    }
    let node = reopen(&config);
    let current = pin(&node);
    let before = generation(&node);

    let creds = scratch.0.join("credentials-hidden");
    write_credentials(&node, &creds);
    let server = Server::start(node, &creds, 4, true);

    let baseline = send_http(&server.client, &query(current, issue_1), 'a', "", "GET");
    assert_eq!(baseline.0, 404);
    assert!(decode_verified_read_envelope_v2(&baseline.2, Default::default()).is_err());

    // Present stream, absent stream, current head, and prior head must all
    // yield byte-identical 404 responses under any canonical hidden-ref rule.
    for (head, stream) in [(current, issue_2), (prior, issue_1), (prior, issue_2)] {
        let observed = send_http(&server.client, &query(head, stream), 'a', "", "GET");
        assert_eq!(
            observed, baseline,
            "canonical hidden-ref policy must not distinguish membership, absence, or head pin"
        );
    }
    server.finish();

    let node = reopen(&config);
    assert_eq!(generation(&node), before);
    node.shutdown().expect("shutdown");
}
