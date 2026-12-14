//! Live loopback HTTP issuance followed by account access and a real Git push.
//! The listener reads private operator key files and authenticates each later
//! request against canonical state; no static HTTP bearer grant is installed.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{
    DsseEd25519SigningKey, GitObjectKind, git_object_id, sha1_digest, sha256_digest,
};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, PrincipalTokenNumber};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::smart_http::{BodyDecoder, BodyFraming, HttpLimits};
use fgit_wire::{Packet, WireLimits, encode_packets};

use super::*;
use crate::account_export::format::{JsonValue, parse_json};
use crate::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use crate::{LoopbackReceiveSession, NodeConfig, OneNode};

const TENANT: TenantId = TenantId::from_bytes([0xc1; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0xc2; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0xc3; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xc4; 16]);
const ROUTE: &str = "/alice/plane-credentials.git";
const PLANE: &str = "/alice/plane-credentials.git/api/v1/plane/intent";
const ACCOUNT: &str = "/alice/plane-credentials.git/api/v1/account";
const DISCOVERY: &str = "/alice/plane-credentials.git/info/refs?service=git-upload-pack";
const BRANCH: &str = "refs/heads/plane-first-push";
const SENDER: &str = "http-credential-tests";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let root = std::env::temp_dir().join(format!(
            "fg-plane-http-credentials-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn admin(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        ADMIN,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn initialize(config: NodeConfig) -> OneNode {
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let request = node.request_context();
    let protection = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &admin("plane-http-policy"),
            &ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: protection.policy_epoch,
                protection: ReviewProtection {
                    administrators: vec![ADMIN],
                    branches: Vec::new(),
                    ref_policy: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &admin("plane-http-create-alice"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    let (_, outcome) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &request,
            &admin("plane-http-owner"),
            REPOSITORY,
            AccountNumber::FIRST,
            ROUTE.to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    // Canonical ownership without a visibility override is private by default.
    node
}

struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), String>>>,
}

impl Server {
    fn start(node: OneNode) -> Self {
        let route = HttpRepositoryRoute::try_new_canonical(
            ROUTE.to_owned(),
            &node,
            HttpRepositoryServices {
                receive: true,
                issues: false,
                outcomes: true,
                pulls: false,
                source: true,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let result =
                node.serve_http_repositories_until_stopped(&listener, 2, vec![route], &|| {
                    Ok(stop_worker.load(Ordering::Acquire))
                });
            let cleanup = node.shutdown();
            result.map_err(|error| error.to_string())?;
            cleanup.map_err(|error| error.to_string())?;
            Ok(())
        });
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }

    fn finish(mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker
            .take()
            .unwrap()
            .join()
            .unwrap()
            .expect("HTTP requests and node drained");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Response {
    fn json(&self) -> JsonValue {
        parse_json(&self.body).expect("response is strict JSON")
    }

    fn assert_no_store(&self) {
        assert!(
            self.head
                .lines()
                .any(|line| line.eq_ignore_ascii_case("cache-control: no-store"))
        );
    }
}

fn http(
    server: &Server,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &str,
    body: &[u8],
) -> Response {
    let mut connection = TcpStream::connect(server.address).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    connection
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let authorization = bearer.map_or_else(String::new, |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    let content_type =
        content_type.map_or_else(String::new, |kind| format!("Content-Type: {kind}\r\n"));
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{authorization}{content_type}{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        server.address.port(),
        body.len(),
    );
    connection.write_all(head.as_bytes()).unwrap();
    connection.write_all(body).unwrap();
    connection.flush().unwrap();
    let mut raw = Vec::new();
    (&mut connection)
        .take(1024 * 1024)
        .read_to_end(&mut raw)
        .unwrap();
    let split = raw
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("complete HTTP response");
    let head = std::str::from_utf8(&raw[..split]).unwrap().to_owned();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let wire_body = &raw[split + 4..];
    let body = if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        let mut decoder = BodyDecoder::new(BodyFraming::Chunked, HttpLimits::default()).unwrap();
        let mut body = Vec::new();
        let mut cursor = 0;
        while cursor < wire_body.len() {
            let step = decoder.push(&wire_body[cursor..]).unwrap();
            assert!(step.consumed > 0);
            cursor += step.consumed;
            body.extend_from_slice(step.data);
        }
        decoder.finish().unwrap();
        body
    } else {
        wire_body.to_vec()
    };
    Response { status, head, body }
}

fn plane(server: &Server, frame: &[u8]) -> Response {
    http(
        server,
        "POST",
        PLANE,
        None,
        Some(PLANE_MESSAGE_PAYLOAD_TYPE),
        "",
        frame,
    )
}

fn frame(
    signing: &DsseEd25519SigningKey,
    kind: PlaneIntentKind,
    sequence: u64,
    issued_at: u64,
    body: Vec<u8>,
) -> Vec<u8> {
    PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        sequence,
        issued_at: issued_at.saturating_sub(1),
        expires_at: issued_at + 240,
        intent_kind: kind.wire_name().to_owned(),
        intent_body: body,
        staged_file: None,
    }
    .sign_frame(signing)
    .unwrap()
}

fn issued_token(response: &Response, kind: &str, sequence: u64) -> String {
    assert_eq!(response.status, 200, "{}", response.head);
    response.assert_no_store();
    let json = response.json();
    let envelope = json.as_object().unwrap();
    assert_eq!(
        envelope["schema"].as_str(),
        Some(PLANE_CHANNEL_RESPONSE_SCHEMA)
    );
    assert_eq!(envelope["outcome"].as_str(), Some("accepted"));
    assert_eq!(envelope["sequence"].as_u64(), Some(sequence));
    let credential = envelope["credential"].as_object().unwrap();
    assert_eq!(credential["kind"].as_str(), Some(kind));
    assert_eq!(credential["account_number"].as_u64(), Some(1));
    assert_eq!(
        credential["principal_id"].as_str().unwrap(),
        ALICE.to_string()
    );
    credential["token"].as_str().unwrap().to_owned()
}

fn assert_refusal_without_secret(response: &Response, status: u16, cause: &str, secrets: &[&str]) {
    assert_eq!(response.status, status, "{}", response.head);
    response.assert_no_store();
    let json = response.json();
    let envelope = json.as_object().unwrap();
    assert_eq!(envelope["outcome"].as_str(), Some("refused"));
    assert_eq!(envelope["refusal_cause"].as_str(), Some(cause));
    assert!(!envelope.contains_key("credential"));
    assert!(!envelope.contains_key("token"));
    for secret in secrets {
        assert!(
            !response
                .body
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes())
        );
    }
}

fn assert_accepted_without_secret(response: &Response, secrets: &[&str]) {
    assert_eq!(response.status, 200, "{}", response.head);
    response.assert_no_store();
    let json = response.json();
    let envelope = json.as_object().unwrap();
    assert_eq!(envelope["outcome"].as_str(), Some("accepted"));
    assert!(!envelope.contains_key("credential"));
    for secret in secrets {
        assert!(
            !response
                .body
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes())
        );
    }
}

fn object_header(kind: u8, size: usize) -> Vec<u8> {
    let mut remaining = size >> 4;
    let mut first = (kind << 4) | u8::try_from(size & 15).unwrap();
    if remaining != 0 {
        first |= 128;
    }
    let mut header = vec![first];
    while remaining != 0 {
        let mut byte = u8::try_from(remaining & 127).unwrap();
        remaining >>= 7;
        if remaining != 0 {
            byte |= 128;
        }
        header.push(byte);
    }
    header
}

fn stored_zlib(body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut bytes = vec![0x78, 0x01, 0x01];
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&(!length).to_le_bytes());
    bytes.extend_from_slice(body);
    let (a, b) = body.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    bytes.extend_from_slice(&((b << 16) | a).to_be_bytes());
    bytes
}

fn first_push(format: GitHashAlgorithm) -> (GitOid, Vec<u8>) {
    let blob = b"the signed plane PAT made this first push\n".to_vec();
    let blob_id = git_object_id(format, GitObjectKind::Blob, &blob);
    let mut tree = b"100644 README\0".to_vec();
    tree.extend_from_slice(blob_id.as_bytes());
    let tree_id = git_object_id(format, GitObjectKind::Tree, &tree);
    let commit = format!("tree {tree_id}\nauthor Alice <alice@example.test> 1 +0000\ncommitter Alice <alice@example.test> 1 +0000\n\nFirst plane credential push\n").into_bytes();
    let commit_id = git_object_id(format, GitObjectKind::Commit, &commit);
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x03".to_vec();
    for (kind, body) in [(1, &commit), (2, &tree), (3, &blob)] {
        pack.extend_from_slice(&object_header(kind, body.len()));
        pack.extend_from_slice(&stored_zlib(body));
    }
    let checksum = match format {
        GitHashAlgorithm::Sha1 => sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => sha256_digest(&pack).to_vec(),
    };
    pack.extend_from_slice(&checksum);
    let zero = "0".repeat(commit_id.as_bytes().len() * 2);
    let mut payload = encode_packets(
        &[
            Packet::Data(
                format!(
                    "{zero} {commit_id} {BRANCH}\0report-status object-format={}\n",
                    format.as_str()
                )
                .into_bytes(),
            ),
            Packet::Flush,
        ],
        &WireLimits::default(),
    )
    .unwrap();
    payload.extend_from_slice(&pack);
    (commit_id, payload)
}

#[test]
fn live_plane_credentials_open_private_account_and_publish_git_then_revoke_without_mint_key() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let signing = DsseEd25519SigningKey::from_seed([0xd1; 32]);
        let mint_key = PlaneCredentialKey::from_seed([0xd2; 32]).unwrap();
        let keys_path = scratch.0.join("plane-keys");
        let mint_path = scratch.0.join("credential-key");
        let key_time = now();
        private_file(&keys_path, format!(
            "frankengit-plane-keys-v1 {TENANT} {REPOSITORY}\n{SENDER} {} {} {} start_account_session,create_account_token,revoke_account_token,end_account_session\n",
            hex_32(signing.verifying_key().as_bytes()), key_time.saturating_sub(60), key_time + 7200,
        ).as_bytes());
        private_file(
            &mint_path,
            format!("frankengit-plane-credential-key-v1\n{}\n", "d2".repeat(32)).as_bytes(),
        );
        let config = NodeConfig::new(scratch.0.join("repository"), TENANT, REPOSITORY)
            .with_object_format(format)
            .with_plane_channel(PlaneChannelConfig {
                keys_file: keys_path,
                staging_root: None,
                credential_key_file: Some(mint_path.clone()),
            });
        let server = Server::start(initialize(config.clone()));
        let timestamp = now();
        assert_eq!(
            http(&server, "GET", DISCOVERY, None, None, "", b"").status,
            401
        );
        assert_eq!(
            http(&server, "GET", ACCOUNT, None, None, "", b"").status,
            401
        );

        let session_frame = frame(
            &signing,
            PlaneIntentKind::StartAccountSession,
            1,
            timestamp,
            StartAccountSessionIntent {
                actor: ALICE,
                account_number: AccountNumber::FIRST,
                expected_version: AggregateVersion::FIRST,
                session_id: 1,
                strength_tag: 2,
                issued_at: timestamp,
                expires_at: timestamp + 3600,
                label: "real HTTP session".to_owned(),
                credential_key_id: mint_key.key_id(),
            }
            .encode()
            .unwrap(),
        );
        let session = issued_token(&plane(&server, &session_frame), "account_session", 1);
        assert!(crate::account_records::valid_account_session_token(
            session.as_bytes()
        ));
        assert_refusal_without_secret(
            &plane(&server, &session_frame),
            409,
            "replayed",
            &[&session],
        );
        let account = http(&server, "GET", ACCOUNT, Some(&session), None, "", b"");
        assert_eq!(account.status, 200);
        let account_json = account.json();
        assert_eq!(
            account_json.as_object().unwrap()["principal_id"]
                .as_str()
                .unwrap(),
            ALICE.to_string()
        );
        assert_eq!(
            account_json.as_object().unwrap()["active_sessions"].as_u64(),
            Some(1)
        );

        let pat_frame = frame(
            &signing,
            PlaneIntentKind::CreateAccountToken,
            2,
            timestamp,
            CreateAccountTokenIntent {
                actor: ALICE,
                account_number: AccountNumber::FIRST,
                token_number: PrincipalTokenNumber::FIRST,
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(timestamp + 3600),
                label: "real HTTP git client".to_owned(),
                credential_key_id: mint_key.key_id(),
            }
            .encode()
            .unwrap(),
        );
        let pat = issued_token(&plane(&server, &pat_frame), "personal_access_token", 2);
        assert!(crate::identity_records::valid_principal_token(
            pat.as_bytes()
        ));
        assert_refusal_without_secret(
            &plane(&server, &pat_frame),
            409,
            "replayed",
            &[&session, &pat],
        );
        assert_eq!(
            http(&server, "GET", DISCOVERY, Some(&pat), None, "", b"").status,
            200
        );

        let (commit, push_body) = first_push(format);
        let push = http(
            &server,
            "POST",
            &format!("{ROUTE}/git-receive-pack"),
            Some(&pat),
            Some("application/x-git-receive-pack-request"),
            "Idempotency-Key: plane-pat-first-push\r\n",
            &push_body,
        );
        assert_eq!(push.status, 200, "{}", push.head);
        assert!(
            push.body
                .windows(b"unpack ok".len())
                .any(|bytes| bytes == b"unpack ok")
        );
        let accepted_ref = format!("ok {BRANCH}");
        assert!(
            push.body
                .windows(accepted_ref.len())
                .any(|bytes| bytes == accepted_ref.as_bytes())
        );
        let advertised = http(&server, "GET", DISCOVERY, Some(&pat), None, "", b"");
        assert_eq!(advertised.status, 200);
        assert!(
            advertised
                .body
                .windows(BRANCH.len())
                .any(|bytes| bytes == BRANCH.as_bytes())
        );

        // Removing minting custody cannot disable revocation or account logout.
        let offline_key = scratch.0.join("credential-key-offline");
        fs::rename(&mint_path, &offline_key).unwrap();
        let revoke_frame = frame(
            &signing,
            PlaneIntentKind::RevokeAccountToken,
            3,
            timestamp,
            RevokeAccountTokenIntent {
                actor: ALICE,
                account_number: AccountNumber::FIRST,
                token_number: PrincipalTokenNumber::FIRST,
                expected_version: AggregateVersion::FIRST,
                reason: "remove HTTP client".to_owned(),
            }
            .encode()
            .unwrap(),
        );
        assert_accepted_without_secret(&plane(&server, &revoke_frame), &[&session, &pat]);
        assert_refusal_without_secret(
            &plane(&server, &revoke_frame),
            409,
            "replayed",
            &[&session, &pat],
        );
        assert_eq!(
            http(&server, "GET", DISCOVERY, Some(&pat), None, "", b"").status,
            401
        );
        assert_eq!(
            http(&server, "GET", ACCOUNT, Some(&session), None, "", b"").status,
            200
        );
        let logout_frame = frame(
            &signing,
            PlaneIntentKind::EndAccountSession,
            4,
            timestamp,
            AccountPlaneIntent {
                actor: ALICE,
                command: AccountCommand {
                    number: AccountNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(2).unwrap(),
                    ),
                    action: AccountAction::EndSession {
                        session_id: 1,
                        reason: "leave browser".to_owned(),
                    },
                },
            }
            .encode()
            .unwrap(),
        );
        assert_accepted_without_secret(&plane(&server, &logout_frame), &[&session, &pat]);
        assert_eq!(
            http(&server, "GET", ACCOUNT, Some(&session), None, "", b"").status,
            401
        );
        server.finish();

        let mut reopened = OneNode::open_existing(config).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        let materialized = reopened
            .runtime()
            .block_on(reopened.materialize_admission())
            .unwrap();
        assert_eq!(
            materialized
                .snapshot()
                .refs
                .get(&RefName::try_new(BRANCH.as_bytes()).unwrap()),
            Some(&commit)
        );
        let request = reopened.request_context();
        let tokens = reopened
            .runtime()
            .block_on(reopened.read_principal_tokens_in(&request))
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert!(!tokens[0].is_active());
        assert_eq!(
            reopened
                .runtime()
                .block_on(reopened.read_plane_high_water_in(&request, SENDER))
                .unwrap(),
            Some(4)
        );
        reopened.shutdown().unwrap();
    }
}
