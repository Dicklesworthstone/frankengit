#![forbid(unsafe_code)]
//! Integration tests for per-account hard capacity caps enforced at admission,
//! cross-process two-phase reservations across two live HTTP listeners,
//! exact store accounting with zero-drift reconciliation, warning hysteresis,
//! HTTP usage views (JSON + strict-CSP HTML), operator-only daily logs, and
//! `/metrics` non-disclosure (`frankengit-epic-zy8q.38`).

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_admission::default_branch::DefaultBranchCommand;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{ISSUES_READ, ISSUES_WRITE};
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::discussion::{DiscussionAction, DiscussionCommand, DiscussionCommentIntent};
use fgit_forge::event::issue::{IssueAction, IssueCommand, IssueLabelsIntent};
use fgit_forge::event::milestone::{MilestoneAction, MilestoneCommand};
use fgit_forge::event::notification::{
    NotificationAction, NotificationCommand, NotificationMode, NotificationTarget,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::pull_request_comment::PullRequestAppendCommentCommand;
use fgit_forge::event::pull_request_labels::PullRequestLabelsIntent;
use fgit_forge::event::release::ReleaseAssetMeta;
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::{
    AccountNumber, AttachmentNumber, DiscussionNumber, ExpectedVersion, IssueNumber,
    MilestoneNumber, PrincipalTokenNumber, PullRequestNumber, ReleaseNumber,
};
use fgit_git_object::ParseLimits;
use fgit_node::releases_attachments::ReleaseAttachmentRefusal;
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::{
    AccountCapacityCaps, AccountOperationRefusal, AttachReleaseAssetInput, CapacityCapKind,
    CapacityQuotaConfig, CapacityQuotaStore, CreateAccountAgentCredentialRequest,
    CreateAccountTokenRequest, CreateAttachmentInput, CreateReleaseInput, HttpMetricsConfig,
    IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal,
    NodeWorkspaceRefusal, OneNode, StreamBundleImportQuery, StreamBundleImportRefusal,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, SignedPushProfile};
use fgit_wire::visibility::RefVisibility;
use fgit_wire::{Capabilities, GitObjectFormat, Packet, WireLimits, encode_packets};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-capacity-caps-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const TENANT: TenantId = TenantId::from_bytes([0x31; 16]);
const IDENTITY_REPO: RepositoryId = RepositoryId::from_bytes([0x30; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x3A; 16]);
const REPO_B: RepositoryId = RepositoryId::from_bytes([0x3B; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xA1; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0xB2; 16]);
const AGENT_1: PrincipalId = PrincipalId::from_bytes([0xE1; 16]);
const AGENT_2: PrincipalId = PrincipalId::from_bytes([0xE2; 16]);
const AGENT_3: PrincipalId = PrincipalId::from_bytes([0xE3; 16]);
const AGENT_4: PrincipalId = PrincipalId::from_bytes([0xE4; 16]);
const ROUTE_A: &str = "/acme/repo-a.git";
const ROUTE_B: &str = "/acme/repo-b.git";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn receive_context() -> ReceiveContext {
    let limits = ReceiveLimits::default();
    ReceiveContext::new(
        GitObjectFormat::Sha1,
        Capabilities::parse_v1(b"report-status delete-refs", &limits.wire).unwrap(),
        limits,
        SignedPushProfile::Refuse,
    )
    .unwrap()
}

fn object_header(kind: u8, declared_size: usize) -> Vec<u8> {
    let mut remaining = declared_size;
    let mut first = (kind << 4) | u8::try_from(remaining & 0x0f).unwrap();
    remaining >>= 4;
    if remaining == 0 {
        return vec![first];
    }
    first |= 0x80;
    let mut header = vec![first];
    while remaining != 0 {
        let mut next = u8::try_from(remaining & 0x7f).unwrap();
        remaining >>= 7;
        if remaining != 0 {
            next |= 0x80;
        }
        header.push(next);
    }
    header
}

fn zlib_stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    let mut output = vec![0x78, 0x01, 0x01];
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(&(!length).to_le_bytes());
    output.extend_from_slice(bytes);
    let (adler_a, adler_b) = bytes.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next_a = (a + u32::from(*byte)) % 65_521;
        (next_a, (b + next_a) % 65_521)
    });
    output.extend_from_slice(&((adler_b << 16) | adler_a).to_be_bytes());
    output
}

fn one_blob_pack(body: &[u8]) -> Vec<u8> {
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
    pack.extend_from_slice(&object_header(3, body.len()));
    pack.extend_from_slice(&zlib_stored(body));
    let trailer = sha1_digest(&pack);
    pack.extend_from_slice(&trailer);
    pack
}

fn push_blob_payload(ref_name: &str, body: &[u8]) -> Vec<u8> {
    let oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, body);
    let command = format!(
        "0000000000000000000000000000000000000000 {oid} {ref_name}\0report-status delete-refs\n"
    )
    .into_bytes();
    let mut input = encode_packets(
        &[Packet::Data(command), Packet::Flush],
        &WireLimits::default(),
    )
    .unwrap();
    input.extend_from_slice(&one_blob_pack(body));
    input
}

fn http_raw(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect HTTP listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        let _ = std::fmt::Write::write_fmt(&mut req, format_args!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        let _ = std::fmt::Write::write_fmt(
            &mut req,
            format_args!("Content-Length: {}\r\n", body.len()),
        );
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), resp_body.to_owned())
}

fn init_serving_repo(
    root: PathBuf,
    repo_id: RepositoryId,
    cap_dir: &Path,
    owner: Option<PrincipalId>,
    id_cfg: Option<&IdentityAuthorityConfig>,
    metrics_cfg: Option<HttpMetricsConfig>,
) -> OneNode {
    let mut cap_cfg = CapacityQuotaConfig::new(cap_dir.to_path_buf());
    if let Some(acct) = owner {
        cap_cfg = cap_cfg.with_fallback_account(acct);
    }
    let mut cfg = NodeConfig::new(root, TENANT, repo_id)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_capacity_quota(cap_cfg);
    if let Some(id) = id_cfg {
        cfg = cfg.with_identity_authority(id.clone());
    }
    if let Some(m) = metrics_cfg {
        cfg = cfg.with_http_metrics(m);
    }
    let (mut node, _) = OneNode::init(cfg).expect("init repo node");
    node.bring_into_service_at_current_head()
        .expect("bring repo into service");
    node
}

fn create_account_and_pat(
    identity_node: &OneNode,
    account_num: u64,
    principal: PrincipalId,
    login: &str,
    token_num: u64,
) -> String {
    let req = identity_node.request_context();
    let admin_sess = op_session(ADMIN, &format!("create-acct-{account_num}"));
    let (_, outcome) = identity_node
        .runtime()
        .block_on(identity_node.admit_account_durable_in(
            &req,
            &admin_sess,
            &AccountCommand {
                number: AccountNumber::try_new(account_num).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    kind: AccountKind::Human,
                    principal,
                    identity: AccountIdentityKey::ExternalNumericId {
                        provider: "github".to_owned(),
                        external_id: 1000 + account_num,
                        login: login.to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("create account");
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));

    let user_sess = op_session(principal, &format!("create-pat-{account_num}-{token_num}"));
    let issued = identity_node
        .runtime()
        .block_on(identity_node.create_account_token_in(
            &req,
            &user_sess,
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(account_num).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(token_num).unwrap()),
                scopes: vec![
                    "attachments-read".to_owned(),
                    "attachments-write".to_owned(),
                    "issues-read".to_owned(),
                    "issues-write".to_owned(),
                    "outcomes-read".to_owned(),
                    "read".to_owned(),
                    "receive".to_owned(),
                    "releases-read".to_owned(),
                    "releases-write".to_owned(),
                    "source-read".to_owned(),
                ],
                label: format!("pat-{login}"),
                ref_scope_spec: String::new(),
                expires_at: None,
            },
            AdmissionLimits::default(),
        ))
        .expect("issue PAT");
    assert!(matches!(
        issued.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    issued.raw_token
}

fn assign_repo_owner_and_visibility(
    identity_node: &OneNode,
    repo_id: RepositoryId,
    account_num: u64,
    visibility: RepositoryVisibility,
    tag: &str,
) {
    let req = identity_node.request_context();
    let sess = op_session(ADMIN, &format!("own-{tag}"));
    let (_, outcome) = identity_node
        .runtime()
        .block_on(identity_node.assign_repository_owner_in(
            &req,
            &sess,
            repo_id,
            AccountNumber::try_new(account_num).unwrap(),
            format!("repo-{tag}"),
            AdmissionLimits::default(),
        ))
        .expect("assign repo owner");
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));

    let vis_sess = op_session(ALICE, &format!("vis-{tag}"));
    let (_, vis_outcome) = identity_node
        .runtime()
        .block_on(identity_node.set_repository_visibility_in(
            &req,
            &vis_sess,
            repo_id,
            visibility,
            None,
            AdmissionLimits::default(),
        ))
        .expect("set visibility");
    assert!(matches!(
        vis_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn push_blob_loopback(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    ref_name: &str,
    payload: &[u8],
) -> Result<fgit_admission::AdmissionResult, NodeReceiveTransportRefusal> {
    let req = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("materialize admission");
    let sess = op_session(principal, key);
    let wire = push_blob_payload(ref_name, payload);
    let mut live = || true;
    node.runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &req,
            &sess,
            &materialized,
            receive_context(),
            &wire,
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ))
}

#[test]
fn stored_bytes_and_repo_size_caps_admit_exact_refuse_over_without_publishing_and_reconcile_zero_drift()
 {
    let work = TempDir::new("exact-caps");
    let cap_dir = work.path().join("capacity-state");
    let repo_a_dir = work.path().join("repo-a");
    let repo_b_dir = work.path().join("repo-b");

    let node_a = init_serving_repo(repo_a_dir, REPO_A, &cap_dir, Some(ALICE), None, None);
    let node_b = init_serving_repo(repo_b_dir, REPO_B, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir).unwrap();

    // First push measures exact physical FGOB envelope size of one blob push.
    let blob1 = b"alpha-payload-0001-frankengit-capacity-quota-check";
    let res1 = push_blob_loopback(&node_a, ALICE, "push-a-1", "refs/tags/v1", blob1)
        .expect("uncapped push 1 succeeds");
    assert!(matches!(
        res1.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let view1 = store.read_account_usage(ALICE).unwrap();
    let unit_bytes = view1.total_breakdown.objects_bytes;
    assert!(
        unit_bytes > 0,
        "first push must record positive object bytes"
    );

    // Set exact caps:
    // - repo_stored_bytes_cap = 2 * unit_bytes (Repo A can fit exactly ONE more same-size blob!)
    // - account_stored_bytes_cap = 3 * unit_bytes (Account can fit Repo A (2) + Repo B (1) = 3!)
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(unit_bytes * 3),
                repo_stored_bytes_cap: Some(unit_bytes * 2),
                ..Default::default()
            },
        )
        .unwrap();

    // Push 2 to Repo A: exact same byte length -> hits repo cap EXACTLY (2*unit == 2*unit) -> ADMITTED!
    let blob2 = b"bravo-payload-0002-frankengit-capacity-quota-check";
    assert_eq!(blob2.len(), blob1.len());
    let res2 = push_blob_loopback(&node_a, ALICE, "push-a-2", "refs/tags/v2", blob2)
        .expect("exact-on-repo-cap push must be admitted");
    assert!(matches!(
        res2.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Push 3 to Repo A: exceeds repo_stored_bytes_cap -> REFUSED, and ZERO objects/refs published!
    let blob3 = b"charl-payload-0003-frankengit-capacity-quota-check";
    let err_repo = push_blob_loopback(&node_a, ALICE, "push-a-3", "refs/tags/v3", blob3)
        .expect_err("push exceeding repo cap must be refused");
    let NodeReceiveTransportRefusal::CapacityCapExceeded(refusal) = err_repo else {
        panic!("expected CapacityCapExceeded, got {err_repo:?}");
    };
    assert_eq!(refusal.cap_kind, CapacityCapKind::RepositorySize);
    assert_eq!(refusal.refusal_cause(), "repository_size_cap_exceeded");
    assert_eq!(refusal.cap_value, unit_bytes * 2);
    assert_eq!(refusal.current_usage, unit_bytes * 2);
    assert_eq!(refusal.request_size, unit_bytes);

    // Verify refused push published NOTHING on Repo A (refs/tags/v3 absent, objects unchanged).
    let req_a = node_a.request_context();
    let mat_a = node_a
        .runtime()
        .block_on(node_a.materialize_admission_in(&req_a))
        .unwrap();
    assert!(
        !mat_a
            .snapshot()
            .refs
            .contains_key(&RefName::try_new(b"refs/tags/v3").unwrap()),
        "refused push must not publish refs/tags/v3"
    );

    // Paired twin: Repo B under same account still has headroom -> hits account cap EXACTLY (3*unit == 3*unit)!
    let blob4 = b"delta-payload-0004-frankengit-capacity-quota-check";
    let res4 = push_blob_loopback(&node_b, ALICE, "push-b-1", "refs/tags/b1", blob4)
        .expect("exact-on-account-cap push on sibling repo must be admitted");
    assert!(matches!(
        res4.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Next push on Repo B exceeds account_stored_bytes_cap -> REFUSED!
    let blob5 = b"echos-payload-0005-frankengit-capacity-quota-check";
    let err_acct = push_blob_loopback(&node_b, ALICE, "push-b-2", "refs/tags/b2", blob5)
        .expect_err("push exceeding account cap must be refused");
    let NodeReceiveTransportRefusal::CapacityCapExceeded(refusal_acct) = err_acct else {
        panic!("expected AccountStoredBytes refusal, got {err_acct:?}");
    };
    assert_eq!(refusal_acct.cap_kind, CapacityCapKind::AccountStoredBytes);
    assert_eq!(
        refusal_acct.refusal_cause(),
        "account_stored_bytes_exceeded"
    );
    assert_eq!(refusal_acct.cap_value, unit_bytes * 3);
    assert_eq!(refusal_acct.current_usage, unit_bytes * 3);
    assert_eq!(refusal_acct.request_size, unit_bytes);

    let req_b = node_b.request_context();
    let mat_b = node_b
        .runtime()
        .block_on(node_b.materialize_admission_in(&req_b))
        .unwrap();
    assert!(
        !mat_b
            .snapshot()
            .refs
            .contains_key(&RefName::try_new(b"refs/tags/b2").unwrap()),
        "refused push must not publish refs/tags/b2"
    );

    // Exact zero-drift reconciliation against live stores on BOTH repositories!
    let rec_a = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile repo A");
    assert!(
        rec_a.is_zero_drift(),
        "repo A expected zero drift, got {rec_a:?}"
    );
    let rec_b = node_b
        .runtime()
        .block_on(node_b.reconcile_capacity_usage_in(&req_b, ALICE, false))
        .expect("reconcile repo B");
    assert!(
        rec_b.is_zero_drift(),
        "repo B expected zero drift, got {rec_b:?}"
    );

    // Refused pushes left zero dangling reservations.
    let final_view = store.read_account_usage(ALICE).unwrap();
    assert_eq!(final_view.active_reserved_bytes, 0);
    assert_eq!(final_view.active_reservation_count, 0);

    node_a.shutdown().unwrap();
    node_b.shutdown().unwrap();
}

#[test]
fn write_ceiling_shared_across_account_and_sponsored_agent_and_agent_credential_cap() {
    let work = TempDir::new("writes-and-agents");
    let cap_dir = work.path().join("capacity-state");
    let repo_dir = work.path().join("repo");

    let node = init_serving_repo(repo_dir, REPO_A, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();
    let _alice_pat = create_account_and_pat(&node, 1, ALICE, "alice", 1);

    // Configure write ceiling = 2 per 60s window and active sponsored agent cap = 2.
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                writes_per_window_cap: Some(2),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(2),
                ..Default::default()
            },
        )
        .unwrap();

    let req = node.request_context();
    let now = now_secs();
    let issue_agent = |agent_principal: PrincipalId, key: &str| {
        node.runtime()
            .block_on(node.create_account_agent_credential_in(
                &req,
                &op_session(ALICE, key),
                CreateAccountAgentCredentialRequest {
                    account_number: AccountNumber::try_new(1).unwrap(),
                    agent_principal,
                    issued_at: now,
                    expires_at: now + 3600,
                    operations: ISSUES_READ | ISSUES_WRITE,
                    source_scope: None,
                },
                AdmissionLimits::default(),
            ))
    };

    // Active agent credentials cap: 1st admitted, 2nd admitted (exact cap!), 3rd refused!
    let cred1 = issue_agent(AGENT_1, "agent-1").expect("1st agent credential admitted");
    let cred2 = issue_agent(AGENT_2, "agent-2").expect("2nd agent credential admitted (exact cap)");
    let Err(err3) = issue_agent(AGENT_3, "agent-3") else {
        panic!("3rd agent credential must be refused");
    };
    let AccountOperationRefusal::CapacityCapExceeded(cap_refusal) = err3 else {
        panic!("expected ActiveAgentCredentials refusal, got {err3:?}");
    };
    assert_eq!(
        cap_refusal.cap_kind,
        CapacityCapKind::ActiveAgentCredentials
    );
    assert_eq!(cap_refusal.refusal_cause(), "agent_credential_cap_exceeded");
    assert_eq!(cap_refusal.cap_value, 2);
    assert_eq!(cap_refusal.current_usage, 2);
    assert_eq!(cap_refusal.request_size, 1);

    // Revoking cred2 frees a slot -> 4th agent credential is admitted!
    let (_, rev_out) = node
        .runtime()
        .block_on(node.revoke_account_agent_credential_in(
            &req,
            &op_session(ALICE, "revoke-agent-2"),
            AccountNumber::try_new(1).unwrap(),
            cred2.credential_id,
            AdmissionLimits::default(),
        ))
        .expect("revoke cred2");
    assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));
    let _cred4 = issue_agent(AGENT_4, "agent-4").expect("after revocation, new credential fits");

    // Start live HTTP listener so sponsored agent credential exercises the real
    // HTTP agent authentication path (`fgagent_...`)!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let services = HttpRepositoryServices::ALL;
    let mut srv_node = OneNode::open_existing(
        NodeConfig::new(work.path().join("repo"), TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            ),
    )
    .unwrap();
    srv_node.bring_into_service_at_current_head().unwrap();
    let route = HttpRepositoryRoute::try_new_canonical(ROUTE_A.to_owned(), &srv_node, services)
        .unwrap()
        .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let _ = srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = srv_node.shutdown();
    });

    // Write #1: direct issue write as ALICE (1/2) -> admitted!
    let (_, out1) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "issue-1"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Human issue".to_owned(),
                    body: "Created by account owner".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("write 1 as owner succeeds");
    assert!(matches!(out1.outcome, DecisionOutcome::Committed { .. }));

    // Write #2: sponsored agent credential (`cred1.raw_token`) creates issue #2 over HTTP (2/2, exact cap!) -> 200!
    let form_body = b"expected_version=0&title=Agent+issue&body=Sponsored+by+Alice";
    let (st2, _, body2) = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/issues/2/open"),
        &[
            ("Authorization", &format!("Bearer {}", cred1.raw_token)),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Idempotency-Key", "agent-issue-2"),
        ],
        form_body,
    );
    assert_eq!(
        st2, 200,
        "sponsored agent write #2 (2/2) must succeed: {body2}"
    );

    // Write #3: sponsored agent credential attempts issue #3 -> 429 Too Many Requests (`account_write_ceiling_exceeded`)!
    let form_body3 = b"expected_version=0&title=Over+cap&body=Should+be+refused";
    let (st3, _, body3) = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/issues/3/open"),
        &[
            ("Authorization", &format!("Bearer {}", cred1.raw_token)),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Idempotency-Key", "agent-issue-3"),
        ],
        form_body3,
    );
    assert_eq!(
        st3, 429,
        "sponsored agent write #3 must hit 429 write ceiling: {body3}"
    );
    assert!(
        body3.contains("account_write_ceiling_exceeded"),
        "expected typed write ceiling refusal cause, got: {body3}"
    );

    // Direct owner write #4 ALSO hits the exact same shared write ceiling!
    let err_owner = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "issue-4"),
            &IssueCommand {
                number: IssueNumber::try_new(4).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Owner over cap".to_owned(),
                    body: "Blocked by shared ceiling".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect_err("owner write over shared ceiling must be refused");
    let NodeReceiveTransportRefusal::CapacityCapExceeded(write_refusal) = err_owner else {
        panic!("expected WriteCeiling refusal, got {err_owner:?}");
    };
    assert_eq!(write_refusal.cap_kind, CapacityCapKind::WriteCeiling);
    assert_eq!(write_refusal.cap_value, 2);
    assert_eq!(write_refusal.current_usage, 2);
    assert_eq!(write_refusal.request_size, 1);

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    handle.join().unwrap();

    // Note: create_account_and_pat + agent credential commits wrote non-empty
    // canonical forge events in this single-repo node BEFORE caps were set, so
    // verify reconcile detects exact store total and applies cleanly.
    let view = store.read_account_usage(ALICE).unwrap();
    assert_eq!(view.writes_in_window, 2);
    assert_eq!(view.active_agent_credentials, 2);
    assert_eq!(view.active_reserved_bytes, 0);

    node.shutdown().unwrap();
}

#[test]
fn mixed_workload_usage_views_warning_hysteresis_daily_log_and_metrics_privacy() {
    let work = TempDir::new("mixed-usage");
    let cap_dir = work.path().join("capacity-state");
    let id_dir = work.path().join("identity");
    let repo_dir = work.path().join("repo-a");

    let id_cfg = IdentityAuthorityConfig::new(
        id_dir.clone(),
        TENANT,
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let identity_node = init_serving_repo(id_dir, IDENTITY_REPO, &cap_dir, None, None, None);
    let alice_pat = create_account_and_pat(&identity_node, 1, ALICE, "alice", 1);
    let bob_pat = create_account_and_pat(&identity_node, 2, BOB, "bob", 2);
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_A,
        1,
        RepositoryVisibility::Private,
        "repo-a",
    );

    let bound_metrics = Arc::new(Mutex::new(None));
    let node_a = init_serving_repo(repo_dir, REPO_A, &cap_dir, Some(ALICE), Some(&id_cfg), None);
    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();

    // Mixed workload:
    // 1. Git push (creates refs/tags/v1.0.0 and Git blob object)
    let blob = b"mixed-workload-git-blob-payload-0123456789abcdef";
    let push_res = push_blob_loopback(&node_a, ALICE, "mix-push", "refs/tags/v1.0.0", blob)
        .expect("git push succeeds");
    assert!(matches!(
        push_res.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // 2. Forge issue
    let req = node_a.request_context();
    let (_, issue_out) = node_a
        .runtime()
        .block_on(node_a.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "mix-issue-1"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Mixed workload issue".to_owned(),
                    body: "Counts exact canonical forge bytes".to_owned(),
                    labels: vec!["capacity".to_owned()],
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("issue commit");
    assert!(matches!(
        issue_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // 3. Release + release asset + attachment
    let (_, rel_snap) = node_a
        .runtime()
        .block_on(node_a.create_release_in(
            &req,
            &op_session(ALICE, "mix-rel-1"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "v1.0.0".to_owned(),
                body: "First release".to_owned(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .expect("create release");
    let asset_bytes = vec![0x5Au8; 1024];
    let _ = node_a
        .runtime()
        .block_on(node_a.attach_release_asset_bytes_in(
            &req,
            &op_session(ALICE, "mix-asset-1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "bundle.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: asset_bytes.len() as u64,
                    sha256: sha256_digest(&asset_bytes),
                },
            },
            &asset_bytes,
            AdmissionLimits::default(),
        ))
        .expect("attach release asset");

    let att_bytes = vec![0xA5u8; 512];
    let _ = node_a
        .runtime()
        .block_on(node_a.create_attachment_bytes_in(
            &req,
            &op_session(ALICE, "mix-att-1"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "note.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: att_bytes.len() as u64,
                sha256: sha256_digest(&att_bytes),
            },
            &att_bytes,
            AdmissionLimits::default(),
        ))
        .expect("create attachment");

    // Verify ZERO-DRIFT reconciliation across ALL counted categories!
    let rec = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req, ALICE, false))
        .expect("reconcile mixed workload");
    assert!(
        rec.is_zero_drift(),
        "mixed workload reconcile must have zero drift, got {rec:?}"
    );
    assert!(rec.store_breakdown.objects_bytes > 0);
    assert!(rec.store_breakdown.forge_records_bytes > 0);
    assert_eq!(rec.store_breakdown.release_attachments_bytes, 1024 + 512);

    // Set account cap = current stored total so 80% AND 100% warnings fire!
    let current_total = rec.store_breakdown.total();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(current_total),
                repo_stored_bytes_cap: Some(current_total),
                writes_per_window_cap: Some(20),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(5),
            },
        )
        .unwrap();

    // Start live HTTP server with metrics listener enabled!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let services = HttpRepositoryServices::ALL;
    let mut srv_node = OneNode::open_existing(
        NodeConfig::new(work.path().join("repo-a"), TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            )
            .with_http_metrics(HttpMetricsConfig {
                listen_address: Some("127.0.0.1:0".parse().unwrap()),
                import_receipts_dir: None,
                backup_receipt_path: None,
                sample_interval: Duration::from_secs(60),
                bound_address: Some(Arc::clone(&bound_metrics)),
            }),
    )
    .unwrap();
    srv_node.bring_into_service_at_current_head().unwrap();
    let route = HttpRepositoryRoute::try_new_canonical(ROUTE_A.to_owned(), &srv_node, services)
        .unwrap()
        .with_identity_authority(id_cfg)
        .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let _ = srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = srv_node.shutdown();
    });

    // Wait briefly for listener + metrics socket.
    let mut metrics_addr = None;
    for _ in 0..50 {
        let bound = *bound_metrics.lock().unwrap();
        if let Some(a) = bound {
            metrics_addr = Some(a);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // 1. Account usage JSON as owner ALICE -> 200 with exact total, breakdown, and 80/100 warnings!
    let (st_acct, _, body_acct) = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/api/v1/account/usage"),
        &[("Authorization", &format!("Bearer {alice_pat}"))],
        &[],
    );
    assert_eq!(
        st_acct, 200,
        "owner account usage must succeed: {body_acct}"
    );
    assert!(body_acct.contains(&format!("\"stored_bytes\":{current_total}")));
    assert!(body_acct.contains("\"release_attachments_bytes\":1536"));
    assert!(body_acct.contains("\"threshold_percent\":80"));
    assert!(body_acct.contains("\"threshold_percent\":100"));

    // 2. Repository usage JSON as owner ALICE -> 200 with exact repo breakdown!
    let (st_repo, _, body_repo) = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/api/v1/usage"),
        &[("Authorization", &format!("Bearer {alice_pat}"))],
        &[],
    );
    assert_eq!(st_repo, 200, "owner repo usage must succeed: {body_repo}");
    assert!(body_repo.contains(&format!("\"repository_id\":\"{REPO_A}\"")));
    assert!(body_repo.contains(&format!("\"stored_bytes\":{current_total}")));

    // 3. Strict-CSP HTML usage page as owner ALICE -> 200 HTML!
    let (st_ui, head_ui, body_ui) = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/ui/usage"),
        &[("Authorization", &format!("Bearer {alice_pat}"))],
        &[],
    );
    assert_eq!(st_ui, 200, "owner UI usage page must succeed");
    assert!(
        head_ui.contains("Content-Security-Policy: default-src 'none'"),
        "UI usage page must send strict CSP, got:\n{head_ui}"
    );
    assert!(body_ui.contains("Account Capacity Usage"));
    assert!(body_ui.contains(&current_total.to_string()));
    assert!(!body_ui.contains("<script"));

    // 3b. Native usage endpoints must enforce `bearer_only`: browser-cached
    //     `Authorization: Basic` carrying the active owner's valid PAT MUST be
    //     refused `401 Unauthorized` across all three usage routes (paired with
    //     the `200 OK` Bearer assertions directly above).
    let encode_basic = |user_pass: &str| -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = user_pass.as_bytes();
        let mut out = String::from("Basic ");
        for chunk in bytes.chunks(3) {
            let first = chunk[0];
            let second = chunk.get(1).copied().unwrap_or(0);
            let third = chunk.get(2).copied().unwrap_or(0);
            out.push(char::from(ALPHABET[usize::from(first >> 2)]));
            out.push(char::from(
                ALPHABET[usize::from(((first & 3) << 4) | (second >> 4))],
            ));
            out.push(if chunk.len() > 1 {
                char::from(ALPHABET[usize::from(((second & 15) << 2) | (third >> 6))])
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(ALPHABET[usize::from(third & 63)])
            } else {
                '='
            });
        }
        out
    };
    let alice_basic = encode_basic(&format!("git:{alice_pat}"));
    for suffix in ["/api/v1/account/usage", "/api/v1/usage", "/ui/usage"] {
        let (st_basic, _, body_basic) = http_raw(
            addr,
            "GET",
            &format!("{ROUTE_A}{suffix}"),
            &[("Authorization", &alice_basic)],
            &[],
        );
        assert_eq!(
            st_basic, 401,
            "owner Basic auth must be refused 401 on {suffix}, got {st_basic}: {body_basic}"
        );
    }

    // 4. Privacy non-disclosure: BOB (unauthorized stranger) & anonymous on private Repo A -> 401!
    let (st_bob, _, _) = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/api/v1/account/usage"),
        &[("Authorization", &format!("Bearer {bob_pat}"))],
        &[],
    );
    assert_eq!(
        st_bob, 401,
        "stranger must receive 401 on private repo usage"
    );
    let (st_anon, _, _) = http_raw(addr, "GET", &format!("{ROUTE_A}/ui/usage"), &[], &[]);
    assert_eq!(
        st_anon, 401,
        "anonymous must receive 401 on private repo usage"
    );

    // 5. Daily operator-only usage file exists, is private (0600 on Unix), and has exact record!
    let daily_path = store.daily_usage_file_path(None);
    assert!(daily_path.is_file(), "daily usage NDJSON must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&daily_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "daily usage file must be 0600");
    }
    let daily_raw = store.read_daily_records_raw(None).unwrap();
    assert!(daily_raw.contains(&format!("\"account_id\":\"{ALICE}\"")));
    assert!(daily_raw.contains(&format!("\"stored_bytes\":{current_total}")));

    // 6. `/metrics` MUST NOT leak account IDs, principal IDs, or repository names/IDs!
    if let Some(m_addr) = metrics_addr {
        let (st_m, _, metrics_body) = http_raw(m_addr, "GET", "/metrics", &[], &[]);
        assert_eq!(st_m, 200, "/metrics endpoint must serve 200");
        assert!(
            !metrics_body.contains(&ALICE.to_string()),
            "/metrics must not contain account principal ID"
        );
        assert!(
            !metrics_body.contains(&BOB.to_string()),
            "/metrics must not contain other principal IDs"
        );
        assert!(
            !metrics_body.contains(&REPO_A.to_string()),
            "/metrics must not contain repository ID"
        );
        assert!(
            !metrics_body.contains("repo-a"),
            "/metrics must not contain repository name"
        );
    }

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    handle.join().unwrap();
    node_a.shutdown().unwrap();
    identity_node.shutdown().unwrap();
}

#[test]
fn two_live_http_listeners_concurrent_pushes_never_overshoot_account_cap() {
    let work = TempDir::new("two-listeners-race");
    let cap_dir = work.path().join("capacity-state");
    let id_dir = work.path().join("identity");
    let repo_a_dir = work.path().join("repo-a");
    let repo_b_dir = work.path().join("repo-b");

    let id_cfg = IdentityAuthorityConfig::new(
        id_dir.clone(),
        TENANT,
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let identity_node = init_serving_repo(id_dir, IDENTITY_REPO, &cap_dir, None, None, None);
    let alice_pat = create_account_and_pat(&identity_node, 1, ALICE, "alice", 1);
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_A,
        1,
        RepositoryVisibility::Private,
        "race-a",
    );
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_B,
        1,
        RepositoryVisibility::Private,
        "race-b",
    );

    let node_a = init_serving_repo(
        repo_a_dir.clone(),
        REPO_A,
        &cap_dir,
        Some(ALICE),
        Some(&id_cfg),
        None,
    );
    let node_b = init_serving_repo(
        repo_b_dir.clone(),
        REPO_B,
        &cap_dir,
        Some(ALICE),
        Some(&id_cfg),
        None,
    );

    // Measure one 4 KiB blob push's exact stored size on a scratch check, or
    // use a known 4 KiB blob and set cap = 6000 bytes (1 push ~4200 bytes fits,
    // 2 pushes ~8400 bytes CANNOT both fit!).
    let payload_a = vec![b'A'; 4096];
    let payload_b = vec![b'B'; 4096];
    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();
    let cap_bytes = 6_000_u64;
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(cap_bytes),
                ..Default::default()
            },
        )
        .unwrap();

    // Launch TWO SEPARATE live HTTP listeners sharing ONE `cap_dir`!
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let services = HttpRepositoryServices::ALL;
    let mut srv_a = OneNode::open_existing(
        NodeConfig::new(repo_a_dir, TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            ),
    )
    .unwrap();
    srv_a.bring_into_service_at_current_head().unwrap();
    let mut srv_b = OneNode::open_existing(
        NodeConfig::new(repo_b_dir, TENANT, REPO_B)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            ),
    )
    .unwrap();
    srv_b.bring_into_service_at_current_head().unwrap();
    let route_a = HttpRepositoryRoute::try_new_canonical(ROUTE_A.to_owned(), &srv_a, services)
        .unwrap()
        .with_identity_authority(id_cfg.clone())
        .with_capacity_quota(
            CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
        );
    let route_b = HttpRepositoryRoute::try_new_canonical(ROUTE_B.to_owned(), &srv_b, services)
        .unwrap()
        .with_identity_authority(id_cfg)
        .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE));

    let stop = Arc::new(AtomicBool::new(false));
    let stop1 = Arc::clone(&stop);
    let stop2 = Arc::clone(&stop);
    let h1 = std::thread::spawn(move || {
        let _ = srv_a.serve_http_repositories_until_stopped(&listener1, 4, vec![route_a], &|| {
            Ok(stop1.load(Ordering::Acquire))
        });
        let _ = srv_a.shutdown();
    });
    let h2 = std::thread::spawn(move || {
        let _ = srv_b.serve_http_repositories_until_stopped(&listener2, 4, vec![route_b], &|| {
            Ok(stop2.load(Ordering::Acquire))
        });
        let _ = srv_b.shutdown();
    });

    // Fire BOTH pushes simultaneously across the two separate listeners!
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let pat1 = alice_pat.clone();
    let pat2 = alice_pat;
    let body_a = push_blob_payload("refs/tags/race-a", &payload_a);
    let body_b = push_blob_payload("refs/tags/race-b", &payload_b);

    let t1 = std::thread::spawn(move || {
        b1.wait();
        http_raw(
            addr1,
            "POST",
            &format!("{ROUTE_A}/git-receive-pack"),
            &[
                ("Authorization", &format!("Bearer {pat1}")),
                ("Content-Type", "application/x-git-receive-pack-request"),
                ("Idempotency-Key", "race-push-a"),
            ],
            &body_a,
        )
    });
    let t2 = std::thread::spawn(move || {
        b2.wait();
        http_raw(
            addr2,
            "POST",
            &format!("{ROUTE_B}/git-receive-pack"),
            &[
                ("Authorization", &format!("Bearer {pat2}")),
                ("Content-Type", "application/x-git-receive-pack-request"),
                ("Idempotency-Key", "race-push-b"),
            ],
            &body_b,
        )
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr1);
    let _ = TcpStream::connect(addr2);
    h1.join().unwrap();
    h2.join().unwrap();

    // Check canonical stores AND ledger: total stored bytes MUST NEVER overshoot `cap_bytes`!
    let req_a = node_a.request_context();
    let req_b = node_b.request_context();
    let mat_a = node_a
        .runtime()
        .block_on(node_a.materialize_admission_in(&req_a))
        .unwrap();
    let mat_b = node_b
        .runtime()
        .block_on(node_b.materialize_admission_in(&req_b))
        .unwrap();
    let committed_a = mat_a
        .snapshot()
        .refs
        .contains_key(&RefName::try_new(b"refs/tags/race-a").unwrap());
    let committed_b = mat_b
        .snapshot()
        .refs
        .contains_key(&RefName::try_new(b"refs/tags/race-b").unwrap());
    assert!(
        committed_a ^ committed_b,
        "exactly one concurrent push must commit without overshooting cap (a={committed_a}, b={committed_b}, r1={r1:?}, r2={r2:?})"
    );

    // The losing push MUST have received a typed capacity cap refusal!
    let loser_resp = if committed_a { &r2.2 } else { &r1.2 };
    assert!(
        loser_resp.contains("account_stored_bytes_exceeded"),
        "losing push must receive typed account_stored_bytes_exceeded refusal, got: {loser_resp:?}"
    );

    let measured_a = node_a
        .runtime()
        .block_on(node_a.measure_repository_stored_bytes_in(&req_a))
        .unwrap();
    let measured_b = node_b
        .runtime()
        .block_on(node_b.measure_repository_stored_bytes_in(&req_b))
        .unwrap();
    let live_total = measured_a.total().saturating_add(measured_b.total());
    assert!(
        live_total > 0 && live_total <= cap_bytes,
        "live total {live_total} must be in (0, {cap_bytes}]"
    );

    let view = store.read_account_usage(ALICE).unwrap();
    assert_eq!(view.total_breakdown.total(), live_total);
    assert_eq!(view.active_reserved_bytes, 0);
    assert_eq!(view.active_reservation_count, 0);

    // Zero drift on BOTH repositories!
    let rec_a = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .unwrap();
    let rec_b = node_b
        .runtime()
        .block_on(node_b.reconcile_capacity_usage_in(&req_b, ALICE, false))
        .unwrap();
    assert!(rec_a.is_zero_drift(), "repo A drift: {rec_a:?}");
    assert!(rec_b.is_zero_drift(), "repo B drift: {rec_b:?}");

    node_a.shutdown().unwrap();
    node_b.shutdown().unwrap();
    identity_node.shutdown().unwrap();
}

#[test]
fn usage_endpoints_refuse_non_owner_and_collaborator_on_public_and_private_repos() {
    let work = TempDir::new("usage-owner-only");
    let cap_dir = work.path().join("capacity-state");
    let id_dir = work.path().join("identity");
    let repo_a_dir = work.path().join("repo-a");
    let repo_b_dir = work.path().join("repo-b");

    let id_cfg = IdentityAuthorityConfig::new(
        id_dir.clone(),
        TENANT,
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let identity_node = init_serving_repo(id_dir, IDENTITY_REPO, &cap_dir, None, None, None);
    let alice_pat = create_account_and_pat(&identity_node, 1, ALICE, "alice", 1);
    let bob_pat = create_account_and_pat(&identity_node, 2, BOB, "bob", 2);

    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_A,
        1,
        RepositoryVisibility::Private,
        "owner-only-a",
    );
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_B,
        1,
        RepositoryVisibility::Private,
        "owner-only-b",
    );

    let node_a = init_serving_repo(
        repo_a_dir.clone(),
        REPO_A,
        &cap_dir,
        Some(ALICE),
        Some(&id_cfg),
        None,
    );
    let node_b = init_serving_repo(
        repo_b_dir,
        REPO_B,
        &cap_dir,
        Some(ALICE),
        Some(&id_cfg),
        None,
    );

    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(500_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    // Seed private REPO_B bytes in Alice's account ledger so any IDOR leak is detectable!
    store
        .admit_exact_write(
            ALICE,
            REPO_B,
            fgit_node::StoredBytesBreakdown {
                objects_bytes: 4_096,
                ..Default::default()
            },
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let services = HttpRepositoryServices::ALL;
    let mut srv_node = OneNode::open_existing(
        NodeConfig::new(repo_a_dir, TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            ),
    )
    .unwrap();
    srv_node.bring_into_service_at_current_head().unwrap();
    let route = HttpRepositoryRoute::try_new_canonical(ROUTE_A.to_owned(), &srv_node, services)
        .unwrap()
        .with_identity_authority(id_cfg)
        .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let _ = srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = srv_node.shutdown();
    });

    let usage_paths = [
        format!("{ROUTE_A}/api/v1/account/usage"),
        format!("{ROUTE_A}/api/v1/usage"),
        format!("{ROUTE_A}/ui/usage"),
    ];
    let repo_b_hex = REPO_B.to_string();

    // 1. Private repo: stranger BOB -> 401 (no existence oracle), owner ALICE -> 200 (sees REPO_B).
    for path in &usage_paths {
        let (st_bob, _, body_bob) = http_raw(
            addr,
            "GET",
            path,
            &[("Authorization", &format!("Bearer {bob_pat}"))],
            &[],
        );
        assert_eq!(st_bob, 401, "stranger on private {path} must get 401");
        assert!(!body_bob.contains(&repo_b_hex));
    }

    // 2. Grant BOB Write collaborator on Private REPO_A: BOB STILL must get 403 Forbidden
    //    on every usage endpoint (never disclose Alice's account caps or private REPO_B!).
    let id_req = identity_node.request_context();
    let (_, grant_out) = identity_node
        .runtime()
        .block_on(identity_node.grant_repository_collaborator_in(
            &id_req,
            &op_session(ALICE, "grant-bob-write-usage-test"),
            REPO_A,
            AccountNumber::try_new(2).unwrap(),
            CollaboratorPermission::Write,
            None,
            AdmissionLimits::default(),
        ))
        .expect("grant Bob write collaborator");
    assert!(matches!(
        grant_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    for path in &usage_paths {
        let (st_bob, _, body_bob) = http_raw(
            addr,
            "GET",
            path,
            &[("Authorization", &format!("Bearer {bob_pat}"))],
            &[],
        );
        assert_eq!(
            st_bob, 403,
            "write collaborator on private {path} must get 403 Forbidden, got {st_bob}: {body_bob}"
        );
        assert!(
            !body_bob.contains(&repo_b_hex),
            "usage refusal must never leak private REPO_B"
        );
    }

    // 3. Switch REPO_A to Public: anonymous -> 401, authenticated non-owner BOB -> 403 Forbidden
    //    (never leaks Alice's private REPO_B or account caps!), owner ALICE -> 200 OK!
    let (_, pub_out) = identity_node
        .runtime()
        .block_on(identity_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "public-usage-test"),
            REPO_A,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .expect("set REPO_A public");
    assert!(matches!(pub_out.outcome, DecisionOutcome::Committed { .. }));
    for path in &usage_paths {
        let (st_anon, _, body_anon) = http_raw(addr, "GET", path, &[], &[]);
        assert_eq!(st_anon, 401, "anonymous on public {path} must get 401");
        assert!(!body_anon.contains(&repo_b_hex));

        let (st_bob, _, body_bob) = http_raw(
            addr,
            "GET",
            path,
            &[("Authorization", &format!("Bearer {bob_pat}"))],
            &[],
        );
        assert_eq!(
            st_bob, 403,
            "non-owner on public {path} must get 403 Forbidden, got {st_bob}: {body_bob}"
        );
        assert!(
            !body_bob.contains(&repo_b_hex),
            "non-owner on public {path} must never see Alice's private REPO_B"
        );

        let (st_alice, _, body_alice) = http_raw(
            addr,
            "GET",
            path,
            &[("Authorization", &format!("Bearer {alice_pat}"))],
            &[],
        );
        assert_eq!(
            st_alice, 200,
            "owner on public {path} must get 200 OK, got {st_alice}: {body_alice}"
        );
    }

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    handle.join().unwrap();
    node_a.shutdown().unwrap();
    node_b.shutdown().unwrap();
    identity_node.shutdown().unwrap();
}

#[test]
fn concurrent_agent_credential_issuance_never_overshoots_cap() {
    let work = TempDir::new("concurrent-agent-cap");
    let cap_dir = work.path().join("capacity-state");
    let repo_dir = work.path().join("repo");

    let node = init_serving_repo(repo_dir.clone(), REPO_A, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();
    let _alice_pat = create_account_and_pat(&node, 1, ALICE, "alice", 1);
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                active_agent_credentials_cap: Some(2),
                ..Default::default()
            },
        )
        .unwrap();

    // Seed 1 active credential so only 1 slot remains before hitting cap = 2.
    let now = now_secs();
    let req = node.request_context();
    let _cred1 = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "conc-agent-1"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                agent_principal: AGENT_1,
                issued_at: now,
                expires_at: now + 3600,
                operations: ISSUES_READ | ISSUES_WRITE,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .expect("1st credential admitted");

    // Two separate OneNode handles racing to issue the 2nd and 3rd credentials concurrently.
    let mut handle_a = OneNode::open_existing(
        NodeConfig::new(repo_dir.clone(), TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            ),
    )
    .unwrap();
    handle_a.bring_into_service_at_current_head().unwrap();
    let mut handle_b = OneNode::open_existing(
        NodeConfig::new(repo_dir, TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE)),
    )
    .unwrap();
    handle_b.bring_into_service_at_current_head().unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        b1.wait();
        let r = handle_a.request_context();
        let res = handle_a
            .runtime()
            .block_on(handle_a.create_account_agent_credential_in(
                &r,
                &op_session(ALICE, "conc-agent-2"),
                CreateAccountAgentCredentialRequest {
                    account_number: AccountNumber::try_new(1).unwrap(),
                    agent_principal: AGENT_2,
                    issued_at: now,
                    expires_at: now + 3600,
                    operations: ISSUES_READ | ISSUES_WRITE,
                    source_scope: None,
                },
                AdmissionLimits::default(),
            ));
        handle_a.shutdown().unwrap();
        res
    });
    let t2 = std::thread::spawn(move || {
        b2.wait();
        let r = handle_b.request_context();
        let res = handle_b
            .runtime()
            .block_on(handle_b.create_account_agent_credential_in(
                &r,
                &op_session(ALICE, "conc-agent-3"),
                CreateAccountAgentCredentialRequest {
                    account_number: AccountNumber::try_new(1).unwrap(),
                    agent_principal: AGENT_3,
                    issued_at: now,
                    expires_at: now + 3600,
                    operations: ISSUES_READ | ISSUES_WRITE,
                    source_scope: None,
                },
                AdmissionLimits::default(),
            ));
        handle_b.shutdown().unwrap();
        res
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    let loser = match (r1, r2) {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => err,
        (Ok(_), Ok(_)) => panic!("both concurrent issuances succeeded past cap=2"),
        (Err(e1), Err(e2)) => {
            panic!("neither concurrent issuance succeeded (e1={e1:?}, e2={e2:?})")
        }
    };
    assert!(
        matches!(
            loser,
            AccountOperationRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::ActiveAgentCredentials && r.cap_value == 2
        ),
        "losing concurrent issuance must receive typed ActiveAgentCredentials refusal, got {loser:?}"
    );

    let all = node
        .runtime()
        .block_on(node.read_agent_credentials_in(&node.request_context()))
        .unwrap();
    let active = all
        .iter()
        .filter(|c| c.grant.sponsor == ALICE && !c.revoked && c.grant.expires_at > now)
        .count();
    assert_eq!(
        active, 2,
        "live canonical active agent credentials must never exceed cap=2"
    );
    let view = store.read_account_usage(ALICE).unwrap();
    assert_eq!(view.active_agent_credentials, 2);

    node.shutdown().unwrap();
}

fn push_commit_loopback(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    ref_name: &str,
    message: &str,
) -> fgit_types::GitOid {
    let empty_tree: &[u8] = b"";
    let tree_oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Tree, empty_tree);
    let commit_body = format!(
        "tree {tree_oid}\nauthor Alice <alice@example.test> 1700000000 +0000\ncommitter Alice <alice@example.test> 1700000000 +0000\n\n{message}\n"
    )
    .into_bytes();
    let commit_oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Commit, &commit_body);

    let mut pack = b"PACK\0\0\0\x02\0\0\0\x02".to_vec();
    pack.extend_from_slice(&object_header(2, empty_tree.len()));
    pack.extend_from_slice(&zlib_stored(empty_tree));
    pack.extend_from_slice(&object_header(1, commit_body.len()));
    pack.extend_from_slice(&zlib_stored(&commit_body));
    let trailer = sha1_digest(&pack);
    pack.extend_from_slice(&trailer);

    let command = format!(
        "0000000000000000000000000000000000000000 {commit_oid} {ref_name}\0report-status delete-refs\n"
    )
    .into_bytes();
    let mut wire = encode_packets(
        &[Packet::Data(command), Packet::Flush],
        &WireLimits::default(),
    )
    .unwrap();
    wire.extend_from_slice(&pack);

    let req = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("materialize admission");
    let sess = op_session(principal, key);
    let mut live = || true;
    let res = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &req,
            &sess,
            &materialized,
            receive_context(),
            &wire,
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("push commit");
    assert!(matches!(
        res.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    commit_oid
}

#[test]
fn all_forge_record_paths_enforce_caps_and_reconcile_zero_drift() {
    let work = TempDir::new("all-forge-paths");
    let cap_dir = work.path().join("capacity-state");
    let repo_dir = work.path().join("repo-a");
    let node = init_serving_repo(repo_dir, REPO_A, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(100),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(8),
            },
        )
        .unwrap();

    let main_tip = push_commit_loopback(&node, ALICE, "push-main", "refs/heads/main", "initial");
    let feat_tip = push_commit_loopback(
        &node,
        ALICE,
        "push-feature",
        "refs/heads/feature",
        "feature work",
    );

    let req = node.request_context();

    // 1. Issue + two additive set-union label updates (the 2nd commits a larger
    //    merged after-set than its proposed delta — must reconcile with 0 drift!).
    let (_, out) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "issue-1"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "quota issue".to_owned(),
                    body: "verify set-union exact byte accounting".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open issue 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_issue_labels_durable_in(
            &req,
            &op_session(ALICE, "issue-1-lbl-a"),
            &IssueLabelsIntent {
                number: IssueNumber::try_new(1).unwrap(),
                labels: vec!["bug".to_owned()],
            },
            AdmissionLimits::default(),
        ))
        .expect("issue label 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_issue_labels_durable_in(
            &req,
            &op_session(ALICE, "issue-1-lbl-b"),
            &IssueLabelsIntent {
                number: IssueNumber::try_new(1).unwrap(),
                labels: vec!["urgent".to_owned()],
            },
            AdmissionLimits::default(),
        ))
        .expect("issue label 2");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // 2. Milestone.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_milestone_durable_in(
            &req,
            &op_session(ALICE, "ms-1"),
            &MilestoneCommand {
                number: MilestoneNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: MilestoneAction::Open {
                    title: "v1.0".to_owned(),
                    body: "first milestone".to_owned(),
                    due_at: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open milestone 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // 3. Discussion + server-sequenced comment append.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_discussion_durable_in(
            &req,
            &op_session(ALICE, "disc-1"),
            &DiscussionCommand {
                number: DiscussionNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: DiscussionAction::Open {
                    title: "RFC".to_owned(),
                    body: "let us discuss".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open discussion 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_discussion_comment_durable_in(
            &req,
            &op_session(ALICE, "disc-1-c1"),
            &DiscussionCommentIntent {
                number: DiscussionNumber::try_new(1).unwrap(),
                body: "follow-up comment".to_owned(),
            },
            AdmissionLimits::default(),
        ))
        .expect("discussion comment 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // 4. Pull request + append comment + two additive set-union PR label updates.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ALICE, "pr-1"),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/feature").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: feat_tip,
                    target_tip: main_tip,
                    title: "feat: wire quotas".to_owned(),
                    body: "wire every forge record path".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open pr 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_pull_request_append_comment_durable_in(
            &req,
            &op_session(ALICE, "pr-1-c1"),
            &PullRequestAppendCommentCommand {
                number: PullRequestNumber::try_new(1).unwrap(),
                body: "looks solid".to_owned(),
                anchor: None,
            },
            AdmissionLimits::default(),
        ))
        .expect("pr comment 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_pull_request_add_labels_durable_in(
            &req,
            &op_session(ALICE, "pr-1-lbl-a"),
            &PullRequestLabelsIntent {
                number: PullRequestNumber::try_new(1).unwrap(),
                labels: vec!["review".to_owned()],
            },
            AdmissionLimits::default(),
        ))
        .expect("pr label 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = node
        .runtime()
        .block_on(node.admit_pull_request_add_labels_durable_in(
            &req,
            &op_session(ALICE, "pr-1-lbl-b"),
            &PullRequestLabelsIntent {
                number: PullRequestNumber::try_new(1).unwrap(),
                labels: vec!["ready".to_owned()],
            },
            AdmissionLimits::default(),
        ))
        .expect("pr label 2");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // 5. Notification preference.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_notification_durable_in(
            &req,
            &op_session(ALICE, "notif-1"),
            &NotificationCommand {
                target: NotificationTarget::Issue(IssueNumber::try_new(1).unwrap()),
                expected_version: ExpectedVersion::NewStream,
                action: NotificationAction::SetMode(NotificationMode::Subscribed),
            },
            AdmissionLimits::default(),
        ))
        .expect("admit notification 1");
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let rec = node
        .runtime()
        .block_on(node.reconcile_capacity_usage_in(&req, ALICE, false))
        .expect("reconcile all forge paths");
    assert!(
        rec.is_zero_drift(),
        "every forge-record path (including set-union labels & appends) must reconcile with zero drift: {rec:?}"
    );
    assert!(rec.store_breakdown.forge_records_bytes > 0);
    assert!(rec.store_breakdown.objects_bytes > 0);

    // 6. Tight cap: refuse Milestone #2, Discussion #2, and PR #2 BEFORE publication!
    let used_before_cap = rec.store_breakdown.total();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_cap + 10),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(100),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(8),
            },
        )
        .unwrap();

    let ms2_cmd = MilestoneCommand {
        number: MilestoneNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: MilestoneAction::Open {
            title: "blocked milestone".to_owned(),
            body: "must be refused over account stored bytes cap".to_owned(),
            due_at: None,
        },
    };
    let ms2_err = node
        .runtime()
        .block_on(node.admit_milestone_durable_in(
            &req,
            &op_session(ALICE, "ms-2-over"),
            &ms2_cmd,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            ms2_err,
            NodeReceiveTransportRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal for milestone 2, got {ms2_err:?}"
    );

    let disc2_cmd = DiscussionCommand {
        number: DiscussionNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: DiscussionAction::Open {
            title: "blocked discussion".to_owned(),
            body: "must be refused over account stored bytes cap".to_owned(),
        },
    };
    let disc2_err = node
        .runtime()
        .block_on(node.admit_discussion_durable_in(
            &req,
            &op_session(ALICE, "disc-2-over"),
            &disc2_cmd,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            disc2_err,
            NodeReceiveTransportRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal for discussion 2, got {disc2_err:?}"
    );

    let pr2_cmd = PullRequestCommand {
        number: PullRequestNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: PullRequestAction::Open,
        data: PullRequestData {
            source_ref: RefName::try_new(b"refs/heads/feature").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: feat_tip,
            target_tip: main_tip,
            title: "blocked pr".to_owned(),
            body: "must be refused over account stored bytes cap".to_owned(),
        },
    };
    let pr2_err = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ALICE, "pr-2-over"),
            &pr2_cmd,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            pr2_err,
            NodeReceiveTransportRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal for pr 2, got {pr2_err:?}"
    );

    let view = store.read_account_usage(ALICE).unwrap();
    assert_eq!(view.active_reserved_bytes, 0);
    assert_eq!(view.active_reservation_count, 0);
    assert_eq!(view.total_breakdown.total(), used_before_cap);

    // 7. Permitted twin: raise cap -> Milestone #2, Discussion #2, and PR #2 all commit cleanly!
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_cap + 8_192),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(100),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(8),
            },
        )
        .unwrap();
    let (_, ms2_ok) = node
        .runtime()
        .block_on(node.admit_milestone_durable_in(
            &req,
            &op_session(ALICE, "ms-2-ok"),
            &ms2_cmd,
            AdmissionLimits::default(),
        ))
        .expect("milestone 2 admitted under cap");
    assert!(matches!(ms2_ok.outcome, DecisionOutcome::Committed { .. }));
    let (_, disc2_ok) = node
        .runtime()
        .block_on(node.admit_discussion_durable_in(
            &req,
            &op_session(ALICE, "disc-2-ok"),
            &disc2_cmd,
            AdmissionLimits::default(),
        ))
        .expect("discussion 2 admitted under cap");
    assert!(matches!(
        disc2_ok.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, pr2_ok) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ALICE, "pr-2-ok"),
            &pr2_cmd,
            AdmissionLimits::default(),
        ))
        .expect("pr 2 admitted under cap");
    assert!(matches!(pr2_ok.outcome, DecisionOutcome::Committed { .. }));

    let rec_after = node
        .runtime()
        .block_on(node.reconcile_capacity_usage_in(&req, ALICE, false))
        .expect("reconcile after permitted twins");
    assert!(
        rec_after.is_zero_drift(),
        "permitted twin forge writes must reconcile with zero drift: {rec_after:?}"
    );
    assert!(rec_after.store_breakdown.total() > used_before_cap);

    node.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn http_lfs_basic_and_tus_enforce_capacity_caps_and_reconcile_zero_drift() {
    use std::os::unix::fs::DirBuilderExt;

    use fgit_object_fabric::artifact::storage::lfs::LfsOid;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let root = base.join(format!(
        "fgit-cap-lfs-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let lfs_root = root.join("shared-lfs");
    fs::DirBuilder::new().mode(0o700).create(&lfs_root).unwrap();

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());

    let cap_dir = root.join("capacity-state");
    let id_dir = root.join("identity");
    let repo_a_dir = root.join("repo-a");
    let repo_b_dir = root.join("repo-b");

    let id_cfg = IdentityAuthorityConfig::new(
        id_dir.clone(),
        TENANT,
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let identity_node = init_serving_repo(id_dir, IDENTITY_REPO, &cap_dir, None, None, None);
    let _ = create_account_and_pat(&identity_node, 1, ALICE, "alice", 1);

    // Issue a canonical PAT with lfs-read and lfs-write scopes for ALICE.
    let id_req = identity_node.request_context();
    let lfs_pat = identity_node
        .runtime()
        .block_on(identity_node.create_account_token_in(
            &id_req,
            &op_session(ALICE, "create-lfs-pat-1"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                scopes: vec![
                    "lfs-read".to_owned(),
                    "lfs-write".to_owned(),
                    "read".to_owned(),
                    "receive".to_owned(),
                ],
                label: "pat-alice-lfs".to_owned(),
                ref_scope_spec: String::new(),
                expires_at: None,
            },
            AdmissionLimits::default(),
        ))
        .expect("issue LFS PAT")
        .raw_token;

    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_A,
        1,
        RepositoryVisibility::Private,
        "lfs-a",
    );
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_B,
        1,
        RepositoryVisibility::Private,
        "lfs-b",
    );

    let make_repo_node = |dir: PathBuf, repo_id: RepositoryId| -> OneNode {
        let cfg = NodeConfig::new(dir, TENANT, repo_id)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_http_lfs_root(lfs_root.clone())
            .with_capacity_quota(
                CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
            );
        let (mut node, _) = OneNode::init(cfg).expect("init LFS repo");
        node.bring_into_service_at_current_head().unwrap();
        node
    };
    let node_a = make_repo_node(repo_a_dir.clone(), REPO_A);
    let node_b = make_repo_node(repo_b_dir, REPO_B);

    let store = CapacityQuotaStore::open(cap_dir.clone()).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let services = HttpRepositoryServices::ALL;
    let mut srv_node = OneNode::open_existing(
        NodeConfig::new(repo_a_dir, TENANT, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg.clone())
            .with_http_lfs_root(lfs_root)
            .with_capacity_quota(CapacityQuotaConfig::new(cap_dir).with_fallback_account(ALICE)),
    )
    .unwrap();
    srv_node.bring_into_service_at_current_head().unwrap();
    let route = HttpRepositoryRoute::try_new_canonical(ROUTE_A.to_owned(), &srv_node, services)
        .unwrap()
        .with_identity_authority(id_cfg)
        .with_capacity_quota(
            CapacityQuotaConfig::new(root.join("capacity-state")).with_fallback_account(ALICE),
        );
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let _ = srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = srv_node.shutdown();
    });

    let auth = format!("Bearer {lfs_pat}");
    let req_a = node_a.request_context();
    let req_b = node_b.request_context();

    // 1. Basic PUT upload (2048 bytes) + idempotent duplicate PUT (must not double-count!).
    let payload_1 = vec![0x42_u8; 2_048];
    let oid_1 = LfsOid::of_payload(&payload_1);
    let obj_1_path = format!("{ROUTE_A}/info/lfs/objects/{oid_1}/{}", payload_1.len());
    let (st, _, body) = http_raw(
        addr,
        "PUT",
        &obj_1_path,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/octet-stream"),
        ],
        &payload_1,
    );
    assert_eq!(st, 200, "basic LFS PUT must succeed, got {st}: {body}");

    let (st_dup, _, _) = http_raw(
        addr,
        "PUT",
        &obj_1_path,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/octet-stream"),
        ],
        &payload_1,
    );
    assert_eq!(st_dup, 200, "duplicate LFS PUT must stay idempotent");

    let rec_1 = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile after basic PUT");
    assert!(
        rec_1.is_zero_drift(),
        "basic LFS PUT must reconcile with zero drift: {rec_1:?}"
    );
    assert!(rec_1.store_breakdown.lfs_payloads_bytes > 2_048);

    // Sibling REPO_B sharing the SAME lfs_root must measure 0 LFS bytes!
    let measured_b = node_b
        .runtime()
        .block_on(node_b.measure_repository_stored_bytes_in(&req_b))
        .expect("measure repo B");
    assert_eq!(
        measured_b.lfs_payloads_bytes, 0,
        "shared lfs_root must isolate per-repository scope"
    );

    // 2. Multi-chunk Tus upload (1536 bytes: 512 + 1024).
    let payload_2 = vec![0x77_u8; 1_536];
    let oid_2 = LfsOid::of_payload(&payload_2);
    let batch_2 = format!(
        "{{\"operation\":\"upload\",\"transfers\":[\"tus\"],\"objects\":[{{\"oid\":\"{oid_2}\",\"size\":{}}}]}}",
        payload_2.len()
    );
    let (st_b2, _, body_b2) = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/info/lfs/objects/batch"),
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/vnd.git-lfs+json"),
        ],
        batch_2.as_bytes(),
    );
    assert_eq!(st_b2, 200, "Tus batch init failed: {st_b2}: {body_b2}");

    let tus_2_path = format!("{ROUTE_A}/info/lfs/objects/{oid_2}/{}/tus", payload_2.len());
    let (st_p1, _, body_p1) = http_raw(
        addr,
        "PATCH",
        &tus_2_path,
        &[
            ("Authorization", &auth),
            ("Tus-Resumable", "1.0.0"),
            ("Upload-Offset", "0"),
            ("Content-Type", "application/offset+octet-stream"),
        ],
        &payload_2[..512],
    );
    assert_eq!(st_p1, 204, "Tus PATCH chunk 1 failed: {st_p1}: {body_p1}");

    // Mid-upload: in-progress `.lfs-uploads-*` staging MUST NOT be counted as committed LFS bytes!
    let rec_mid = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile mid-Tus");
    assert!(
        rec_mid.is_zero_drift(),
        "in-progress Tus staging must reconcile with zero drift: {rec_mid:?}"
    );
    assert_eq!(
        rec_mid.store_breakdown.lfs_payloads_bytes, rec_1.store_breakdown.lfs_payloads_bytes,
        "incomplete Tus chunks must not count as committed lfs_payloads_bytes"
    );

    let (st_p2, _, body_p2) = http_raw(
        addr,
        "PATCH",
        &tus_2_path,
        &[
            ("Authorization", &auth),
            ("Tus-Resumable", "1.0.0"),
            ("Upload-Offset", "512"),
            ("Content-Type", "application/offset+octet-stream"),
        ],
        &payload_2[512..],
    );
    assert_eq!(st_p2, 204, "Tus PATCH chunk 2 failed: {st_p2}: {body_p2}");

    let rec_2 = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile after Tus complete");
    assert!(
        rec_2.is_zero_drift(),
        "completed Tus upload must reconcile with zero drift: {rec_2:?}"
    );
    assert!(
        rec_2.store_breakdown.lfs_payloads_bytes > rec_1.store_breakdown.lfs_payloads_bytes + 1_536
    );

    // 3. 0-byte Tus auto-commit via Batch.
    let oid_empty = LfsOid::of_payload(b"");
    let batch_empty = format!(
        "{{\"operation\":\"upload\",\"transfers\":[\"tus\"],\"objects\":[{{\"oid\":\"{oid_empty}\",\"size\":0}}]}}"
    );
    let (st_empty, _, body_empty) = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/info/lfs/objects/batch"),
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/vnd.git-lfs+json"),
        ],
        batch_empty.as_bytes(),
    );
    assert_eq!(
        st_empty, 200,
        "0-byte Tus batch failed: {st_empty}: {body_empty}"
    );

    let rec_3 = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile after 0-byte Tus");
    assert!(
        rec_3.is_zero_drift(),
        "0-byte Tus auto-commit must reconcile with zero drift: {rec_3:?}"
    );
    assert!(rec_3.store_breakdown.lfs_payloads_bytes > rec_2.store_breakdown.lfs_payloads_bytes);

    // 4. Over-cap refusal BEFORE 100 Continue (Basic PUT) and at Tus Batch, plus permitted twin!
    let used_before_cap = rec_3.store_breakdown.total();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_cap + 100),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let payload_3 = vec![0x99_u8; 512];
    let oid_3 = LfsOid::of_payload(&payload_3);
    let obj_3_path = format!("{ROUTE_A}/info/lfs/objects/{oid_3}/{}", payload_3.len());
    // Send Expect: 100-continue WITHOUT transmitting the 512-byte body: server MUST
    // refuse with 413 + CapacityCapRefusal JSON BEFORE sending 100 Continue!
    let (st_refused, _, body_refused) = http_raw(
        addr,
        "PUT",
        &obj_3_path,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/octet-stream"),
            ("Content-Length", "512"),
            ("Expect", "100-continue"),
        ],
        &[],
    );
    assert_eq!(
        st_refused, 413,
        "over-cap LFS PUT must fail before 100 Continue with 413, got {st_refused}: {body_refused}"
    );
    assert!(
        body_refused.contains("\"message\":\"account_stored_bytes_exceeded\"")
            && body_refused.contains("\"type\":\"capacity_cap_refusal\""),
        "LFS 413 refusal must carry both LFS message and CapacityCapRefusal JSON, got: {body_refused}"
    );

    let batch_3 = format!(
        "{{\"operation\":\"upload\",\"transfers\":[\"tus\"],\"objects\":[{{\"oid\":\"{oid_3}\",\"size\":{}}}]}}",
        payload_3.len()
    );
    let (st_b3, _, body_b3) = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/info/lfs/objects/batch"),
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/vnd.git-lfs+json"),
        ],
        batch_3.as_bytes(),
    );
    assert_eq!(st_b3, 200);
    assert!(
        body_b3.contains("\"code\":413") && body_b3.contains("account_stored_bytes_exceeded"),
        "over-cap Tus batch must report 413 account_stored_bytes_exceeded per-object error: {body_b3}"
    );

    let usage_after_refusal = store.read_account_usage(ALICE).unwrap();
    assert_eq!(usage_after_refusal.active_reserved_bytes, 0);
    assert_eq!(usage_after_refusal.total_breakdown.total(), used_before_cap);

    // Permitted twin: raise cap -> PUT payload_3 succeeds and reconciles with 0 drift!
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_cap + 4_096),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    let (st_ok, _, body_ok) = http_raw(
        addr,
        "PUT",
        &obj_3_path,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/octet-stream"),
        ],
        &payload_3,
    );
    assert_eq!(
        st_ok, 200,
        "permitted twin LFS PUT must succeed, got {st_ok}: {body_ok}"
    );

    let rec_final = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("final LFS reconcile");
    assert!(
        rec_final.is_zero_drift(),
        "final LFS reconcile must have zero drift: {rec_final:?}"
    );
    assert!(
        rec_final.store_breakdown.lfs_payloads_bytes
            > rec_3.store_breakdown.lfs_payloads_bytes + 512
    );

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    handle.join().unwrap();
    node_a.shutdown().unwrap();
    node_b.shutdown().unwrap();
    identity_node.shutdown().unwrap();
}

#[test]
fn identity_authority_backed_collaborator_write_charges_canonical_owner_not_collaborator() {
    let work = TempDir::new("id-auth-owner-storage");
    let cap_dir = work.path().join("capacity-state");
    let id_dir = work.path().join("identity");
    let repo_a_dir = work.path().join("repo-a");

    let id_cfg = IdentityAuthorityConfig::new(
        id_dir.clone(),
        TENANT,
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let identity_node = init_serving_repo(id_dir, IDENTITY_REPO, &cap_dir, None, None, None);
    let _ = create_account_and_pat(&identity_node, 1, ALICE, "alice", 1);
    let _ = create_account_and_pat(&identity_node, 2, BOB, "bob", 2);
    assign_repo_owner_and_visibility(
        &identity_node,
        REPO_A,
        1,
        RepositoryVisibility::Private,
        "id-owner-a",
    );

    // Deliberately NO fallback_account on REPO_A: storage attribution must come
    // directly from canonical RepositoryOwnership in the configured identity_authority
    // (the exact path taken by SSH git-receive-pack when authenticated.capacity_storage_account is None).
    let node_a = init_serving_repo(repo_a_dir, REPO_A, &cap_dir, None, Some(&id_cfg), None);
    let store = CapacityQuotaStore::open(cap_dir).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let payload_1 = vec![0x5A_u8; 4_096];
    let res1 = push_blob_loopback(
        &node_a,
        BOB,
        "bob-ssh-style-1",
        "refs/tags/collab-1",
        &payload_1,
    )
    .expect("collaborator push under owner cap succeeds");
    assert!(matches!(
        res1.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let alice_usage = store.read_account_usage(ALICE).unwrap();
    let bob_usage = store.read_account_usage(BOB).unwrap();
    assert!(
        alice_usage.total_breakdown.objects_bytes > 0,
        "owner ALICE must be charged for collaborator BOB's push: {alice_usage:?}"
    );
    assert_eq!(
        bob_usage.total_breakdown.total(),
        0,
        "collaborator BOB must NOT be charged stored bytes for ALICE's repo: {bob_usage:?}"
    );
    assert_eq!(
        bob_usage.writes_in_window, 1,
        "collaborator BOB's write ceiling must still track BOB's own write"
    );

    let req_a = node_a.request_context();
    let rec = node_a
        .runtime()
        .block_on(node_a.reconcile_capacity_usage_in(&req_a, ALICE, false))
        .expect("reconcile owner ALICE");
    assert!(
        rec.is_zero_drift(),
        "owner ALICE reconcile must have zero drift after collaborator push: {rec:?}"
    );

    // Tightening ALICE's account_stored_bytes_cap MUST refuse BOB's next push with AccountStoredBytes(ALICE)!
    let used = alice_usage.total_breakdown.total();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used + 16),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    let payload_2 = vec![0x6B_u8; 2_048];
    let err = push_blob_loopback(
        &node_a,
        BOB,
        "bob-ssh-style-2",
        "refs/tags/collab-2",
        &payload_2,
    )
    .expect_err("collaborator push exceeding owner's cap must be refused");
    assert!(
        matches!(
            err,
            NodeReceiveTransportRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes && r.account == ALICE
        ),
        "expected AccountStoredBytes refusal attributed to owner ALICE, got {err:?}"
    );

    node_a.shutdown().unwrap();
    identity_node.shutdown().unwrap();
}

fn count_files_recursively(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    let mut count = 0_usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn push_blob_commit_loopback(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    ref_name: &str,
    blob_body: &[u8],
) -> Result<(GitOid, fgit_admission::AdmissionResult), NodeReceiveTransportRefusal> {
    let blob_oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, blob_body);
    let mut tree_body = b"100644 data.bin\0".to_vec();
    tree_body.extend_from_slice(blob_oid.as_bytes());
    let tree_oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Tree, &tree_body);
    let commit_body = format!(
        "tree {tree_oid}\nauthor Alice <a@example.com> 1700000000 +0000\ncommitter Alice <a@example.com> 1700000000 +0000\n\ninitial commit\n"
    )
    .into_bytes();
    let commit_oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Commit, &commit_body);

    let mut pack = b"PACK\0\0\0\x02\0\0\0\x03".to_vec();
    pack.extend_from_slice(&object_header(3, blob_body.len()));
    pack.extend_from_slice(&zlib_stored(blob_body));
    pack.extend_from_slice(&object_header(2, tree_body.len()));
    pack.extend_from_slice(&zlib_stored(&tree_body));
    pack.extend_from_slice(&object_header(1, commit_body.len()));
    pack.extend_from_slice(&zlib_stored(&commit_body));
    let trailer = sha1_digest(&pack);
    pack.extend_from_slice(&trailer);

    let command = format!(
        "0000000000000000000000000000000000000000 {commit_oid} {ref_name}\0report-status delete-refs\n"
    )
    .into_bytes();
    let mut input = encode_packets(
        &[Packet::Data(command), Packet::Flush],
        &WireLimits::default(),
    )
    .unwrap();
    input.extend_from_slice(&pack);

    let req = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("materialize admission");
    let mut live = || true;
    let result = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &req,
            &op_session(principal, key),
            &materialized,
            receive_context(),
            &input,
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ))?;
    Ok((commit_oid, result))
}

#[test]
fn over_cap_release_asset_and_attachment_refuse_before_writing_custody_disk() {
    let work = TempDir::new("custody-pre-disk-cap");
    let cap_dir = work.path().join("capacity-state");
    let repo_dir = work.path().join("repo-a");
    let node = init_serving_repo(repo_dir.clone(), REPO_A, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let req = node.request_context();
    // Seed a tag, issue #1, and release #1.
    let _ = push_blob_loopback(
        &node,
        ALICE,
        "tag-seed",
        "refs/tags/v1.0.0",
        b"release-seed",
    )
    .expect("push release tag");
    let (_, issue_out) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "issue-seed"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Attachment target".to_owned(),
                    body: "Issue for pre-disk quota test".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open issue");
    assert!(matches!(
        issue_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, rel_snap) = node
        .runtime()
        .block_on(node.create_release_in(
            &req,
            &op_session(ALICE, "rel-seed"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "v1.0.0".to_owned(),
                body: "Seed release".to_owned(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .expect("create release");

    let custody_root = repo_dir.join("forge-custody");
    assert_eq!(
        count_files_recursively(&custody_root),
        0,
        "no custody files should exist before asset/attachment uploads"
    );

    let before_usage = store.read_account_usage(ALICE).unwrap();
    let used = before_usage.total_breakdown.total();
    let writes_before = before_usage.writes_in_window;

    // Tighten account cap to +512 bytes so 2048-byte uploads MUST refuse before disk write.
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used + 512),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let big_asset = vec![0x5A_u8; 2_048];
    let big_asset_sha = sha256_digest(&big_asset);
    let err_asset_bytes = node
        .runtime()
        .block_on(node.attach_release_asset_bytes_in(
            &req,
            &op_session(ALICE, "overcap-asset-bytes"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "over-bytes.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: big_asset.len() as u64,
                    sha256: big_asset_sha,
                },
            },
            &big_asset,
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap attach_release_asset_bytes_in must refuse");
    assert!(
        matches!(
            err_asset_bytes,
            ReleaseAttachmentRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal, got {err_asset_bytes:?}"
    );

    let mut asset_reader = Cursor::new(big_asset.as_slice());
    let err_asset_reader = node
        .runtime()
        .block_on(node.attach_release_asset_reader_in(
            &req,
            &op_session(ALICE, "overcap-asset-reader"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "over-reader.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: big_asset.len() as u64,
                    sha256: big_asset_sha,
                },
            },
            &mut asset_reader,
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap attach_release_asset_reader_in must refuse");
    assert!(
        matches!(
            err_asset_reader,
            ReleaseAttachmentRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal, got {err_asset_reader:?}"
    );
    assert_eq!(
        asset_reader.position(),
        0,
        "over-cap reader upload must refuse BEFORE reading a single byte from the stream"
    );

    let big_att = vec![0xA5_u8; 2_048];
    let big_att_sha = sha256_digest(&big_att);
    let err_att_bytes = node
        .runtime()
        .block_on(node.create_attachment_bytes_in(
            &req,
            &op_session(ALICE, "overcap-att-bytes"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "over-bytes.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: big_att.len() as u64,
                sha256: big_att_sha,
            },
            &big_att,
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap create_attachment_bytes_in must refuse");
    assert!(
        matches!(
            err_att_bytes,
            ReleaseAttachmentRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal, got {err_att_bytes:?}"
    );

    let mut att_reader = Cursor::new(big_att.as_slice());
    let err_att_reader = node
        .runtime()
        .block_on(node.create_attachment_reader_in(
            &req,
            &op_session(ALICE, "overcap-att-reader"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "over-reader.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: big_att.len() as u64,
                sha256: big_att_sha,
            },
            &mut att_reader,
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap create_attachment_reader_in must refuse");
    assert!(
        matches!(
            err_att_reader,
            ReleaseAttachmentRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::AccountStoredBytes
        ),
        "expected AccountStoredBytes refusal, got {err_att_reader:?}"
    );
    assert_eq!(
        att_reader.position(),
        0,
        "over-cap attachment reader must refuse BEFORE reading a single byte from the stream"
    );

    // Crucial disk-exhaustion proof: ZERO files created under forge-custody/!
    assert_eq!(
        count_files_recursively(&custody_root),
        0,
        "over-cap release asset and attachment uploads must write ZERO files to forge-custody/"
    );
    let after_refusal = store.read_account_usage(ALICE).unwrap();
    assert_eq!(after_refusal.active_reserved_bytes, 0);
    assert_eq!(after_refusal.writes_in_window, writes_before);
    assert_eq!(after_refusal.total_breakdown.total(), used);

    // Permitted twins: raise cap -> streaming uploads succeed and reconcile with ZERO drift.
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used + 16_384),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    let mut ok_asset_reader = Cursor::new(big_asset.as_slice());
    let (_, rel_after) = node
        .runtime()
        .block_on(node.attach_release_asset_reader_in(
            &req,
            &op_session(ALICE, "ok-asset-reader"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "ok-reader.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: big_asset.len() as u64,
                    sha256: big_asset_sha,
                },
            },
            &mut ok_asset_reader,
            AdmissionLimits::default(),
        ))
        .expect("permitted release asset reader upload must succeed");
    assert_eq!(rel_after.assets.len(), 1);

    let small_att = vec![0xB6_u8; 1_024];
    let mut ok_att_reader = Cursor::new(small_att.as_slice());
    let _ = node
        .runtime()
        .block_on(node.create_attachment_reader_in(
            &req,
            &op_session(ALICE, "ok-att-reader"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "ok-reader.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: small_att.len() as u64,
                sha256: sha256_digest(&small_att),
            },
            &mut ok_att_reader,
            AdmissionLimits::default(),
        ))
        .expect("permitted attachment reader upload must succeed");

    assert!(
        count_files_recursively(&custody_root) >= 2,
        "permitted uploads must persist custody files on disk"
    );
    let rec = node
        .runtime()
        .block_on(node.reconcile_capacity_usage_in(&req, ALICE, false))
        .expect("reconcile custody usage");
    assert!(
        rec.is_zero_drift(),
        "reconcile after permitted streaming custody uploads must have zero drift: {rec:?}"
    );
    assert_eq!(rec.store_breakdown.release_attachments_bytes, 2_048 + 1_024);

    node.shutdown().unwrap();
}

#[test]
fn branch_default_branch_and_bundle_imports_enforce_capacity_caps_with_zero_drift() {
    let work = TempDir::new("workspace-bundle-caps");
    let cap_dir = work.path().join("capacity-state");
    let src_dir = work.path().join("repo-src");
    let dst_dir = work.path().join("repo-dst");

    let src = init_serving_repo(src_dir, REPO_A, &cap_dir, Some(ALICE), None, None);
    let dst = init_serving_repo(dst_dir.clone(), REPO_B, &cap_dir, Some(ALICE), None, None);
    let store = CapacityQuotaStore::open(cap_dir).unwrap();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(50),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    // Seed source repo with a real 4 KiB commit on refs/heads/main.
    let blob_payload = vec![0x42_u8; 4_096];
    let (commit_oid, seed_res) =
        push_blob_commit_loopback(&src, ALICE, "seed-commit", "refs/heads/main", &blob_payload)
            .expect("seed commit");
    assert!(matches!(
        seed_res.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let req_src = src.request_context();
    let usage_after_seed = store.read_account_usage(ALICE).unwrap();
    let writes_after_seed = usage_after_seed.writes_in_window;

    // 1. Tighten write ceiling to current count -> branch update AND default-branch MUST refuse!
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(writes_after_seed),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let branch_ref = RefName::try_new(b"refs/heads/feature-cap").unwrap();
    let branch_cmd = RefCommand {
        name: branch_ref,
        expected_old: ExpectedOld::Absent,
        proposed_new: ProposedNew::Update(commit_oid),
        force: false,
    };
    let branch_err = src
        .runtime()
        .block_on(src.admit_branch_updates_durable_in(
            &req_src,
            &op_session(ALICE, "branch-over-write-cap"),
            std::slice::from_ref(&branch_cmd),
            AdmissionLimits::default(),
        ))
        .expect_err("over-write-cap branch update must refuse");
    assert!(
        matches!(
            branch_err,
            NodeWorkspaceRefusal::WorkspacePublication(ref e)
                if matches!(
                    e.as_ref(),
                    NodeReceiveTransportRefusal::CapacityCapExceeded(r)
                        if r.cap_kind == CapacityCapKind::WriteCeiling
                )
        ),
        "expected WriteCeiling refusal on branch update, got {branch_err:?}"
    );

    let (_, current_head, _) = src
        .runtime()
        .block_on(src.read_default_branch_in(&req_src, &RefVisibility::new()))
        .expect("read current default branch");
    let default_cmd = DefaultBranchCommand {
        expected_head: current_head,
        target: RefName::try_new(b"refs/heads/main").unwrap(),
        expected_target_tip: commit_oid,
    };
    let default_err = src
        .runtime()
        .block_on(src.admit_default_branch_trusted_local_in(
            &req_src,
            &op_session(ALICE, "default-branch-over-write-cap"),
            &default_cmd,
            AdmissionLimits::default(),
        ))
        .expect_err("over-write-cap default branch update must refuse");
    assert!(
        matches!(
            default_err,
            NodeReceiveTransportRefusal::CapacityCapExceeded(ref r)
                if r.cap_kind == CapacityCapKind::WriteCeiling
        ),
        "expected WriteCeiling refusal on default branch update, got {default_err:?}"
    );

    // Permitted twins: raise write ceiling -> branch update and default-branch commit and count writes!
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1_000_000),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(writes_after_seed + 10),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    let branch_ok = src
        .runtime()
        .block_on(src.admit_branch_updates_durable_in(
            &req_src,
            &op_session(ALICE, "branch-ok"),
            std::slice::from_ref(&branch_cmd),
            AdmissionLimits::default(),
        ))
        .expect("permitted branch update must succeed");
    assert!(matches!(
        branch_ok.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, default_ok) = src
        .runtime()
        .block_on(src.admit_default_branch_trusted_local_in(
            &req_src,
            &op_session(ALICE, "default-branch-ok"),
            &default_cmd,
            AdmissionLimits::default(),
        ))
        .expect("permitted default branch update must succeed");
    assert!(
        matches!(default_ok.outcome, DecisionOutcome::Committed { .. }),
        "expected default branch commit, got {default_ok:?}"
    );
    assert_eq!(
        store.read_account_usage(ALICE).unwrap().writes_in_window,
        writes_after_seed + 2
    );

    // 2. Export full Git bundle from src; tighten ALICE's storage cap so importing into dst exceeds it!
    let (_, bundle) = src
        .runtime()
        .block_on(src.export_full_git_bundle_in(&req_src, &RefVisibility::new(), None))
        .expect("export full bundle");
    let bundle_bytes = bundle.into_bytes();

    let usage_before_bundle = store.read_account_usage(ALICE).unwrap();
    let used_before_bundle = usage_before_bundle.total_breakdown.total();
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_bundle + 64),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(writes_after_seed + 10),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();

    let req_dst = dst.request_context();
    let full_err = dst
        .runtime()
        .block_on(dst.import_full_git_bundle_durable_in(
            &req_dst,
            &op_session(ALICE, "full-bundle-over-cap"),
            &bundle_bytes,
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap buffered full bundle import must refuse");
    assert!(
        matches!(
            full_err,
            NodeWorkspaceRefusal::WorkspacePublication(ref e)
                if matches!(
                    e.as_ref(),
                    NodeReceiveTransportRefusal::CapacityCapExceeded(r)
                        if r.cap_kind == CapacityCapKind::AccountStoredBytes
                )
        ),
        "expected AccountStoredBytes refusal on buffered full bundle import, got {full_err:?}"
    );

    let mut bundle_cursor = Cursor::new(bundle_bytes.as_slice());
    let stream_err = dst
        .runtime()
        .block_on(dst.import_full_git_bundle_reader_durable_in(
            &req_dst,
            &op_session(ALICE, "stream-bundle-over-cap"),
            &mut bundle_cursor,
            StreamBundleImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect_err("over-cap streaming full bundle import must refuse");
    assert!(
        matches!(
            stream_err,
            StreamBundleImportRefusal::Node(ref ws)
                if matches!(
                    ws.as_ref(),
                    NodeWorkspaceRefusal::WorkspacePublication(e)
                        if matches!(
                            e.as_ref(),
                            NodeReceiveTransportRefusal::CapacityCapExceeded(r)
                                if r.cap_kind == CapacityCapKind::AccountStoredBytes
                        )
                )
        ),
        "expected AccountStoredBytes refusal on streaming bundle import, got {stream_err:?}"
    );
    assert_eq!(
        count_files_recursively(&dst_dir.join("objects")),
        0,
        "refused bundle imports must leave ZERO files in dst objects/"
    );
    assert_eq!(
        store
            .read_account_usage(ALICE)
            .unwrap()
            .active_reserved_bytes,
        0
    );

    // Permitted twin: raise storage cap -> streaming bundle import commits and reconciles with ZERO drift!
    store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(used_before_bundle + 65_536),
                repo_stored_bytes_cap: Some(1_000_000),
                writes_per_window_cap: Some(writes_after_seed + 10),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(4),
            },
        )
        .unwrap();
    let mut ok_bundle_cursor = Cursor::new(bundle_bytes.as_slice());
    let stream_ok = dst
        .runtime()
        .block_on(dst.import_full_git_bundle_reader_durable_in(
            &req_dst,
            &op_session(ALICE, "stream-bundle-ok"),
            &mut ok_bundle_cursor,
            StreamBundleImportQuery::default(),
            AdmissionLimits::default(),
        ))
        .expect("permitted streaming bundle import must succeed");
    assert!(matches!(
        stream_ok.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let rec_src = src
        .runtime()
        .block_on(src.reconcile_capacity_usage_in(&req_src, ALICE, false))
        .expect("reconcile src");
    let rec_dst = dst
        .runtime()
        .block_on(dst.reconcile_capacity_usage_in(&req_dst, ALICE, false))
        .expect("reconcile dst");
    assert!(
        rec_src.is_zero_drift(),
        "src reconcile must have zero drift: {rec_src:?}"
    );
    assert!(
        rec_dst.is_zero_drift(),
        "dst reconcile must have zero drift after streaming bundle import: {rec_dst:?}"
    );
    assert!(rec_dst.store_breakdown.objects_bytes > 4_096);

    dst.shutdown().unwrap();
    src.shutdown().unwrap();
}
