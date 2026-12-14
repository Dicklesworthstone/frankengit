//! Real signed-plane agent issuance and the canonical limits on its use.
//! The sender requests a grant; fg chooses its secret and immutable sponsor.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_admission::merge::native::agent_credentials::{self as ledger, AgentCredentialState};
use fgit_admission::{AdmissionContext, AdmissionLimits, ProjectionFailure};
use fgit_authority::IdempotencyKey;
use fgit_authority::key_recovery::RequestRecovery;
use fgit_crypto::{DsseEd25519SigningKey, lowercase_hex, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, AgentCredentialId,
    ISSUES_READ, ISSUES_WRITE, SOURCE_BRANCH_CREATE, SOURCE_PUBLISH, SOURCE_READ,
    SourcePublicationScope, SponsorKind,
};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, IssueNumber};
use fgit_identity::agent::agent_credential_id;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefName, RefusalCode, RepositoryId, TenantId,
};

use super::*;
use crate::agent_credentials::AgentRequest;
use crate::{
    AccountCapacityCaps, CapacityQuotaConfig, CapacityQuotaStore, LoopbackReceiveSession,
    NodeConfig, NodeReceiveTransportRefusal, OneNode,
};

const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x31; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const SERVICE: PrincipalId = PrincipalId::from_bytes([0x43; 16]);
const AGENT: PrincipalId = PrincipalId::from_bytes([0x61; 16]);
const AGENT_TWO: PrincipalId = PrincipalId::from_bytes([0x62; 16]);
const SENDER: &str = "agent-issuance-tests";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let root = std::env::temp_dir().join(format!(
            "fg-plane-agent-issuance-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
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

fn config(root: &Path, format: GitHashAlgorithm, capacity_root: Option<&Path>) -> NodeConfig {
    let config = NodeConfig::new(root.to_path_buf(), TENANT, REPOSITORY).with_object_format(format);
    match capacity_root {
        Some(root) => config.with_capacity_quota(
            CapacityQuotaConfig::new(root.to_path_buf()).with_fallback_account(ALICE),
        ),
        None => config,
    }
}

fn operator(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn account(node: &OneNode, previous: u64, action: AccountAction, key: &str) {
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &operator(ADMIN, key),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(
                    AggregateVersion::try_new(previous).unwrap(),
                ),
                action,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

fn init(config: NodeConfig) -> OneNode {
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
            &operator(ADMIN, "agent-test-policy"),
            &ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: protection.policy_epoch,
                protection: ReviewProtection {
                    administrators: vec![ADMIN, ALICE, SERVICE],
                    branches: Vec::new(),
                    ref_policy: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    for (number, principal, kind, handle) in [
        (1, ALICE, AccountKind::Human, "alice"),
        (2, BOB, AccountKind::Human, "bob"),
        (3, SERVICE, AccountKind::Organisation, "automation"),
    ] {
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &request,
                &operator(ADMIN, &format!("agent-test-account-{number}")),
                &AccountCommand {
                    number: AccountNumber::try_new(number).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    }
    node
}

fn keyring(signing: &DsseEd25519SigningKey, timestamp: u64) -> PlaneKeyRing {
    PlaneKeyRing::new(
        TENANT,
        REPOSITORY,
        vec![PinnedPlaneKey {
            key_id: SENDER.to_owned(),
            verifying_key: signing.verifying_key(),
            not_before: timestamp.saturating_sub(60),
            not_after: timestamp + 3600,
            allowed_intents: BTreeSet::from([
                PlaneIntentKind::CreateAgentCredential,
                PlaneIntentKind::RevokeAgentCredential,
            ]),
        }],
    )
    .unwrap()
}

fn intent(node: &OneNode, key: &PlaneCredentialKey, timestamp: u64) -> CreateAgentCredentialIntent {
    CreateAgentCredentialIntent {
        actor: ALICE,
        account_number: AccountNumber::FIRST,
        agent_principal: AGENT,
        expected_incarnation: node.repository_incarnation_id(),
        issued_at: timestamp.saturating_sub(1),
        expires_at: timestamp + 3600,
        operations: ISSUES_READ | ISSUES_WRITE,
        source_scope: None,
        credential_key_id: key.key_id(),
    }
}

fn frame(
    signing: &DsseEd25519SigningKey,
    timestamp: u64,
    sequence: u64,
    kind: PlaneIntentKind,
    body: Vec<u8>,
) -> Vec<u8> {
    PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        sequence,
        issued_at: timestamp.saturating_sub(1),
        expires_at: timestamp + 240,
        intent_kind: kind.wire_name().to_owned(),
        intent_body: body,
        staged_file: None,
    }
    .sign_frame(signing)
    .unwrap()
}

fn issue_frame(
    signing: &DsseEd25519SigningKey,
    timestamp: u64,
    sequence: u64,
    intent: &CreateAgentCredentialIntent,
) -> Vec<u8> {
    frame(
        signing,
        timestamp,
        sequence,
        PlaneIntentKind::CreateAgentCredential,
        intent.encode().unwrap(),
    )
}

fn admit(
    node: &OneNode,
    ring: &PlaneKeyRing,
    key: &PlaneCredentialKey,
    timestamp: u64,
    frame: &[u8],
) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.admit_plane_frame_with_credential_key_in(
            &request,
            frame,
            ring,
            None,
            timestamp,
            AdmissionLimits::default(),
            key,
        ))
}

fn states(node: &OneNode) -> Vec<AgentCredentialState> {
    node.runtime()
        .block_on(node.read_agent_credentials_in(&node.request_context()))
        .unwrap()
}

fn head(node: &OneNode) -> (fgit_types::RepositoryAuthorityHeadId, u64) {
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    (
        selected.basis().id(),
        selected.basis().body().generation.get(),
    )
}

fn high_water(node: &OneNode) -> Option<u64> {
    node.runtime()
        .block_on(node.read_plane_high_water_in(&node.request_context(), SENDER))
        .unwrap()
}

fn assert_refused(
    node: &OneNode,
    ring: &PlaneKeyRing,
    key: &PlaneCredentialKey,
    timestamp: u64,
    frame: &[u8],
    code: RefusalCode,
) {
    let before = (head(node), high_water(node), states(node));
    assert_eq!(
        admit(node, ring, key, timestamp, frame).unwrap_err(),
        PlaneChannelRefusal::IntentRefused { code }
    );
    assert_eq!((head(node), high_water(node), states(node)), before);
}

fn auth(
    node: &OneNode,
    token: &str,
    operation: u32,
    retry: &str,
) -> Result<AgentRequest, NodeReceiveTransportRefusal> {
    node.runtime().block_on(node.authenticate_agent_request_in(
        &node.request_context(),
        token.as_bytes(),
        &IdempotencyKey::new(retry.as_bytes().to_vec()).unwrap(),
        operation,
        sha256_digest(retry.as_bytes()),
        4096,
        4096,
    ))
}

fn issue_command(number: u64) -> IssueCommand {
    IssueCommand {
        number: IssueNumber::try_new(number).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "Signed-plane sponsored work".to_owned(),
            body: "The returned credential authorized this canonical issue.".to_owned(),
            labels: Vec::new(),
        },
    }
}

fn revoke_direct(node: &OneNode, id: AgentCredentialId, retry: &str) {
    let request = node.request_context();
    let state = node
        .runtime()
        .block_on(node.read_agent_credential_in(&request, id))
        .unwrap()
        .unwrap();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_agent_credential_durable_in(
            &request,
            &operator(state.grant.sponsor, retry),
            &AgentCredentialCommand {
                id,
                expected_version: ExpectedVersion::Exactly(state.version),
                action: AgentCredentialAction::revocation(state.grant, state.source_scope),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

#[test]
fn signed_agent_issuance_authenticates_real_work_and_revocation_stops_inflight_work() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("lifecycle");
        let node = init(config(&scratch.0, format, None));
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x71; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x81; 32]).unwrap();
        let requested = intent(&node, &key, timestamp);
        let signed = issue_frame(&signing, timestamp, 1, &requested);
        let before = head(&node);
        let receipt = admit(&node, &ring, &key, timestamp, &signed).unwrap();
        let issued = receipt.credential.as_ref().unwrap();
        let token = issued.token();
        assert!(crate::agent_credentials::valid_agent_credential_token(
            token.as_bytes()
        ));
        let id = agent_credential_id(token.as_bytes()).unwrap();
        match issued {
            IssuedPlaneCredential::AgentCredential {
                account_number,
                principal,
                credential_id,
                agent,
                ..
            } => {
                assert_eq!(*account_number, AccountNumber::FIRST);
                assert_eq!(*principal, ALICE);
                assert_eq!(*credential_id, id);
                assert_eq!(*agent, AGENT);
            }
            _ => panic!("expected a sponsored agent credential"),
        }
        assert_eq!(head(&node).1, before.1 + 1);
        assert_eq!(high_water(&node), Some(1));
        let original = states(&node).pop().unwrap();
        assert_eq!(original.id, id);
        assert_eq!(original.grant.agent, AGENT);
        assert_eq!(original.grant.sponsor, ALICE);
        assert_eq!(original.grant.sponsor_kind, SponsorKind::Human);
        assert_eq!(original.grant.operations, requested.operations);
        assert_eq!(original.grant.incarnation, node.repository_incarnation_id());
        assert!(!format!("{receipt:?}").contains(token));
        assert!(!format!("{original:?}").contains(token));
        assert!(
            !PlaneAuditEnvelope::from_raw_frame(&signed)
                .format_ndjson("test-source", "accepted", None, 1)
                .contains(token)
        );

        assert!(auth(&node, token, ISSUES_READ, "agent-read").is_ok());
        assert!(auth(&node, token, SOURCE_READ, "ungranted-source-read").is_err());
        let live = auth(&node, token, ISSUES_WRITE, "agent-open-one").unwrap();
        let (_, result) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &live.context(&node),
                &live.authenticated_session(),
                &issue_command(1),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(result.outcome, DecisionOutcome::Committed { .. }));
        let page = node
            .runtime()
            .block_on(node.read_issues_in(&node.request_context(), 0, 10, None))
            .unwrap();
        assert_eq!(page.issues.len(), 1);
        assert_eq!(page.issues[0].opened_by, AGENT);
        let inflight = auth(&node, token, ISSUES_WRITE, "agent-open-two").unwrap();

        let revoke = frame(
            &signing,
            timestamp,
            2,
            PlaneIntentKind::RevokeAgentCredential,
            RevokeAgentCredentialIntent {
                actor: ALICE,
                credential_id: id,
                expected_version: AggregateVersion::FIRST,
            }
            .encode(),
        );
        let request = node.request_context();
        let revoked = node
            .runtime()
            .block_on(node.admit_plane_frame_in(
                &request,
                &revoke,
                &ring,
                None,
                timestamp,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(revoked.credential.is_none());
        assert!(auth(&node, token, ISSUES_READ, "revoked-read").is_err());
        assert!(auth(&node, token, ISSUES_WRITE, "revoked-write").is_err());
        let (_, result) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &inflight.context(&node),
                &inflight.authenticated_session(),
                &issue_command(2),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            result.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::CapabilityScopeViolation,
                ..
            }
        ));
        let revoked_state = states(&node).pop().unwrap();
        assert!(revoked_state.revoked);
        assert_eq!(revoked_state.grant, original.grant);
        assert_eq!(revoked_state.grant_root, original.grant_root);
        let page = node
            .runtime()
            .block_on(node.read_issues_in(&node.request_context(), 0, 10, None))
            .unwrap();
        assert_eq!(page.issues.len(), 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn agent_issuance_requires_matching_sponsor_admin_and_incarnation() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("bindings");
        let node = init(config(&scratch.0.join("node"), format, None));
        let (other, _) = OneNode::init(config(&scratch.0.join("other"), format, None)).unwrap();
        let old_incarnation = other.repository_incarnation_id();
        other.shutdown().unwrap();
        assert_ne!(node.repository_incarnation_id(), old_incarnation);
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x72; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x82; 32]).unwrap();
        let permitted = intent(&node, &key, timestamp);
        let mut wrong_sponsor = permitted.clone();
        wrong_sponsor.actor = ADMIN;
        let mut stranger = permitted.clone();
        stranger.actor = BOB;
        let mut non_admin_owner = permitted.clone();
        non_admin_owner.actor = BOB;
        non_admin_owner.account_number = AccountNumber::try_new(2).unwrap();
        let mut wrong_incarnation = permitted.clone();
        wrong_incarnation.expected_incarnation = old_incarnation;
        for denied in [wrong_sponsor, stranger, non_admin_owner, wrong_incarnation] {
            assert_refused(
                &node,
                &ring,
                &key,
                timestamp,
                &issue_frame(&signing, timestamp, 1, &denied),
                RefusalCode::ProtectedRefTransitionDenied,
            );
        }
        admit(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 1, &permitted),
        )
        .unwrap();
        let mut service = permitted;
        service.actor = SERVICE;
        service.account_number = AccountNumber::try_new(3).unwrap();
        service.agent_principal = AGENT_TWO;
        let issued = admit(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 2, &service),
        )
        .unwrap();
        assert!(
            auth(
                &node,
                issued.credential.as_ref().unwrap().token(),
                ISSUES_READ,
                "service-read"
            )
            .is_ok()
        );
        let states = states(&node);
        let service_state = states
            .iter()
            .find(|state| state.grant.agent == AGENT_TWO)
            .unwrap();
        assert_eq!(service_state.grant.sponsor, SERVICE);
        assert_eq!(service_state.grant.sponsor_kind, SponsorKind::Service);
        assert_eq!(high_water(&node), Some(2));
        node.shutdown().unwrap();
    }
}

#[test]
fn agent_issuance_observes_account_lifecycle_and_keeps_failed_sequence_available() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("account-lifecycle");
        let node = init(config(&scratch.0, format, None));
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x73; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x83; 32]).unwrap();
        let mut requested = intent(&node, &key, timestamp);
        let signed = issue_frame(&signing, timestamp, 1, &requested);
        account(
            &node,
            1,
            AccountAction::SetReadOnly {
                changed_at: timestamp,
                reason: "paused sponsor".to_owned(),
            },
            "sponsor-read-only",
        );
        assert_refused(
            &node,
            &ring,
            &key,
            timestamp,
            &signed,
            RefusalCode::ProtectedRefTransitionDenied,
        );
        // The lower-level canonical API must not bypass the lifecycle guard.
        let direct_token = format!("fgagent_{}", "92".repeat(32));
        let (_, direct_outcome) = node
            .runtime()
            .block_on(node.admit_agent_credential_durable_in(
                &node.request_context(),
                &operator(ALICE, "direct-read-only-sponsor"),
                &AgentCredentialCommand {
                    id: agent_credential_id(direct_token.as_bytes()).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AgentCredentialAction::issuance(
                        AgentCredentialGrant {
                            agent: AGENT,
                            sponsor: ALICE,
                            sponsor_kind: SponsorKind::Human,
                            tenant: TENANT,
                            repository: REPOSITORY,
                            incarnation: node.repository_incarnation_id(),
                            issued_at: requested.issued_at,
                            expires_at: requested.expires_at,
                            operations: requested.operations,
                        },
                        None,
                    ),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            direct_outcome.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        assert!(states(&node).is_empty());
        assert_eq!(high_water(&node), None);
        account(
            &node,
            2,
            AccountAction::RestoreActive {
                changed_at: timestamp + 1,
                reason: "resume sponsor".to_owned(),
            },
            "sponsor-active",
        );
        admit(&node, &ring, &key, timestamp, &signed).unwrap();

        account(
            &node,
            3,
            AccountAction::RequestClose {
                requested_at: timestamp,
                deletion_date: timestamp + 100,
                notice_period_secs: 100,
                reason: "close sponsor".to_owned(),
            },
            "sponsor-closing",
        );
        requested.agent_principal = AGENT_TWO;
        let closing = issue_frame(&signing, timestamp, 2, &requested);
        assert_refused(
            &node,
            &ring,
            &key,
            timestamp,
            &closing,
            RefusalCode::ProtectedRefTransitionDenied,
        );
        account(
            &node,
            4,
            AccountAction::CommitDeletion {
                decided_at: timestamp + 100,
                retention_root_sha256: [0xd1; 32],
                reason: "retention decision".to_owned(),
            },
            "sponsor-deleted",
        );
        assert_refused(
            &node,
            &ring,
            &key,
            timestamp,
            &closing,
            RefusalCode::ProtectedRefTransitionDenied,
        );

        // Another active sponsor can still use the unconsumed sender sequence.
        requested.actor = SERVICE;
        requested.account_number = AccountNumber::try_new(3).unwrap();
        admit(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 2, &requested),
        )
        .unwrap();
        assert_eq!(high_water(&node), Some(2));
        assert_eq!(states(&node).len(), 2);
        node.shutdown().unwrap();
    }
}

#[test]
fn issued_agent_replay_restarts_without_a_second_secret_or_grant() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("restart");
        let cfg = config(&scratch.0, format, None);
        let node = init(cfg.clone());
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x74; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x84; 32]).unwrap();
        let signed = issue_frame(&signing, timestamp, 7, &intent(&node, &key, timestamp));
        let receipt = admit(&node, &ring, &key, timestamp, &signed).unwrap();
        let token = receipt.credential.as_ref().unwrap().token().to_owned();
        let committed = head(&node);
        let original = states(&node);
        assert_eq!(
            admit(&node, &ring, &key, timestamp, &signed).unwrap_err(),
            PlaneChannelRefusal::Replayed {
                sequence: 7,
                high_water: 7
            }
        );
        assert_eq!(head(&node), committed);
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(cfg).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        assert_eq!(
            admit(&reopened, &ring, &key, timestamp, &signed).unwrap_err(),
            PlaneChannelRefusal::Replayed {
                sequence: 7,
                high_water: 7
            }
        );
        assert_eq!(states(&reopened), original);
        assert!(auth(&reopened, &token, ISSUES_READ, "restart-read").is_ok());
        let recovery_session =
            LoopbackReceiveSession::authenticated(ALICE, receipt.idempotency_key.clone());
        let recovered = reopened
            .runtime()
            .block_on(
                reopened.recover_transaction_in(&reopened.request_context(), &recovery_session),
            )
            .unwrap();
        match recovered {
            RequestRecovery::Recovered(record) => assert_eq!(record.tx_id(), receipt.tx_id),
            other => panic!("expected the original agent issuance outcome, got {other:?}"),
        }
        assert_eq!(head(&reopened), committed);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn signed_agent_source_ceiling_reaches_canonical_ref_validation_and_survives_revocation() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("source-ceiling");
        let node = init(config(&scratch.0, format, None));
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x75; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x85; 32]).unwrap();
        let scope = SourcePublicationScope::new(
            &format!("prefix:{}", lowercase_hex(b"refs/heads/agent/")),
            vec![b"src".to_vec(), b"tests".to_vec()],
        )
        .unwrap();
        let mut requested = intent(&node, &key, timestamp);
        requested.operations = SOURCE_READ | SOURCE_PUBLISH | SOURCE_BRANCH_CREATE;
        requested.source_scope = Some(scope.clone());
        let receipt = admit(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 1, &requested),
        )
        .unwrap();
        let token = receipt.credential.as_ref().unwrap().token();
        let original = states(&node).pop().unwrap();
        assert_eq!(original.source_scope, Some(scope.clone()));
        assert_eq!(original.grant.operations, requested.operations);
        assert!(auth(&node, token, SOURCE_BRANCH_CREATE, "task-branch").is_ok());
        assert!(auth(&node, token, ISSUES_WRITE, "ungranted-issue").is_err());
        let live = auth(&node, token, SOURCE_PUBLISH, "scoped-source").unwrap();
        assert!(live.source_publication(&node).is_ok());
        let context = AdmissionContext {
            head_key: node.head_key.clone(),
            tenant_id: TENANT,
            repository_id: REPOSITORY,
            principal_id: AGENT,
            idempotency_key: IdempotencyKey::new(b"scoped-source".to_vec()).unwrap(),
            object_format: format,
        };
        let request = node.request_context();
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let allowed_ref = RefName::try_new(b"refs/heads/agent/task").unwrap();
        let ceiling = node
            .runtime()
            .block_on(ledger::validate_source_at(
                &node.authority,
                request.authority(),
                &context,
                selected.basis(),
                &live.authentication,
                now(),
                &allowed_ref,
                &|| false,
            ))
            .unwrap();
        assert_eq!(ceiling, scope);
        assert!(ceiling.permits_path(b"src/lib.rs"));
        assert!(ceiling.permits_path(b"tests/agent.rs"));
        assert!(!ceiling.permits_path(b"src-private/secret"));
        assert!(!ceiling.permits_path(b"Cargo.toml"));
        assert!(!ceiling.permits_path(b"src/../secret"));
        for forbidden in [b"refs/heads/main".as_slice(), b"refs/heads/agents/task"] {
            let result = node.runtime().block_on(ledger::validate_source_at(
                &node.authority,
                request.authority(),
                &context,
                selected.basis(),
                &live.authentication,
                now(),
                &RefName::try_new(forbidden).unwrap(),
                &|| false,
            ));
            assert!(matches!(
                result,
                Err(ProjectionFailure::Refuse(
                    RefusalCode::CapabilityScopeViolation
                ))
            ));
        }
        revoke_direct(&node, original.id, "revoke-scoped-agent");
        let revoked = states(&node).pop().unwrap();
        assert_eq!(revoked.source_scope, original.source_scope);
        assert_eq!(revoked.grant_root, original.grant_root);
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let result = node.runtime().block_on(ledger::validate_source_at(
            &node.authority,
            request.authority(),
            &context,
            selected.basis(),
            &live.authentication,
            now(),
            &allowed_ref,
            &|| false,
        ));
        assert!(matches!(
            result,
            Err(ProjectionFailure::Refuse(
                RefusalCode::CapabilityScopeViolation
            ))
        ));
        node.shutdown().unwrap();
    }
}

#[test]
fn canonical_active_agent_cap_refuses_bypass_and_revocation_frees_the_pending_sequence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("capacity");
        let capacity_root = scratch.0.join("capacity");
        let node = init(config(
            &scratch.0.join("node"),
            format,
            Some(&capacity_root),
        ));
        let store = CapacityQuotaStore::open(capacity_root).unwrap();
        store
            .set_account_caps(
                ALICE,
                AccountCapacityCaps {
                    active_agent_credentials_cap: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        let timestamp = now();
        let signing = DsseEd25519SigningKey::from_seed([0x76; 32]);
        let ring = keyring(&signing, timestamp);
        let key = PlaneCredentialKey::from_seed([0x86; 32]).unwrap();
        let mut requested = intent(&node, &key, timestamp);
        let first = admit(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 1, &requested),
        )
        .unwrap();
        let first_id =
            agent_credential_id(first.credential.as_ref().unwrap().token().as_bytes()).unwrap();
        requested.agent_principal = AGENT_TWO;
        let pending = issue_frame(&signing, timestamp, 2, &requested);

        // A stale derived usage counter must not override the canonical count.
        store.record_active_agent_credentials(ALICE, 0).unwrap();
        assert_refused(
            &node,
            &ring,
            &key,
            timestamp,
            &pending,
            RefusalCode::QuotaExceeded,
        );
        // A caller-selected future start must not make the currently live
        // credential disappear from the account's active-capacity count.
        let mut future_requested = requested.clone();
        future_requested.issued_at = requested.expires_at + 1;
        future_requested.expires_at = future_requested.issued_at + 3600;
        assert_refused(
            &node,
            &ring,
            &key,
            timestamp,
            &issue_frame(&signing, timestamp, 2, &future_requested),
            RefusalCode::QuotaExceeded,
        );
        let direct_token = format!("fgagent_{}", "91".repeat(32));
        let direct_id = agent_credential_id(direct_token.as_bytes()).unwrap();
        let grant = AgentCredentialGrant {
            agent: AGENT_TWO,
            sponsor: ALICE,
            sponsor_kind: SponsorKind::Human,
            tenant: TENANT,
            repository: REPOSITORY,
            incarnation: node.repository_incarnation_id(),
            issued_at: requested.issued_at,
            expires_at: requested.expires_at,
            operations: requested.operations,
        };
        let request = node.request_context();
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_agent_credential_durable_in(
                &request,
                &operator(ALICE, "direct-cap-bypass"),
                &AgentCredentialCommand {
                    id: direct_id,
                    expected_version: ExpectedVersion::NewStream,
                    action: AgentCredentialAction::issuance(grant, None),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            outcome.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::QuotaExceeded,
                ..
            }
        ));
        assert_eq!(states(&node).len(), 1);
        assert!(
            node.runtime()
                .block_on(node.read_agent_credential_in(&request, direct_id))
                .unwrap()
                .is_none()
        );
        assert_eq!(high_water(&node), Some(1));

        // This ordinary revoke does not consume the plane sender's sequence.
        revoke_direct(&node, first_id, "capacity-revoke-first");
        let second = admit(&node, &ring, &key, timestamp, &pending).unwrap();
        assert!(
            auth(
                &node,
                second.credential.as_ref().unwrap().token(),
                ISSUES_READ,
                "capacity-second-read"
            )
            .is_ok()
        );
        let states = states(&node);
        assert_eq!(states.len(), 2);
        assert_eq!(states.iter().filter(|state| !state.revoked).count(), 1);
        assert_eq!(high_water(&node), Some(2));
        node.shutdown().unwrap();
    }
}
