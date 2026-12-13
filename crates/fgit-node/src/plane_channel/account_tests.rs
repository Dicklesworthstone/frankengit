//! Signed account commands preserve the ordinary account transitions while
//! publishing the sender sequence and account effect together.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_authority::key_recovery::RequestRecovery;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::event::account::{
    AccountAction, AccountCommand, AccountIdentityKey, AccountKind, AccountSnapshot,
    MAX_ACCOUNT_REASON_BYTES,
};
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, ISSUES_READ, SponsorKind,
};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryId, TenantId,
};

use super::*;
use crate::{LoopbackReceiveSession, NodeConfig, OneNode};

const NOW: u64 = 1_750_000_000;
const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x31; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const SENDER: &str = "accounts";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fg-plane-accounts-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(root: &Path, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(root.to_path_buf(), TENANT, REPOSITORY).with_object_format(format)
}

fn init(root: &Path, format: GitHashAlgorithm) -> OneNode {
    let (mut node, _) = OneNode::init(config(root, format)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn account_kinds() -> BTreeSet<PlaneIntentKind> {
    [
        PlaneIntentKind::CreateAccount,
        PlaneIntentKind::UpdateAccountAttribution,
        PlaneIntentKind::EndAccountSession,
        PlaneIntentKind::EndAllAccountSessions,
        PlaneIntentKind::AddAccountSshKey,
        PlaneIntentKind::RemoveAccountSshKey,
    ]
    .into_iter()
    .collect()
}

fn keyring(
    signing: &DsseEd25519SigningKey,
    allowed_intents: BTreeSet<PlaneIntentKind>,
) -> PlaneKeyRing {
    PlaneKeyRing::new(
        TENANT,
        REPOSITORY,
        vec![PinnedPlaneKey {
            key_id: SENDER.to_owned(),
            verifying_key: signing.verifying_key(),
            not_before: NOW - 3600,
            not_after: NOW + 3600,
            allowed_intents,
        }],
    )
    .unwrap()
}

fn command(number: u64, previous: u64, action: AccountAction) -> AccountPlaneIntent {
    AccountPlaneIntent {
        actor: ADMIN,
        command: AccountCommand {
            number: AccountNumber::try_new(number).unwrap(),
            expected_version: if previous == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(previous).unwrap())
            },
            action,
        },
    }
}

fn create(number: u64, principal: PrincipalId, external_id: u64) -> AccountPlaneIntent {
    command(
        number,
        0,
        AccountAction::Create {
            principal,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::ExternalNumericId {
                provider: "github".to_owned(),
                external_id,
                login: "shared-login".to_owned(),
            },
        },
    )
}

fn public_key(seed: u8) -> [u8; 32] {
    *DsseEd25519SigningKey::from_seed([seed; 32])
        .verifying_key()
        .as_bytes()
}

fn message(kind: PlaneIntentKind, sequence: u64, intent: &AccountPlaneIntent) -> PlaneMessage {
    PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        sequence,
        issued_at: NOW - 10,
        expires_at: NOW + 60,
        intent_kind: kind.wire_name().to_owned(),
        intent_body: intent.encode().unwrap(),
        staged_file: None,
    }
}

fn admit(
    node: &OneNode,
    ring: &PlaneKeyRing,
    frame: &[u8],
) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
    let request = node.request_context();
    node.runtime().block_on(node.admit_plane_frame_in(
        &request,
        frame,
        ring,
        None,
        NOW,
        AdmissionLimits::default(),
    ))
}

fn direct(node: &OneNode, intent: &AccountPlaneIntent, key: &str) {
    let request = node.request_context();
    let session = LoopbackReceiveSession::authenticated(
        intent.actor,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    );
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &session,
            &intent.command,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

fn accounts(node: &OneNode) -> Vec<AccountSnapshot> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.read_accounts_in(&request))
        .unwrap()
}

fn head(node: &OneNode) -> (fgit_types::RepositoryAuthorityHeadId, u64, u64) {
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    (
        selected.basis().id(),
        selected.basis().body().generation.get(),
        selected
            .basis()
            .body()
            .latest_decision_sequence
            .map_or(0, |sequence| sequence.get()),
    )
}

fn high_water(node: &OneNode) -> Option<u64> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.read_plane_high_water_in(&request, SENDER))
        .unwrap()
}

fn session_live(node: &OneNode, token: &str) -> bool {
    let request = node.request_context();
    node.runtime()
        .block_on(node.authenticate_account_session_in(&request, token.as_bytes(), NOW, None))
        .is_ok()
}

fn assert_refused_without_effect(node: &OneNode, ring: &PlaneKeyRing, frame: &[u8]) {
    let original_head = head(node);
    let original_sequence = high_water(node);
    let original_accounts = accounts(node);
    assert!(matches!(
        admit(node, ring, frame).unwrap_err(),
        PlaneChannelRefusal::IntentRefused { .. }
    ));
    assert_eq!(head(node), original_head);
    assert_eq!(high_water(node), original_sequence);
    assert_eq!(accounts(node), original_accounts);
}

fn assert_refused_with_code_without_effect(
    node: &OneNode,
    ring: &PlaneKeyRing,
    frame: &[u8],
    code: RefusalCode,
) {
    let original_head = head(node);
    let original_sequence = high_water(node);
    let original_accounts = accounts(node);
    assert_eq!(
        admit(node, ring, frame).unwrap_err(),
        PlaneChannelRefusal::IntentRefused { code }
    );
    assert_eq!(head(node), original_head);
    assert_eq!(high_water(node), original_sequence);
    assert_eq!(accounts(node), original_accounts);
}

fn install_administrators(node: &OneNode, administrators: Vec<PrincipalId>) {
    let request = node.request_context();
    let current = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let protection = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: current.policy_epoch,
        protection: ReviewProtection {
            administrators,
            branches: Vec::new(),
            ref_policy: None,
        },
    };
    let session = LoopbackReceiveSession::authenticated(
        ADMIN,
        IdempotencyKey::new(b"plane-account-policy".to_vec()).unwrap(),
    );
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &session,
            &protection,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

#[test]
fn account_wire_golden_and_all_supported_operations_are_strictly_bounded() {
    let handle = command(
        1,
        0,
        AccountAction::Create {
            principal: ALICE,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::OperatorHandle {
                handle: "alice".to_owned(),
            },
        },
    );
    // An independently assembled wire example pins field order, integer width,
    // network byte order, identity tags, and UTF-8 byte-length framing.
    let mut expected = vec![0x31; 16];
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend_from_slice(&[0; 8]);
    expected.extend_from_slice(&[0x41; 16]);
    expected.extend_from_slice(&[1, 3, 0, 5]);
    expected.extend_from_slice(b"alice");
    assert_eq!(handle.encode().unwrap(), expected);

    let examples = [
        (PlaneIntentKind::CreateAccount, handle),
        (PlaneIntentKind::CreateAccount, create(1, ALICE, 42)),
        (
            PlaneIntentKind::CreateAccount,
            command(
                1,
                0,
                AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Organisation,
                    identity: AccountIdentityKey::VerifiedEmail {
                        email: "alice@example.test".to_owned(),
                    },
                },
            ),
        ),
        (
            PlaneIntentKind::UpdateAccountAttribution,
            command(
                1,
                1,
                AccountAction::UpdateAttribution {
                    login: "Alice 名".to_owned(),
                },
            ),
        ),
        (
            PlaneIntentKind::EndAccountSession,
            command(
                1,
                2,
                AccountAction::EndSession {
                    session_id: 1,
                    reason: "signed out".to_owned(),
                },
            ),
        ),
        (
            PlaneIntentKind::EndAllAccountSessions,
            command(
                1,
                2,
                AccountAction::EndAllSessions {
                    reason: "rotate sessions".to_owned(),
                },
            ),
        ),
        (
            PlaneIntentKind::AddAccountSshKey,
            command(
                1,
                2,
                AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: public_key(7),
                    label: "laptop".to_owned(),
                },
            ),
        ),
        (
            PlaneIntentKind::RemoveAccountSshKey,
            command(
                1,
                3,
                AccountAction::RemoveSshKey {
                    key_id: 1,
                    reason: "retired".to_owned(),
                },
            ),
        ),
    ];
    for (kind, intent) in examples {
        let bytes = intent.encode().unwrap();
        assert_eq!(AccountPlaneIntent::decode(kind, &bytes).unwrap(), intent);
        for length in 0..bytes.len() {
            assert!(
                AccountPlaneIntent::decode(kind, &bytes[..length]).is_err(),
                "{kind:?}, prefix {length}"
            );
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(AccountPlaneIntent::decode(kind, &trailing).is_err());
    }

    let at_limit = command(
        1,
        1,
        AccountAction::EndAllSessions {
            reason: "x".repeat(MAX_ACCOUNT_REASON_BYTES),
        },
    );
    let encoded = at_limit.encode().unwrap();
    assert_eq!(
        AccountPlaneIntent::decode(PlaneIntentKind::EndAllAccountSessions, &encoded).unwrap(),
        at_limit
    );
    let over_limit = command(
        1,
        1,
        AccountAction::EndAllSessions {
            reason: "x".repeat(MAX_ACCOUNT_REASON_BYTES + 1),
        },
    );
    assert!(over_limit.encode().is_err());

    let update = command(
        1,
        1,
        AccountAction::UpdateAttribution {
            login: "alice".to_owned(),
        },
    );
    let mut invalid_utf8 = update.encode().unwrap();
    invalid_utf8[34] = 0xff;
    assert!(
        AccountPlaneIntent::decode(PlaneIntentKind::UpdateAccountAttribution, &invalid_utf8)
            .is_err()
    );
    assert!(
        AccountPlaneIntent::decode(
            PlaneIntentKind::CreateAccount,
            &vec![0; MAX_INTENT_BODY_BYTES + 1]
        )
        .is_err()
    );
    let caller_minted_session = command(
        1,
        1,
        AccountAction::StartSession {
            session_id: 1,
            token_sha256: [0x55; 32],
            strength_tag: 2,
            issued_at: NOW,
            expires_at: NOW + 60,
            label: "unadmitted issuance".to_owned(),
        },
    );
    assert!(
        caller_minted_session.encode().is_err(),
        "the account-command transport must not accept a caller-minted session digest"
    );
}

#[test]
fn account_kind_capabilities_precede_body_parsing_for_every_operation() {
    let signing = DsseEd25519SigningKey::from_seed([0x71; 32]);
    let denied_ring = keyring(&signing, BTreeSet::new());
    let granted_ring = keyring(&signing, account_kinds());
    for kind in account_kinds() {
        let mut msg = message(PlaneIntentKind::CreateAccount, 1, &create(1, ALICE, 42));
        msg.intent_kind = kind.wire_name().to_owned();
        msg.intent_body = vec![0xff];
        let frame = msg.sign_frame(&signing).unwrap();
        assert!(matches!(
            verify_signed_frame(&frame, &denied_ring, None, NOW).unwrap_err(),
            PlaneChannelRefusal::IntentKindNotGranted { intent_kind, .. } if intent_kind == kind
        ));
        assert!(matches!(
            verify_signed_frame(&frame, &granted_ring, None, NOW).unwrap_err(),
            PlaneChannelRefusal::MalformedMessage { .. }
        ));
    }
    let valid = message(PlaneIntentKind::CreateAccount, 1, &create(1, ALICE, 42))
        .sign_frame(&signing)
        .unwrap();
    assert!(verify_signed_frame(&valid, &granted_ring, None, NOW).is_ok());
    assert!(matches!(
        verify_signed_frame(&valid, &denied_ring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::IntentKindNotGranted { .. }
    ));
}

#[test]
fn signed_account_lifecycle_matches_direct_admission_in_both_git_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("lifecycle");
        let node = init(&scratch.0.join("plane"), format);
        let reference = init(&scratch.0.join("direct"), format);
        let signing = DsseEd25519SigningKey::from_seed([0x72; 32]);
        let ring = keyring(&signing, account_kinds());
        let token_one = format!("fg_ses_{}", "11".repeat(32));
        let token_two = format!("fg_ses_{}", "22".repeat(32));
        let steps = [
            (PlaneIntentKind::CreateAccount, create(1, ALICE, 42)),
            (
                PlaneIntentKind::UpdateAccountAttribution,
                command(
                    1,
                    1,
                    AccountAction::UpdateAttribution {
                        login: "alice-renamed".to_owned(),
                    },
                ),
            ),
            (
                PlaneIntentKind::EndAccountSession,
                command(
                    1,
                    4,
                    AccountAction::EndSession {
                        session_id: 1,
                        reason: "first logout".to_owned(),
                    },
                ),
            ),
            (
                PlaneIntentKind::EndAllAccountSessions,
                command(
                    1,
                    5,
                    AccountAction::EndAllSessions {
                        reason: "all devices".to_owned(),
                    },
                ),
            ),
            (
                PlaneIntentKind::AddAccountSshKey,
                command(
                    1,
                    6,
                    AccountAction::AddSshKey {
                        key_id: 1,
                        public_key: public_key(8),
                        label: "laptop".to_owned(),
                    },
                ),
            ),
            (
                PlaneIntentKind::RemoveAccountSshKey,
                command(
                    1,
                    7,
                    AccountAction::RemoveSshKey {
                        key_id: 1,
                        reason: "retired".to_owned(),
                    },
                ),
            ),
        ];
        for (index, (kind, intent)) in steps.into_iter().enumerate() {
            if index == 2 {
                // Issuance remains the established operator operation. Both
                // nodes begin with the same real canonical session records.
                for (session_id, token) in [(1, &token_one), (2, &token_two)] {
                    let seed = command(
                        1,
                        session_id + 1,
                        AccountAction::StartSession {
                            session_id,
                            token_sha256: sha256_digest(token.as_bytes()),
                            strength_tag: 2,
                            issued_at: NOW - 60,
                            expires_at: NOW + 3600,
                            label: "test session".to_owned(),
                        },
                    );
                    direct(&node, &seed, &format!("seed-{session_id}"));
                    direct(&reference, &seed, &format!("seed-{session_id}"));
                }
                assert!(session_live(&node, &token_one));
                assert!(session_live(&node, &token_two));
            }
            let sequence = u64::try_from(index + 1).unwrap();
            let before = head(&node);
            let msg = message(kind, sequence, &intent);
            let receipt = admit(&node, &ring, &msg.sign_frame(&signing).unwrap()).unwrap();
            assert!(matches!(
                receipt.outcome.outcome,
                DecisionOutcome::Committed { .. }
            ));
            assert_eq!(receipt.intent_kind, kind);
            assert_eq!(high_water(&node), Some(sequence));
            let after = head(&node);
            assert_ne!(after.0, before.0);
            assert_eq!(
                after.1,
                before.1 + 1,
                "one head publication per account intent"
            );
            assert_eq!(
                after.2,
                before.2 + 1,
                "sequence and account effect share one decision"
            );
            direct(&reference, &intent, &format!("direct-{sequence}"));
            assert_eq!(accounts(&node), accounts(&reference), "{kind:?}");
            if index == 2 {
                assert!(!session_live(&node, &token_one));
                assert!(session_live(&node, &token_two));
            }
            if index == 3 {
                assert!(!session_live(&node, &token_one));
                assert!(!session_live(&node, &token_two));
            }
        }
        let account = accounts(&node).pop().unwrap();
        assert_eq!(account.version.get(), 8);
        assert_eq!(account.active_ssh_key_count(), 0);
        assert!(account.ssh_keys[&1].revoked);
        assert_eq!(
            account.identity.uniqueness_key(),
            accounts(&reference)[0].identity.uniqueness_key()
        );
        node.shutdown().unwrap();
        reference.shutdown().unwrap();
    }
}

#[test]
fn account_quota_refusal_preserves_the_signed_retry_and_sender_sequence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("quota");
        let mut node = init(&scratch.0, format);
        node.push_quota.limit.max_events = 1;
        node.push_quota.limit.window = std::time::Duration::MAX;
        let signing = DsseEd25519SigningKey::from_seed([0x75; 32]);
        let ring = keyring(&signing, account_kinds());
        let first = message(PlaneIntentKind::CreateAccount, 1, &create(1, ALICE, 42))
            .sign_frame(&signing)
            .unwrap();
        let second = message(PlaneIntentKind::CreateAccount, 2, &create(2, BOB, 43))
            .sign_frame(&signing)
            .unwrap();
        admit(&node, &ring, &first).unwrap();
        assert_eq!(high_water(&node), Some(1));
        let before = head(&node);
        assert_refused_with_code_without_effect(&node, &ring, &second, RefusalCode::QuotaExceeded);

        // Grant one more slot in the same window without sleeping or re-signing.
        node.push_quota.limit.max_events = 2;
        let receipt = admit(&node, &ring, &second).unwrap();
        assert!(matches!(
            receipt.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(accounts(&node).len(), 2);
        assert_eq!(high_water(&node), Some(2));
        assert_eq!(head(&node).2, before.2 + 1);
    }
}

#[test]
fn account_validation_refusals_leave_the_sequence_available_for_a_permitted_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("refusals");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x73; 32]);
        let ring = keyring(&signing, account_kinds());
        let frame = |kind, seq, intent: &AccountPlaneIntent| {
            message(kind, seq, intent).sign_frame(&signing).unwrap()
        };
        admit(
            &node,
            &ring,
            &frame(PlaneIntentKind::CreateAccount, 1, &create(1, ALICE, 42)),
        )
        .unwrap();

        // Identity uses provider/external ID, not a mutable display login.
        assert_refused_without_effect(
            &node,
            &ring,
            &frame(PlaneIntentKind::CreateAccount, 2, &create(2, BOB, 42)),
        );
        admit(
            &node,
            &ring,
            &frame(PlaneIntentKind::CreateAccount, 2, &create(2, BOB, 43)),
        )
        .unwrap();
        assert_eq!(accounts(&node).len(), 2);

        let key = public_key(9);
        let add = |number, previous, key| {
            command(
                number,
                previous,
                AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: key,
                    label: "workstation".to_owned(),
                },
            )
        };
        assert_refused_without_effect(
            &node,
            &ring,
            &frame(PlaneIntentKind::AddAccountSshKey, 3, &add(1, 2, key)),
        );
        admit(
            &node,
            &ring,
            &frame(PlaneIntentKind::AddAccountSshKey, 3, &add(1, 1, key)),
        )
        .unwrap();
        assert_refused_without_effect(
            &node,
            &ring,
            &frame(PlaneIntentKind::AddAccountSshKey, 4, &add(2, 1, key)),
        );
        admit(
            &node,
            &ring,
            &frame(
                PlaneIntentKind::AddAccountSshKey,
                4,
                &add(2, 1, public_key(10)),
            ),
        )
        .unwrap();
        assert_eq!(high_water(&node), Some(4));
        assert!(
            accounts(&node)
                .iter()
                .all(|account| account.active_ssh_key_count() == 1)
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn interrupted_account_publication_restarts_without_a_consumed_sequence_or_duplicate_effect() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("restart");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x74; 32]);
        let ring = keyring(&signing, account_kinds());
        let msg = message(PlaneIntentKind::CreateAccount, 7, &create(1, ALICE, 42));
        let frame = msg.sign_frame(&signing).unwrap();
        let original_head = head(&node);
        let request = node.request_context();
        let interrupted = node
            .runtime()
            .block_on(node.admit_plane_frame_with_hook_in(
                &request,
                &frame,
                &ring,
                None,
                NOW,
                AdmissionLimits::default(),
                &|| Err(()),
            ))
            .unwrap_err();
        assert_eq!(
            interrupted,
            PlaneChannelRefusal::InterruptedBeforePublication
        );
        assert_eq!(head(&node), original_head);
        assert_eq!(high_water(&node), None);
        assert!(accounts(&node).is_empty());
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(config(&scratch.0, format)).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        assert_eq!(head(&reopened), original_head);
        assert_eq!(high_water(&reopened), None);
        assert!(accounts(&reopened).is_empty());
        let receipt = admit(&reopened, &ring, &frame).unwrap();
        assert!(matches!(
            receipt.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(high_water(&reopened), Some(7));
        assert_eq!(accounts(&reopened).len(), 1);
        let committed_head = head(&reopened);
        assert_eq!(committed_head.2, original_head.2 + 1);
        let recovery_session =
            LoopbackReceiveSession::authenticated(ADMIN, receipt.idempotency_key.clone());
        let request = reopened.request_context();
        let recovery = reopened
            .runtime()
            .block_on(reopened.recover_transaction_in(&request, &recovery_session))
            .unwrap();
        match recovery {
            RequestRecovery::Recovered(record) => assert_eq!(record.tx_id(), receipt.tx_id),
            other => panic!("expected original account outcome, got {other:?}"),
        }
        assert_eq!(head(&reopened), committed_head);
        reopened.shutdown().unwrap();

        let mut resumed = OneNode::open_existing(config(&scratch.0, format)).unwrap();
        resumed.bring_into_service_at_current_head().unwrap();
        assert_eq!(
            admit(&resumed, &ring, &frame).unwrap_err(),
            PlaneChannelRefusal::Replayed {
                sequence: 7,
                high_water: 7
            }
        );
        let reordered = message(PlaneIntentKind::CreateAccount, 6, &create(2, BOB, 43))
            .sign_frame(&signing)
            .unwrap();
        assert_eq!(
            admit(&resumed, &ring, &reordered).unwrap_err(),
            PlaneChannelRefusal::Reordered {
                sequence: 6,
                high_water: 7
            }
        );
        assert_eq!(head(&resumed), committed_head);
        assert_eq!(accounts(&resumed).len(), 1);
        let fresh = message(PlaneIntentKind::CreateAccount, 8, &create(2, BOB, 43))
            .sign_frame(&signing)
            .unwrap();
        admit(&resumed, &ring, &fresh).unwrap();
        assert_eq!(high_water(&resumed), Some(8));
        assert_eq!(accounts(&resumed).len(), 2);
        resumed.shutdown().unwrap();
    }
}

#[test]
fn signed_account_commands_preserve_administrator_and_self_service_policy() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("account-policy");
        let node = init(&scratch.0, format);
        install_administrators(&node, vec![ADMIN]);
        let signing = DsseEd25519SigningKey::from_seed([0x75; 32]);
        let ring = keyring(&signing, account_kinds());
        let frame = |kind, sequence, intent: &AccountPlaneIntent| {
            message(kind, sequence, intent)
                .sign_frame(&signing)
                .unwrap()
        };
        let denied = |kind, sequence, intent: &AccountPlaneIntent| {
            assert_refused_with_code_without_effect(
                &node,
                &ring,
                &frame(kind, sequence, intent),
                RefusalCode::ProtectedRefTransitionDenied,
            );
        };
        let accept = |kind, sequence, intent: &AccountPlaneIntent| {
            let before = head(&node);
            let receipt = admit(&node, &ring, &frame(kind, sequence, intent)).unwrap();
            assert!(matches!(
                receipt.outcome.outcome,
                DecisionOutcome::Committed { .. }
            ));
            assert_eq!(high_water(&node), Some(sequence));
            assert_eq!(head(&node).2, before.2 + 1);
        };

        // A channel key's create capability does not make its asserted actor
        // an administrator. The same command succeeds with the actual admin.
        let mut creation = create(1, ALICE, 42);
        creation.actor = BOB;
        denied(PlaneIntentKind::CreateAccount, 1, &creation);
        creation.actor = ADMIN;
        accept(PlaneIntentKind::CreateAccount, 1, &creation);

        // Attribution changes remain admin-only even for the account itself.
        let mut attribution = command(
            1,
            1,
            AccountAction::UpdateAttribution {
                login: "alice-renamed".to_owned(),
            },
        );
        attribution.actor = ALICE;
        denied(PlaneIntentKind::UpdateAccountAttribution, 2, &attribution);
        attribution.actor = ADMIN;
        accept(PlaneIntentKind::UpdateAccountAttribution, 2, &attribution);

        let token_one = format!("fg_ses_{}", "33".repeat(32));
        let token_two = format!("fg_ses_{}", "44".repeat(32));
        for (session_id, token) in [(1, &token_one), (2, &token_two)] {
            direct(
                &node,
                &command(
                    1,
                    session_id + 1,
                    AccountAction::StartSession {
                        session_id,
                        token_sha256: sha256_digest(token.as_bytes()),
                        strength_tag: 2,
                        issued_at: NOW - 60,
                        expires_at: NOW + 3600,
                        label: "policy session".to_owned(),
                    },
                ),
                &format!("policy-session-{session_id}"),
            );
        }
        assert!(session_live(&node, &token_one));
        assert!(session_live(&node, &token_two));

        let mut end_one = command(
            1,
            4,
            AccountAction::EndSession {
                session_id: 1,
                reason: "signed out".to_owned(),
            },
        );
        end_one.actor = BOB;
        denied(PlaneIntentKind::EndAccountSession, 3, &end_one);
        assert!(session_live(&node, &token_one));
        end_one.actor = ALICE;
        accept(PlaneIntentKind::EndAccountSession, 3, &end_one);
        assert!(!session_live(&node, &token_one));
        assert!(session_live(&node, &token_two));

        let mut end_all = command(
            1,
            5,
            AccountAction::EndAllSessions {
                reason: "all devices".to_owned(),
            },
        );
        end_all.actor = BOB;
        denied(PlaneIntentKind::EndAllAccountSessions, 4, &end_all);
        assert!(session_live(&node, &token_two));
        end_all.actor = ALICE;
        accept(PlaneIntentKind::EndAllAccountSessions, 4, &end_all);
        assert!(!session_live(&node, &token_two));

        let mut add_key = command(
            1,
            6,
            AccountAction::AddSshKey {
                key_id: 1,
                public_key: public_key(11),
                label: "owner laptop".to_owned(),
            },
        );
        add_key.actor = BOB;
        denied(PlaneIntentKind::AddAccountSshKey, 5, &add_key);
        add_key.actor = ALICE;
        accept(PlaneIntentKind::AddAccountSshKey, 5, &add_key);
        assert_eq!(accounts(&node)[0].active_ssh_key_count(), 1);

        let mut remove_key = command(
            1,
            7,
            AccountAction::RemoveSshKey {
                key_id: 1,
                reason: "retired".to_owned(),
            },
        );
        remove_key.actor = BOB;
        denied(PlaneIntentKind::RemoveAccountSshKey, 6, &remove_key);
        assert_eq!(accounts(&node)[0].active_ssh_key_count(), 1);
        remove_key.actor = ADMIN;
        accept(PlaneIntentKind::RemoveAccountSshKey, 6, &remove_key);
        assert_eq!(accounts(&node)[0].active_ssh_key_count(), 0);
        node.shutdown().unwrap();
    }
}

#[test]
fn signed_account_actor_cannot_impersonate_a_registered_agent_as_an_operator() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("agent-actor");
        let node = init(&scratch.0, format);
        let agent = PrincipalId::from_bytes([0x51; 16]);
        // Granting administrator membership makes the actor guard essential:
        // ordinary account policy alone would permit this asserted actor.
        install_administrators(&node, vec![ADMIN, agent]);
        let token = crate::agent_credentials::generate_agent_credential_token();
        let id = fgit_identity::agent::agent_credential_id(token.as_bytes()).unwrap();
        let now = crate::agent_credentials::epoch_seconds().unwrap();
        let grant = AgentCredentialGrant {
            tenant: TENANT,
            repository: REPOSITORY,
            incarnation: node.repository_incarnation_id(),
            agent,
            sponsor: ADMIN,
            sponsor_kind: SponsorKind::Human,
            operations: ISSUES_READ,
            issued_at: now.saturating_sub(60),
            expires_at: now.saturating_add(3600),
        };
        let credential = AgentCredentialCommand {
            id,
            expected_version: ExpectedVersion::NewStream,
            action: AgentCredentialAction::issuance(grant, None),
        };
        let session = LoopbackReceiveSession::authenticated(
            ADMIN,
            IdempotencyKey::new(b"register-plane-test-agent".to_vec()).unwrap(),
        );
        let request = node.request_context();
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_agent_credential_durable_in(
                &request,
                &session,
                &credential,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));

        let signing = DsseEd25519SigningKey::from_seed([0x76; 32]);
        let ring = keyring(&signing, account_kinds());
        let mut intent = create(1, ALICE, 42);
        intent.actor = agent;
        let impostor = message(PlaneIntentKind::CreateAccount, 1, &intent)
            .sign_frame(&signing)
            .unwrap();
        assert_refused_with_code_without_effect(
            &node,
            &ring,
            &impostor,
            RefusalCode::CapabilityScopeViolation,
        );
        intent.actor = ADMIN;
        let permitted = message(PlaneIntentKind::CreateAccount, 1, &intent)
            .sign_frame(&signing)
            .unwrap();
        let receipt = admit(&node, &ring, &permitted).unwrap();
        assert!(matches!(
            receipt.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(high_water(&node), Some(1));
        assert_eq!(accounts(&node)[0].created_by, ADMIN);
        node.shutdown().unwrap();
    }
}
