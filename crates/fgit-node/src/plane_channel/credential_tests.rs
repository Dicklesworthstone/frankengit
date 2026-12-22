//! Real canonical session and PAT issuance through the signed plane channel.
//! These cases exercise publication, authentication, revocation and restart;
//! the sender never chooses the committed bearer digest.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_authority::key_recovery::RequestRecovery;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::event::account::{
    AccountAction, AccountCommand, AccountIdentityKey, AccountKind, AccountSnapshot,
};
use fgit_forge::event::principal_token::{
    PrincipalTokenAction, PrincipalTokenCommand, PrincipalTokenSnapshot,
};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::event::repository_access::{
    CollaboratorPermission, RepositoryAccessAction, RepositoryAccessCommand,
};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, PrincipalTokenNumber};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryId, TenantId,
};

use super::*;
use crate::{LoopbackReceiveSession, NodeConfig, OneNode};

const NOW: u64 = 1_750_000_000;
const TENANT: TenantId = TenantId::from_bytes([0x91; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x92; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x93; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xa1; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0xb1; 16]);
const SENDER: &str = "credential-tests";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fg-plane-credentials-{label}-{}-{}",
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

fn operator(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        ADMIN,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn init(root: &Path, format: GitHashAlgorithm) -> OneNode {
    let (mut node, _) = OneNode::init(config(root, format)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let request = node.request_context();
    let current = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &operator("credential-test-policy"),
            &ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: current.policy_epoch,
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
    for (number, principal, handle) in [(1, ALICE, "alice"), (2, BOB, "bob")] {
        direct_account(
            &node,
            number,
            ExpectedVersion::NewStream,
            AccountAction::Create {
                principal,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: handle.to_owned(),
                },
            },
            &format!("credential-test-create-{number}"),
        );
    }
    let (_, outcome) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &request,
            &operator("credential-test-owner"),
            REPOSITORY,
            AccountNumber::try_new(2).unwrap(),
            "/bob/credential-tests.git".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    let bob_owner = LoopbackReceiveSession::authenticated(
        BOB,
        IdempotencyKey::new(b"credential-test-alice-collaborator".to_vec()).unwrap(),
    );
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &request,
            &bob_owner,
            &RepositoryAccessCommand {
                repository_id: REPOSITORY,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::FIRST,
                    principal: ALICE,
                    permission: CollaboratorPermission::Write,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    node
}

fn direct_account(
    node: &OneNode,
    number: u64,
    expected_version: ExpectedVersion,
    action: AccountAction,
    idempotency: &str,
) {
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &operator(idempotency),
            &AccountCommand {
                number: AccountNumber::try_new(number).unwrap(),
                expected_version,
                action,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

fn kinds() -> BTreeSet<PlaneIntentKind> {
    [
        PlaneIntentKind::StartAccountSession,
        PlaneIntentKind::CreateAccountToken,
        PlaneIntentKind::RevokeAccountToken,
        PlaneIntentKind::EndAccountSession,
    ]
    .into_iter()
    .collect()
}

fn keyring(signing: &DsseEd25519SigningKey, allowed: BTreeSet<PlaneIntentKind>) -> PlaneKeyRing {
    PlaneKeyRing::new(
        TENANT,
        REPOSITORY,
        vec![PinnedPlaneKey {
            key_id: SENDER.to_owned(),
            verifying_key: signing.verifying_key(),
            not_before: NOW - 3600,
            not_after: NOW + 3600,
            allowed_intents: allowed,
        }],
    )
    .unwrap()
}

fn message(kind: PlaneIntentKind, sequence: u64, body: Vec<u8>) -> PlaneMessage {
    PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        sequence,
        issued_at: NOW - 10,
        expires_at: NOW + 60,
        intent_kind: kind.wire_name().to_owned(),
        intent_body: body,
        staged_file: None,
    }
}

fn session_intent(key: &PlaneCredentialKey) -> StartAccountSessionIntent {
    StartAccountSessionIntent {
        actor: ALICE,
        account_number: AccountNumber::try_new(1).unwrap(),
        expected_version: AggregateVersion::try_new(1).unwrap(),
        session_id: 1,
        strength_tag: 2,
        issued_at: NOW,
        expires_at: NOW + 3600,
        label: "browser session".to_owned(),
        credential_key_id: key.key_id(),
    }
}

fn token_intent(key: &PlaneCredentialKey) -> CreateAccountTokenIntent {
    CreateAccountTokenIntent {
        actor: ALICE,
        account_number: AccountNumber::try_new(1).unwrap(),
        token_number: PrincipalTokenNumber::try_new(1).unwrap(),
        scopes: vec!["read".to_owned(), "receive".to_owned()],
        ref_scope_spec: String::new(),
        expires_at: Some(NOW + 7200),
        label: "git client".to_owned(),
        credential_key_id: key.key_id(),
    }
}

fn revoke_intent() -> RevokeAccountTokenIntent {
    RevokeAccountTokenIntent {
        actor: ALICE,
        account_number: AccountNumber::try_new(1).unwrap(),
        token_number: PrincipalTokenNumber::try_new(1).unwrap(),
        expected_version: AggregateVersion::try_new(1).unwrap(),
        reason: "retired client".to_owned(),
    }
}

fn admit(
    node: &OneNode,
    ring: &PlaneKeyRing,
    key: &PlaneCredentialKey,
    frame: &[u8],
) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.admit_plane_frame_with_credential_key_in(
            &request,
            frame,
            ring,
            None,
            NOW,
            AdmissionLimits::default(),
            key,
        ))
}

fn accounts(node: &OneNode) -> Vec<AccountSnapshot> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.read_accounts_in(&request))
        .unwrap()
}

fn tokens(node: &OneNode) -> Vec<PrincipalTokenSnapshot> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.read_principal_tokens_in(&request))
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

fn token_live(node: &OneNode, token: &str) -> bool {
    let request = node.request_context();
    node.runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &request,
            token.as_bytes(),
            NOW,
            REPOSITORY,
        ))
        .is_ok()
}

fn assert_no_secret_on_disk(root: &Path, secret: &str) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            assert_no_secret_on_disk(&path, secret);
        } else if entry.file_type().unwrap().is_file() {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "raw bearer credential was persisted in {path:?}"
            );
        }
    }
}

fn assert_refused_without_effect(
    node: &OneNode,
    ring: &PlaneKeyRing,
    key: &PlaneCredentialKey,
    frame: &[u8],
    refusal: PlaneChannelRefusal,
) {
    let before = (head(node), high_water(node), accounts(node), tokens(node));
    assert_eq!(admit(node, ring, key, frame).unwrap_err(), refusal);
    assert_eq!(
        (head(node), high_water(node), accounts(node), tokens(node)),
        before
    );
}

#[test]
fn signed_credentials_authenticate_and_revoke_in_both_git_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("lifecycle");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x71; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x81; 32]).unwrap();
        let before = head(&node);
        let session_frame = message(
            PlaneIntentKind::StartAccountSession,
            1,
            session_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let session_receipt = admit(&node, &ring, &key, &session_frame).unwrap();
        let session_token = session_receipt
            .credential
            .as_ref()
            .unwrap()
            .token()
            .to_owned();
        assert!(crate::account_records::valid_account_session_token(
            session_token.as_bytes()
        ));
        assert!(matches!(
            session_receipt.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(head(&node).1, before.1 + 1);
        assert_eq!(head(&node).2, before.2 + 1);
        assert_eq!(high_water(&node), Some(1));
        let request = node.request_context();
        let authenticated = node
            .runtime()
            .block_on(node.authenticate_account_session_in(
                &request,
                session_token.as_bytes(),
                NOW,
                None,
            ))
            .unwrap();
        assert_eq!(authenticated.principal, ALICE);
        assert_eq!(authenticated.session_id, 1);
        assert_eq!(
            authenticated.account_number,
            AccountNumber::try_new(1).unwrap()
        );
        assert_eq!(
            accounts(&node)[0].sessions[&1].token_sha256,
            sha256_digest(session_token.as_bytes())
        );

        let token_frame = message(
            PlaneIntentKind::CreateAccountToken,
            2,
            token_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let pat_receipt = admit(&node, &ring, &key, &token_frame).unwrap();
        let pat = pat_receipt.credential.as_ref().unwrap().token().to_owned();
        assert!(crate::identity_records::valid_principal_token(
            pat.as_bytes()
        ));
        assert_ne!(pat, session_token);
        assert_eq!(head(&node).1, before.1 + 2);
        assert_eq!(head(&node).2, before.2 + 2);
        assert_eq!(high_water(&node), Some(2));
        let authenticated = node
            .runtime()
            .block_on(node.authenticate_principal_token_for_target_in(
                &request,
                pat.as_bytes(),
                NOW,
                REPOSITORY,
            ))
            .unwrap();
        assert_eq!(authenticated.principal, ALICE);
        assert_eq!(
            authenticated.number,
            PrincipalTokenNumber::try_new(1).unwrap()
        );
        assert_eq!(authenticated.scopes, vec!["read", "receive"]);
        assert_eq!(tokens(&node)[0].token_sha256, sha256_digest(pat.as_bytes()));

        for (receipt, frame, secret) in [
            (&session_receipt, &session_frame, session_token.as_str()),
            (&pat_receipt, &token_frame, pat.as_str()),
        ] {
            assert!(!format!("{receipt:?}").contains(secret));
            let audit = PlaneAuditEnvelope::from_raw_frame(frame);
            assert!(!format!("{audit:?}").contains(secret));
            assert!(
                !audit
                    .format_ndjson("test-sha", "committed", None, 1)
                    .contains(secret)
            );
            assert_no_secret_on_disk(&scratch.0, secret);
        }

        let revoke = message(
            PlaneIntentKind::RevokeAccountToken,
            3,
            revoke_intent().encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let receipt = admit(&node, &ring, &key, &revoke).unwrap();
        assert!(receipt.credential.is_none());
        assert!(!token_live(&node, &pat));
        assert!(session_live(&node, &session_token));
        assert_eq!(tokens(&node)[0].version.get(), 2);
        assert!(!tokens(&node)[0].is_active());

        let logout = AccountPlaneIntent {
            actor: ALICE,
            command: AccountCommand {
                number: AccountNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: AccountAction::EndSession {
                    session_id: 1,
                    reason: "signed out".to_owned(),
                },
            },
        };
        let logout_frame = message(
            PlaneIntentKind::EndAccountSession,
            4,
            logout.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert!(
            admit(&node, &ring, &key, &logout_frame)
                .unwrap()
                .credential
                .is_none()
        );
        assert!(!session_live(&node, &session_token));
        assert_eq!(high_water(&node), Some(4));
        node.shutdown().unwrap();
    }
}

#[test]
fn credential_key_refusals_leave_the_same_signed_message_retryable() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("key-required");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x72; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x82; 32]).unwrap();
        let wrong_key = PlaneCredentialKey::from_seed([0x83; 32]).unwrap();
        let frames = [
            message(
                PlaneIntentKind::StartAccountSession,
                1,
                session_intent(&key).encode().unwrap(),
            ),
            message(
                PlaneIntentKind::CreateAccountToken,
                2,
                token_intent(&key).encode().unwrap(),
            ),
        ];
        for msg in frames {
            let frame = msg.sign_frame(&signing).unwrap();
            let before = (
                head(&node),
                high_water(&node),
                accounts(&node),
                tokens(&node),
            );
            let request = node.request_context();
            assert_eq!(
                node.runtime()
                    .block_on(node.admit_plane_frame_in(
                        &request,
                        &frame,
                        &ring,
                        None,
                        NOW,
                        AdmissionLimits::default(),
                    ))
                    .unwrap_err(),
                PlaneChannelRefusal::CredentialKeyUnavailable
            );
            assert_eq!(
                (
                    head(&node),
                    high_water(&node),
                    accounts(&node),
                    tokens(&node)
                ),
                before
            );
            assert_refused_without_effect(
                &node,
                &ring,
                &wrong_key,
                &frame,
                PlaneChannelRefusal::CredentialKeyMismatch,
            );
            let receipt = admit(&node, &ring, &key, &frame).unwrap();
            assert!(receipt.credential.is_some());
            assert_eq!(high_water(&node), Some(msg.sequence));
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn credential_capabilities_are_checked_before_body_parse_or_issuance() {
    let signing = DsseEd25519SigningKey::from_seed([0x73; 32]);
    let granted = keyring(&signing, kinds());
    let denied = keyring(&signing, BTreeSet::new());
    for kind in [
        PlaneIntentKind::StartAccountSession,
        PlaneIntentKind::CreateAccountToken,
        PlaneIntentKind::RevokeAccountToken,
    ] {
        let frame = message(kind, 1, vec![0xff]).sign_frame(&signing).unwrap();
        assert!(matches!(
            verify_signed_frame(&frame, &denied, None, NOW).unwrap_err(),
            PlaneChannelRefusal::IntentKindNotGranted { intent_kind, .. } if intent_kind == kind
        ));
        assert!(matches!(
            verify_signed_frame(&frame, &granted, None, NOW).unwrap_err(),
            PlaneChannelRefusal::MalformedMessage { .. }
        ));
    }
}

#[test]
fn credential_owner_checks_and_scope_limits_preserve_permitted_twins() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("owner-policy");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x74; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x84; 32]).unwrap();
        let forbidden = PlaneChannelRefusal::IntentRefused {
            code: RefusalCode::ProtectedRefTransitionDenied,
        };

        let mut session = session_intent(&key);
        session.actor = BOB;
        let denied = message(
            PlaneIntentKind::StartAccountSession,
            1,
            session.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden.clone());
        session.actor = ALICE;
        let permitted = message(
            PlaneIntentKind::StartAccountSession,
            1,
            session.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert!(
            admit(&node, &ring, &key, &permitted)
                .unwrap()
                .credential
                .is_some()
        );

        let mut pat = token_intent(&key);
        pat.actor = BOB;
        let denied = message(
            PlaneIntentKind::CreateAccountToken,
            2,
            pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden.clone());
        pat.actor = ALICE;
        pat.scopes = vec!["protection-write".to_owned(), "read".to_owned()];
        let denied = message(
            PlaneIntentKind::CreateAccountToken,
            2,
            pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden.clone());
        pat.scopes = vec!["read".to_owned(), "receive".to_owned()];
        let permitted = message(
            PlaneIntentKind::CreateAccountToken,
            2,
            pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let receipt = admit(&node, &ring, &key, &permitted).unwrap();
        let token = receipt.credential.as_ref().unwrap().token();
        assert!(token_live(&node, token));

        let mut revoke = revoke_intent();
        revoke.actor = BOB;
        let denied = message(
            PlaneIntentKind::RevokeAccountToken,
            3,
            revoke.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden);
        assert!(token_live(&node, token));
        revoke.actor = ALICE;
        revoke.account_number = AccountNumber::try_new(2).unwrap();
        let wrong_account = message(
            PlaneIntentKind::RevokeAccountToken,
            3,
            revoke.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(
            &node,
            &ring,
            &key,
            &wrong_account,
            PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::ProtectedRefTransitionDenied,
            },
        );
        assert!(token_live(&node, token));
        revoke.account_number = AccountNumber::try_new(1).unwrap();
        let permitted = message(
            PlaneIntentKind::RevokeAccountToken,
            3,
            revoke.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert!(
            admit(&node, &ring, &key, &permitted)
                .unwrap()
                .credential
                .is_none()
        );
        assert!(!token_live(&node, token));
        assert_eq!(high_water(&node), Some(3));
        node.shutdown().unwrap();
    }
}

#[test]
fn credential_replay_never_issues_a_second_secret_even_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("replay");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x75; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x85; 32]).unwrap();
        let frame = message(
            PlaneIntentKind::CreateAccountToken,
            7,
            token_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let receipt = admit(&node, &ring, &key, &frame).unwrap();
        let token = receipt.credential.as_ref().unwrap().token().to_owned();
        let committed = head(&node);
        assert_refused_without_effect(
            &node,
            &ring,
            &key,
            &frame,
            PlaneChannelRefusal::Replayed {
                sequence: 7,
                high_water: 7,
            },
        );
        assert_eq!(tokens(&node).len(), 1);
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(config(&scratch.0, format)).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        assert_refused_without_effect(
            &reopened,
            &ring,
            &key,
            &frame,
            PlaneChannelRefusal::Replayed {
                sequence: 7,
                high_water: 7,
            },
        );
        assert!(token_live(&reopened, &token));
        assert_eq!(tokens(&reopened).len(), 1);
        let request = reopened.request_context();
        let recovery_session =
            LoopbackReceiveSession::authenticated(ALICE, receipt.idempotency_key.clone());
        match reopened
            .runtime()
            .block_on(reopened.recover_transaction_in(&request, &recovery_session))
            .unwrap()
        {
            RequestRecovery::Recovered(record) => assert_eq!(record.tx_id(), receipt.tx_id),
            other => panic!("expected original token outcome, got {other:?}"),
        }
        assert_eq!(head(&reopened), committed);
        assert_no_secret_on_disk(&scratch.0, &token);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn concurrent_identical_credential_requests_disclose_only_the_winning_attempts_secret() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for kind in [
            PlaneIntentKind::StartAccountSession,
            PlaneIntentKind::CreateAccountToken,
        ] {
            let scratch = Scratch::new("concurrent-identical");
            let node = init(&scratch.0, format);
            let signing = DsseEd25519SigningKey::from_seed([0x78; 32]);
            let ring = keyring(&signing, kinds());
            let key = PlaneCredentialKey::from_seed([0x88; 32]).unwrap();
            let body = match kind {
                PlaneIntentKind::StartAccountSession => session_intent(&key).encode().unwrap(),
                PlaneIntentKind::CreateAccountToken => token_intent(&key).encode().unwrap(),
                _ => unreachable!(),
            };
            let recovery_key = derive_plane_idempotency_key(SENDER, 11, &body).unwrap();
            let frame = message(kind, 11, body).sign_frame(&signing).unwrap();
            let before = head(&node);
            let winner = Mutex::new(None);
            let request = node.request_context();
            let result =
                node.runtime()
                    .block_on(node.admit_plane_frame_with_credential_key_and_hook_in(
                        &request,
                        &frame,
                        &ring,
                        None,
                        NOW,
                        AdmissionLimits::default(),
                        &key,
                        &|| {
                            // The outer attempt has already passed canonical
                            // validation, sealed, and staged its complete batch.
                            // Finish the exact duplicate on another runtime caller
                            // before allowing the outer attempt to try its CAS.
                            assert!(winner.lock().unwrap().is_none());
                            let receipt = std::thread::scope(|scope| {
                                scope
                                    .spawn(|| admit(&node, &ring, &key, &frame))
                                    .join()
                                    .expect("competing credential attempt finishes")
                                    .expect("competing credential attempt publishes")
                            });
                            *winner.lock().unwrap() = Some(receipt);
                            Ok(())
                        },
                    ));
            let receipt = winner.into_inner().unwrap().expect("race hook fired");
            assert_eq!(
                result.unwrap_err(),
                PlaneChannelRefusal::Replayed {
                    sequence: 11,
                    high_water: 11,
                }
            );
            assert!(matches!(
                receipt.outcome.outcome,
                DecisionOutcome::Committed { .. }
            ));
            assert_eq!(receipt.idempotency_key, recovery_key);
            let token = receipt.credential.as_ref().unwrap().token();
            assert_eq!(high_water(&node), Some(11));
            assert_eq!(head(&node).1, before.1 + 1);
            assert_eq!(head(&node).2, before.2 + 1);
            match kind {
                PlaneIntentKind::StartAccountSession => {
                    assert!(session_live(&node, token));
                    assert_eq!(accounts(&node)[0].sessions.len(), 1);
                    assert!(tokens(&node).is_empty());
                }
                PlaneIntentKind::CreateAccountToken => {
                    assert!(token_live(&node, token));
                    assert_eq!(tokens(&node).len(), 1);
                    assert!(accounts(&node)[0].sessions.is_empty());
                }
                _ => unreachable!(),
            }

            // Refusing the losing response must not hide the one terminal
            // decision from the original principal's ordinary recovery API.
            let committed = head(&node);
            let recovery_session = LoopbackReceiveSession::authenticated(ALICE, recovery_key);
            match node
                .runtime()
                .block_on(node.recover_transaction_in(&request, &recovery_session))
                .unwrap()
            {
                RequestRecovery::Recovered(record) => {
                    assert_eq!(record.tx_id(), receipt.tx_id);
                    assert_eq!(
                        record.outcome(),
                        fgit_authority::OutcomeLookup::Decided(receipt.outcome)
                    );
                }
                other => panic!("expected winning credential outcome, got {other:?}"),
            }
            assert_eq!(head(&node), committed);
            assert_no_secret_on_disk(&scratch.0, token);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn interrupted_credential_publication_restarts_with_the_same_secret_and_one_effect() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for kind in [
            PlaneIntentKind::StartAccountSession,
            PlaneIntentKind::CreateAccountToken,
        ] {
            let scratch = Scratch::new("interrupted");
            let node_root = scratch.0.join("interrupted");
            let node = init(&node_root, format);
            let incarnation = node.repository_incarnation_id();
            let signing = DsseEd25519SigningKey::from_seed([0x76; 32]);
            let ring = keyring(&signing, kinds());
            let key = PlaneCredentialKey::from_seed([0x86; 32]).unwrap();
            let body = match kind {
                PlaneIntentKind::StartAccountSession => session_intent(&key).encode().unwrap(),
                PlaneIntentKind::CreateAccountToken => token_intent(&key).encode().unwrap(),
                _ => unreachable!(),
            };
            let frame = message(kind, 9, body).sign_frame(&signing).unwrap();
            let verified = verify_signed_frame(&frame, &ring, None, NOW).unwrap();
            let prefix = match kind {
                PlaneIntentKind::StartAccountSession => "fg_ses_",
                PlaneIntentKind::CreateAccountToken => "fg_pat_",
                _ => unreachable!(),
            };
            let expected_token = key
                .mint(&verified, incarnation, &key.key_id(), prefix)
                .unwrap();
            let original = (
                head(&node),
                high_water(&node),
                accounts(&node),
                tokens(&node),
            );
            let request = node.request_context();
            assert_eq!(
                node.runtime()
                    .block_on(node.admit_plane_frame_with_credential_key_and_hook_in(
                        &request,
                        &frame,
                        &ring,
                        None,
                        NOW,
                        AdmissionLimits::default(),
                        &key,
                        &|| Err(()),
                    ))
                    .unwrap_err(),
                PlaneChannelRefusal::InterruptedBeforePublication
            );
            assert_eq!(
                (
                    head(&node),
                    high_water(&node),
                    accounts(&node),
                    tokens(&node)
                ),
                original
            );
            node.shutdown().unwrap();

            assert_no_secret_on_disk(&node_root, &expected_token);
            let mut reopened = OneNode::open_existing(config(&node_root, format)).unwrap();
            reopened.bring_into_service_at_current_head().unwrap();
            assert_eq!(reopened.repository_incarnation_id(), incarnation);
            assert_eq!(
                (
                    head(&reopened),
                    high_water(&reopened),
                    accounts(&reopened),
                    tokens(&reopened)
                ),
                original
            );
            let receipt = admit(&reopened, &ring, &key, &frame).unwrap();
            assert_eq!(receipt.credential.as_ref().unwrap().token(), expected_token);
            assert_eq!(high_water(&reopened), Some(9));
            assert_eq!(head(&reopened).1, original.0.1 + 1);
            assert_eq!(head(&reopened).2, original.0.2 + 1);
            match kind {
                PlaneIntentKind::StartAccountSession => {
                    assert!(session_live(&reopened, &expected_token));
                    assert_eq!(accounts(&reopened)[0].sessions.len(), 1);
                    assert!(tokens(&reopened).is_empty());
                }
                PlaneIntentKind::CreateAccountToken => {
                    assert!(token_live(&reopened, &expected_token));
                    assert_eq!(tokens(&reopened).len(), 1);
                    assert!(accounts(&reopened)[0].sessions.is_empty());
                }
                _ => unreachable!(),
            }
            assert_refused_without_effect(
                &reopened,
                &ring,
                &key,
                &frame,
                PlaneChannelRefusal::Replayed {
                    sequence: 9,
                    high_water: 9,
                },
            );
            assert_no_secret_on_disk(&node_root, &expected_token);
            reopened.shutdown().unwrap();
        }
    }
}

#[test]
fn recreated_repository_incarnations_cannot_reissue_each_others_credentials() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("incarnation-isolation");
        let first = init(&scratch.0.join("first"), format);
        let recreated = init(&scratch.0.join("recreated"), format);
        assert_ne!(
            first.repository_incarnation_id(),
            recreated.repository_incarnation_id()
        );
        let signing = DsseEd25519SigningKey::from_seed([0x79; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x89; 32]).unwrap();
        for (sequence, kind, body) in [
            (
                1,
                PlaneIntentKind::StartAccountSession,
                session_intent(&key).encode().unwrap(),
            ),
            (
                2,
                PlaneIntentKind::CreateAccountToken,
                token_intent(&key).encode().unwrap(),
            ),
        ] {
            // The sender, timestamp, exact frame, seed and typed IDs are all
            // identical. Only the canonical repository incarnation differs.
            let frame = message(kind, sequence, body).sign_frame(&signing).unwrap();
            let old_receipt = admit(&first, &ring, &key, &frame).unwrap();
            let new_receipt = admit(&recreated, &ring, &key, &frame).unwrap();
            let old_secret = old_receipt.credential.as_ref().unwrap().token();
            let new_secret = new_receipt.credential.as_ref().unwrap().token();
            assert_ne!(old_secret, new_secret);
            match kind {
                PlaneIntentKind::StartAccountSession => {
                    assert!(session_live(&first, old_secret));
                    assert!(!session_live(&recreated, old_secret));
                    assert!(session_live(&recreated, new_secret));
                    assert!(!session_live(&first, new_secret));
                }
                PlaneIntentKind::CreateAccountToken => {
                    assert!(token_live(&first, old_secret));
                    assert!(!token_live(&recreated, old_secret));
                    assert!(token_live(&recreated, new_secret));
                    assert!(!token_live(&first, new_secret));
                }
                _ => unreachable!(),
            }
        }
        first.shutdown().unwrap();
        recreated.shutdown().unwrap();
    }
}

#[test]
fn credential_quota_refusal_does_not_consume_the_sender_sequence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("quota");
        let mut node = init(&scratch.0, format);
        node.push_quota.limit.max_events = 1;
        node.push_quota.limit.window = std::time::Duration::MAX;
        let signing = DsseEd25519SigningKey::from_seed([0x77; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x87; 32]).unwrap();
        let first = message(
            PlaneIntentKind::StartAccountSession,
            1,
            session_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        admit(&node, &ring, &key, &first).unwrap();
        let second = message(
            PlaneIntentKind::CreateAccountToken,
            2,
            token_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(
            &node,
            &ring,
            &key,
            &second,
            PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::QuotaExceeded,
            },
        );
        node.push_quota.limit.max_events = 2;
        let receipt = admit(&node, &ring, &key, &second).unwrap();
        assert!(token_live(
            &node,
            receipt.credential.as_ref().unwrap().token()
        ));
        assert_eq!(high_water(&node), Some(2));
        assert_eq!(tokens(&node).len(), 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn lifecycle_allows_recovery_sessions_but_refuses_new_tokens_and_deleted_sessions() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("lifecycle-recovery");
        let node = init(&scratch.0, format);
        let signing = DsseEd25519SigningKey::from_seed([0x78; 32]);
        let ring = keyring(&signing, kinds());
        let key = PlaneCredentialKey::from_seed([0x88; 32]).unwrap();
        let initial_pat = message(
            PlaneIntentKind::CreateAccountToken,
            1,
            token_intent(&key).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let initial_receipt = admit(&node, &ring, &key, &initial_pat).unwrap();
        let existing_token = initial_receipt.credential.as_ref().unwrap().token();
        let forbidden = PlaneChannelRefusal::IntentRefused {
            code: RefusalCode::ProtectedRefTransitionDenied,
        };
        direct_account(
            &node,
            1,
            ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
            AccountAction::SetReadOnly {
                changed_at: NOW,
                reason: "account paused".to_owned(),
            },
            "read-only",
        );

        let mut recovery = session_intent(&key);
        recovery.expected_version = AggregateVersion::try_new(2).unwrap();
        let recovery_frame = message(
            PlaneIntentKind::StartAccountSession,
            2,
            recovery.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let readonly_session = admit(&node, &ring, &key, &recovery_frame).unwrap();
        assert!(session_live(
            &node,
            readonly_session.credential.as_ref().unwrap().token()
        ));
        assert!(accounts(&node)[0].lifecycle.is_read_only());
        let mut new_pat = token_intent(&key);
        new_pat.token_number = PrincipalTokenNumber::try_new(2).unwrap();
        let denied = message(
            PlaneIntentKind::CreateAccountToken,
            3,
            new_pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden.clone());

        // Revocation remains possible during recovery; it grants no new authority.
        let revoke = message(
            PlaneIntentKind::RevokeAccountToken,
            3,
            revoke_intent().encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert!(
            admit(&node, &ring, &key, &revoke)
                .unwrap()
                .credential
                .is_none()
        );
        assert!(!token_live(&node, existing_token));
        direct_account(
            &node,
            1,
            ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
            AccountAction::RequestClose {
                requested_at: NOW,
                deletion_date: NOW + 100,
                notice_period_secs: 100,
                reason: "close requested".to_owned(),
            },
            "request-close",
        );
        recovery.expected_version = AggregateVersion::try_new(4).unwrap();
        recovery.session_id = 2;
        let closing_frame = message(
            PlaneIntentKind::StartAccountSession,
            4,
            recovery.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let closing_session = admit(&node, &ring, &key, &closing_frame).unwrap();
        assert!(session_live(
            &node,
            closing_session.credential.as_ref().unwrap().token()
        ));
        assert!(accounts(&node)[0].lifecycle.is_closing());
        let denied = message(
            PlaneIntentKind::CreateAccountToken,
            5,
            new_pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden.clone());

        direct_account(
            &node,
            1,
            ExpectedVersion::Exactly(AggregateVersion::try_new(5).unwrap()),
            AccountAction::CommitDeletion {
                decided_at: NOW + 100,
                retention_root_sha256: [0xd1; 32],
                reason: "retention decision".to_owned(),
            },
            "delete-account",
        );
        assert!(accounts(&node)[0].lifecycle.is_deleted());
        assert!(!session_live(
            &node,
            readonly_session.credential.as_ref().unwrap().token()
        ));
        assert!(!session_live(
            &node,
            closing_session.credential.as_ref().unwrap().token()
        ));
        recovery.expected_version = AggregateVersion::try_new(6).unwrap();
        recovery.session_id = 3;
        let denied_session = message(
            PlaneIntentKind::StartAccountSession,
            5,
            recovery.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        assert_refused_without_effect(&node, &ring, &key, &denied_session, forbidden.clone());
        assert_refused_without_effect(&node, &ring, &key, &denied, forbidden);

        // The same sender sequence can still serve a different active account.
        new_pat.actor = BOB;
        new_pat.account_number = AccountNumber::try_new(2).unwrap();
        let active_twin = message(
            PlaneIntentKind::CreateAccountToken,
            5,
            new_pat.encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let receipt = admit(&node, &ring, &key, &active_twin).unwrap();
        assert!(token_live(
            &node,
            receipt.credential.as_ref().unwrap().token()
        ));
        assert_eq!(high_water(&node), Some(5));
        node.shutdown().unwrap();
    }
}

#[test]
fn canonical_token_admission_rechecks_account_lifecycle_without_the_account_wrapper() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("canonical-lifecycle");
        let node = init(&scratch.0, format);
        let request = node.request_context();
        let apply = |command: &PrincipalTokenCommand, idempotency: &str| {
            node.runtime()
                .block_on(node.admit_principal_token_durable_in(
                    &request,
                    &operator(idempotency),
                    command,
                    AdmissionLimits::default(),
                ))
                .unwrap()
                .1
        };
        let original_secret = format!("fg_pat_{}", "91".repeat(32));
        let rotated_secret = format!("fg_pat_{}", "92".repeat(32));
        let new_secret = format!("fg_pat_{}", "93".repeat(32));
        let forbidden_rotation = format!("fg_pat_{}", "94".repeat(32));
        let create = |number, secret: &str| PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(number).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal: ALICE,
                token_sha256: sha256_digest(secret.as_bytes()),
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(NOW + 3600),
                label: "canonical lifecycle".to_owned(),
            },
        };
        assert!(matches!(
            apply(&create(1, &original_secret), "direct-create-active").outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(token_live(&node, &original_secret));
        let rotate = PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
            action: PrincipalTokenAction::Rotate {
                new_token_sha256: sha256_digest(rotated_secret.as_bytes()),
                expires_at: Some(NOW + 3600),
            },
        };
        assert!(matches!(
            apply(&rotate, "direct-rotate-active").outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(!token_live(&node, &original_secret));
        assert!(token_live(&node, &rotated_secret));

        direct_account(
            &node,
            1,
            ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
            AccountAction::SetReadOnly {
                changed_at: NOW,
                reason: "paused".to_owned(),
            },
            "direct-read-only",
        );
        let before = tokens(&node);
        let new_command = create(2, &new_secret);
        assert!(matches!(
            apply(&new_command, "direct-create-read-only").outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        let rotate_again = PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: PrincipalTokenAction::Rotate {
                new_token_sha256: sha256_digest(forbidden_rotation.as_bytes()),
                expires_at: Some(NOW + 3600),
            },
        };
        assert!(matches!(
            apply(&rotate_again, "direct-rotate-read-only").outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        assert_eq!(tokens(&node), before);
        assert!(token_live(&node, &rotated_secret));
        assert!(!token_live(&node, &new_secret));
        assert!(!token_live(&node, &forbidden_rotation));

        let revoke = PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: PrincipalTokenAction::Revoke {
                reason: "retire while paused".to_owned(),
            },
        };
        assert!(matches!(
            apply(&revoke, "direct-revoke-read-only").outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(!token_live(&node, &rotated_secret));

        // Identical create command is valid once the canonical account is active.
        direct_account(
            &node,
            1,
            ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            AccountAction::RestoreActive {
                changed_at: NOW + 1,
                reason: "resumed".to_owned(),
            },
            "direct-restore-active",
        );
        assert!(matches!(
            apply(&new_command, "direct-create-restored").outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(token_live(&node, &new_secret));
        node.shutdown().unwrap();
    }
}
