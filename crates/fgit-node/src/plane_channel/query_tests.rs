use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

use super::*;
use crate::{LoopbackReceiveSession, NodeConfig, OneNode};

const NOW: u64 = 1_750_000_000;
const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x44; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x55; 16]);
const SENDER: &str = "hosted";
const EXTERNAL: u64 = 9_007_199_254_740_993;

fn ring(signing: &DsseEd25519SigningKey, grant: bool) -> PlaneKeyRing {
    let ring = PlaneKeyRing::new(
        TENANT,
        REPOSITORY,
        vec![PinnedPlaneKey {
            key_id: SENDER.to_owned(),
            verifying_key: signing.verifying_key(),
            not_before: 1,
            not_after: NOW + 3600,
            allowed_intents: [
                PlaneIntentKind::StartAccountSession,
                PlaneIntentKind::EndAccountSession,
            ]
            .into_iter()
            .collect(),
        }],
    )
    .unwrap();
    if grant {
        ring.with_query_permissions(
            SENDER,
            &signing.verifying_key(),
            [
                PlaneQueryKind::LookupAccountIdentity,
                PlaneQueryKind::ResolveOwnOutcome,
            ]
            .into_iter()
            .collect(),
        )
        .unwrap()
    } else {
        ring
    }
}

fn lookup(session_id: Option<u64>) -> LookupAccountIdentityQuery {
    LookupAccountIdentityQuery {
        provider: "github".to_owned(),
        external_id: EXTERNAL,
        session_id,
    }
}

fn query(kind: PlaneQueryKind, body: Vec<u8>) -> PlaneQueryMessage {
    PlaneQueryMessage {
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        issued_at: NOW - 1,
        expires_at: NOW + 60,
        query_kind: kind.wire_name().to_owned(),
        query_body: body,
    }
}

#[test]
fn query_wire_is_exact_domain_separated_and_strictly_bounded() {
    let signing = DsseEd25519SigningKey::from_seed([0x33; 32]);
    let ring = ring(&signing, true);
    let mut message = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(None).encode().unwrap(),
    );
    message.issued_at = 10;
    message.expires_at = 20;
    let canonical = message.encode_canonical().unwrap();
    let hex = canonical
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        concat!(
            "4647504c5130303100000001",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "0006686f73746564",
            "000000000000000a",
            "0000000000000014",
            "00176c6f6f6b75705f6163636f756e745f6964656e74697479",
            "00000011",
            "0006676974687562",
            "0020000000000001",
            "00"
        )
    );
    assert_eq!(
        PlaneQueryMessage::decode_canonical(&canonical).unwrap(),
        message
    );
    let frame = message.sign_frame(&signing).unwrap();
    let verified = verify_signed_query_frame(&frame, &ring, 10).unwrap();
    assert_eq!(verified.query_sha256(), sha256_digest(&frame));
    assert!(verify_signed_query_frame(&frame, &ring, 19).is_ok());
    assert!(matches!(
        verify_signed_query_frame(&frame, &ring, 20),
        Err(PlaneChannelRefusal::Expired { .. })
    ));
    assert!(matches!(
        verify_signed_query_frame(&frame, &ring, 9),
        Err(PlaneChannelRefusal::NotYetValid { .. })
    ));
    let mut wrong_domain = signing
        .sign(PLANE_MESSAGE_PAYLOAD_TYPE, &canonical)
        .unwrap()
        .to_vec();
    wrong_domain.extend_from_slice(&canonical);
    assert!(matches!(
        verify_signed_query_frame(&wrong_domain, &ring, 10),
        Err(PlaneChannelRefusal::BadSignature)
    ));
    assert!(verify_signed_frame(&frame, &ring, None, 10).is_err());
    let mut trailing = canonical.clone();
    trailing.push(0);
    assert!(PlaneQueryMessage::decode_canonical(&trailing).is_err());
    for end in 0..canonical.len() {
        assert!(PlaneQueryMessage::decode_canonical(&canonical[..end]).is_err());
    }
    message.query_body = vec![0; MAX_INTENT_BODY_BYTES + 1];
    assert!(message.encode_canonical().is_err());
    assert!(
        LookupAccountIdentityQuery {
            external_id: 0,
            ..lookup(None)
        }
        .encode()
        .is_err()
    );
    assert!(
        LookupAccountIdentityQuery {
            provider: "GitHub".to_owned(),
            ..lookup(None)
        }
        .encode()
        .is_err()
    );
    assert!(lookup(Some(0)).encode().is_err());
}

#[test]
fn query_permissions_are_explicit_before_body_parsing_and_rotation_specific() {
    let signing = DsseEd25519SigningKey::from_seed([0x33; 32]);
    let invalid_body = query(PlaneQueryKind::LookupAccountIdentity, vec![0xff])
        .sign_frame(&signing)
        .unwrap();
    assert!(matches!(
        verify_signed_query_frame(&invalid_body, &ring(&signing, false), NOW),
        Err(PlaneChannelRefusal::QueryKindNotGranted { .. })
    ));
    assert!(matches!(
        verify_signed_query_frame(&invalid_body, &ring(&signing, true), NOW),
        Err(PlaneChannelRefusal::MalformedMessage { .. })
    ));
    let public = hex_32(signing.verifying_key().as_bytes());
    let v1 = format!(
        "frankengit-plane-keys-v1 {TENANT} {REPOSITORY}\n{SENDER} {public} 1 {} start_account_session\n",
        NOW + 3600
    );
    let frame = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(None).encode().unwrap(),
    )
    .sign_frame(&signing)
    .unwrap();
    assert!(matches!(
        verify_signed_query_frame(
            &frame,
            &PlaneKeyRing::parse(&v1, TENANT, REPOSITORY).unwrap(),
            NOW
        ),
        Err(PlaneChannelRefusal::QueryKindNotGranted { .. })
    ));
    let successor = DsseEd25519SigningKey::from_seed([0x34; 32]);
    let v2 = format!(
        concat!(
            "frankengit-plane-keys-v2 {} {}\n",
            "{} {} 1 {} start_account_session none\n",
            "{} {} 1 {} none lookup_account_identity,resolve_own_outcome\n"
        ),
        TENANT,
        REPOSITORY,
        SENDER,
        public,
        NOW + 3600,
        SENDER,
        hex_32(successor.verifying_key().as_bytes()),
        NOW + 3600
    );
    let parsed = PlaneKeyRing::parse(&v2, TENANT, REPOSITORY).unwrap();
    assert!(matches!(
        verify_signed_query_frame(&frame, &parsed, NOW),
        Err(PlaneChannelRefusal::QueryKindNotGranted { .. })
    ));
    let successor_frame = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(None).encode().unwrap(),
    )
    .sign_frame(&successor)
    .unwrap();
    assert!(verify_signed_query_frame(&successor_frame, &parsed, NOW).is_ok());
    assert!(
        PlaneKeyRing::parse(
            &v2.replace("lookup_account_identity", "anything"),
            TENANT,
            REPOSITORY
        )
        .is_err()
    );
    assert!(
        ring(&signing, false)
            .with_query_permissions("other", &signing.verifying_key(), BTreeSet::new())
            .is_err()
    );
    let mut wrong_repository = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(None).encode().unwrap(),
    );
    wrong_repository.repository_id = RepositoryId::from_bytes([0x23; 16]);
    assert!(matches!(
        verify_signed_query_frame(
            &wrong_repository.sign_frame(&signing).unwrap(),
            &parsed,
            NOW
        ),
        Err(PlaneChannelRefusal::WrongKey { .. })
    ));
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fg-plane-query-{}-{}",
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

fn operator(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        ADMIN,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn direct(node: &OneNode, version: u64, action: AccountAction, key: &str) {
    let command = AccountCommand {
        number: AccountNumber::try_new(1).unwrap(),
        expected_version: if version == 0 {
            ExpectedVersion::NewStream
        } else {
            ExpectedVersion::Exactly(AggregateVersion::try_new(version).unwrap())
        },
        action,
    };
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &operator(key),
            &command,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
}

fn init(config: NodeConfig) -> OneNode {
    let (mut node, _) = OneNode::init(config).unwrap();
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
            &operator("query-policy"),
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
    direct(
        &node,
        0,
        AccountAction::Create {
            principal: ALICE,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::ExternalNumericId {
                provider: "github".to_owned(),
                external_id: EXTERNAL,
                login: "alice\"\\name".to_owned(),
            },
        },
        "query-account",
    );
    node
}

fn read(node: &OneNode, ring: &PlaneKeyRing, frame: &[u8]) -> String {
    let request = node.request_context();
    let receipt = node
        .runtime()
        .block_on(node.query_plane_frame_in(&request, frame, ring, NOW))
        .unwrap();
    crate::account_export::format::parse_json(receipt.response_json().as_bytes()).unwrap();
    receipt.response_json().to_owned()
}

fn head(node: &OneNode) -> (fgit_types::RepositoryAuthorityHeadId, u64) {
    let request = node.request_context();
    let basis = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    (basis.basis().id(), basis.basis().generation().get())
}

#[test]
fn canonical_lookup_recovery_and_restart_never_mutate_or_return_credential_material() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config =
            NodeConfig::new(scratch.0.clone(), TENANT, REPOSITORY).with_object_format(format);
        let mut node = init(config.clone());
        let signing = DsseEd25519SigningKey::from_seed([0x33; 32]);
        let ring = ring(&signing, true);
        let lookup_frame = query(
            PlaneQueryKind::LookupAccountIdentity,
            lookup(Some(1)).encode().unwrap(),
        )
        .sign_frame(&signing)
        .unwrap();
        let before = head(&node);
        let initial = read(&node, &ring, &lookup_frame);
        assert!(initial.contains("\"external_id\":\"9007199254740993\""));
        assert!(initial.contains("\"version\":\"1\",\"next_session_id\":\"1\""));
        assert!(initial.contains("\"principal_status\":\"active\""));
        assert!(initial.contains("\"high_water\":null"));
        assert!(initial.contains("\"selected_session\":null"));
        assert_eq!(initial, read(&node, &ring, &lookup_frame));
        assert_eq!(before, head(&node));
        let key = PlaneCredentialKey::from_seed([0x66; 32]).unwrap();
        let intent = StartAccountSessionIntent {
            actor: ALICE,
            account_number: AccountNumber::try_new(1).unwrap(),
            expected_version: AggregateVersion::FIRST,
            session_id: 1,
            strength_tag: 2,
            issued_at: NOW,
            expires_at: NOW + 3600,
            label: "private-session-label".to_owned(),
            credential_key_id: key.key_id(),
        };
        let message = PlaneMessage {
            channel_version: 1,
            tenant_id: TENANT,
            repository_id: REPOSITORY,
            key_id: SENDER.to_owned(),
            sequence: 1,
            issued_at: NOW - 1,
            expires_at: NOW + 60,
            intent_kind: "start_account_session".to_owned(),
            intent_body: intent.encode().unwrap(),
            staged_file: None,
        };
        let frame = message.sign_frame(&signing).unwrap();
        let request = node.request_context();
        let receipt = node
            .runtime()
            .block_on(node.admit_plane_frame_with_credential_key_in(
                &request,
                &frame,
                &ring,
                None,
                NOW,
                AdmissionLimits::default(),
                &key,
            ))
            .unwrap();
        let secret = receipt.credential.as_ref().unwrap().token().to_owned();
        let committed = head(&node);
        let session = read(&node, &ring, &lookup_frame);
        assert!(session.contains("\"version\":\"2\",\"next_session_id\":\"2\""));
        assert!(session.contains("\"high_water\":\"1\""));
        assert!(session.contains(&hex_32(&sha256_digest(&frame))));
        assert!(session.contains("\"session_id\":\"1\""));
        assert!(!session.contains(&secret));
        assert!(!session.contains(&hex_32(&sha256_digest(secret.as_bytes()))));
        assert!(!session.contains("private-session-label"));
        assert_eq!(committed, head(&node));
        let original = ResolveOwnOutcomeQuery {
            original_actor: ALICE,
            original_sequence: 1,
            original_body_sha256: sha256_digest(&message.intent_body),
            original_message_sha256: sha256_digest(&frame),
        };
        let resolve = |query_body: &ResolveOwnOutcomeQuery| {
            query(
                PlaneQueryKind::ResolveOwnOutcome,
                query_body.encode().unwrap(),
            )
            .sign_frame(&signing)
            .unwrap()
        };
        let recovered = read(&node, &ring, &resolve(&original));
        assert!(recovered.contains("\"status\":\"committed\""));
        assert!(recovered.contains(&receipt.tx_id.to_string()));
        assert!(!recovered.contains(&secret));
        for wrong in [
            ResolveOwnOutcomeQuery {
                original_actor: ADMIN,
                ..original.clone()
            },
            ResolveOwnOutcomeQuery {
                original_message_sha256: [0x77; 32],
                ..original.clone()
            },
            ResolveOwnOutcomeQuery {
                original_body_sha256: [0x88; 32],
                ..original.clone()
            },
        ] {
            let unknown = read(&node, &ring, &resolve(&wrong));
            assert!(unknown.contains("\"status\":\"unknown\",\"tx_id\":null"));
            assert!(!unknown.contains(&receipt.tx_id.to_string()));
        }
        assert_eq!(committed, head(&node));
        direct(
            &node,
            2,
            AccountAction::EndSession {
                session_id: 1,
                reason: "private-reason".to_owned(),
            },
            "query-end-session",
        );
        direct(
            &node,
            3,
            AccountAction::SetReadOnly {
                changed_at: NOW + 1,
                reason: "private-lifecycle-reason".to_owned(),
            },
            "query-read-only",
        );
        let after = head(&node);
        let revoked = read(&node, &ring, &lookup_frame);
        assert!(revoked.contains("\"revoked\":true"));
        assert!(revoked.contains("\"lifecycle\":\"read_only\""));
        assert!(!revoked.contains("private-reason"));
        assert!(!revoked.contains("private-lifecycle-reason"));
        assert!(read(&node, &ring, &resolve(&original)).contains("\"status\":\"committed\""));
        node.shutdown().unwrap();
        let mut reopened = OneNode::open_existing(config).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        assert_eq!(revoked, read(&reopened, &ring, &lookup_frame));
        assert_eq!(after, head(&reopened));
        assert!(read(&reopened, &ring, &resolve(&original)).contains("\"status\":\"committed\""));
        assert_eq!(after, head(&reopened));
        reopened.shutdown().unwrap();
    }
}

#[test]
fn only_actual_refused_outcomes_map_to_terminal_receipts() {
    use fgit_types::{
        CANONICAL_CODEC_VERSION, DecisionSequence, DigestAlgorithmId, DigestBytes, RefusalRecordId,
        RepositoryCommitId,
    };
    let algorithm = DigestAlgorithmId::try_new(1).unwrap();
    let digest = DigestBytes::try_new(&[0x61; 32]).unwrap();
    let tx_id = TxId::from_digest(algorithm, CANONICAL_CODEC_VERSION, digest);
    let terminal = TerminalOutcome {
        decision_sequence: DecisionSequence::FIRST,
        outcome: DecisionOutcome::Refused {
            code: RefusalCode::EvidenceStale,
            refusal_record_id: RefusalRecordId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
        },
    };
    assert_eq!(
        map_admission_refusal(PlaneAdmissionRefusal::TerminalIntentRefused {
            tx_id,
            outcome: terminal
        }),
        PlaneChannelRefusal::TerminalIntentRefused {
            tx_id,
            code: RefusalCode::EvidenceStale
        },
    );
    assert_eq!(
        map_admission_refusal(PlaneAdmissionRefusal::IntentRefused(
            RefusalCode::EvidenceStale
        )),
        PlaneChannelRefusal::IntentRefused {
            code: RefusalCode::EvidenceStale
        },
    );
    let committed = TerminalOutcome {
        decision_sequence: DecisionSequence::FIRST,
        outcome: DecisionOutcome::Committed {
            repository_commit_id: RepositoryCommitId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
        },
    };
    assert!(matches!(
        map_admission_refusal(PlaneAdmissionRefusal::TerminalIntentRefused {
            tx_id,
            outcome: committed
        }),
        PlaneChannelRefusal::Unavailable { .. },
    ));
}

#[test]
fn one_basis_proves_a_stale_uncommitted_session_frame_can_never_publish() {
    let scratch = Scratch::new();
    let mut node = init(NodeConfig::new(scratch.0.clone(), TENANT, REPOSITORY));
    let signing = DsseEd25519SigningKey::from_seed([0x33; 32]);
    let ring = ring(&signing, true);
    let key = PlaneCredentialKey::from_seed([0x66; 32]).unwrap();
    let intent = StartAccountSessionIntent {
        actor: ALICE,
        account_number: AccountNumber::try_new(1).unwrap(),
        expected_version: AggregateVersion::FIRST,
        session_id: 1,
        strength_tag: 3,
        issued_at: NOW,
        expires_at: NOW + 3600,
        label: "contending sign-in".to_owned(),
        credential_key_id: key.key_id(),
    };
    let message = PlaneMessage {
        channel_version: 1,
        tenant_id: TENANT,
        repository_id: REPOSITORY,
        key_id: SENDER.to_owned(),
        sequence: 1,
        issued_at: NOW - 1,
        expires_at: NOW + 60,
        intent_kind: "start_account_session".to_owned(),
        intent_body: intent.encode().unwrap(),
        staged_file: None,
    };
    let frame = message.sign_frame(&signing).unwrap();
    direct(
        &node,
        1,
        AccountAction::SetReadOnly {
            changed_at: NOW,
            reason: "concurrent change".to_owned(),
        },
        "query-concurrent-change",
    );
    let lookup_frame = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(Some(1)).encode().unwrap(),
    )
    .sign_frame(&signing)
    .unwrap();
    for expected_version in [2, 3] {
        let before = head(&node);
        let request = node.request_context();
        let result = node
            .runtime()
            .block_on(node.admit_plane_frame_with_credential_key_in(
                &request,
                &frame,
                &ring,
                None,
                NOW,
                AdmissionLimits::default(),
                &key,
            ));
        assert!(matches!(
            result,
            Err(PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::EvidenceStale
            })
        ));
        let snapshot = read(&node, &ring, &lookup_frame);
        assert!(snapshot.contains(&format!("\"version\":\"{expected_version}\"")));
        assert!(snapshot.contains("\"high_water\":null"));
        assert!(snapshot.contains("\"selected_session\":null"));
        assert_eq!(before, head(&node));
        if expected_version == 2 {
            direct(
                &node,
                2,
                AccountAction::RestoreActive {
                    changed_at: NOW + 1,
                    reason: "another concurrent change".to_owned(),
                },
                "query-another-change",
            );
        }
    }
    node.shutdown().unwrap();
}

#[test]
fn lookup_session_capacity_matches_canonical_expiry_revocation_and_future_issue_rules() {
    use fgit_forge::event::account::MAX_ACCOUNT_SESSIONS;
    let scratch = Scratch::new();
    let mut node = init(NodeConfig::new(scratch.0.clone(), TENANT, REPOSITORY));
    for (id, issued_at, expires_at) in [
        (1, NOW - 100, NOW - 1), // Expired exactly at the query timestamp.
        (2, NOW - 10, NOW + 3600),
        (3, NOW + 60, NOW + 3600), // Future-issued sessions still reserve a slot.
        (4, NOW - 10, NOW + 3600),
    ] {
        direct(
            &node,
            id,
            AccountAction::StartSession {
                session_id: id,
                token_sha256: sha256_digest(&id.to_be_bytes()),
                strength_tag: 3,
                issued_at,
                expires_at,
                label: format!("session-{id}"),
            },
            &format!("capacity-session-{id}"),
        );
    }
    direct(
        &node,
        5,
        AccountAction::EndSession {
            session_id: 4,
            reason: "retired".to_owned(),
        },
        "capacity-end-session",
    );
    let signing = DsseEd25519SigningKey::from_seed([0x33; 32]);
    let mut ring = ring(&signing, true);
    ring.keys[0].not_after = NOW + 7200;
    let mut message = query(
        PlaneQueryKind::LookupAccountIdentity,
        lookup(Some(3)).encode().unwrap(),
    );
    let before = head(&node);
    let response = read(&node, &ring, &message.sign_frame(&signing).unwrap());
    assert!(response.contains("\"active_sessions\":\"2\""));
    assert!(response.contains(&format!("\"session_limit\":\"{MAX_ACCOUNT_SESSIONS}\"")));
    assert!(response.contains("\"session_id\":\"3\""));
    assert_eq!(before, head(&node));
    message.issued_at = NOW + 3600;
    message.expires_at = NOW + 3660;
    let request = node.request_context();
    let expired = node
        .runtime()
        .block_on(node.query_plane_frame_in(
            &request,
            &message.sign_frame(&signing).unwrap(),
            &ring,
            NOW + 3600,
        ))
        .unwrap();
    assert!(
        expired
            .response_json()
            .contains("\"active_sessions\":\"0\"")
    );
    assert_eq!(before, head(&node));
    node.shutdown().unwrap();
}
