//! Unit, property, and real-node integration tests for the signed web-plane
//! channel (`frankengit-epic-zy8q.25`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::key_recovery::RequestRecovery;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::AggregateVersion;
use fgit_forge::ExpectedVersion;
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, AgentCredentialId,
    ISSUES_READ, SponsorKind,
};
use fgit_identity::agent::agent_credential_id;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

use super::*;
use crate::agent_credentials::generate_agent_credential_token;
use crate::{LoopbackReceiveSession, NodeConfig, OneNode};

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fg-plane-channel-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const NOW: u64 = 1_750_000_000;

fn tenant() -> TenantId {
    TenantId::from_bytes([0x11; 16])
}

fn repo() -> RepositoryId {
    RepositoryId::from_bytes([0x22; 16])
}

fn sponsor() -> PrincipalId {
    PrincipalId::from_bytes([0x33; 16])
}

fn agent_principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 16])
}

fn key_from_byte(seed_byte: u8) -> DsseEd25519SigningKey {
    DsseEd25519SigningKey::from_seed([seed_byte; 32])
}

fn revoke_body(cred_id: AgentCredentialId) -> Vec<u8> {
    RevokeAgentCredentialIntent {
        actor: sponsor(),
        credential_id: cred_id,
        expected_version: AggregateVersion::FIRST,
    }
    .encode()
}

fn sample_message(key_id: &str, seq: u64, cred_id: AgentCredentialId) -> PlaneMessage {
    PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: tenant(),
        repository_id: repo(),
        key_id: key_id.to_owned(),
        sequence: seq,
        issued_at: NOW - 10,
        expires_at: NOW + 60,
        intent_kind: PlaneIntentKind::RevokeAgentCredential
            .wire_name()
            .to_owned(),
        intent_body: revoke_body(cred_id),
        staged_file: None,
    }
}

fn sample_keyring(
    key_a: &DsseEd25519SigningKey,
    key_b: &DsseEd25519SigningKey,
    key_no_revoke: &DsseEd25519SigningKey,
) -> PlaneKeyRing {
    let mut revoke_set = BTreeSet::new();
    revoke_set.insert(PlaneIntentKind::RevokeAgentCredential);
    PlaneKeyRing::new(
        tenant(),
        repo(),
        vec![
            PinnedPlaneKey {
                key_id: "worker-a".to_owned(),
                verifying_key: key_a.verifying_key(),
                not_before: NOW - 3600,
                not_after: NOW + 3600,
                allowed_intents: revoke_set.clone(),
            },
            PinnedPlaneKey {
                key_id: "worker-b".to_owned(),
                verifying_key: key_b.verifying_key(),
                not_before: NOW - 3600,
                not_after: NOW + 3600,
                allowed_intents: revoke_set,
            },
            PinnedPlaneKey {
                key_id: "signin-only".to_owned(),
                verifying_key: key_no_revoke.verifying_key(),
                not_before: NOW - 3600,
                not_after: NOW + 3600,
                allowed_intents: BTreeSet::new(),
            },
        ],
    )
    .unwrap()
}

fn open_test_node(storage: &Path) -> (OneNode, RepositoryIncarnationId) {
    let cfg = NodeConfig::new(storage.to_path_buf(), tenant(), repo())
        .with_object_format(GitHashAlgorithm::Sha1);
    let (mut node, _init) = OneNode::init(cfg).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let incarnation = node.repository_incarnation_id();
    (node, incarnation)
}

fn auth_token(node: &OneNode, req: &NodeRequestContext, token: &str) -> bool {
    let key = IdempotencyKey::new(b"plane-auth-check".to_vec()).unwrap();
    node.runtime()
        .block_on(node.authenticate_agent_request_in(
            req,
            token.as_bytes(),
            &key,
            ISSUES_READ,
            [1_u8; 32],
            1024,
            1024,
        ))
        .is_ok()
}

fn issue_credential(
    node: &OneNode,
    incarnation: RepositoryIncarnationId,
    agent_byte: u8,
    idemp_label: &[u8],
) -> (String, AgentCredentialId) {
    let token = generate_agent_credential_token();
    let id = agent_credential_id(token.as_bytes()).unwrap();
    let now = crate::agent_credentials::epoch_seconds().unwrap();
    let grant = AgentCredentialGrant {
        tenant: tenant(),
        repository: repo(),
        incarnation,
        agent: agent_principal(agent_byte),
        sponsor: sponsor(),
        sponsor_kind: SponsorKind::Human,
        operations: ISSUES_READ,
        issued_at: now.saturating_sub(60),
        expires_at: now.saturating_add(3600),
    };
    let cmd = AgentCredentialCommand {
        id,
        expected_version: ExpectedVersion::NewStream,
        action: AgentCredentialAction::issuance(grant, None),
    };
    let session = LoopbackReceiveSession::authenticated(
        sponsor(),
        IdempotencyKey::new(idemp_label.to_vec()).unwrap(),
    );
    let req = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_agent_credential_durable_in(
            &req,
            &session,
            &cmd,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    (token, id)
}

fn current_head_id(node: &OneNode) -> fgit_types::RepositoryAuthorityHeadId {
    let req = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .unwrap();
    selected.basis().id()
}

#[test]
fn canonical_encoding_and_every_unit_refusal_paired_with_accepted_twin() {
    let key_a = key_from_byte(0xA1);
    let key_b = key_from_byte(0xB2);
    let key_no_revoke = key_from_byte(0xC3);
    let keyring = sample_keyring(&key_a, &key_b, &key_no_revoke);
    let cred_id = AgentCredentialId::try_new([0x55; 32]).unwrap();

    // Baseline accepted twin + canonical round-trip determinism.
    let good_msg = sample_message("worker-a", 1, cred_id);
    let c1 = good_msg.encode_canonical().unwrap();
    let c2 = good_msg.encode_canonical().unwrap();
    assert_eq!(c1, c2);
    assert_eq!(PlaneMessage::decode_canonical(&c1).unwrap(), good_msg);
    let good_frame = good_msg.sign_frame(&key_a).unwrap();
    let verified = verify_signed_frame(&good_frame, &keyring, None, NOW).unwrap();
    assert_eq!(verified.message, good_msg);
    assert_eq!(verified.intent_kind, PlaneIntentKind::RevokeAgentCredential);

    // 1. Forged / bad signature paired with good twin.
    let mut forged = good_frame.clone();
    forged[0] ^= 0x01;
    assert_eq!(
        verify_signed_frame(&forged, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::BadSignature
    );
    assert!(verify_signed_frame(&good_frame, &keyring, None, NOW).is_ok());

    // 2. Unknown key_id paired with known key twin.
    let mut unknown_key_msg = good_msg.clone();
    unknown_key_msg.key_id = "unlisted-key".to_owned();
    let unknown_frame = unknown_key_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        verify_signed_frame(&unknown_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::UnknownKey { .. }
    ));

    // 3. Wrong key (claims worker-a, signed with worker-b's private key) paired with worker-a twin.
    let wrong_key_frame = good_msg.sign_frame(&key_b).unwrap();
    assert_eq!(
        verify_signed_frame(&wrong_key_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::WrongKey {
            claimed_key_id: "worker-a".to_owned()
        }
    );

    // 4. Expired message (now >= expires_at) paired with active window twin.
    let mut expired_msg = good_msg.clone();
    expired_msg.issued_at = NOW - 120;
    expired_msg.expires_at = NOW; // half-open: expires_at == now is expired!
    let expired_frame = expired_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        verify_signed_frame(&expired_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::Expired { .. }
    ));

    // 5. Not-yet-valid message (now < issued_at) paired with active twin.
    let mut future_msg = good_msg.clone();
    future_msg.issued_at = NOW + 1;
    future_msg.expires_at = NOW + 61;
    let future_frame = future_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        verify_signed_frame(&future_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::NotYetValid { .. }
    ));

    // 6. Unknown intent kind paired with known kind twin.
    let mut unknown_intent = good_msg.clone();
    unknown_intent.intent_kind = "delete_all_repos".to_owned();
    let unknown_intent_frame = unknown_intent.sign_frame(&key_a).unwrap();
    assert!(matches!(
        verify_signed_frame(&unknown_intent_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::UnknownIntentKind { .. }
    ));

    // 7. Intent kind NOT granted to sending key — refused BEFORE parsing body
    //    (body is deliberately unparseable garbage to prove capability runs first!).
    let mut ungranted_msg = good_msg.clone();
    ungranted_msg.key_id = "signin-only".to_owned();
    ungranted_msg.intent_body = b"not-even-56-bytes-unparseable-body".to_vec();
    let ungranted_frame = ungranted_msg.sign_frame(&key_no_revoke).unwrap();
    assert_eq!(
        verify_signed_frame(&ungranted_frame, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::IntentKindNotGranted {
            key_id: "signin-only".to_owned(),
            intent_kind: PlaneIntentKind::RevokeAgentCredential,
        }
    );

    // 8. Oversized frame / oversized body paired with bounded twin.
    let oversized = vec![0xAA; MAX_SIGNED_FRAME_BYTES + 1];
    assert!(matches!(
        verify_signed_frame(&oversized, &keyring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::OversizedBody { .. }
    ));

    // 9. Key rotation: successor key listed with its own validity window.
    let key_old = key_from_byte(0xD1);
    let key_new = key_from_byte(0xD2);
    let mut revoke_set = BTreeSet::new();
    revoke_set.insert(PlaneIntentKind::RevokeAgentCredential);
    let rot_ring = PlaneKeyRing::new(
        tenant(),
        repo(),
        vec![
            PinnedPlaneKey {
                key_id: "rot-key".to_owned(),
                verifying_key: key_old.verifying_key(),
                not_before: NOW - 1000,
                not_after: NOW - 10,
                allowed_intents: revoke_set.clone(),
            },
            PinnedPlaneKey {
                key_id: "rot-key".to_owned(),
                verifying_key: key_new.verifying_key(),
                not_before: NOW - 50,
                not_after: NOW + 1000,
                allowed_intents: revoke_set,
            },
        ],
    )
    .unwrap();
    let rot_msg = sample_message("rot-key", 1, cred_id);
    // Old key expired at NOW -> refused Expired; new key active at NOW -> accepted!
    let old_frame = rot_msg.sign_frame(&key_old).unwrap();
    let new_frame = rot_msg.sign_frame(&key_new).unwrap();
    assert!(matches!(
        verify_signed_frame(&old_frame, &rot_ring, None, NOW).unwrap_err(),
        PlaneChannelRefusal::Expired { .. }
    ));
    assert!(verify_signed_frame(&new_frame, &rot_ring, None, NOW).is_ok());

    // 10. Audit NDJSON log contains all required fields and NEVER leaks raw intent body.
    let env = PlaneAuditEnvelope::from_raw_frame(&good_frame);
    let line = env.format_ndjson("deadbeef", "accepted", None, 7);
    for required in [
        "\"sha\":",
        "\"key_id\":\"worker-a\"",
        "\"sequence\":1",
        "\"intent_kind\":\"revoke_agent_credential\"",
        "\"message_sha256\":",
        "\"staged_bytes\":0",
        "\"outcome\":\"accepted\"",
        "\"refusal_cause\":null",
        "\"elapsed_ms\":7",
    ] {
        assert!(line.contains(required), "missing {required} in {line}");
    }
    assert!(!line.contains(&cred_id.to_string()));
}

#[test]
fn property_any_single_byte_change_to_signed_message_is_refused() {
    let key_a = key_from_byte(0xA1);
    let key_b = key_from_byte(0xB2);
    let key_c = key_from_byte(0xC3);
    let keyring = sample_keyring(&key_a, &key_b, &key_c);
    let cred_id = AgentCredentialId::try_new([0x77; 32]).unwrap();
    let scratch = ScratchDir::new("prop-single-byte");
    let staging_dir = scratch.path().join("stage");
    fs::create_dir_all(&staging_dir).unwrap();
    let staged_payload = b"verified-staged-payload-bytes";
    fs::write(staging_dir.join("bundle.bin"), staged_payload).unwrap();

    let mut msg = sample_message("worker-a", 42, cred_id);
    msg.staged_file = Some(StagedFileRef {
        relative_path: "bundle.bin".to_owned(),
        byte_length: staged_payload.len() as u64,
        sha256: sha256_digest(staged_payload),
    });
    let frame = msg.sign_frame(&key_a).unwrap();
    assert!(verify_signed_frame(&frame, &keyring, Some(&staging_dir), NOW).is_ok());

    // Flip EVERY byte position with three distinct XOR masks — every mutation MUST fail.
    for pos in 0..frame.len() {
        for mask in [0x01_u8, 0x80_u8, 0xFF_u8] {
            let mut mutated = frame.clone();
            mutated[pos] ^= mask;
            assert!(
                verify_signed_frame(&mutated, &keyring, Some(&staging_dir), NOW).is_err(),
                "mutating byte {pos} with mask {mask:#04x} was unexpectedly accepted!"
            );
        }
    }
}

#[test]
fn integration_revoke_restart_replay_outcome_recovery_refused_invariance_and_staged_files() {
    let scratch = ScratchDir::new("int-main");
    let storage = scratch.path().join("node");
    let staging_dir = scratch.path().join("staging");
    fs::create_dir_all(&storage).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();

    let key_a = key_from_byte(0xA1);
    let key_b = key_from_byte(0xB2);
    let key_no_revoke = key_from_byte(0xC3);
    let keyring = sample_keyring(&key_a, &key_b, &key_no_revoke);

    let (node, incarnation) = open_test_node(&storage);
    let (token, cred_id) = issue_credential(&node, incarnation, 0x44, b"issue-cred-1");

    // Verify credential authenticates BEFORE revocation.
    let req = node.request_context();
    assert!(auth_token(&node, &req, &token));

    let head_before = current_head_id(&node);
    let hw_before = node
        .runtime()
        .block_on(node.read_plane_high_water_in(&req, "worker-a"))
        .unwrap();
    assert_eq!(hw_before, None);

    // Prepare staged file + test staged_file_missing, staged_length_mismatch, staged_digest_mismatch
    // BEFORE quarantine (quarantine dir stays untouched and authority head/high-water stay unchanged!).
    let staged_data = b"staged-import-payload-for-quarantine-check";
    let staged_path = staging_dir.join("archive.tar");
    fs::write(&staged_path, staged_data).unwrap();
    let quarantine_dir = storage.join("quarantine");

    // 1. Missing staged file -> refused, zero state change.
    let mut missing_sf_msg = sample_message("worker-a", 1, cred_id);
    missing_sf_msg.staged_file = Some(StagedFileRef {
        relative_path: "does-not-exist.tar".to_owned(),
        byte_length: staged_data.len() as u64,
        sha256: sha256_digest(staged_data),
    });
    let missing_frame = missing_sf_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        node.runtime()
            .block_on(node.admit_plane_frame_in(
                &req,
                &missing_frame,
                &keyring,
                Some(&staging_dir),
                NOW,
                AdmissionLimits::default(),
            ))
            .unwrap_err(),
        PlaneChannelRefusal::StagedFileMissing { .. }
    ));

    // 2. Staged length mismatch -> refused before any bytes enter quarantine.
    let mut bad_len_msg = sample_message("worker-a", 1, cred_id);
    bad_len_msg.staged_file = Some(StagedFileRef {
        relative_path: "archive.tar".to_owned(),
        byte_length: (staged_data.len() as u64) + 1,
        sha256: sha256_digest(staged_data),
    });
    let bad_len_frame = bad_len_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        node.runtime()
            .block_on(node.admit_plane_frame_in(
                &req,
                &bad_len_frame,
                &keyring,
                Some(&staging_dir),
                NOW,
                AdmissionLimits::default(),
            ))
            .unwrap_err(),
        PlaneChannelRefusal::StagedLengthMismatch { .. }
    ));

    // 3. Staged digest mismatch -> refused before any bytes enter quarantine.
    let mut bad_sha = sha256_digest(staged_data);
    bad_sha[0] ^= 0xFF;
    let mut bad_sha_msg = sample_message("worker-a", 1, cred_id);
    bad_sha_msg.staged_file = Some(StagedFileRef {
        relative_path: "archive.tar".to_owned(),
        byte_length: staged_data.len() as u64,
        sha256: bad_sha,
    });
    let bad_sha_frame = bad_sha_msg.sign_frame(&key_a).unwrap();
    assert!(matches!(
        node.runtime()
            .block_on(node.admit_plane_frame_in(
                &req,
                &bad_sha_frame,
                &keyring,
                Some(&staging_dir),
                NOW,
                AdmissionLimits::default(),
            ))
            .unwrap_err(),
        PlaneChannelRefusal::StagedDigestMismatch { .. }
    ));

    // Verify quarantine has zero entries and authority head + high-water are completely UNCHANGED!
    let quarantine_entries = if quarantine_dir.exists() {
        fs::read_dir(&quarantine_dir).unwrap().count()
    } else {
        0
    };
    assert_eq!(quarantine_entries, 0);
    assert_eq!(current_head_id(&node), head_before);
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        None
    );

    // 4. Valid staged file + valid revoke_agent_credential message -> ACCEPTED & COMMITTED!
    let mut valid_msg = sample_message("worker-a", 1, cred_id);
    valid_msg.staged_file = Some(StagedFileRef {
        relative_path: "archive.tar".to_owned(),
        byte_length: staged_data.len() as u64,
        sha256: sha256_digest(staged_data),
    });
    let valid_frame = valid_msg.sign_frame(&key_a).unwrap();
    let receipt = node
        .runtime()
        .block_on(node.admit_plane_frame_in(
            &req,
            &valid_frame,
            &keyring,
            Some(&staging_dir),
            NOW,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        receipt.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert_eq!(receipt.staged_bytes, staged_data.len() as u64);
    assert_eq!(
        receipt.idempotency_key,
        derive_plane_idempotency_key("worker-a", 1, &valid_msg.intent_body).unwrap()
    );

    let head_after_revoke = current_head_id(&node);
    assert_ne!(head_after_revoke, head_before);
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        Some(1)
    );

    // 5. Credential IMMEDIATELY fails on the next authentication attempt!
    assert!(!auth_token(&node, &req, &token));

    // 6. Outcome is recoverable through the ordinary outcome path by derived IdempotencyKey
    //    with ZERO second effect (head and high-water unchanged)!
    let recovery_session =
        LoopbackReceiveSession::authenticated(sponsor(), receipt.idempotency_key.clone());
    let recovered = node
        .runtime()
        .block_on(node.recover_transaction_in(&req, &recovery_session))
        .unwrap();
    let terminal_outcome = recovered.terminal().map(|t| t.outcome.clone());
    match recovered {
        RequestRecovery::Recovered(rec) => {
            assert_eq!(rec.tx_id(), receipt.tx_id);
            assert!(matches!(
                terminal_outcome,
                Some(DecisionOutcome::Committed { .. })
            ));
        }
        other => panic!("expected Recovered committed outcome, got {other:?}"),
    }
    assert_eq!(current_head_id(&node), head_after_revoke);

    // 7. Full node shutdown + restart -> replaying the last accepted message is REFUSED (`replayed`)
    //    and leaves authority head and high-water unchanged!
    node.shutdown().unwrap();
    let mut reopened = OneNode::open_existing(
        NodeConfig::new(storage.clone(), tenant(), repo())
            .with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
    let req2 = reopened.request_context();
    assert_eq!(
        reopened
            .runtime()
            .block_on(reopened.read_plane_high_water_in(&req2, "worker-a"))
            .unwrap(),
        Some(1)
    );
    let replay_err = reopened
        .runtime()
        .block_on(reopened.admit_plane_frame_in(
            &req2,
            &valid_frame,
            &keyring,
            Some(&staging_dir),
            NOW,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        replay_err,
        PlaneChannelRefusal::Replayed {
            sequence: 1,
            high_water: 1
        }
    );
    assert_eq!(current_head_id(&reopened), head_after_revoke);
    reopened.shutdown().unwrap();
}

#[test]
fn integration_crash_between_verify_and_publish_leaves_nothing_and_resend_succeeds_once() {
    let scratch = ScratchDir::new("int-crash");
    let storage = scratch.path().join("node");
    fs::create_dir_all(&storage).unwrap();

    let key_a = key_from_byte(0xA1);
    let key_b = key_from_byte(0xB2);
    let key_c = key_from_byte(0xC3);
    let keyring = sample_keyring(&key_a, &key_b, &key_c);

    let (node, incarnation) = open_test_node(&storage);
    let (token, cred_id) = issue_credential(&node, incarnation, 0x51, b"issue-crash-1");
    let req = node.request_context();
    let head_before = current_head_id(&node);

    let msg = sample_message("worker-a", 1, cred_id);
    let frame = msg.sign_frame(&key_a).unwrap();

    // Inject crash AFTER verification + staging, BEFORE canonical head publication!
    let err = node
        .runtime()
        .block_on(node.admit_plane_frame_with_hook_in(
            &req,
            &frame,
            &keyring,
            None,
            NOW,
            AdmissionLimits::default(),
            &|| Err(()),
        ))
        .unwrap_err();
    assert_eq!(err, PlaneChannelRefusal::InterruptedBeforePublication);

    // Neither effect nor high-water mark changed! Credential STILL authenticates!
    assert_eq!(current_head_id(&node), head_before);
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        None
    );
    assert!(auth_token(&node, &req, &token));

    // Resending the EXACT SAME signed message succeeds EXACTLY ONCE!
    let receipt = node
        .runtime()
        .block_on(node.admit_plane_frame_in(
            &req,
            &frame,
            &keyring,
            None,
            NOW,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        receipt.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        Some(1)
    );
    assert!(!auth_token(&node, &req, &token));

    // Sending a third time is now refused as Replayed (never executes twice!).
    assert_eq!(
        node.runtime()
            .block_on(node.admit_plane_frame_in(
                &req,
                &frame,
                &keyring,
                None,
                NOW,
                AdmissionLimits::default(),
            ))
            .unwrap_err(),
        PlaneChannelRefusal::Replayed {
            sequence: 1,
            high_water: 1
        }
    );
    node.shutdown().unwrap();
}

#[test]
fn integration_two_concurrent_senders_distinct_keys_and_shared_key_reordering() {
    let scratch = ScratchDir::new("int-concurrent");
    let storage = scratch.path().join("node");
    fs::create_dir_all(&storage).unwrap();

    let key_a = key_from_byte(0xA1);
    let key_b = key_from_byte(0xB2);
    let key_c = key_from_byte(0xC3);
    let keyring = Arc::new(sample_keyring(&key_a, &key_b, &key_c));

    let (node, incarnation) = open_test_node(&storage);
    let (tok_a, cred_a) = issue_credential(&node, incarnation, 0x61, b"issue-conc-a");
    let (tok_b, cred_b) = issue_credential(&node, incarnation, 0x62, b"issue-conc-b");
    let (tok_c1, cred_c1) = issue_credential(&node, incarnation, 0x63, b"issue-conc-c1");
    let (tok_c2, cred_c2) = issue_credential(&node, incarnation, 0x64, b"issue-conc-c2");

    // Case 1: Two concurrent senders on two distinct keys (`worker-a` and `worker-b`)
    // submit simultaneously against the same repository node; both succeed via CAS replan!
    let frame_a = sample_message("worker-a", 1, cred_a)
        .sign_frame(&key_a)
        .unwrap();
    let frame_b = sample_message("worker-b", 1, cred_b)
        .sign_frame(&key_b)
        .unwrap();
    let node = Arc::new(node);
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let t1 = {
        let node = Arc::clone(&node);
        let kr = Arc::clone(&keyring);
        let b = Arc::clone(&barrier);
        std::thread::spawn(move || {
            b.wait();
            let req = node.request_context();
            node.runtime().block_on(node.admit_plane_frame_in(
                &req,
                &frame_a,
                &kr,
                None,
                NOW,
                AdmissionLimits::default(),
            ))
        })
    };
    let t2 = {
        let node = Arc::clone(&node);
        let kr = Arc::clone(&keyring);
        let b = Arc::clone(&barrier);
        std::thread::spawn(move || {
            b.wait();
            let req = node.request_context();
            node.runtime().block_on(node.admit_plane_frame_in(
                &req,
                &frame_b,
                &kr,
                None,
                NOW,
                AdmissionLimits::default(),
            ))
        })
    };
    let r1 = t1.join().unwrap().expect("worker-a concurrent commit");
    let r2 = t2.join().unwrap().expect("worker-b concurrent commit");
    assert!(matches!(
        r1.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert!(matches!(
        r2.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let req = node.request_context();
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-b"))
            .unwrap(),
        Some(1)
    );
    assert!(!auth_token(&node, &req, &tok_a));
    assert!(!auth_token(&node, &req, &tok_b));

    // Case 2: Two senders sharing ONE key (`worker-a`) — higher sequence (`seq=5`) arrives
    // and commits first, then lower sequence (`seq=3`) arrives second and is refused `reordered`
    // without mutating authority state or revoking `cred_c2`!
    let frame_high = sample_message("worker-a", 5, cred_c1)
        .sign_frame(&key_a)
        .unwrap();
    let frame_low = sample_message("worker-a", 3, cred_c2)
        .sign_frame(&key_a)
        .unwrap();
    let ok_high = node
        .runtime()
        .block_on(node.admit_plane_frame_in(
            &req,
            &frame_high,
            &keyring,
            None,
            NOW,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        ok_high.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let head_after_high = current_head_id(&node);

    let err_low = node
        .runtime()
        .block_on(node.admit_plane_frame_in(
            &req,
            &frame_low,
            &keyring,
            None,
            NOW,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        err_low,
        PlaneChannelRefusal::Reordered {
            sequence: 3,
            high_water: 5
        }
    );
    assert_eq!(current_head_id(&node), head_after_high);
    assert_eq!(
        node.runtime()
            .block_on(node.read_plane_high_water_in(&req, "worker-a"))
            .unwrap(),
        Some(5)
    );
    assert!(!auth_token(&node, &req, &tok_c1));
    assert!(auth_token(&node, &req, &tok_c2));

    Arc::try_unwrap(node)
        .unwrap_or_else(|_| panic!("sole node owner"))
        .shutdown()
        .unwrap();
}

#[cfg(unix)]
#[test]
fn hardened_keyring_and_staging_refuse_hardlinks_symlinks_and_fifos_without_blocking() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = ScratchDir::new("hardened-io");
    let key_a = key_from_byte(0xE1);
    let pub_hex = hex_32(key_a.verifying_key().as_bytes());
    let key_body = format!(
        "frankengit-plane-keys-v1 {} {}\nworker-a {pub_hex} {} {} revoke_agent_credential\n",
        tenant(),
        repo(),
        NOW - 100,
        NOW + 100,
    );

    // 1. Valid 0600 regular file accepted.
    let good_key = scratch.path().join("good.keys");
    fs::write(&good_key, &key_body).unwrap();
    fs::set_permissions(&good_key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(PlaneKeyRing::load_file(&good_key, tenant(), repo()).is_ok());

    // 2. Hardlinked key file (nlink == 2) refused.
    let hardlink_alias = scratch.path().join("alias.keys");
    fs::hard_link(&good_key, &hardlink_alias).unwrap();
    assert!(PlaneKeyRing::load_file(&good_key, tenant(), repo()).is_err());
    fs::remove_file(&hardlink_alias).unwrap();
    assert!(PlaneKeyRing::load_file(&good_key, tenant(), repo()).is_ok());

    // 3. FIFO key file refused immediately without blocking.
    let fifo_key = scratch.path().join("fifo.keys");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo_key,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    assert!(PlaneKeyRing::load_file(&fifo_key, tenant(), repo()).is_err());

    // 4. Staged directory containment via openat(O_NOFOLLOW | O_NONBLOCK):
    //    nested real file accepted; symlinked parent, symlinked leaf, and FIFO refused!
    let stage = scratch.path().join("stage");
    let sub = stage.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let payload = b"nested-staged-bytes";
    let real_file = sub.join("ok.bin");
    fs::write(&real_file, payload).unwrap();
    let ok_ref = StagedFileRef {
        relative_path: "sub/ok.bin".to_owned(),
        byte_length: payload.len() as u64,
        sha256: sha256_digest(payload),
    };
    assert!(verify_staged_file(Some(&stage), &ok_ref).is_ok());

    let outside = scratch.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("escape.bin"), payload).unwrap();
    std::os::unix::fs::symlink(&outside, stage.join("linkdir")).unwrap();
    let sym_dir_ref = StagedFileRef {
        relative_path: "linkdir/escape.bin".to_owned(),
        byte_length: payload.len() as u64,
        sha256: sha256_digest(payload),
    };
    assert!(matches!(
        verify_staged_file(Some(&stage), &sym_dir_ref),
        Err(PlaneChannelRefusal::StagedFileMissing { .. })
    ));

    std::os::unix::fs::symlink(outside.join("escape.bin"), stage.join("linkfile.bin")).unwrap();
    let sym_leaf_ref = StagedFileRef {
        relative_path: "linkfile.bin".to_owned(),
        byte_length: payload.len() as u64,
        sha256: sha256_digest(payload),
    };
    assert!(matches!(
        verify_staged_file(Some(&stage), &sym_leaf_ref),
        Err(PlaneChannelRefusal::StagedFileMissing { .. })
    ));

    let fifo_stage = stage.join("pipe.bin");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo_stage,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    let fifo_ref = StagedFileRef {
        relative_path: "pipe.bin".to_owned(),
        byte_length: 0,
        sha256: sha256_digest(b""),
    };
    assert!(matches!(
        verify_staged_file(Some(&stage), &fifo_ref),
        Err(PlaneChannelRefusal::StagedFileMissing { .. })
    ));
}
