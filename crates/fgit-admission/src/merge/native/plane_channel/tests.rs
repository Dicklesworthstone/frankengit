use super::*;
use fgit_authority::HeadKey;
use fgit_crypto::DsseEd25519SigningKey;
use fgit_forge::event::account::{AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialGrant, AgentCredentialId, NativeAgentCredentialEvent,
    SOURCE_READ, SponsorKind,
};
use fgit_forge::{AccountNumber, PrincipalTokenNumber};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

fn context(format: GitHashAlgorithm) -> AdmissionContext {
    AdmissionContext {
        head_key: HeadKey::new(b"plane/accounts/head".to_vec()).unwrap(),
        tenant_id: TenantId::from_bytes([1; 16]),
        repository_id: RepositoryId::from_bytes([2; 16]),
        principal_id: PrincipalId::from_bytes([3; 16]),
        idempotency_key: IdempotencyKey::new(b"plane-account-test".to_vec()).unwrap(),
        object_format: format,
    }
}

fn commands(context: &AdmissionContext) -> Vec<(&'static str, PlaneCommand)> {
    let account = AccountNumber::try_new(1).unwrap();
    let public_key = *DsseEd25519SigningKey::from_seed([7; 32])
        .verifying_key()
        .as_bytes();
    let mut commands = vec![(
        "create_account",
        PlaneCommand::Account(AccountCommand {
            number: account,
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal: context.principal_id,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::ExternalNumericId {
                    provider: "github".to_owned(),
                    external_id: 42,
                    login: "account-holder".to_owned(),
                },
            },
        }),
    )];
    for (kind, action) in [
        (
            "update_account_attribution",
            AccountAction::UpdateAttribution {
                login: "renamed-holder".to_owned(),
            },
        ),
        (
            "start_account_session",
            AccountAction::StartSession {
                session_id: 1,
                token_sha256: [9; 32],
                strength_tag: 3,
                issued_at: 100,
                expires_at: 200,
                label: "browser".to_owned(),
            },
        ),
        (
            "end_account_session",
            AccountAction::EndSession {
                session_id: 1,
                reason: "signed out".to_owned(),
            },
        ),
        (
            "end_all_account_sessions",
            AccountAction::EndAllSessions {
                reason: "signed out everywhere".to_owned(),
            },
        ),
        (
            "add_account_ssh_key",
            AccountAction::AddSshKey {
                key_id: 1,
                public_key,
                label: "laptop".to_owned(),
            },
        ),
        (
            "remove_account_ssh_key",
            AccountAction::RemoveSshKey {
                key_id: 1,
                reason: "retired laptop".to_owned(),
            },
        ),
    ] {
        commands.push((
            kind,
            PlaneCommand::Account(AccountCommand {
                number: account,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action,
            }),
        ));
    }
    commands.push((
        "create_account_token",
        PlaneCommand::PrincipalToken(PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal: context.principal_id,
                token_sha256: [8; 32],
                scopes: vec!["read".to_owned()],
                ref_scope_spec: "none".to_owned(),
                expires_at: Some(200),
                label: "read-only checkout".to_owned(),
            },
        }),
    ));
    commands.push((
        "revoke_account_token",
        PlaneCommand::PrincipalToken(PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: PrincipalTokenAction::Revoke {
                reason: "retired token".to_owned(),
            },
        }),
    ));
    let grant = AgentCredentialGrant {
        agent: PrincipalId::from_bytes([4; 16]),
        sponsor: context.principal_id,
        sponsor_kind: SponsorKind::Human,
        tenant: context.tenant_id,
        repository: context.repository_id,
        incarnation: RepositoryIncarnationId::from_bytes([5; 16]),
        issued_at: 100,
        expires_at: 200,
        operations: SOURCE_READ,
    };
    for (kind, expected_version, action) in [
        (
            "create_agent_credential",
            ExpectedVersion::NewStream,
            AgentCredentialAction::issuance(grant, None),
        ),
        (
            "revoke_agent_credential",
            ExpectedVersion::Exactly(AggregateVersion::FIRST),
            AgentCredentialAction::revocation(grant, None),
        ),
    ] {
        commands.push((
            kind,
            PlaneCommand::AgentCredential(AgentCredentialCommand {
                id: AgentCredentialId::try_new([6; 32]).unwrap(),
                expected_version,
                action,
            }),
        ));
    }
    commands
}

fn record(kind: &str) -> NativePlaneChannelEvent {
    NativePlaneChannelEvent {
        key_id: "account-settings".to_owned(),
        sequence: 1,
        intent_kind: kind.to_owned(),
        message_sha256: [10; 32],
        staged_file_sha256: None,
        staged_file_bytes: None,
    }
}

fn batch(record: NativePlaneChannelEvent, event: ForgeEvent) -> ForgeEventBatch {
    ForgeEventBatch {
        events: vec![
            ForgeEvent {
                aggregate: AggregateId::PlaneChannelKey(
                    PlaneKeyId::from_key_id(&record.key_id).unwrap(),
                ),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record),
            },
            event,
        ],
    }
}

#[test]
fn every_account_plane_kind_uses_ordinary_event_bytes_and_rejects_kind_substitution() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let context = context(format);
        for (kind, command) in commands(&context) {
            let record = record(kind);
            let (event, seal) = proposal(&context, &record, &command).unwrap();
            let ordinary = match &command {
                PlaneCommand::Account(command) => accounts::proposal(&context, command).unwrap().0,
                PlaneCommand::PrincipalToken(command) => {
                    principal_tokens::proposal(&context, command).unwrap().0
                }
                PlaneCommand::AgentCredential(command) => {
                    agent_credentials::proposal(&context, command).unwrap().0
                }
            };
            assert_eq!(event, ordinary, "{kind}");
            let coupled = batch(record.clone(), event.clone());
            assert!(is_valid_coupled_plane_batch(&coupled), "{kind}");
            assert_eq!(verify_coupled_plane_seal(&context, &coupled, &seal), Ok(()));
            assert_eq!(
                proposal(&context, &record, &command).unwrap(),
                (event, seal)
            );

            let mut wrong_kind = record;
            wrong_kind.intent_kind = if kind == "create_account" {
                "end_account_session"
            } else {
                "create_account"
            }
            .to_owned();
            assert!(proposal(&context, &wrong_kind, &command).is_err(), "{kind}");
            let mut substituted = coupled;
            substituted.events[0].payload =
                ForgeEventPayload::PlaneChannelSequenceAdvancedNative(wrong_kind);
            assert!(!is_valid_coupled_plane_batch(&substituted), "{kind}");
        }
    }
}

#[test]
fn coupled_plane_seal_rejects_changed_message_actor_command_and_sequence_stream() {
    let context = context(GitHashAlgorithm::Sha1);
    let command = commands(&context).remove(0).1;
    let original_record = record("create_account");
    let (event, seal) = proposal(&context, &original_record, &command).unwrap();
    let original = batch(original_record, event);
    assert_eq!(
        verify_coupled_plane_seal(&context, &original, &seal),
        Ok(())
    );
    for change in 0..5 {
        let mut substituted = original.clone();
        match change {
            0 => {
                let ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record) =
                    &mut substituted.events[0].payload
                else {
                    unreachable!()
                };
                record.message_sha256[0] ^= 1;
            }
            1 => {
                let ForgeEventPayload::AccountChangedNative(change) =
                    &mut substituted.events[1].payload
                else {
                    unreachable!()
                };
                change.actor = PrincipalId::from_bytes([11; 16]);
            }
            2 => {
                substituted.events[1].aggregate =
                    AggregateId::Account(AccountNumber::try_new(2).unwrap());
            }
            3 => {
                substituted.events[0].aggregate = AggregateId::PlaneChannelKey(
                    PlaneKeyId::from_key_id("different-sender").unwrap(),
                );
            }
            4 => substituted.events.swap(0, 1),
            _ => unreachable!(),
        }
        assert_eq!(
            verify_coupled_plane_seal(&context, &substituted, &seal),
            Err(RefusalCode::EvidenceInvalid),
            "change {change}"
        );
    }
}

#[test]
fn original_revocation_wrapper_preserves_seal_and_rotation_stays_unavailable() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let context = context(format);
        for (kind, command) in commands(&context) {
            if kind != "revoke_agent_credential" {
                continue;
            }
            let PlaneCommand::AgentCredential(revoke) = &command else {
                unreachable!()
            };
            let record = record(kind);

            // Pin the historical revocation event and seal independently of
            // both proposal entrypoints: changing the shared implementation
            // must not silently change an already sealed request's identity.
            let historical_event = ForgeEvent {
                aggregate: AggregateId::AgentCredential(revoke.id),
                version: AggregateVersion::try_new(2).unwrap(),
                payload: ForgeEventPayload::AgentCredentialChangedNative(
                    NativeAgentCredentialEvent {
                        actor: context.principal_id,
                        action: revoke.action.clone(),
                    },
                ),
            };
            let historical_root =
                storage::root(&ForgeEventBatch::of_one(historical_event.clone())).unwrap();
            let historical_seal = SealAttempt {
                tenant_id: context.tenant_id,
                repository_id: context.repository_id,
                authenticated_principal_id: context.principal_id,
                idempotency_key: context.idempotency_key.clone(),
                request: SemanticRequest::build(
                    fgit_authority::RECEIVE_ADMISSION_SCHEMA,
                    format,
                    true,
                    Vec::new(),
                    Vec::new(),
                    vec![
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("plane-channel.message-sha256.v1"),
                            record.message_sha256,
                        )
                        .unwrap(),
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("plane-channel.intent-root.v1"),
                            historical_root.bytes().as_bytes(),
                        )
                        .unwrap(),
                    ],
                )
                .unwrap(),
            };
            assert_eq!(
                revoke_proposal(&context, &record, revoke).unwrap(),
                (historical_event.clone(), historical_seal.clone())
            );
            assert_eq!(
                proposal(&context, &record, &command).unwrap(),
                (historical_event, historical_seal)
            );
        }
    }
    let context = context(GitHashAlgorithm::Sha1);
    let rotation = PlaneCommand::PrincipalToken(PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: PrincipalTokenAction::Rotate {
            new_token_sha256: [8; 32],
            expires_at: None,
        },
    });
    assert_eq!(rotation.intent_kind(), None);
    assert!(proposal(&context, &record("rotate_account_token"), &rotation).is_err());
}
