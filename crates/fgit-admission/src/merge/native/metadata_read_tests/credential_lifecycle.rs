//! Exercise credential admission, not only the lifecycle helper: every issuer
//! must consult the authenticated candidate's selected lifecycle history.

use super::super::{
    NativeMergeIntent, NativeMergeProjection, PreparationFailure, accounts, agent_credentials,
    delivery, deploy_keys, metadata::MetadataValidation, principal_lifecycle, principal_tokens,
};
use super::{Fault, Fixture, Store, expected, run, storage};
use crate::evidence::AdmissionAuthentication;
use crate::merge::NativeMergeBasis;
use crate::{
    AdmissionSnapshot, AsyncAdmissionProjection, CanonicalRefState, CommitMaterialization,
    PermittedObjectClosure, ProjectionFailure, RefusalMaterialization, ValidatedClosure,
};
use fgit_authority::{AuthenticatedHead, HeadKey};
use fgit_chronicle::PublicationBasis;
use fgit_codec::RepositoryIncarnationConfigurationBody;
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, AgentCredentialId,
    SOURCE_PUBLISH, SOURCE_READ, SourcePublicationScope, SponsorKind,
};
use fgit_forge::event::deploy_key::{DeployKeyAction, DeployKeyCommand};
use fgit_forge::event::principal_lifecycle::{
    CanonicalDeprovisionReceipt, CanonicalReactivationRecord, PrincipalLifecycleAction,
    PrincipalLifecycleCommand,
};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::{
    AccountNumber, AggregateId, DeployKeyNumber, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
    PrincipalTokenNumber,
};
use fgit_reference::intent::TransactionRequest;
use fgit_types::{
    GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryIncarnationId, RootLayoutVersion, TxId,
};
use std::sync::atomic::Ordering;

const TARGET: PrincipalId = PrincipalId::from_bytes([1; 16]);
const ISSUER: PrincipalId = PrincipalId::from_bytes([2; 16]);
const INCARNATION: RepositoryIncarnationId = RepositoryIncarnationId::from_bytes([4; 16]);

/// Validators only need authenticated request identity and cancellation. These
/// tests deliberately cannot invoke object publication or materialization.
struct Projection;

impl AsyncAdmissionProjection<Store> for Projection {
    async fn snapshot_async<'a>(
        &'a self,
        _: &'a Store,
        _: &'a (),
        _: &'a PublicationBasis,
        _: &'a AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, ProjectionFailure> {
        panic!("validator-only projection")
    }

    async fn materialize_commit_async<'a>(
        &'a self,
        _: &'a Store,
        _: &'a (),
        _: &'a PublicationBasis,
        _: &'a TransactionRequest,
        _: &'a fgit_txn::TransactionFoldReport,
        _: &'a ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure> {
        panic!("validator-only projection")
    }

    async fn materialize_refusal_async<'a>(
        &'a self,
        _: &'a Store,
        _: &'a (),
        _: &'a PublicationBasis,
        _: TxId,
        _: RefusalCode,
    ) -> Result<RefusalMaterialization, ProjectionFailure> {
        panic!("validator-only projection")
    }
}

impl NativeMergeProjection<Store> for Projection {
    fn admission_authentication(&self) -> Option<AdmissionAuthentication> {
        Some(AdmissionAuthentication::OperatorAssertion)
    }

    async fn validate_merge_async<'a>(
        &'a self,
        _: &'a Store,
        _: &'a (),
        _: &'a PublicationBasis,
        _: &'a AuthenticatedHead,
        _: &'a NativeMergeIntent,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        panic!("validator-only projection")
    }
}

fn fixture(events: Vec<ForgeEvent>) -> Fixture {
    let mut fixture = Fixture::new(
        events.into_iter().map(ForgeEventBatch::of_one).collect(),
        false,
    );
    let mut head = fixture.basis.body().clone();
    head.configuration_root = fgit_authority::stage_repository_incarnation_configuration(
        &fixture.store.backend,
        &RepositoryIncarnationConfigurationBody {
            root_layout: RootLayoutVersion::LegacyWholeBody,
            object_format: GitHashAlgorithm::Sha1,
            repository_incarnation_id: INCARNATION,
        },
    )
    .unwrap();
    fixture.key = HeadKey::new(b"credential-lifecycle/head".to_vec()).unwrap();
    fgit_authority::initialize_repository(&fixture.store.backend, &fixture.key, &head).unwrap();
    fixture.basis = run(crate::read_basis_async(&fixture.store, &(), &fixture.key))
        .unwrap()
        .0;
    fixture.store.clear_reads();
    fixture
}

fn resolved(fixture: &Fixture) -> NativeMergeBasis {
    let state = run(delivery::read_roots_in(
        &fixture.store,
        &(),
        &fixture.basis,
        &|| false,
    ))
    .unwrap();
    NativeMergeBasis {
        refs: CanonicalRefState::default(),
        selected_closure: PermittedObjectClosure::default(),
        root_layout: RootLayoutVersion::LegacyWholeBody,
        forge: state.forge,
        outbox: state.outbox,
    }
}

fn evaluate(fixture: &Fixture, event: &ForgeEvent) -> Result<(), ProjectionFailure> {
    let (basis, _, authenticated) =
        run(crate::read_basis_async(&fixture.store, &(), &fixture.key)).unwrap();
    assert_eq!(basis.id(), fixture.basis.id());
    let resolved = resolved(fixture);
    let snapshot = AdmissionSnapshot::default();
    macro_rules! validate {
        ($validator:expr) => {
            run($validator.validate(
                &fixture.store,
                &(),
                &basis,
                &authenticated,
                &snapshot,
                &resolved,
                event,
                &Projection,
            ))
        };
    }
    let result = match event.aggregate {
        AggregateId::Account(_) => validate!(accounts::AccountValidation),
        AggregateId::PrincipalToken(_) => validate!(principal_tokens::PrincipalTokenValidation),
        AggregateId::DeployKey(_) => validate!(deploy_keys::DeployKeyValidation),
        AggregateId::AgentCredential(_) => validate!(agent_credentials::Validation {
            tenant: fgit_codec::harness::tenant_id(),
        }),
        _ => panic!("credential event required"),
    };
    result.map(|_| ()).map_err(|error| match error {
        PreparationFailure::Projection(error) => error,
        PreparationFailure::Admission(error) => {
            error.into_projection_unavailable(RefusalCode::EvidenceInvalid)
        }
    })
}

fn lifecycle(principal: PrincipalId, reactivated: bool) -> Vec<ForgeEvent> {
    let command = PrincipalLifecycleCommand {
        principal,
        expected_version: expected(1),
        action: PrincipalLifecycleAction::RecordDeprovision(CanonicalDeprovisionReceipt {
            idempotency_key: "deprovision".into(),
            receipt_id: "receipt".into(),
            recorded_at: 100,
            reason: "offboarded".into(),
            revoked_credentials: Vec::new(),
            removed_organisations: Vec::new(),
            removed_teams: Vec::new(),
            containment_failures: Vec::new(),
        }),
    };
    let mut events = vec![command.proposed_event(ISSUER).unwrap()];
    if reactivated {
        events.push(
            PrincipalLifecycleCommand {
                principal,
                expected_version: expected(2),
                action: PrincipalLifecycleAction::Reactivate(CanonicalReactivationRecord {
                    idempotency_key: "reactivate".into(),
                    recorded_at: 200,
                    reason: "returned".into(),
                    restored_organisations: Vec::new(),
                    restored_teams: Vec::new(),
                }),
            }
            .proposed_event(ISSUER)
            .unwrap(),
        );
    }
    events
}

fn account(version: u64, action: AccountAction) -> ForgeEvent {
    AccountCommand {
        number: AccountNumber::try_new(1).unwrap(),
        expected_version: expected(version),
        action,
    }
    .proposed_event(ISSUER)
    .unwrap()
}

fn token(version: u64, action: PrincipalTokenAction) -> ForgeEvent {
    PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(1).unwrap(),
        expected_version: expected(version),
        action,
    }
    .proposed_event(ISSUER)
    .unwrap()
}

fn deploy(version: u64, action: DeployKeyAction) -> ForgeEvent {
    DeployKeyCommand {
        number: DeployKeyNumber::try_new(1).unwrap(),
        expected_version: expected(version),
        action,
    }
    .proposed_event(ISSUER)
    .unwrap()
}

fn key(rotated: bool) -> [u8; 32] {
    // The standard compressed Ed25519 base point and its negation.
    let mut bytes = [0x66; 32];
    bytes[0] = 0x58;
    if rotated {
        bytes[31] |= 0x80;
    }
    bytes
}

struct Case {
    name: &'static str,
    history: Vec<ForgeEvent>,
    event: ForgeEvent,
}

fn issuance_cases() -> Vec<Case> {
    let created = account(
        1,
        AccountAction::Create {
            principal: TARGET,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::OperatorHandle {
                handle: "lifecycle-user".into(),
            },
        },
    );
    let pat = token(
        1,
        PrincipalTokenAction::Create {
            principal: TARGET,
            token_sha256: [7; 32],
            scopes: vec!["read".into()],
            ref_scope_spec: "none".into(),
            expires_at: None,
            label: "test token".into(),
        },
    );
    let ssh = deploy(
        1,
        DeployKeyAction::Create {
            principal: TARGET,
            public_key: key(false),
            scope_bits: 1,
            ref_scope_spec: "none".into(),
            label: "test deploy key".into(),
        },
    );
    let case = |name, history, event| Case {
        name,
        history,
        event,
    };
    let mut cases = vec![
        case("account creation", vec![], created.clone()),
        case(
            "account session",
            vec![created.clone()],
            account(
                2,
                AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: [8; 32],
                    strength_tag: 1,
                    issued_at: 100,
                    expires_at: 200,
                    label: "test session".into(),
                },
            ),
        ),
        case(
            "account SSH key",
            vec![created],
            account(
                2,
                AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: key(false),
                    label: "test SSH key".into(),
                },
            ),
        ),
        case("PAT creation", vec![], pat.clone()),
        case(
            "PAT rotation",
            vec![pat],
            token(
                2,
                PrincipalTokenAction::Rotate {
                    new_token_sha256: [9; 32],
                    expires_at: None,
                },
            ),
        ),
        case("deploy-key creation", vec![], ssh.clone()),
        case(
            "deploy-key rotation",
            vec![ssh],
            deploy(
                2,
                DeployKeyAction::Rotate {
                    new_public_key: key(true),
                },
            ),
        ),
    ];
    for scoped in [false, true] {
        let grant = AgentCredentialGrant {
            agent: TARGET,
            sponsor: ISSUER,
            sponsor_kind: SponsorKind::Human,
            tenant: fgit_codec::harness::tenant_id(),
            repository: fgit_codec::harness::repository_id(),
            incarnation: INCARNATION,
            issued_at: 100,
            expires_at: 200,
            operations: if scoped { SOURCE_PUBLISH } else { SOURCE_READ },
        };
        let scope = scoped.then(|| {
            SourcePublicationScope::new(
                "exact:726566732f68656164732f6d61696e",
                vec![b"src".to_vec()],
            )
            .unwrap()
        });
        cases.push(case(
            if scoped {
                "scoped agent issue"
            } else {
                "agent issue"
            },
            vec![],
            AgentCredentialCommand {
                id: AgentCredentialId::try_new([6; 32]).unwrap(),
                expected_version: expected(1),
                action: AgentCredentialAction::issuance(grant, scope),
            }
            .proposed_event(ISSUER)
            .unwrap(),
        ));
    }
    cases
}

#[test]
fn every_credential_issuer_observes_target_and_issuer_lifecycle_at_candidate_basis() {
    let denied = Err(ProjectionFailure::Refuse(
        RefusalCode::ProtectedRefTransitionDenied,
    ));
    let scenarios = [
        ("no lifecycle stream", vec![], Ok(())),
        ("target deprovisioned", vec![(TARGET, false)], denied),
        (
            "issuer or sponsor deprovisioned",
            vec![(ISSUER, false)],
            denied,
        ),
        (
            "both deprovisioned",
            vec![(TARGET, false), (ISSUER, false)],
            denied,
        ),
        ("target reactivated", vec![(TARGET, true)], Ok(())),
        (
            "issuer or sponsor reactivated",
            vec![(ISSUER, true)],
            Ok(()),
        ),
        (
            "both reactivated",
            vec![(TARGET, true), (ISSUER, true)],
            Ok(()),
        ),
    ];
    for case in issuance_cases() {
        for (name, principals, expected) in &scenarios {
            let mut history = case.history.clone();
            for (principal, reactivated) in principals {
                history.extend(lifecycle(*principal, *reactivated));
            }
            let fixture = fixture(history);
            let head = fixture.head();
            let writes = fixture.store.writes.load(Ordering::Relaxed);
            assert_eq!(
                evaluate(&fixture, &case.event),
                *expected,
                "{}: {name}",
                case.name
            );
            assert_eq!(fixture.head(), head);
            assert_eq!(fixture.store.writes.load(Ordering::Relaxed), writes);
        }
    }
}

#[test]
fn deprovisioning_preserves_all_existing_revocation_paths() {
    for mut case in issuance_cases() {
        let mut revoked = case.event.clone();
        match &mut revoked.payload {
            ForgeEventPayload::AccountChangedNative(change) => {
                change.action = match &change.action {
                    AccountAction::StartSession { session_id, .. } => AccountAction::EndSession {
                        session_id: *session_id,
                        reason: "contained".into(),
                    },
                    AccountAction::AddSshKey { key_id, .. } => AccountAction::RemoveSshKey {
                        key_id: *key_id,
                        reason: "contained".into(),
                    },
                    _ => continue,
                };
            }
            ForgeEventPayload::PrincipalTokenChangedNative(change) => {
                change.action = PrincipalTokenAction::Revoke {
                    reason: "contained".into(),
                };
            }
            ForgeEventPayload::DeployKeyChangedNative(change) => {
                change.action = DeployKeyAction::Revoke {
                    reason: "contained".into(),
                };
            }
            ForgeEventPayload::AgentCredentialChangedNative(change) => {
                change.action = AgentCredentialAction::revocation(
                    *change.action.grant(),
                    change.action.source_scope().cloned(),
                );
            }
            _ => unreachable!(),
        }
        revoked.version = revoked.version.next().unwrap();
        case.history.push(case.event);
        case.history.extend(lifecycle(TARGET, false));
        case.history.extend(lifecycle(ISSUER, false));
        let fixture = fixture(case.history);
        assert_eq!(
            evaluate(&fixture, &revoked),
            Ok(()),
            "{} revocation",
            case.name
        );
        if let ForgeEventPayload::AccountChangedNative(change) = &mut revoked.payload
            && matches!(change.action, AccountAction::EndSession { .. })
        {
            change.action = AccountAction::EndAllSessions {
                reason: "contained".into(),
            };
            assert_eq!(evaluate(&fixture, &revoked), Ok(()), "end all sessions");
        }
    }
}

#[test]
fn missing_or_substituted_selected_lifecycle_evidence_never_authorizes_issue() {
    for case in issuance_cases() {
        let mut history = case.history;
        history.extend(lifecycle(TARGET, false));
        let fixture = fixture(history);
        let selected = fixture.key_for(storage::EVENT_NAMESPACE, *fixture.payloads.last().unwrap());
        for fault in [
            Fault::Missing,
            Fault::Replaced(
                fgit_codec::encode_body(&ForgeEventBatch::of_one(
                    lifecycle(PrincipalId::from_bytes([3; 16]), false).remove(0),
                ))
                .unwrap(),
            ),
        ] {
            *fixture.store.fault.lock().unwrap() = Some((selected.clone(), fault));
            assert!(
                matches!(
                    evaluate(&fixture, &case.event),
                    Err(ProjectionFailure::Unavailable(_))
                ),
                "{} must stay undecided when selected lifecycle evidence is unavailable",
                case.name
            );
        }
        *fixture.store.fault.lock().unwrap() = None;
        assert_eq!(
            evaluate(&fixture, &case.event),
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ))
        );
    }
}

#[test]
fn unselected_reactivation_and_cancellation_cannot_clear_deprovisioning() {
    let fixture = fixture(lifecycle(TARGET, false));
    let reactivated = lifecycle(TARGET, true).pop().unwrap();
    run(storage::stage_body(
        &fixture.store,
        &(),
        fixture.basis.body().repository_id,
        storage::EVENT_NAMESPACE,
        &ForgeEventBatch::of_one(reactivated),
    ))
    .unwrap();
    let resolved = resolved(&fixture);
    let writes = fixture.store.writes.load(Ordering::Relaxed);
    let head = fixture.head();
    let run_guard = |cancelled: &_| {
        run(principal_lifecycle::validate_credential_issuance(
            &fixture.store,
            &(),
            &fixture.basis,
            &resolved,
            &[TARGET, ISSUER],
            cancelled,
        ))
    };
    assert!(matches!(
        run_guard(&|| false),
        Err(PreparationFailure::Projection(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied
        ),))
    ));
    fixture.store.clear_reads();
    let cancelled = run(principal_lifecycle::validate_credential_issuance(
        &fixture.store,
        &(),
        &fixture.basis,
        &resolved,
        &[TARGET, ISSUER],
        &|| fixture.store.read_count() >= 1,
    ));
    assert!(
        matches!(cancelled, Err(PreparationFailure::Admission(error))
        if matches!(*error, crate::AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress)))
    );
    assert_eq!(fixture.store.read_count(), 1);
    assert_eq!(fixture.store.writes.load(Ordering::Relaxed), writes);
    assert_eq!(fixture.head(), head);
}
