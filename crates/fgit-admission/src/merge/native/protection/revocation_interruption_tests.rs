//! Exact hidden-ref publication and replay with selected reference-store faults.
//! Canonical bodies and authority transitions are real; storage is the existing
//! in-memory conformance backend, not a native durability or loaded-host campaign.

use super::*;
use core::future::Future;
use fgit_authority::{
    AmbiguityReason, AuthorityFailure, AuthorityLimits, AuthorityStore, AuthorityVersionToken,
    CapabilityRevocationGenerationBody, CasOutcome, DuplicateAbsenceWitness, HeadInit, HeadKey,
    HeadRead, HeadReadReceipt, ImmutableKey, ImmutableRead, MemoryAuthorityStore, PutOutcome,
    StoreInstanceId,
};
use fgit_codec::{
    DecodeLimits, HiddenRefPolicyBody, RepositoryAuthorityHeadBody,
    RepositoryIncarnationConfigurationBodyV2_2, decode_body,
};
use fgit_types::{
    GitHashAlgorithm, HeadGeneration, RegistryEpoch, RepositoryId, RepositoryIncarnationId,
    RootLayoutVersion, TenantId, TxId,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

const TENANT: TenantId = TenantId::from_bytes([0x71; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x72; 16]);

#[derive(Clone, Copy)]
enum Failure {
    Interrupted(AmbiguityReason),
    Missing,
    Corrupt,
}

struct Fault {
    write: bool,
    ordinal: usize,
    failure: Failure,
    matched: AtomicUsize,
    fired: AtomicBool,
}

impl Fault {
    fn new(write: bool, ordinal: usize, failure: Failure) -> Self {
        Self {
            write,
            ordinal,
            failure,
            matched: AtomicUsize::new(0),
            fired: AtomicBool::new(false),
        }
    }

    fn select(&self, write: bool, bytes: &[u8]) -> Option<Failure> {
        if write != self.write
            || decode_body::<CapabilityRevocationGenerationBody>(bytes, DecodeLimits::DEFAULT)
                .is_err()
            || self.matched.fetch_add(1, Ordering::SeqCst) != self.ordinal
        {
            return None;
        }
        self.fired.store(true, Ordering::SeqCst);
        Some(self.failure)
    }
}

struct Store<'a> {
    backend: &'a MemoryAuthorityStore,
    fault: Option<&'a Fault>,
}

impl AsyncAuthorityStore for Store<'_> {
    type Context = ();
    fn instance_id(&self) -> StoreInstanceId {
        self.backend.instance_id()
    }
    fn limits(&self) -> AuthorityLimits {
        self.backend.limits()
    }

    fn put_if_absent(
        &self,
        (): &(),
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        let result = if let Some(Failure::Interrupted(reason)) =
            self.fault.and_then(|fault| fault.select(true, body))
        {
            // The immutable write may have completed before its reply was lost.
            match self.backend.put_if_absent(key, body) {
                Ok(_) => Err(AuthorityFailure::Ambiguous(reason)),
                Err(err) => Err(err),
            }
        } else {
            self.backend.put_if_absent(key, body)
        };
        std::future::ready(result)
    }

    fn read_immutable(
        &self,
        (): &(),
        key: &ImmutableKey,
    ) -> impl Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        let result = match self.backend.read_immutable(key) {
            Ok(ImmutableRead::Present(bytes)) => {
                if let Some(failure) = self.fault.and_then(|fault| fault.select(false, &bytes)) {
                    match failure {
                        Failure::Interrupted(reason) => Err(AuthorityFailure::Ambiguous(reason)),
                        Failure::Missing => Ok(ImmutableRead::Absent),
                        Failure::Corrupt => {
                            Ok(ImmutableRead::Present(b"corrupt generation".to_vec()))
                        }
                    }
                } else {
                    Ok(ImmutableRead::Present(bytes))
                }
            }
            other => other,
        };
        std::future::ready(result)
    }

    fn initialize_head(
        &self,
        (): &(),
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        std::future::ready(self.backend.initialize_head(key, generation, body))
    }
    fn read_head(
        &self,
        (): &(),
        key: &HeadKey,
    ) -> impl Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        std::future::ready(self.backend.read_head(key))
    }
    fn compare_exchange_head(
        &self,
        (): &(),
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        std::future::ready(
            self.backend
                .compare_exchange_head(key, expected, generation, body),
        )
    }
    fn publish_head_with_outcomes(
        &self,
        (): &(),
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        std::future::ready(
            self.backend
                .publish_head_with_outcomes(key, expected, generation, body, outcomes, witness),
        )
    }
    fn authenticate_head_receipt(
        &self,
        (): &(),
        receipt: &HeadReadReceipt,
    ) -> impl Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        std::future::ready(self.backend.authenticate_head_receipt(receipt))
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let Poll::Ready(result) = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("reference-store futures must be ready");
    };
    result
}

struct Fixture {
    store: MemoryAuthorityStore,
    key: HeadKey,
    before: PublicationBasis,
}

impl Fixture {
    fn new(format: GitHashAlgorithm, root_layout: RootLayoutVersion) -> Self {
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(0x7151));
        let incarnation = RepositoryIncarnationId::from_bytes([0x73; 16]);
        let root = |label: &[u8]| storage::legacy_genesis_root(REPOSITORY, label);
        let generation = CapabilityRevocationGenerationBody::try_new(
            TENANT,
            REPOSITORY,
            incarnation,
            PolicyEpoch::FIRST,
            None,
            vec![[0x74; 16]],
            root(b"revocation-evidence"),
        )
        .unwrap();
        let generation_root =
            fgit_authority::stage_capability_revocation_generation(&store, &generation)
                .unwrap()
                .generation_root();
        let configuration_root =
            fgit_authority::stage_revocation_aware_repository_incarnation_configuration(
                &store,
                &RepositoryIncarnationConfigurationBodyV2_2 {
                    root_layout,
                    object_format: format,
                    repository_incarnation_id: incarnation,
                    policy_root: None,
                    capability_revocation_root: Some(generation_root),
                },
            )
            .unwrap();
        let head = RepositoryAuthorityHeadBody {
            repository_id: REPOSITORY,
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root: root(b"refs"),
            forge_position_root: root(b"forge-position"),
            outcome_index_root: fgit_authority::outcome_index_root(&[]).unwrap(),
            retention_root: root(b"retention"),
            outbox_root: root(b"outbox"),
            configuration_root,
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        };
        let key = HeadKey::new(b"admission/revocation-interruption".to_vec()).unwrap();
        fgit_authority::initialize_repository(&store, &key, &head).unwrap();
        let before = PublicationBasis::new(
            fgit_authority::authority_head_identity(&head).unwrap(),
            head,
        );
        Self { store, key, before }
    }

    fn publish(&self, fault: Option<&Fault>) -> Result<RepositoryAuthorityHeadId, AdmissionError> {
        let identity = storage::legacy_genesis_root(REPOSITORY, b"hidden-policy-request");
        ready(publish_hidden_ref_policy_async(
            &Store {
                backend: &self.store,
                fault,
            },
            &(),
            &self.key,
            TENANT,
            Some(&HiddenRefPolicyBody {
                rules: vec![b"refs/heads/private".to_vec()],
            }),
            TxId::from_digest(
                identity.algorithm(),
                fgit_types::CANONICAL_CODEC_VERSION,
                *identity.bytes(),
            ),
        ))
    }

    fn current(&self) -> RepositoryAuthorityHeadBody {
        let HeadRead::Present(receipt) = self.store.read_head(&self.key).unwrap() else {
            panic!("initialized head is present");
        };
        self.store
            .authenticate_head_receipt(&receipt)
            .unwrap()
            .body()
            .unwrap()
    }

    fn replay(&self, fault: Option<&Fault>) -> Result<(), AdmissionError> {
        let after = self.current();
        let batch =
            fgit_authority::read_decision_batch_body(&self.store, after.decision_tail_id.unwrap())
                .unwrap();
        ready(verify_epoch_advance_at(
            &Store {
                backend: &self.store,
                fault,
            },
            &(),
            &self.before,
            &after,
            &batch,
            &|| false,
        ))
    }
}

#[test]
fn hidden_policy_generation_io_keeps_interruption_and_retry_semantics() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (reason, code) in [
            (
                AmbiguityReason::Cancelled,
                RefusalCode::CancellationInProgress,
            ),
            (
                AmbiguityReason::Timeout,
                RefusalCode::CancellationInProgress,
            ),
            (
                AmbiguityReason::NoResponse,
                RefusalCode::ExternalEffectIndeterminate,
            ),
        ] {
            for write in [false, true] {
                let fixture = Fixture::new(format, RootLayoutVersion::LegacyWholeBody);
                let fault = Fault::new(write, 0, Failure::Interrupted(reason));
                let error = fixture
                    .publish(Some(&fault))
                    .expect_err("injected dependency failure");
                assert!(fault.fired.load(Ordering::SeqCst));
                assert_eq!(
                    error.into_projection_unavailable(RefusalCode::EvidenceInvalid),
                    ProjectionFailure::Unavailable(code)
                );
                assert_eq!(
                    fixture.current(),
                    *fixture.before.body(),
                    "no head or policy change before dependencies complete"
                );
                fixture
                    .publish(None)
                    .expect("same transaction can complete after interruption");
                fixture
                    .replay(None)
                    .expect("published transition retains the revoked capability set");
            }
        }
    }
}

#[test]
fn hidden_policy_replay_preserves_generation_failures_without_claiming_corruption() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format, RootLayoutVersion::LegacyWholeBody);
        fixture.publish(None).unwrap();
        let head = fixture.current();
        for ordinal in 0..2 {
            for (failure, expected) in [
                (
                    Failure::Interrupted(AmbiguityReason::Cancelled),
                    RefusalCode::CancellationInProgress,
                ),
                (
                    Failure::Interrupted(AmbiguityReason::Timeout),
                    RefusalCode::CancellationInProgress,
                ),
                (
                    Failure::Interrupted(AmbiguityReason::NoResponse),
                    RefusalCode::ExternalEffectIndeterminate,
                ),
                (Failure::Missing, RefusalCode::EvidenceInvalid),
                (Failure::Corrupt, RefusalCode::EvidenceInvalid),
            ] {
                let fault = Fault::new(false, ordinal, failure);
                let error = fixture
                    .replay(Some(&fault))
                    .expect_err("selected predecessor or successor generation fails");
                assert!(fault.fired.load(Ordering::SeqCst));
                assert_eq!(
                    error.into_projection_unavailable(RefusalCode::EvidenceInvalid),
                    ProjectionFailure::Unavailable(expected)
                );
                assert_eq!(
                    fixture.current(),
                    head,
                    "read-only replay cannot alter authority"
                );
                fixture
                    .replay(None)
                    .expect("the exact unchanged transition remains valid");
            }
        }
    }
}

#[test]
fn hidden_policy_replay_requires_the_selected_layouts_exact_closure_commitment() {
    let legacy = RootLayoutVersion::LegacyWholeBody;
    let merkle = RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (layout, wrong_layout) in [(legacy, merkle), (merkle, legacy)] {
            let fixture = Fixture::new(format, layout);
            fixture.publish(None).unwrap();
            fixture
                .replay(None)
                .expect("the first policy decision replays");
            let after = fixture.current();
            let mut batch = fgit_authority::read_decision_batch_body(
                &fixture.store,
                after.decision_tail_id.unwrap(),
            )
            .unwrap();
            let wrong_root =
                crate::object_closure_root(wrong_layout, &PermittedObjectClosure::default())
                    .unwrap();
            assert_ne!(batch.committed_rcrs[0].object_closure_root, wrong_root);
            batch.committed_rcrs[0].object_closure_root = wrong_root;
            let error = ready(verify_epoch_advance_at(
                &Store {
                    backend: &fixture.store,
                    fault: None,
                },
                &(),
                &fixture.before,
                &after,
                &batch,
                &|| false,
            ))
            .expect_err("even an empty closure must use the authenticated layout");
            assert_eq!(
                error.into_projection_unavailable(RefusalCode::EvidenceInvalid),
                ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid)
            );
        }
    }
}
