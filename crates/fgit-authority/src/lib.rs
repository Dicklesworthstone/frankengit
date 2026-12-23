#![forbid(unsafe_code)]
//! Canonical authority storage: the `AuthorityStore` contract and its reference profile.
//!
//! A `FrankenGit` repository mutation becomes canonical at exactly one instant:
//! the successful conditional replacement of the exact predecessor repository
//! authority head (`NORMATIVE_PROTOCOL_CONTRACTS.md` §8.3).  Everything else —
//! staged bodies, routing hints, gossip, local projections, outcome
//! accelerators — is derived.  This crate owns the storage side of that
//! instant, and nothing else.
//!
//! # The contract
//!
//! [`AuthorityStore`] is a small, synchronous, byte-oriented surface:
//!
//! * [`put_if_absent`](AuthorityStore::put_if_absent) writes immutable bodies
//!   complete or not at all, and returns one of three typed outcomes;
//! * [`read_head`](AuthorityStore::read_head) returns the current head bytes,
//!   its generation, and the opaque token needed to replace it;
//! * [`compare_exchange_head`](AuthorityStore::compare_exchange_head) publishes
//!   if and only if the head still carries that exact token;
//! * [`authenticate_head_receipt`](AuthorityStore::authenticate_head_receipt)
//!   lets the store confirm that a receipt is one it actually issued.
//!
//! There is no listing, scan, or delete operation, because recovery follows
//! known roots and must never depend on enumeration.
//!
//! # Why tokens are opaque and unique per write
//!
//! An [`AuthorityVersionToken`] is minted fresh on every write and is never
//! derived from the stored body.  Writing state A, then state B, then restoring
//! a byte-identical A therefore yields three distinct tokens, so a writer still
//! holding the first one loses.  A store that derived tokens from content, or
//! that reused them, would silently admit exactly the ABA rollback the head
//! generation exists to prevent; [`run_authority_conformance`] fails such a
//! backend by name.
//!
//! # Ambiguity
//!
//! A caller that observes [`AuthorityFailure::Ambiguous`] has learned nothing
//! about whether the effect occurred, and no API in this crate converts that
//! into a negative result.  The store-level resolution is an exact-key read
//! ([`resolve_ambiguous_cas`], [`resolve_ambiguous_put`]); when even that is
//! inconclusive, the answer lives in the authenticated outcome index, reached
//! by `TxId` (`NORMATIVE_PROTOCOL_CONTRACTS.md` §14).
//!
//! # The reference profile is not durable storage
//!
//! [`MemoryAuthorityStore`] is a reference and laboratory backend.  It states
//! what the contract means, it can be driven through deterministic fault
//! scripts, and it keeps the ground truth that a fault campaign needs.  It has
//! no durability, no placement, and no repair, and it must never be described
//! as canonical storage for a deployment.
//!
//! # Where the runtime enters
//!
//! This crate stays synchronous and free of any runtime.  The Asupersync
//! adapter (FG-011a, `fgit-runtime`) wraps each operation in a `&Cx`-taking
//! async surface and owns budget admission, request-drain-finalize
//! cancellation, and deadlines.  A cancellation observed after transmission
//! maps to [`AmbiguityReason::Cancelled`] and a deadline to
//! [`AmbiguityReason::Timeout`]; neither may ever be reported as a refusal,
//! because neither proves non-commit.

mod admission;
mod async_contract;
mod capability_revocation;
mod contract;
mod head_ancestry;
pub mod history;
mod identity;
mod immutable_batch;
mod injection;
pub mod key_recovery;
mod keys;
pub mod lincheck;
pub mod merkle_interval;
mod outcome;
mod reference;
mod repository_configuration;
mod request;
mod schedule;
mod seal;
mod suite;
mod tokens;
mod vocabulary;

/// Schema for an authority-sealed receive-pack ref transaction.
///
/// The schema names the canonical decision shape — ref commands admitted
/// against an authority head — rather than the transport or caller that
/// produced it. Keeping it at the authority boundary prevents adapters from
/// minting provenance-specific transaction identities for the same ref set.
pub const RECEIVE_ADMISSION_SCHEMA: fgit_types::label::SchemaId = fgit_types::label::SchemaId::new(
    fgit_types::label::SchemaFamily::from_static("receive-admission"),
    1,
    0,
);

pub use crate::admission::{
    ADMISSION_KEY_PREFIX, AdmissionInstant, AdmissionOutcome, AdmissionReceiptBody, admission_key,
    read_admission, read_admission_async, record_admission, record_admission_async,
};
pub use crate::async_contract::{AsyncAuthorityStore, DuplicateAbsenceWitness};
pub use crate::capability_revocation::{
    CapabilityRevocationAuthorityFailure, CapabilityRevocationBodyRefusal,
    CapabilityRevocationEpochTransition, CapabilityRevocationGenerationBody,
    CapabilityRevocationGenerationId, CapabilityRevocationGenerationRead,
    CapabilityRevocationGenerationStage, CapabilityRevocationTransitionRefusal,
    MAX_CAPABILITY_REVOCATION_ENTRIES, capability_revocation_generation_id_from_root,
    prepare_capability_revocation_epoch_transition,
    prepare_capability_revocation_epoch_transition_async,
    read_capability_revocation_generation_by_id, read_capability_revocation_generation_by_id_async,
    read_head_selected_capability_revocation_generation,
    read_head_selected_capability_revocation_generation_async,
    stage_capability_revocation_generation, stage_capability_revocation_generation_async,
    verify_capability_revocation_epoch_transition,
    verify_capability_revocation_epoch_transition_async,
};
pub use crate::contract::{
    AuthorityLimits, AuthorityStore, CasResolution, FaultableAuthorityStore, PutResolution,
    ambiguity_of, refusal_of, resolve_ambiguous_cas, resolve_ambiguous_cas_async,
    resolve_ambiguous_put, resolve_ambiguous_put_async,
};
pub use crate::head_ancestry::{
    AuthorityHeadAncestryReceipt, AuthorityHeadAncestryReceiptId, AuthorityHeadAncestryRefusal,
    CurrentAuthorityHead, MAX_AUTHORITY_HEAD_ANCESTRY_HOPS, read_current_authority_head_descendant,
    read_current_authority_head_descendant_async,
};
pub use crate::identity::{
    IdempotencyKey, IdentityRefusal, MAX_IDEMPOTENCY_KEY_BYTES, TxIdPreimage, canonical_body_id,
    canonical_request_digest, derive_tx_id,
};
pub use crate::immutable_batch::{
    ImmutableBatchFailure, ImmutableBatchRefusal, MAX_IMMUTABLE_BATCH_BYTES,
    MAX_IMMUTABLE_BATCH_ITEMS, validate_immutable_batch,
};
pub use crate::injection::{
    DuplicateDelivery, EffectLog, EffectRecord, FaultDirective, FaultKind, FaultLog, FaultPlan,
    FaultPosition, FaultRecord, OpCounting, OpIndex, SplitMix64,
};
pub use crate::keys::{HeadKey, ImmutableKey, KeyError, MAX_KEY_BYTES};
pub use crate::outcome::{
    CREATION_ATTEMPT_KEY_PREFIX, CreationAttemptOutcome, CumulativeOutcomes, DuplicateDecision,
    DuplicateScan, HeadBodyRefusal, IdentityDisagreement, MAX_REPLAY_BATCHES, OUTCOME_KEY_PREFIX,
    OutcomeFailure, OutcomeLookup, PublicationOutcome, PublishedBatch, TerminalOutcome,
    authority_head_identity, body_key_for_id, canonical_outcome_index_decisions,
    collect_cumulative_outcomes, collect_cumulative_outcomes_async,
    collect_cumulative_outcomes_at_authenticated_head_async,
    collect_cumulative_outcomes_from_checkpoint, collect_cumulative_outcomes_from_checkpoint_async,
    collect_cumulative_outcomes_from_checkpoint_at_authenticated_head_async,
    decision_batch_identity, fold_outcome_index, head_selected_ref_state_absence_proof,
    head_selected_ref_state_absence_proof_async, head_selected_ref_state_absence_proof_with_head,
    head_selected_ref_state_absence_proof_with_head_async, indexed_outcome, indexed_outcome_async,
    indexed_outcomes, indexed_outcomes_async, initialize_repository, initialize_repository_async,
    interpret_indexed_outcome, next_batch_to_replay, outcome_index_proof, outcome_index_root,
    outcome_key, publish_decisions, publish_decisions_async, publish_decisions_with_cumulative,
    publish_decisions_with_cumulative_async, read_authority_head_body,
    read_authority_head_body_async, read_decision_batch_body, read_decision_batch_body_async,
    read_hidden_ref_policy, read_hidden_ref_policy_async, read_repository_configuration,
    read_repository_configuration_async, reconcile_outcome, record_creation_attempt,
    record_creation_attempt_async, replay_outcome, replay_outcome_async, resolve_outcome,
    resolve_outcome_async, resolve_outcome_with_cumulative, resolve_outcome_with_cumulative_async,
    resolve_outcomes, resolve_outcomes_async, root_layout_for_proof, root_layout_for_proof_async,
    root_layout_for_verification, root_layout_for_verification_async, scan_batch_for,
    scan_for_existing_decisions, scan_for_existing_decisions_async, stage_hidden_ref_policy,
    stage_hidden_ref_policy_async, stage_latest_repository_incarnation_configuration,
    stage_latest_repository_incarnation_configuration_async, stage_repository_configuration,
    stage_repository_configuration_async, stage_repository_incarnation_configuration,
    stage_repository_incarnation_configuration_async, verify_outcome_index_membership,
};
pub use crate::reference::{MemoryAuthorityStore, MemoryStoreConfig};
pub use crate::repository_configuration::{
    RepositoryIncarnationConfiguration, RepositoryIncarnationConfigurationEvidence,
    read_repository_incarnation_configuration, read_repository_incarnation_configuration_async,
    read_repository_incarnation_configuration_evidence,
    read_repository_incarnation_configuration_evidence_async,
    stage_revocation_aware_repository_incarnation_configuration,
    stage_revocation_aware_repository_incarnation_configuration_async,
};
pub use crate::request::{
    ExpectedOld, MAX_PUSH_OPTION_BYTES, MAX_PUSH_OPTIONS, MAX_REF_COMMANDS, MAX_SCOPED_ENTRIES,
    MAX_SCOPED_VALUE_BYTES, ProposedNew, PushOption, RefCommand, RequestRefusal, ScopedEntry,
    SemanticRequest,
};
pub use crate::schedule::{
    AuthorityClient, AuthorityObserver, ClientId, DriveSummary, Interleaving, NoObserver, drive,
};
pub use crate::seal::{
    BODY_KEY_PREFIX, IDEMPOTENCY_BINDING_KEY_PREFIX, KeyBinding, RequestRejection, SEAL_KEY_PREFIX,
    SealAdmission, SealAttempt, SealFailure, admit_seal, admit_seal_async,
    admit_seal_staged_for_head_publication_async, bind_idempotency_key, bind_idempotency_key_async,
    bind_idempotency_key_staged_for_head_publication_async, bind_idempotency_keys,
    bind_idempotency_keys_async, bind_idempotency_keys_staged_for_head_publication_async, body_key,
    idempotency_binding_key, read_seal, read_seal_async, seal_key, seal_request,
    seal_request_async, seal_request_staged_for_head_publication_async, seal_requests,
    seal_requests_async, seal_requests_staged_for_head_publication_async,
};
pub use crate::suite::{
    CAPACITY_PROBE_LIMITS, ConformanceCheck, ConformanceReport, run_authority_conformance,
    run_capacity_conformance, run_fault_conformance,
};
pub use crate::tokens::{AuthorityVersionToken, StoreInstanceId, VERSION_TOKEN_BYTES};
pub use crate::vocabulary::{
    AmbiguityReason, AuthenticatedHead, AuthorityFailure, AuthorityOp, AuthorityOpKind,
    AuthorityRefusal, AuthorityResponse, CasOutcome, EffectKnowledge, HeadInit, HeadRead,
    HeadReadReceipt, ImmutableRead, PutOutcome,
};
/// The head generation is `fgit-types`' canonical monotone counter, re-exported
/// so a consumer of this contract does not have to reach for two crates.
pub use fgit_types::HeadGeneration;
