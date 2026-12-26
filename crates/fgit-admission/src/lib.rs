#![forbid(unsafe_code)]
//! Receive-pack admission from a validated quarantine to one authenticated
//! terminal decision per sealed transaction.
//!
//! This crate owns the sequencing boundary between `fgit-wire`'s SANS-I/O
//! receive-pack parser and the repository authority head.  It deliberately
//! owns neither a ref database nor pack-object storage.  A caller supplies an
//! [`AdmissionProjection`] that is rooted in the authenticated head it was
//! asked to evaluate.  That is the narrow seam for the still-separate ref-tree
//! materializer; it prevents a gateway-local map from becoming a second source
//! of repository truth.
//!
//! An atomic receive session seals one request containing every command.  A
//! non-atomic session derives one bounded child idempotency key per wire-order
//! command and returns that ordered mapping, so retries reconstruct the same
//! per-ref transactions. Projections may combine their physical publication
//! through [`microbatch`] while preserving each command's sealed identity and
//! outcome. A report requires an authenticated canonical terminal decision,
//! resolved from the authority history or the exact batch selected by an
//! authenticated successful CAS receipt and reconciled with the outcome index.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::Future;

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityStore, CumulativeOutcomes,
    HeadKey, HeadRead, IdempotencyKey, OutcomeFailure, OutcomeLookup, RECEIVE_ADMISSION_SCHEMA,
    SealAttempt, SealFailure, initialize_repository, seal_request,
};
use fgit_chronicle::{
    PublicationBasis, PublicationPlan, PublicationVerdict, ResultingRoots,
    collect_cumulative_outcomes_from_authenticated_capsule_checkpoint,
    collect_cumulative_outcomes_from_authenticated_capsule_checkpoint_async,
    publish_with_cumulative,
};
use fgit_codec::{
    CanonicalBody, CodecRefusal, CryptoBodyIdentity, Decoder, Encoder, RefusalRecordBody,
    RepositoryAuthorityHeadBody, RepositoryCommitRecord, body_id, encode_body,
};
use fgit_crypto::IdentityDomain;
use fgit_git_object::{
    AcceptanceProfile, ObjectError, ObjectType, ParseLimits, TagTargetType, parse_annotated_tag,
};
use fgit_pack::{CanonicalObjectSource, Deadline, PackWriteError, QuarantinedPack};
use fgit_reference::effect::{FoldBasis, FoldOutcome, RefEffect};
use fgit_reference::intent::{
    DurabilityProfile, IdempotencyKey as ModelIdempotencyKey, Intent, RefIntent, Statement,
    TransactionRequest,
};
use fgit_reference::refs::ExpectedRefState;
use fgit_txn::{IntentEvaluator, TransactionFoldReport};
use fgit_types::layout::RootLayoutVersion;
use fgit_types::{
    AsciiSlug, DecisionOutcome, Digest, DomainTag, GitHashAlgorithm, GitOid, PrincipalId,
    PrincipalSnapshotId, RefName, RefusalCode, RefusalRecordId, RepositoryAuthorityHeadId,
    RepositoryId, RepositorySequence, SchemaFamily, TenantId, TransactionSealId, TxId,
};
use fgit_wire::receive::{
    QuarantineReceipt, ReceiveCommandStatus, ReceiveError, ReceiveRequest, UnpackStatus,
    report_status,
};
use fgit_wire::visibility::RefVisibility;
use fgit_wire::{AnyGitOid, GitObjectFormat, Packet};

pub mod default_branch;
pub mod evidence;
/// Admitting a sealed merge; see the module for what it does and does not
/// re-check.
pub mod merge;
pub mod microbatch;
#[cfg(test)]
mod owned_ref_state_tests;
pub mod policy_bridge;
mod projection_failure;
mod ref_staging;
pub mod witness_cas;
pub mod workflow_fusion;

/// Largest ref command list admitted as one sealed transaction.
///
/// Atomic receives, imports and native ref transactions share the authority's
/// canonical request bound. Physical publication chunks are independently
/// bounded by [`microbatch::MAX_BATCH_DECISIONS`].
pub const MAX_ADMISSION_COMMANDS: usize = fgit_authority::MAX_REF_COMMANDS;

/// Largest non-atomic receive session, matching the native wire profile.
///
/// Each command remains one independently sealed transaction. Larger sessions
/// use a versioned recovery carrier and original-key binding; they never widen
/// [`MAX_ADMISSION_COMMANDS`] or change a child's transaction identity.
pub const MAX_RECEIVE_SESSION_COMMANDS: usize = 16_384;

// Non-atomic lowering preserves the ordered options in each independently
// sealed child. Keep its aggregate allocation within the former 64-command
// envelope even when many short ref commands are admitted (p9b5).
const MAX_SESSION_OPTION_COPY_BYTES: usize = 16 * 1024 * 1024;

/// Account for both payload and empty-option allocation work. An empty option
/// still occupies one Vec header in every independently sealed child. Charging
/// the larger of payload/header preserves existing large-option boundaries and
/// bounds actual header-plus-payload retention to twice this work allowance.
fn session_option_work<'a>(mut options: impl Iterator<Item = &'a [u8]>, copies: usize) -> usize {
    options
        .try_fold(0_usize, |total, option| {
            total.checked_add(option.len().max(size_of::<fgit_authority::PushOption>()))
        })
        .and_then(|bytes| bytes.checked_mul(copies))
        .unwrap_or(usize::MAX)
}

/// Bounds enforced before creating per-command work or retrying a stale plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionLimits {
    /// Largest receive command list this layer lowers into transaction intents.
    ///
    /// At most [`MAX_RECEIVE_SESSION_COMMANDS`] for non-atomic sessions. Atomic
    /// receives and imports also obey [`MAX_ADMISSION_COMMANDS`]. A smaller
    /// caller limit narrows either shape through [`Self::command_limit`].
    pub max_commands: usize,
    /// Largest number of re-plans after losing a head compare-and-exchange.
    pub max_cas_replans: usize,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            max_commands: MAX_RECEIVE_SESSION_COMMANDS,
            max_cas_replans: 16,
        }
    }
}

impl AdmissionLimits {
    /// Effective command ceiling, retaining a stricter caller-selected bound.
    /// Imports use the atomic shape even when their input came from local files.
    #[must_use]
    pub const fn command_limit(self, atomic: bool) -> usize {
        if atomic && self.max_commands > MAX_ADMISSION_COMMANDS {
            MAX_ADMISSION_COMMANDS
        } else {
            self.max_commands
        }
    }

    const fn validate(self) -> Result<(), AdmissionError> {
        if self.max_commands == 0
            || self.max_commands > MAX_RECEIVE_SESSION_COMMANDS
            || self.max_cas_replans == 0
        {
            return Err(AdmissionError::InvalidLimit);
        }
        Ok(())
    }
}

/// Repository and authenticated-principal fields that do not arrive in the
/// receive wire protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionContext {
    /// Authority slot for the one repository head this call may publish.
    pub head_key: HeadKey,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Target repository.
    pub repository_id: RepositoryId,
    /// Principal authenticated by the gateway before this call.
    pub principal_id: PrincipalId,
    /// Client retry key for the whole receive session.
    pub idempotency_key: IdempotencyKey,
    /// Repository-native object identity format.
    pub object_format: GitObjectFormat,
}

#[derive(Clone, Debug)]
struct LoweredRequest {
    semantic: fgit_authority::SemanticRequest,
    idempotency_key: IdempotencyKey,
    /// Optional per-command refusal established during quarantine validation
    /// (for example `ShallowUpdateNotAllowed`) while sibling commands in a
    /// non-atomic push still proceed. Never hashed into `TxId` or `semantic`.
    pre_fold_refusal: Option<RefusalCode>,
}

/// Evidence that the quarantined pack's object closure was validated.
///
/// The receipt intentionally has no pack bytes.  A pack reader/object-store
/// adapter retains its own quarantine ownership and exposes only the bounded
/// closure commitment needed for a decision record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedClosure {
    /// Root over the validated closure available to the proposed ref updates.
    pub object_closure_root: Digest,
    /// Native object identities available to the transaction evaluator.
    pub objects: BTreeSet<fgit_types::GitOid>,
}

/// Per-command validation result produced by a pack-aware validator that
/// supports per-ref shallow-boundary rejections (`ShallowUpdateNotAllowed`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandScopedValidation {
    /// Validated object closure covering every command NOT listed in
    /// [`Self::command_refusals`].
    pub closure: ValidatedClosure,
    /// Zero-based indices in `request.commands` that failed with a per-command
    /// terminal refusal (such as [`RefusalCode::ShallowUpdateNotAllowed`]).
    pub command_refusals: BTreeMap<usize, RefusalCode>,
}

/// Validates a structural `fgit-wire` quarantine for a ref decision.
///
/// The implementation belongs beside the pack/object store; this crate never
/// parses a pack or reaches into quarantine bytes.
pub trait QuarantineValidator {
    /// Returns a closure witness, or a terminal admission refusal.
    ///
    /// `deadline` is the caller-owned cancellation and work boundary. An
    /// implementation must checkpoint it before each bounded unit of
    /// validation or staging work and return
    /// [`RefusalCode::CancellationInProgress`] when it has expired.
    fn validate(
        &self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        deadline: &mut impl Deadline,
    ) -> Result<ValidatedClosure, RefusalCode>;

    /// Validates a receive-pack request alongside non-authoritative client
    /// `shallow` boundary hints.
    ///
    /// Client shallow hints never grant authority and never enter canonical
    /// transaction identity; the validator still decides strictly from the
    /// server's visible history, optionally classifying individual commands
    /// whose commits lack visible parents as
    /// [`RefusalCode::ShallowUpdateNotAllowed`] so non-atomic siblings can
    /// still publish while atomic pushes refuse cleanly.
    fn validate_receive_commands(
        &self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        client_shallows: &[AnyGitOid],
        deadline: &mut impl Deadline,
    ) -> Result<CommandScopedValidation, RefusalCode> {
        let _ = client_shallows;
        Ok(CommandScopedValidation {
            closure: self.validate(request, pack, receipt, deadline)?,
            command_refusals: BTreeMap::new(),
        })
    }

    /// The commitment to the external-object authority this validator was
    /// built from, when it was built from one authenticated basis.
    ///
    /// A validator that reports none keeps the conservative rule: a receive
    /// validated at one basis never publishes after another basis replaces
    /// it. The commitment is recorded by [`validate_receive_at_basis`] itself,
    /// so the holder of a proof can never attach one.
    fn validation_authority(&self) -> Option<ReceiveValidationAuthority> {
        None
    }
}

/// A commitment to everything a receive validator derived from one authority
/// basis: the permitted object-closure root that authorizes external delta
/// bases, and the visible ref roots that authorize reused dependencies.
///
/// The validator's decision is a function of the request, the quarantined
/// pack and exactly these inputs (object bodies are content-addressed, and
/// every object inside a basis's permitted closure is retained). Two bases
/// with equal commitments therefore validate a receive identically, which is
/// what lets a CAS loser whose head was replaced by an unrelated transaction
/// revalidate instead of being refused (normative contract section 5.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ReceiveValidationAuthority([u8; 32]);

impl ReceiveValidationAuthority {
    const DOMAIN: &'static [u8] = b"frankengit.receive-validation-authority/v1\0";

    /// Commits to one basis's permitted closure root and visible ref roots,
    /// together with every head field that interprets them or could change
    /// admission policy: the configuration and retention roots, and the policy
    /// and format-registry epochs.
    ///
    /// Pure `DecisionHistoryWithAdmissionClosureV1` checkpoint advances
    /// update only `last_checkpoint_id` while leaving all of these inputs
    /// identical; excluding `last_checkpoint_id` lets in-flight foreground
    /// receives revalidate cleanly across concurrent background outcome
    /// checkpointing (normative contract section 5.2, `frankengit-sv9k`)
    /// while `snapshot_async` still verifies the new checkpoint capsule and
    /// its cumulative `closure_root` before comparing commitments.
    #[must_use]
    pub fn new(
        basis: &PublicationBasis,
        closure_root: &Digest,
        visible_roots: &BTreeSet<fgit_types::GitOid>,
    ) -> Self {
        fn digest(preimage: &mut Vec<u8>, value: &Digest) {
            preimage.extend_from_slice(&value.algorithm().code_point().to_be_bytes());
            let bytes = value.bytes().as_bytes();
            preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            preimage.extend_from_slice(bytes);
        }
        let head = basis.body();
        let mut preimage = Vec::new();
        preimage.extend_from_slice(Self::DOMAIN);
        digest(&mut preimage, closure_root);
        digest(&mut preimage, &head.configuration_root);
        digest(&mut preimage, &head.retention_root);
        preimage.extend_from_slice(&head.policy_epoch.get().to_be_bytes());
        preimage.extend_from_slice(&head.format_registry_epoch.get().to_be_bytes());
        preimage.extend_from_slice(&(visible_roots.len() as u64).to_be_bytes());
        for id in visible_roots {
            preimage.push(match id.algorithm() {
                GitHashAlgorithm::Sha1 => 1,
                GitHashAlgorithm::Sha256 => 2,
            });
            preimage.extend_from_slice(id.as_bytes());
        }
        Self(fgit_crypto::sha256_digest(&preimage))
    }

    /// The commitment bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Receive-pack input after a pack-aware validator produced the closure witness.
///
/// The fields are private so callers cannot turn a mere structural receive
/// completion into an authority-admissible input.  Construct it with
/// [`validate_receive`], while `fgit-wire` still owns the `QuarantinedPack`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedReceive {
    request: ReceiveRequest,
    receipt: QuarantineReceipt,
    closure: ValidatedClosure,
    command_refusals: BTreeMap<usize, RefusalCode>,
}

impl ValidatedReceive {
    /// The command request whose semantics were validated.
    #[must_use]
    pub const fn request(&self) -> &ReceiveRequest {
        &self.request
    }

    /// The structural receipt from the same validation handoff.
    #[must_use]
    pub const fn receipt(&self) -> &QuarantineReceipt {
        &self.receipt
    }
}

/// A receive validation proof bound to the exact authority basis that selected
/// every external object the validator was permitted to use.
///
/// This is deliberately distinct from [`ValidatedReceive`]. The latter is the
/// generic output of a pack-aware validator; only a caller that held the
/// authenticated [`PublicationBasis`] while validating can construct this
/// stronger input through [`validate_receive_at_basis`]. Admission compares
/// the retained head identity on every initial plan and CAS replan, so a
/// closure authorized at one basis cannot publish after another basis replaces
/// it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasisBoundValidatedReceive {
    validated: ValidatedReceive,
    validation_basis: RepositoryAuthorityHeadId,
    validation_authority: Option<ReceiveValidationAuthority>,
    /// The proof may not be used at another head, whatever its authority says.
    exact_basis: bool,
    on_moved_basis: OnMovedBasis,
}

impl BasisBoundValidatedReceive {
    /// The command request whose semantics were validated.
    #[must_use]
    pub const fn request(&self) -> &ReceiveRequest {
        self.validated.request()
    }

    /// The authenticated predecessor head that selected the validator's
    /// external-object authority.
    #[must_use]
    pub const fn validation_basis(&self) -> RepositoryAuthorityHeadId {
        self.validation_basis
    }

    /// The validator's commitment to the authority it derived from
    /// [`Self::validation_basis`], if it reported one and admission may use it
    /// at another head ([`Self::requiring_exact_publication_basis`]).
    #[must_use]
    pub const fn validation_authority(&self) -> Option<ReceiveValidationAuthority> {
        if self.exact_basis {
            return None;
        }
        self.validation_authority
    }

    /// Requires the original validation to use its exact publication basis.
    ///
    /// Asynchronous admission can normally reuse a validator's authority
    /// commitment when a successor head preserves the objects and policy that
    /// validation used. Additional authorization bound to the exact head, such
    /// as a current agent revocation check, must not inherit that optimization.
    /// This consumes the proof and hides its optional reuse commitment from
    /// admission; the validated request, closure and original head identity
    /// remain unchanged. [`Self::rebound_at`] can still move the proof to
    /// another head after the caller has checked that authorization there.
    ///
    /// Terminal retries still recover the original decision before checking
    /// freshness. Require an atomic receive when the whole session must share
    /// one authorized head: this does not change non-atomic continuation after
    /// an earlier command in that session commits.
    #[must_use]
    pub const fn requiring_exact_publication_basis(mut self) -> Self {
        self.exact_basis = true;
        self
    }

    /// Moves this proof to `basis` when the check would find the same there.
    ///
    /// `validator` is the one that the caller built for `basis`. An equal
    /// commitment means that it would read the same objects and refs as the
    /// original one and reach the same result, so the check of a large pack is
    /// not repeated for a head that changed something else, such as an issue
    /// or a token. `None` means that the request must be validated again: the
    /// commitments differ, or one of the validators made none.
    #[must_use]
    pub fn rebound_at<Validator>(
        mut self,
        basis: &PublicationBasis,
        validator: &Validator,
    ) -> Option<Self>
    where
        Validator: QuarantineValidator + ?Sized,
    {
        let original = self.validation_authority?;
        if validator.validation_authority() != Some(original) {
            return None;
        }
        self.validation_basis = basis.id();
        Some(self)
    }

    /// Hands a moved basis back to the caller instead of deciding it.
    ///
    /// Section 5.2 of the normative contract lets the loser of a head race
    /// revalidate without changing its sealed request. Only the caller can
    /// repeat this validation, so admission returns
    /// [`AdmissionError::ValidationBasisMoved`] and stores no decision. The
    /// caller validates the same request at the new head and admits it again;
    /// it must bound its own rounds.
    ///
    /// The commands of a non-atomic session are decided in turn, so some may
    /// have their decision when another writer moves the head. Those decisions
    /// stand and nothing is stored for the rest. The interrupted session names
    /// the decided prefix, and admitting the same request again finds it
    /// instead of deciding it twice.
    #[must_use]
    pub const fn returning_a_moved_basis(mut self) -> Self {
        self.on_moved_basis = OnMovedBasis::Return;
        self
    }
}

/// Validates closure and object availability for a quarantined pack.
///
/// Non-delete commands without that pack are refused before a seal exists;
/// deleting refs is the permitted near-identical path. An expired deadline is
/// refused before validator work begins.
pub fn validate_receive<Validator>(
    request: &ReceiveRequest,
    pack: Option<&QuarantinedPack>,
    receipt: &QuarantineReceipt,
    validator: &Validator,
    deadline: &mut impl Deadline,
) -> Result<ValidatedReceive, RefusalCode>
where
    Validator: QuarantineValidator + ?Sized,
{
    validate_receive_with_shallows(request, pack, receipt, &[], validator, deadline)
}

/// Validates closure and object availability for a quarantined pack along with
/// non-authoritative client `shallow` boundary hints.
///
/// Client shallow hints never enter [`ValidatedReceive::request`] or sealed
/// transaction identity: a byte-identical retry (or an equivalent full-clone
/// push with the same retry key) derives the exact same `TxId`.
pub fn validate_receive_with_shallows<Validator>(
    request: &ReceiveRequest,
    pack: Option<&QuarantinedPack>,
    receipt: &QuarantineReceipt,
    client_shallows: &[AnyGitOid],
    validator: &Validator,
    deadline: &mut impl Deadline,
) -> Result<ValidatedReceive, RefusalCode>
where
    Validator: QuarantineValidator + ?Sized,
{
    if !deadline.checkpoint() {
        return Err(RefusalCode::CancellationInProgress);
    }
    if request.requires_pack() && pack.is_none() {
        return Err(RefusalCode::ObjectClosureIncomplete);
    }
    let validated =
        validator.validate_receive_commands(request, pack, receipt, client_shallows, deadline)?;
    for (&index, &code) in &validated.command_refusals {
        if index >= request.commands.len() || code != RefusalCode::ShallowUpdateNotAllowed {
            return Err(RefusalCode::InternalInvariantBreach);
        }
    }
    let atomic_refused =
        request.has_capability(b"atomic") && !validated.command_refusals.is_empty();
    if !atomic_refused
        && request.commands.iter().enumerate().any(|(index, command)| {
            !validated.command_refusals.contains_key(&index)
                && !command.new.is_zero()
                && !validated.closure.objects.contains(&command.new)
        })
    {
        return Err(RefusalCode::ObjectClosureIncomplete);
    }
    Ok(ValidatedReceive {
        request: request.clone(),
        receipt: receipt.clone(),
        closure: validated.closure,
        command_refusals: validated.command_refusals,
    })
}

/// Validates a receive and binds its proof to the exact authority basis that
/// selected the validator's external-object authority.
///
/// The validation implementation remains responsible for proving that its
/// selected external closure came from `basis`. This helper retains the
/// resulting authenticated head identity with the private receive proof so the
/// admission driver can reject a stale plan before evaluating or publishing it.
pub fn validate_receive_at_basis<Validator>(
    request: &ReceiveRequest,
    pack: Option<&QuarantinedPack>,
    receipt: &QuarantineReceipt,
    basis: &PublicationBasis,
    validator: &Validator,
    deadline: &mut impl Deadline,
) -> Result<BasisBoundValidatedReceive, RefusalCode>
where
    Validator: QuarantineValidator + ?Sized,
{
    validate_receive_with_shallows_at_basis(request, pack, receipt, &[], basis, validator, deadline)
}

/// Basis-bound counterpart of [`validate_receive_with_shallows`].
pub fn validate_receive_with_shallows_at_basis<Validator>(
    request: &ReceiveRequest,
    pack: Option<&QuarantinedPack>,
    receipt: &QuarantineReceipt,
    client_shallows: &[AnyGitOid],
    basis: &PublicationBasis,
    validator: &Validator,
    deadline: &mut impl Deadline,
) -> Result<BasisBoundValidatedReceive, RefusalCode>
where
    Validator: QuarantineValidator + ?Sized,
{
    Ok(BasisBoundValidatedReceive {
        validated: validate_receive_with_shallows(
            request,
            pack,
            receipt,
            client_shallows,
            validator,
            deadline,
        )?,
        validation_basis: basis.id(),
        validation_authority: validator.validation_authority(),
        exact_basis: false,
        on_moved_basis: OnMovedBasis::Refuse,
    })
}

// --- source-import admission ------------------------------------------------
//
// A node importing an existing repository has already proven its refs and
// object closure by its own means, and has no pack to quarantine. Receive-pack
// admission cannot express that: `validate_receive` requires a
// `QuarantinedPack` for any non-delete command, and `ValidatedReceive`'s fields
// are private precisely so a caller cannot manufacture one.
//
// That guard is correct and stays. What was missing is a second, honestly typed
// way in — not a hole in the first. So the provenance is a distinct type rather
// than a synthesized `QuarantineReceipt`: an audit trail that reported
// "quarantine validated this" about objects no quarantine ever saw would be a
// counterfeit witness, and the guard would be intact in form while defeated in
// substance.
//
// What the two paths DO share is the decision: the same lowering, the same
// seal, the same fold, the same materialization, the same CAS. A source import
// of a given set of refs produces the same decision record as a push of those
// refs, because after admission there is nothing left to distinguish them —
// canonical history records what the repository holds, not how it arrived.

/// Where an imported source came from.
///
/// Typed so the provenance is recorded rather than inferred. Non-exhaustive
/// because new import origins are expected and must not be a breaking change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SourceImportOrigin {
    /// An ordinary local Git directory, bare or with a worktree, whose native
    /// objects the import path read and verified before placing them in the
    /// node's fabric.
    ///
    /// Deliberately *not* "a store this node already controls". The two differ
    /// in who did the verifying, and that is the entire content of a
    /// provenance label: a directory the node merely has filesystem access to
    /// has vouched for nothing, so the import path's own verification is what
    /// this origin records. Naming it after the destination rather than the
    /// source would overstate the evidence in exactly the way a forged
    /// quarantine receipt would.
    LocalGitDirectory,
    /// A self-contained native Git bundle whose complete pack, native objects,
    /// typed graph and selected closure were verified in private file custody.
    /// This is distinct from receive-pack quarantine and borrows no destination
    /// object. The retained identities come from the completed native reader.
    FullGitBundle {
        pack_checksum: fgit_types::GitOid,
        pack_sha256: [u8; 32],
        pack_bytes: u64,
    },
    /// A native incremental bundle verified against an authenticated, visible
    /// prerequisite closure. Pack identities come from the completed native
    /// reader; the closure root commits to the actual prerequisite objects
    /// authorized and verified at the retained publication basis.
    ///
    /// This origin requires [`validate_source_import_at_basis`]. It cannot
    /// enter the independent-source constructor and lose its basis guard.
    IncrementalGitBundle {
        pack_checksum: fgit_types::GitOid,
        pack_sha256: [u8; 32],
        pack_bytes: u64,
        prerequisite_closure_root: Digest,
    },
    /// An ATP-Git transfer reconstructed and verified in quarantine against an
    /// authenticated, visible destination object closure.
    ///
    /// This origin requires [`validate_source_import_at_basis`]. It cannot
    /// enter the independent-source constructor and lose its basis guard.
    AtpGitTransfer {
        manifest_digest: [u8; 32],
        reused_objects: u32,
        staged_objects: u32,
        reused_closure_root: Digest,
    },
}

/// Evidence that an import path established a source's object closure by its
/// own means, independently of the receive-pack quarantine handoff.
///
/// The deliberate sibling of [`QuarantineReceipt`], and deliberately **not**
/// convertible into one. Both record what an admission's closure evidence
/// rests on; they disagree about what did the establishing, and that
/// disagreement is the point.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceImportReceipt {
    /// The repository-native object domain of the imported objects.
    pub object_format: GitObjectFormat,
    /// Number of objects the import path established.
    pub object_count: u32,
    /// Whether the update list is expected to delete every ref it names.
    ///
    /// Carried for the same reason the quarantine receipt carries it: admission
    /// cross-checks the declared shape against the updates, so a caller whose
    /// receipt and update list disagree is refused rather than believed.
    pub delete_only: bool,
    /// Where the objects came from.
    pub origin: SourceImportOrigin,
}

/// One ref update in a source import.
///
/// The same `(old, new, name)` shape the authority lowers from, in its own type
/// so an import never presents itself as a wire command. A `ReceiveRequest`
/// carries client capabilities and push options; a source import is not a
/// client request, and synthesizing one would be the same counterfeit as
/// forging a quarantine receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRefUpdate {
    /// Expected predecessor, or all-zero to require the ref be absent.
    pub old: AnyGitOid,
    /// Proposed new object, or all-zero to delete the ref.
    pub new: AnyGitOid,
    /// Full Git ref name, validated during lowering.
    pub ref_name: Vec<u8>,
}

/// Source-import input after the import path established its closure.
///
/// The fields are private for the same reason [`ValidatedReceive`]'s are: a
/// caller must not be able to turn a set of refs it merely holds into an
/// authority-admissible input. Construct it with [`validate_source_import`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedSourceImport {
    updates: Vec<SourceRefUpdate>,
    receipt: SourceImportReceipt,
    closure: ValidatedClosure,
    force: bool,
}

impl ValidatedSourceImport {
    /// Explicitly request forced updates without changing the validated closure.
    ///
    /// This intent is sealed into the canonical request and transaction identity.
    /// It does not authorize a rewrite: admission still checks the exact expected
    /// predecessor, current protection, and every ordinary publication condition.
    /// A caller must use a new idempotency key when changing this intent.
    ///
    /// Deletions are refused because this source-import opt-in only permits
    /// requesting updates. Ordinary imports and receive-pack retain `force = false`.
    pub fn request_forced_updates(self) -> Result<Self, RefusalCode> {
        if self.updates.iter().any(|update| update.new.is_zero()) {
            return Err(RefusalCode::ForceNotPermitted);
        }
        Ok(self.request_rewrites_of_non_deletes())
    }

    /// Request force on each non-delete command in an atomic import. A delete
    /// keeps its ordinary intent and exact predecessor even when a companion
    /// update requests a rewrite. Current policy evaluates both commands.
    #[must_use]
    pub fn request_rewrites_of_non_deletes(mut self) -> Self {
        self.force = self.updates.iter().any(|update| !update.new.is_zero());
        self
    }

    /// The ref updates whose semantics were validated.
    #[must_use]
    pub fn updates(&self) -> &[SourceRefUpdate] {
        &self.updates
    }

    /// The source-import provenance from the same validation handoff.
    ///
    /// Returns a [`SourceImportReceipt`], never a [`QuarantineReceipt`]: a
    /// caller reading provenance off an admission learns which path admitted
    /// it from the type alone.
    #[must_use]
    pub const fn receipt(&self) -> &SourceImportReceipt {
        &self.receipt
    }
}

/// A source-import proof retaining the exact authority basis that authorized
/// its borrowed prerequisite objects.
///
/// All fields are private. There is deliberately no conversion or accessor
/// exposing the inner unbound proof: incremental provenance must reach
/// admission together with its basis. The import path remains responsible for
/// verifying the original native bytes and prerequisite visibility at that
/// authenticated [`PublicationBasis`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasisBoundValidatedSourceImport {
    validated: ValidatedSourceImport,
    validation_basis: RepositoryAuthorityHeadId,
    on_moved_basis: OnMovedBasis,
}

impl BasisBoundValidatedSourceImport {
    /// The ref updates whose semantics were validated.
    #[must_use]
    pub fn updates(&self) -> &[SourceRefUpdate] {
        self.validated.updates()
    }

    /// The actual source-import provenance from the validation handoff.
    #[must_use]
    pub const fn receipt(&self) -> &SourceImportReceipt {
        self.validated.receipt()
    }

    /// The authenticated predecessor that authorized the prerequisite closure.
    #[must_use]
    pub const fn validation_basis(&self) -> RepositoryAuthorityHeadId {
        self.validation_basis
    }

    /// Hands a moved basis back to the importer instead of deciding it, as
    /// [`BasisBoundValidatedReceive::returning_a_moved_basis`] does for a
    /// receive. The importer establishes the visibility of every borrowed
    /// object again at the new head; it must bound its own rounds.
    #[must_use]
    pub const fn returning_a_moved_basis(mut self) -> Self {
        self.on_moved_basis = OnMovedBasis::Return;
        self
    }
}

/// Bind an already-verified closure and its ref updates into an admissible
/// source import.
///
/// The closure is supplied rather than computed: establishing it is the import
/// path's job, and this crate never reads objects. What is enforced here is the
/// same completeness rule `validate_receive` enforces — **every ref this import
/// proposes must name an object the closure actually covers.** Without it a
/// caller could publish a ref pointing at an object no evidence covers, which
/// is the exact failure quarantine validation exists to prevent, and the reason
/// this constructor is not simply "trust the caller".
///
/// This does not weaken receive-pack admission in any way:
/// [`validate_receive`] still refuses a non-delete command with no
/// [`QuarantinedPack`], and nothing here can produce a [`ValidatedReceive`].
///
/// An incremental-bundle receipt is refused here even when its targets are
/// covered. Its prerequisite proof must retain the authority basis through
/// [`validate_source_import_at_basis`] and the bound admission entrypoints.
pub fn validate_source_import(
    updates: &[SourceRefUpdate],
    receipt: &SourceImportReceipt,
    closure: ValidatedClosure,
) -> Result<ValidatedSourceImport, RefusalCode> {
    if matches!(
        receipt.origin,
        SourceImportOrigin::IncrementalGitBundle { .. } | SourceImportOrigin::AtpGitTransfer { .. }
    ) {
        return Err(RefusalCode::EvidenceInvalid);
    }
    validate_source_import_closure(updates, receipt, closure)
}

/// Retain the authenticated authority basis alongside verified source evidence.
///
/// The importer must establish native closure integrity and the visibility of
/// every borrowed object at `basis` before calling this constructor. Admission
/// rechecks the exact head on every initial plan and CAS replan. An existing
/// terminal outcome still resolves before that freshness check.
///
/// Independent sources may also opt into this conservative guard; incremental
/// bundle provenance cannot be constructed through the unbound entrypoint.
pub fn validate_source_import_at_basis(
    updates: &[SourceRefUpdate],
    receipt: &SourceImportReceipt,
    closure: ValidatedClosure,
    basis: &PublicationBasis,
) -> Result<BasisBoundValidatedSourceImport, RefusalCode> {
    Ok(BasisBoundValidatedSourceImport {
        validated: validate_source_import_closure(updates, receipt, closure)?,
        validation_basis: basis.id(),
        on_moved_basis: OnMovedBasis::Refuse,
    })
}

/// Shared closure coverage check. Only the bound constructor may use this
/// directly for source provenance that depends on an authority snapshot.
fn validate_source_import_closure(
    updates: &[SourceRefUpdate],
    receipt: &SourceImportReceipt,
    closure: ValidatedClosure,
) -> Result<ValidatedSourceImport, RefusalCode> {
    if updates
        .iter()
        .any(|update| !update.new.is_zero() && !closure.objects.contains(&update.new))
    {
        return Err(RefusalCode::ObjectClosureIncomplete);
    }
    Ok(ValidatedSourceImport {
        updates: updates.to_vec(),
        receipt: receipt.clone(),
        closure,
        force: false,
    })
}

/// One ref update, viewed uniformly regardless of which path supplied it.
#[derive(Clone, Copy, Debug)]
struct RefUpdateView<'a> {
    old: AnyGitOid,
    new: AnyGitOid,
    ref_name: &'a [u8],
    force: bool,
}

impl RefUpdateView<'_> {
    /// The receive-pack zero-sentinel rule: an all-zero new ID deletes.
    fn deletes(&self) -> bool {
        self.new.is_zero()
    }
}

/// What the decision core needs from an admission input, with the provenance
/// already reduced to the facts that bear on the decision.
///
/// This is the seam that lets receive-pack and source-import admission share
/// one core. Everything that differs between the paths — how the closure was
/// established, what type carries it, what a caller had to prove — has been
/// settled by the time an input exists. What remains is identical, and that is
/// why the two produce identical decisions for the same refs and force intent.
struct AdmissionInput<'a> {
    updates: Vec<RefUpdateView<'a>>,
    push_options: &'a [Vec<u8>],
    object_format: GitObjectFormat,
    atomic: bool,
    deletes_only: bool,
    declared_delete_only: bool,
    /// Names the receipt whose declared shape disagreed, so a mismatch refusal
    /// says which provenance made the claim.
    delete_only_label: &'static str,
    closure: &'a ValidatedClosure,
    /// Per-command refusals established during quarantine validation (such as
    /// `ShallowUpdateNotAllowed`). Never hashed into sealed transaction IDs.
    command_refusals: Option<&'a BTreeMap<usize, RefusalCode>>,
    /// The authenticated predecessor head that authorized external objects
    /// used during validation. Independent source imports and legacy generic
    /// receive validation have no such witness. Production receive and
    /// incremental source import retain a bound proof on every CAS plan.
    validation_basis: Option<ValidationBasis>,
}

/// The head that authorized original objects used during validation, with a
/// receive validator's authority commitment when one was reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ValidationBasis {
    pub(crate) head: RepositoryAuthorityHeadId,
    pub(crate) authority: Option<ReceiveValidationAuthority>,
    pub(crate) on_moved: OnMovedBasis,
}

impl ValidationBasis {
    /// What one transaction gets when its validation does not hold at the
    /// head it would replace: a refusal to store, or nothing decided.
    const fn moved(self) -> Result<PublicationPreparation, AdmissionError> {
        match self.on_moved {
            OnMovedBasis::Refuse => Ok(PublicationPreparation::Refuse(
                RefusalCode::AuthorityReceiptStale,
            )),
            OnMovedBasis::Return => Err(AdmissionError::ValidationBasisMoved),
        }
    }

    /// [`Self::moved`] for the undecided members of one ref batch: the code to
    /// refuse them with, or nothing decided.
    pub(crate) const fn moved_batch(self) -> Result<RefusalCode, AdmissionError> {
        match self.on_moved {
            OnMovedBasis::Refuse => Ok(RefusalCode::AuthorityReceiptStale),
            OnMovedBasis::Return => Err(AdmissionError::ValidationBasisMoved),
        }
    }
}

/// Who acts when another head was published after a validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OnMovedBasis {
    /// Admission refuses for good: the caller cannot validate again.
    Refuse,
    /// Admission decides nothing: the caller validates again.
    Return,
}

/// View a validated receive-pack session as an admission input.
fn receive_input(validated: &ValidatedReceive) -> AdmissionInput<'_> {
    let updates: Vec<RefUpdateView<'_>> = validated
        .request
        .commands
        .iter()
        .map(|command| RefUpdateView {
            old: command.old,
            new: command.new,
            ref_name: &command.ref_name,
            force: false,
        })
        .collect();
    AdmissionInput {
        updates,
        push_options: &validated.request.push_options,
        object_format: validated.receipt.object_format,
        atomic: validated.request.has_capability(b"atomic"),
        deletes_only: validated.request.deletes_only(),
        declared_delete_only: validated.receipt.delete_only,
        delete_only_label: "quarantine delete-only receipt",
        closure: &validated.closure,
        command_refusals: (!validated.command_refusals.is_empty())
            .then_some(&validated.command_refusals),
        validation_basis: None,
    }
}

/// View a basis-bound production receive as an admission input.
fn basis_bound_receive_input(validated: &BasisBoundValidatedReceive) -> AdmissionInput<'_> {
    let mut input = receive_input(&validated.validated);
    input.validation_basis = Some(ValidationBasis {
        head: validated.validation_basis,
        authority: validated.validation_authority(),
        on_moved: validated.on_moved_basis,
    });
    input
}

/// View a validated source import as an admission input.
///
/// Atomic by construction: an import publishes a repository's refs as one
/// state, and admitting them as independent transactions would allow a partial
/// import to become canonical. There is no client capability negotiation to
/// consult, so the choice is made here rather than read from a request — and
/// made in the safe direction.
fn source_import_input(validated: &ValidatedSourceImport) -> AdmissionInput<'_> {
    let updates: Vec<RefUpdateView<'_>> = validated
        .updates
        .iter()
        .map(|update| RefUpdateView {
            old: update.old,
            new: update.new,
            ref_name: &update.ref_name,
            force: validated.force && !update.new.is_zero(),
        })
        .collect();
    let deletes_only = !updates.is_empty() && updates.iter().all(RefUpdateView::deletes);
    AdmissionInput {
        updates,
        // A source import carries no client push options; there is no client.
        push_options: &[],
        object_format: validated.receipt.object_format,
        atomic: true,
        deletes_only,
        declared_delete_only: validated.receipt.delete_only,
        delete_only_label: "source-import delete-only receipt",
        closure: &validated.closure,
        command_refusals: None,
        validation_basis: None,
    }
}

/// View a source import without discarding the prerequisite authority basis.
fn basis_bound_source_import_input(
    validated: &BasisBoundValidatedSourceImport,
) -> AdmissionInput<'_> {
    let mut input = source_import_input(&validated.validated);
    input.validation_basis = Some(ValidationBasis {
        head: validated.validation_basis,
        // No receive-validator commitment is synthesized for source custody.
        // A different head requires fresh prerequisite verification.
        authority: None,
        on_moved: validated.on_moved_basis,
    });
    input
}

/// Admit a verified source import against the authority.
///
/// The source-import sibling of [`admit_validated_receive`], and it reaches the
/// authority through the same driver. For the same refs, force intent and closure it
/// produces the same lowered request, the same transaction identity, the same
/// commit record, and the same head transition as a push would — because after
/// admission the two are the same event, and canonical history records what the
/// repository holds rather than how it arrived.
/// Explicit source rewrite requests retain their `force = true` semantic field;
/// ordinary imports and receive-pack both default to `force = false`.
pub fn admit_validated_source_import<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    validated: &ValidatedSourceImport,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    admit_input(
        store,
        context,
        &source_import_input(validated),
        limits,
        projection,
    )
}

/// Admit a verified source import against the authority, asynchronously.
///
/// The asynchronous sibling of [`admit_validated_source_import`], for a backend
/// that implements [`AsyncAuthorityStore`] only. This is the entrypoint
/// `fgit-node`'s import path uses.
pub async fn admit_validated_source_import_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    validated: &ValidatedSourceImport,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    admit_input_async(
        store,
        cx,
        context,
        &source_import_input(validated),
        limits,
        projection,
    )
    .await
}

/// Admit a verified source import whose prerequisite authority is bound to one
/// exact predecessor head.
///
/// Both the initial plan and every CAS replan retain the original basis guard.
/// A stale proof produces the ordinary canonical stale-authority refusal;
/// terminal recovery retains the same transaction identity as other imports.
pub fn admit_basis_bound_source_import<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    validated: &BasisBoundValidatedSourceImport,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    admit_input(
        store,
        context,
        &basis_bound_source_import_input(validated),
        limits,
        projection,
    )
}

/// Asynchronous sibling of [`admit_basis_bound_source_import`], retaining the
/// caller's original authority context through the existing admission driver.
pub async fn admit_basis_bound_source_import_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    validated: &BasisBoundValidatedSourceImport,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    admit_input_async(
        store,
        cx,
        context,
        &basis_bound_source_import_input(validated),
        limits,
        projection,
    )
    .await
}

/// Bounded controls for deriving one snapshot's annotated-tag peel evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TagPeelLimits {
    /// The maximum number of annotated-tag objects one tag ref may dereference.
    pub max_depth: usize,
}

impl Default for TagPeelLimits {
    fn default() -> Self {
        Self { max_depth: 32 }
    }
}

/// Head-bound proof that an annotated tag's target chain was resolved.
///
/// This is derived state, not an authority record: the authenticated head
/// selects the snapshot's ref state and permitted closure; exact verified
/// canonical object bytes select the peeled target.  Keeping the tag object
/// alongside its terminal target stops an adapter from applying an otherwise
/// valid peel result to a different ref target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TagPeelEvidence {
    tag_object: GitOid,
    peeled_object: GitOid,
}

impl TagPeelEvidence {
    /// Annotated tag object named directly by the tag ref.
    #[must_use]
    pub const fn tag_object(self) -> GitOid {
        self.tag_object
    }

    /// Terminal native object reached through the bounded tag chain.
    #[must_use]
    pub const fn peeled_object(self) -> GitOid {
        self.peeled_object
    }
}

/// Why head-bound annotated-tag peeling refused to produce evidence.
#[derive(Debug)]
pub enum TagPeelRefusal {
    /// A zero recursion bound cannot inspect even the directly named tag.
    ZeroDepthLimit,
    /// A tag ref crossed the repository's configured Git hash domain.
    RefObjectFormatMismatch {
        /// Tag ref whose direct target had the wrong domain.
        tag_ref: RefName,
        /// Domain selected by the authenticated repository configuration.
        expected: GitHashAlgorithm,
        /// Domain carried by the direct target.
        observed: GitHashAlgorithm,
    },
    /// A tag ref's direct target was absent from the authority-selected closure.
    RefTargetOutsideClosure {
        /// Ref whose direct target was not admitted.
        tag_ref: RefName,
        /// Direct target named by the ref.
        target: GitOid,
    },
    /// The canonical object source did not return the requested identity.
    SourceIdentityMismatch {
        /// Identity requested from the source.
        requested: GitOid,
        /// Identity carried by the returned body.
        returned: GitOid,
    },
    /// Reading one canonical object body refused.
    ObjectSource {
        /// Object the snapshot attempted to read.
        object: GitOid,
        /// Exact lower-layer refusal; no local missing-object substitute is made.
        source: Box<PackWriteError>,
    },
    /// The annotated-tag parser rejected canonical tag bytes.
    TagBody {
        /// Tag object whose bytes were not parseable.
        tag_object: GitOid,
        /// Exact bounded parser refusal.
        source: ObjectError,
    },
    /// An annotated tag named an object outside the admitted closure.
    TargetOutsideClosure {
        /// Ref whose chain was being derived.
        tag_ref: RefName,
        /// Tag object containing the target declaration.
        tag_object: GitOid,
        /// Target missing from the admitted closure.
        target: GitOid,
    },
    /// The tag's declared type did not match the verified target object type.
    DeclaredTargetTypeMismatch {
        /// Tag object containing the declaration.
        tag_object: GitOid,
        /// Target named by that declaration.
        target: GitOid,
        /// Type encoded in the annotated-tag body.
        declared: TagTargetType,
        /// Type carried by verified canonical object bytes.
        observed: ObjectType,
    },
    /// A tag chain repeated an object before reaching a native non-tag target.
    Cycle {
        /// Ref whose chain contained the cycle.
        tag_ref: RefName,
        /// Repeated tag identity.
        tag_object: GitOid,
    },
    /// A tag chain exceeded the caller-selected bounded depth.
    DepthExceeded {
        /// Ref whose chain exceeded the bound.
        tag_ref: RefName,
        /// Inclusive number of tag bodies the caller allowed.
        limit: usize,
    },
}

impl Display for TagPeelRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDepthLimit => formatter.write_str("tag peel depth limit must be non-zero"),
            Self::RefObjectFormatMismatch {
                tag_ref,
                expected,
                observed,
            } => write!(
                formatter,
                "tag ref {tag_ref:?} uses {observed} where repository requires {expected}"
            ),
            Self::RefTargetOutsideClosure { tag_ref, target } => write!(
                formatter,
                "tag ref {tag_ref:?} targets {target:?}, absent from the admitted closure"
            ),
            Self::SourceIdentityMismatch {
                requested,
                returned,
            } => write!(
                formatter,
                "canonical object source returned {returned:?} while {requested:?} was requested"
            ),
            Self::ObjectSource { object, source } => {
                write!(
                    formatter,
                    "canonical tag object {object:?} could not be read: {source}"
                )
            }
            Self::TagBody { tag_object, source } => {
                write!(
                    formatter,
                    "annotated tag {tag_object:?} is invalid: {source}"
                )
            }
            Self::TargetOutsideClosure {
                tag_ref,
                tag_object,
                target,
            } => write!(
                formatter,
                "tag ref {tag_ref:?} tag {tag_object:?} targets {target:?}, absent from the admitted closure"
            ),
            Self::DeclaredTargetTypeMismatch {
                tag_object,
                target,
                declared,
                observed,
            } => write!(
                formatter,
                "tag {tag_object:?} declares {target:?} as {declared:?}, but canonical bytes are {observed:?}"
            ),
            Self::Cycle {
                tag_ref,
                tag_object,
            } => write!(
                formatter,
                "tag ref {tag_ref:?} repeats annotated tag {tag_object:?} while peeling"
            ),
            Self::DepthExceeded { tag_ref, limit } => write!(
                formatter,
                "tag ref {tag_ref:?} exceeds the {limit}-object tag peel bound"
            ),
        }
    }
}

impl Error for TagPeelRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ObjectSource { source, .. } => Some(source.as_ref()),
            Self::TagBody { source, .. } => Some(source),
            Self::ZeroDepthLimit
            | Self::RefObjectFormatMismatch { .. }
            | Self::RefTargetOutsideClosure { .. }
            | Self::SourceIdentityMismatch { .. }
            | Self::TargetOutsideClosure { .. }
            | Self::DeclaredTargetTypeMismatch { .. }
            | Self::Cycle { .. }
            | Self::DepthExceeded { .. } => None,
        }
    }
}

/// A read-only, head-pinned view of the materialized repository state.
///
/// All fields are immutable copies resolved from the supplied authenticated
/// head.  Owning the values is deliberate: a durable state store may return a
/// decoded immutable body rather than a borrow into a process-local map, and
/// admission must never turn such a map into a second source of truth.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Ref state at the authenticated basis.
    pub refs: BTreeMap<RefName, fgit_types::GitOid>,
    /// Canonical symbolic `HEAD` target at the authenticated basis.
    ///
    /// This remains separate from `refs`: `HEAD` is a symbolic ref, while the
    /// map contains direct refs only.  Keeping the target in the immutable
    /// snapshot lets transport advertise it without selecting a node-local
    /// default branch.
    pub head_target: Option<RefName>,
    /// Forge stream positions at that same basis.
    pub forge_positions: BTreeMap<
        fgit_reference::intent::ForgeStreamId,
        fgit_reference::intent::ForgeStreamPosition,
    >,
    /// Retention roots at that same basis.
    pub retention: BTreeSet<fgit_reference::intent::RetentionRoot>,
    /// External-effect delivery keys at that same basis.
    pub outbox: BTreeMap<fgit_reference::intent::OutboxDeliveryKey, Digest>,
    /// Which refs are hidden from the principal this snapshot was projected for.
    ///
    /// The policy travels with authority-derived state rather than arriving at a
    /// transport boundary, which is what keeps it authority-bound: a client
    /// cannot supply it and an adapter cannot inject one. An empty policy hides
    /// nothing, so a projection that does not set it preserves existing
    /// behaviour exactly.
    pub hidden_refs: RefVisibility,
    /// Bounded annotated-tag peel evidence derived from this exact head's refs,
    /// admitted closure, and verified canonical object bytes.
    ///
    /// Only `refs/tags/*` entries whose direct target is an annotated tag have
    /// a map entry. Lightweight tags are deliberately absent: inventing a tag
    /// object or a `^{}` record for them would change native Git semantics.
    pub tag_peels: BTreeMap<RefName, TagPeelEvidence>,
}

impl AdmissionSnapshot {
    const fn as_fold_basis(&self) -> FoldBasis<'_> {
        FoldBasis {
            refs: &self.refs,
            forge_positions: &self.forge_positions,
            retention: &self.retention,
            outbox: &self.outbox,
        }
    }

    /// Derives annotated-tag peel evidence from the authenticated snapshot.
    ///
    /// The supplied `closure` must be the exact authority-selected closure for
    /// this snapshot, and `source` must return verified canonical object bytes.
    /// A missing direct tag target, missing nested target, wrong declared type,
    /// cycle, malformed tag, source substitution, or depth exhaustion is a
    /// typed refusal.  The map is replaced only after every visible candidate
    /// succeeds, so callers never retain partial evidence after a refusal.
    pub fn derive_tag_peels<Source>(
        &mut self,
        closure: &PermittedObjectClosure,
        source: &Source,
        object_format: GitHashAlgorithm,
        parse_limits: &ParseLimits,
        limits: TagPeelLimits,
    ) -> Result<(), TagPeelRefusal>
    where
        Source: CanonicalObjectSource + ?Sized,
    {
        if limits.max_depth == 0 {
            return Err(TagPeelRefusal::ZeroDepthLimit);
        }

        let mut derived = BTreeMap::new();
        for (tag_ref, target) in &self.refs {
            if !tag_ref.as_bytes().starts_with(b"refs/tags/") {
                continue;
            }
            if target.algorithm() != object_format {
                return Err(TagPeelRefusal::RefObjectFormatMismatch {
                    tag_ref: tag_ref.clone(),
                    expected: object_format,
                    observed: target.algorithm(),
                });
            }
            if !closure.objects().contains(target) {
                return Err(TagPeelRefusal::RefTargetOutsideClosure {
                    tag_ref: tag_ref.clone(),
                    target: *target,
                });
            }

            let direct = load_tag_peel_object(source, *target)?;
            if direct.object_type() != ObjectType::Tag {
                continue;
            }
            let peel = TagPeelContext {
                closure,
                source,
                object_format,
                parse_limits,
                limits,
            };
            let peeled = peel.peel(tag_ref, *target)?;
            derived.insert(
                tag_ref.clone(),
                TagPeelEvidence {
                    tag_object: *target,
                    peeled_object: peeled,
                },
            );
        }
        self.tag_peels = derived;
        Ok(())
    }
}

fn load_tag_peel_object<Source>(
    source: &Source,
    requested: GitOid,
) -> Result<fgit_pack::CanonicalPackObject, TagPeelRefusal>
where
    Source: CanonicalObjectSource + ?Sized,
{
    let object = source
        .load(&requested)
        .map_err(|source| TagPeelRefusal::ObjectSource {
            object: requested,
            source: Box::new(source),
        })?;
    if object.id() != requested {
        return Err(TagPeelRefusal::SourceIdentityMismatch {
            requested,
            returned: object.id(),
        });
    }
    Ok(object)
}

struct TagPeelContext<'a, Source: ?Sized> {
    closure: &'a PermittedObjectClosure,
    source: &'a Source,
    object_format: GitHashAlgorithm,
    parse_limits: &'a ParseLimits,
    limits: TagPeelLimits,
}

impl<Source> TagPeelContext<'_, Source>
where
    Source: CanonicalObjectSource + ?Sized,
{
    fn peel(&self, tag_ref: &RefName, initial_tag: GitOid) -> Result<GitOid, TagPeelRefusal> {
        let mut visited = BTreeSet::new();
        let mut current = initial_tag;
        loop {
            if visited.len() >= self.limits.max_depth {
                return Err(TagPeelRefusal::DepthExceeded {
                    tag_ref: tag_ref.clone(),
                    limit: self.limits.max_depth,
                });
            }
            if !visited.insert(current) {
                return Err(TagPeelRefusal::Cycle {
                    tag_ref: tag_ref.clone(),
                    tag_object: current,
                });
            }

            let object = load_tag_peel_object(self.source, current)?;
            if object.object_type() != ObjectType::Tag {
                return Err(TagPeelRefusal::DeclaredTargetTypeMismatch {
                    tag_object: current,
                    target: current,
                    declared: TagTargetType::Tag,
                    observed: object.object_type(),
                });
            }
            let parsed = parse_annotated_tag(
                object.body(),
                self.object_format,
                AcceptanceProfile::GitCompatibleImport,
                self.parse_limits,
            )
            .map_err(|source| TagPeelRefusal::TagBody {
                tag_object: current,
                source,
            })?;
            let target = parsed.target();
            if !self.closure.objects().contains(&target.oid) {
                return Err(TagPeelRefusal::TargetOutsideClosure {
                    tag_ref: tag_ref.clone(),
                    tag_object: current,
                    target: target.oid,
                });
            }
            let target_object = load_tag_peel_object(self.source, target.oid)?;
            if target_type(target_object.object_type()) != target.object_type {
                return Err(TagPeelRefusal::DeclaredTargetTypeMismatch {
                    tag_object: current,
                    target: target.oid,
                    declared: target.object_type,
                    observed: target_object.object_type(),
                });
            }
            if target.object_type == TagTargetType::Tag {
                current = target.oid;
            } else {
                return Ok(target.oid);
            }
        }
    }
}

const fn target_type(object_type: ObjectType) -> TagTargetType {
    match object_type {
        ObjectType::Blob => TagTargetType::Blob,
        ObjectType::Tree => TagTargetType::Tree,
        ObjectType::Commit => TagTargetType::Commit,
        ObjectType::Tag => TagTargetType::Tag,
    }
}

/// Material produced by the canonical ref-tree/policy materializer for a
/// committing transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitMaterialization {
    /// The record whose immutable identity will be bound by the decision.
    /// Its sequence and parent are assigned by `PublicationPlan`, never here.
    pub record: RepositoryCommitRecord,
    /// Resulting roots to place in the decision batch and authority head.
    pub roots: ResultingRoots,
}

/// Canonical successor bodies prepared from one folded transaction.
///
/// A caller must stage both immutable bodies before it consumes the enclosed
/// [`CommitMaterialization`].  The type keeps ref folding and RCR construction
/// in this crate while allowing an asynchronous owner of durable storage to
/// await those staging writes without rebuilding the semantic request or fold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCanonicalCommit<'state> {
    next_ref_state: ref_staging::PreparedRefState<'state>,
    object_closure: PreparedCanonicalClosure,
    materialization: CommitMaterialization,
}

/// A canonical object closure whose complete membership has been checked
/// against its claimed root during commit preparation.
///
/// This is reusable computation, not a placement or authorization receipt.
/// It has no public constructor: [`prepare_canonical_commit_reusing_closure`]
/// verifies a new closure or compares every supplied member and the supplied
/// root with this proof before reusing it. Storage must still stage its exact
/// frame for every materialization. Keeping at most one proof per session
/// avoids cloning, encoding and hashing the same potentially large closure
/// for each independent ref command.
#[derive(Clone, Debug)]
pub struct PreparedCanonicalClosure {
    closure: PermittedObjectClosure,
    root: Digest,
    root_layout: RootLayoutVersion,
    validated_input_root: Digest,
    validated_input_objects: BTreeSet<fgit_types::GitOid>,
    inherited_objects: Option<BTreeSet<fgit_types::GitOid>>,
    frame: Option<Vec<u8>>,
}

impl PreparedCanonicalClosure {
    fn matches_for_layout(
        &self,
        closure: &ValidatedClosure,
        root_layout: RootLayoutVersion,
        inherited: Option<&PermittedObjectClosure>,
    ) -> bool {
        if self.validated_input_root != closure.object_closure_root
            || self.validated_input_objects != closure.objects
        {
            return false;
        }
        if root_layout.commits_authority_object_closure_merkle() {
            let Some(inherited) = inherited else {
                return false;
            };
            self.root_layout == root_layout
                && self.inherited_objects.as_ref() == Some(&inherited.objects)
        } else {
            !self.root_layout.commits_authority_object_closure_merkle()
                && self.inherited_objects.is_none()
                && self.root == closure.object_closure_root
                && self.closure.objects == closure.objects
        }
    }
}

impl PartialEq for PreparedCanonicalClosure {
    fn eq(&self, other: &Self) -> bool {
        // Encoding a frame is optional derived work, not a semantic change.
        self.root == other.root && self.closure == other.closure
    }
}

impl Eq for PreparedCanonicalClosure {}

impl PreparedCanonicalCommit<'_> {
    /// Immutable successor ref state whose root is named by the materialization.
    #[must_use]
    pub const fn next_ref_state(&self) -> &CanonicalRefState {
        self.next_ref_state.state()
    }

    /// Encode the exact successor body already bound by [`Self::ref_root`].
    ///
    /// Durable owners can stage this opaque preparation without cloning the
    /// complete ref map or recomputing its layout-selected commitment. This
    /// returns canonical bytes only; the selected store must still accept the
    /// immutable write before the materialization can be published.
    pub fn ref_state_frame(&self) -> Result<Vec<u8>, CodecRefusal> {
        encode_body(self.next_ref_state())
    }

    /// Immutable closure body whose root is bound by the RCR.
    #[must_use]
    pub const fn object_closure(&self) -> &PermittedObjectClosure {
        &self.object_closure.closure
    }

    /// The exact immutable frame to stage for this closure.
    ///
    /// The frame is encoded at most once while its opaque preparation is
    /// retained. Reusing these bytes never proves that a particular authority
    /// store holds them; callers must still perform its immutable write.
    pub fn object_closure_frame(&mut self) -> Result<&[u8], CodecRefusal> {
        let frame = match self.object_closure.frame.take() {
            Some(frame) => frame,
            None => encode_body(&self.object_closure.closure)?,
        };
        Ok(self.object_closure.frame.insert(frame).as_slice())
    }

    /// Root the materialization binds to [`Self::next_ref_state`].
    #[must_use]
    pub const fn ref_root(&self) -> Digest {
        self.materialization.roots.ref_root
    }

    /// Root the RCR binds to its canonical ref delta.
    #[must_use]
    pub const fn ref_delta_root(&self) -> Digest {
        self.materialization.record.ref_delta_root
    }

    /// Root the RCR binds to [`Self::object_closure`].
    #[must_use]
    pub const fn object_closure_root(&self) -> Digest {
        self.materialization.record.object_closure_root
    }

    /// The record and resulting roots to publish after both bodies were staged.
    #[must_use]
    pub fn into_materialization(self) -> CommitMaterialization {
        self.materialization
    }

    /// Returns the staged materialization and its reusable pure closure work.
    ///
    /// The preparation carries no durable-storage claim, even when the caller
    /// obtained it after a successful write. A later use rechecks exact input
    /// membership and must stage the frame through the selected authority.
    #[must_use]
    pub fn into_materialization_and_closure(
        self,
    ) -> (CommitMaterialization, PreparedCanonicalClosure) {
        (self.materialization, self.object_closure)
    }

    /// Returns the staged materialization, successor ref state, and reusable
    /// pure closure work so a single microbatch attempt can carry the exact
    /// ref state forward without cloning the full ref map on every command.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        CommitMaterialization,
        CanonicalRefState,
        PreparedCanonicalClosure,
    ) {
        (
            self.materialization,
            self.next_ref_state.into_owned(),
            self.object_closure,
        )
    }
}

/// Evidence used to construct one immutable terminal refusal record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalMaterialization {
    /// Policy epoch that evaluated the refusal.
    pub policy_epoch: fgit_types::PolicyEpoch,
    /// Bounded, stable explanation for the record.
    pub detail: String,
    /// Root over the evidence that supports the refusal.
    pub evidence_root: Digest,
}

/// The read-only integration seam for an admission attempt.
///
/// Every method receives a [`PublicationBasis`] derived from an authenticated
/// authority receipt.  Implementors therefore must not use an advertisement,
/// a connection-local cache, or a mutable local ref table as the basis for an
/// admission decision.  Snapshotting is deliberately distinct from successor
/// materialization: a node may safely expose this exact-head read view while
/// only its asynchronous driver can stage a successor.
pub trait AdmissionSnapshotProjection {
    /// Opens a read-only projection rooted in exactly this authenticated head.
    fn snapshot(
        &self,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, RefusalCode>;
}

/// The synchronous materialization seam for a blocking admission caller.
///
/// This trait is intentionally separate from [`AsyncAdmissionProjection`]. A
/// projection that needs asynchronous durable staging must not type-check at a
/// blocking entrypoint, where a typed staging refusal would otherwise become a
/// permanent canonical terminal decision for a retryable request.
pub trait AdmissionProjection: AdmissionSnapshotProjection {
    /// Opts into bounded, wire-ordered ref publication from derived batch state.
    /// The default retains the single-transaction materialization contract.
    fn supports_ref_microbatching(&self) -> bool {
        false
    }

    /// Stages a committing fold against the original authenticated basis and
    /// accepted earlier ref effects. Only the admission driver can construct
    /// this state. Implementors opting in must use its current refs rather than
    /// rereading the original ref root for every command.
    fn materialize_batch_commit(
        &self,
        _state: &microbatch::BatchRefState,
        _request: &TransactionRequest,
        _fold: &TransactionFoldReport,
        _closure: &ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure> {
        Err(ProjectionFailure::Unavailable(
            RefusalCode::DurabilityProfileUnavailable,
        ))
    }

    /// Materializes a committed fold into an RCR and its successor roots.
    ///
    /// A refusal is an evaluated terminal decision for this exact basis. An
    /// unavailable result means staging or resolving immutable material failed
    /// after the request was sealed but before a head CAS; callers must leave
    /// that transaction undecided so the same request can retry.
    fn materialize_commit(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        closure: &ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure>;

    /// Supplies the policy evidence for a terminal refusal.
    fn materialize_refusal(
        &self,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode>;
}

/// Asynchronous materialization capability for an admission driver.
///
/// This trait intentionally does not extend [`AdmissionProjection`] or
/// [`AdmissionSnapshotProjection`]. An asynchronous durable projection must
/// not type-check at a blocking entrypoint, where a staging refusal would
/// otherwise become a permanent canonical terminal decision. It also loads
/// the snapshot asynchronously from the exact authenticated basis selected by
/// each CAS attempt, so a normal CAS replan cannot reuse a stale cache entry
/// or turn that race into a terminal refusal.
///
/// `Authority` and its request context are passed explicitly rather than
/// captured in a projection cache. An implementation therefore loads and
/// stages immutable bodies through the same authority operation that will
/// later select them by exact-head publication; no local materialization
/// becomes authority.
pub trait AsyncAdmissionProjection<Authority>: Sync
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    /// Recheck request-owned publication authority after terminal recovery and
    /// immediately before starting publication of a new decision. This does not
    /// replace exact-basis policy or grant validation, or a context deadline
    /// which continues to govern awaited authority work. Historical terminal
    /// outcomes must remain recoverable without this publication permission.
    fn publication_checkpoint(&self, _cx: &Authority::Context) -> Result<(), RefusalCode> {
        Ok(())
    }

    /// Collects authority-owned outcome leaves for this publication attempt.
    ///
    /// Hosts with a checkpoint fabric may select the chronicle's verified
    /// retained-leaf collector. Hosts without that capability retain the
    /// bounded genesis walk. Neither route may fabricate a cumulative root:
    /// the returned witness is constructed by authority and remains bound to
    /// its exact observed head token, which the driver checks before planning.
    fn collect_cumulative_outcomes_async<'a>(
        &'a self,
        authority: &'a Authority,
        cx: &'a Authority::Context,
        head_key: &'a HeadKey,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<CumulativeOutcomes, OutcomeFailure>> + Send + 'a {
        collect_cumulative_outcomes_from_authenticated_capsule_checkpoint_async(
            authority,
            cx,
            &CryptoBodyIdentity,
            head_key,
            authenticated,
        )
    }

    /// Opts into the same bounded ref microbatch semantics as the blocking seam.
    fn supports_ref_microbatching(&self) -> bool {
        false
    }

    /// Open a fresh physical staging scope for this private CAS attempt. The
    /// default delegates each command to the eager single-fold entry point.
    fn begin_ref_batch<'a>(
        &'a self,
        authority: &'a Authority,
        cx: &'a Authority::Context,
    ) -> impl microbatch::RefBatchStaging + 'a {
        microbatch::ImmediateRefBatch {
            projection: self,
            store: authority,
            cx,
        }
    }

    /// Stages one fold from the driver's private, authority-derived batch state.
    /// The original head remains the only publication basis; the ref overlay
    /// contains accepted earlier decisions in this same unpublished chunk.
    fn materialize_batch_commit_async<'a>(
        &'a self,
        _authority: &'a Authority,
        _cx: &'a Authority::Context,
        _state: &'a microbatch::BatchRefState,
        _request: &'a TransactionRequest,
        _fold: &'a TransactionFoldReport,
        _closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Unavailable(
            RefusalCode::DurabilityProfileUnavailable,
        )))
    }

    /// Opens a read-only snapshot at the exact authenticated basis for this
    /// attempt. The driver invokes this again after every CAS replan.
    fn snapshot_async<'a>(
        &'a self,
        authority: &'a Authority,
        cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a;

    /// Materializes a committing fold after the async driver has authenticated
    /// its publication basis.
    fn materialize_commit_async<'a>(
        &'a self,
        authority: &'a Authority,
        cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a;

    /// Materializes evidence for a terminal refusal before its decision can
    /// become visible through the authority-head replacement.
    fn materialize_refusal_async<'a>(
        &'a self,
        authority: &'a Authority,
        cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a;

    /// The receive-validation authority commitment of `basis`, when this
    /// projection's latest snapshot prepared exactly that basis.
    ///
    /// The async driver asks only after [`Self::snapshot_async`] for the same
    /// basis. `None` (the default) keeps a stale receive validation refused.
    fn validation_authority(&self, basis: &PublicationBasis) -> Option<ReceiveValidationAuthority> {
        let _ = basis;
        None
    }

    /// Expected `RepositoryCommitRecord::object_closure_root` for a commit
    /// materialized against `basis` after [`Self::snapshot_async`] prepared
    /// `basis`.
    ///
    /// Under whole-body per-decision layouts (`0, 1, 2, 4, 5`) this equals
    /// `closure.object_closure_root`. Under
    /// [`RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2`] (`6`) it is
    /// the Merkle apex over the union of `basis`'s cumulative admitted closure
    /// and `closure.objects`.
    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<Digest, RefusalCode> {
        let _ = basis;
        Ok(closure.object_closure_root)
    }
}

/// The outcome of a projection operation before a terminal decision is
/// published.
///
/// [`Self::Refuse`] is an evaluated terminal policy result. [`Self::Unavailable`]
/// says the projection could not acquire or verify the material required to
/// decide; the driver returns an [`AdmissionError`] and publishes nothing.
/// In particular, a cancellation or durable I/O failure must not become a
/// canonical refusal solely because it occurred before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionFailure {
    /// The projection evaluated a terminal refusal for this exact basis.
    Refuse(RefusalCode),
    /// Required material was unavailable before any terminal decision.
    Unavailable(RefusalCode),
}

/// Compatibility name for projection failures returned through the async
/// admission surface.
pub type AsyncProjectionFailure = ProjectionFailure;

/// The one canonical immutable ref-state body selected by an authority head's
/// `ref_root`.
///
/// The payload is a canonical map from validated ref names to native Git
/// object identities plus the optional target of the repository's `HEAD`
/// symbolic ref.  [`Encoder::write_canonical_map`] sorts by each key's
/// encoded bytes and refuses duplicate keys; the explicit codec operation is
/// the ordering rule, rather than an incidental property of `BTreeMap`.
///
/// `HEAD` itself is not a direct ref and therefore cannot appear in `refs`.
/// Its target is nevertheless part of this body. Whole-body and V2 Merkle
/// layouts authenticate it in the same `ref_root` as direct refs. Historical
/// V1 Merkle layouts omitted it and must not authorize a HEAD advertisement
/// merely because this frame decodes (see [`ref_state_root`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CanonicalRefState {
    refs: BTreeMap<RefName, fgit_types::GitOid>,
    head_target: Option<RefName>,
}

impl CanonicalRefState {
    /// Builds an immutable ref state from uniquely keyed validated refs.
    #[must_use]
    pub const fn new(refs: BTreeMap<RefName, fgit_types::GitOid>) -> Self {
        Self {
            refs,
            head_target: None,
        }
    }

    /// Builds a ref state whose canonical `HEAD` symbolic ref targets a
    /// branch namespace ref.
    ///
    /// The target may be absent from `refs` only for the empty repository's
    /// unborn `HEAD`; a receive transition may not create that state by
    /// deleting an existing target (see [`Self::apply`]).
    pub fn new_with_head_target(
        refs: BTreeMap<RefName, fgit_types::GitOid>,
        head_target: RefName,
    ) -> Result<Self, RefusalCode> {
        validate_head_target(&head_target)?;
        Ok(Self {
            refs,
            head_target: Some(head_target),
        })
    }

    /// The resolved ref map.
    #[must_use]
    pub const fn refs(&self) -> &BTreeMap<RefName, fgit_types::GitOid> {
        &self.refs
    }

    /// The canonical `HEAD` symbolic-ref target, when this state has one.
    #[must_use]
    pub const fn head_target(&self) -> Option<&RefName> {
        self.head_target.as_ref()
    }

    pub fn apply(&self, effects: &BTreeMap<RefName, RefEffect>) -> Result<Self, RefusalCode> {
        self.validate_head_effects(effects)?;
        self.clone().apply_validated(effects)
    }

    /// Advances an exclusively owned preparation without copying unrelated refs.
    ///
    /// The same checks as [`Self::apply`] run before the successor is returned.
    /// A refused successor is consumed, so partially applied effects cannot
    /// become visible to another command or escape as a canonical ref state.
    pub(crate) fn into_applied(
        self,
        effects: &BTreeMap<RefName, RefEffect>,
    ) -> Result<Self, RefusalCode> {
        self.validate_head_effects(effects)?;
        self.apply_validated(effects)
    }

    fn validate_head_effects(
        &self,
        effects: &BTreeMap<RefName, RefEffect>,
    ) -> Result<(), RefusalCode> {
        if let Some(target) = &self.head_target
            && matches!(effects.get(target), Some(RefEffect::Delete))
        {
            // Evaluated through fg043 PolicySnapshot via evaluate_protection,
            // replacing the ad-hoc inline check with deterministic policy evaluation.
            let mut source = crate::policy_bridge::InMemoryPolicySnapshots::new();
            let policy = crate::policy_bridge::compile_branch_protection_policy(
                std::str::from_utf8(target.as_bytes())
                    .map_err(|_| RefusalCode::ProtectedRefTransitionDenied)?,
            )
            .map_err(|_| RefusalCode::ProtectedRefTransitionDenied)?;
            let id = source.pin(policy);
            let now = crate::evidence::current_policy_instant()
                .map_err(|_| RefusalCode::ProtectedRefTransitionDenied)?;
            let verdict = crate::policy_bridge::evaluate_effects_protection(
                &source,
                &id,
                &crate::policy_bridge::SubjectCodeMap::default(),
                fgit_types::PrincipalId::from_bytes([0; 16]),
                crate::policy_bridge::default_principal_snapshot_id(),
                &self.refs,
                effects,
                now,
            )
            .map_err(|_| RefusalCode::ProtectedRefTransitionDenied)?;
            if let Some(code) = verdict.refusal {
                return Err(code);
            }
        }
        Ok(())
    }

    fn apply_validated(
        mut self,
        effects: &BTreeMap<RefName, RefEffect>,
    ) -> Result<Self, RefusalCode> {
        self.apply_ref_effects(effects);
        self.validate_ref_namespaces(effects)?;
        Ok(self)
    }

    fn apply_ref_effects(&mut self, effects: &BTreeMap<RefName, RefEffect>) {
        for (name, effect) in effects {
            match effect {
                RefEffect::Set(oid) => {
                    self.refs.insert(name.clone(), *oid);
                }
                RefEffect::Delete => {
                    self.refs.remove(name);
                }
            }
        }
    }

    fn validate_ref_namespaces(
        &self,
        effects: &BTreeMap<RefName, RefEffect>,
    ) -> Result<(), RefusalCode> {
        // Judged on the RESULTING set, so creating `a` in the transaction that
        // deletes `a/b` stays legal, as it is upstream.
        for (name, effect) in effects {
            if matches!(effect, RefEffect::Set(_)) && ref_namespace_conflict(&self.refs, name) {
                return Err(RefusalCode::RefNameConflict);
            }
        }
        Ok(())
    }
}

/// Whether `name` and another ref in `refs` are a directory/file pair: one is a
/// `/`-bounded path prefix of the other. Git can never store both, in any ref
/// backend, so a state holding them could be served but never cloned.
fn ref_namespace_conflict(refs: &BTreeMap<RefName, fgit_types::GitOid>, name: &RefName) -> bool {
    let bytes = name.as_bytes();
    // A descendant `name/...`. Every key with `name` as a byte prefix sorts in
    // one contiguous run from `name`; siblings such as `name-x` and `name.x`
    // sort inside it, before `name/`, so the scan continues past them.
    let descendant = refs
        .range(name..)
        .map(|(key, _)| key.as_bytes())
        .take_while(|key| key.starts_with(bytes))
        .any(|key| key.get(bytes.len()) == Some(&b'/'));
    // An ancestor: any `/`-bounded proper prefix of `name` that is itself a ref.
    let ancestor = bytes
        .iter()
        .enumerate()
        .filter(|&(_, byte)| *byte == b'/')
        .filter_map(|(at, _)| RefName::try_new(&bytes[..at]).ok())
        .any(|prefix| refs.contains_key(&prefix));
    descendant || ancestor
}

fn validate_head_target(target: &RefName) -> Result<(), RefusalCode> {
    if target.as_bytes().starts_with(b"refs/heads/") {
        Ok(())
    } else {
        Err(RefusalCode::RefNameInvalid)
    }
}

impl CanonicalBody for CanonicalRefState {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/ref-state/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("ref-state");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 1;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_ref_map("ref-state.refs", &self.refs, |encoder, oid| {
            encoder.write_git_oid(oid);
            Ok(())
        })?;
        out.write_option(self.head_target.as_ref(), |encoder, target| {
            encoder.write_ref_name(target)
        })
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let refs = input
            .read_canonical_map(
                "ref-state.refs",
                Decoder::read_ref_name,
                Decoder::read_git_oid,
            )?
            .into_iter()
            .collect();
        let head_target = input.read_option("ref-state.head_target", Decoder::read_ref_name)?;
        if let Some(target) = &head_target {
            validate_head_target(target).map_err(|_| {
                fgit_types::TypeRefusal::RefNameStructureInvalid {
                    reason: "head_target_not_branch_ref",
                    offset: 0,
                }
            })?;
        }
        Ok(Self { refs, head_target })
    }
}

/// The canonical immutable set of native objects a validated receive may use.
///
/// Elements are canonical-set encoded by their full native-object encoding,
/// including the Git hash algorithm; a SHA-1 and SHA-256 OID with overlapping
/// bytes therefore cannot alias this commitment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PermittedObjectClosure {
    objects: BTreeSet<fgit_types::GitOid>,
}

impl PermittedObjectClosure {
    /// Builds a closure from exactly the validated native object identities.
    #[must_use]
    pub const fn new(objects: BTreeSet<fgit_types::GitOid>) -> Self {
        Self { objects }
    }

    /// The native object identities permitted by this closure.
    #[must_use]
    pub const fn objects(&self) -> &BTreeSet<fgit_types::GitOid> {
        &self.objects
    }

    /// Consumes the closure, returning its native IDs without copying the set.
    /// The returned set carries no admission or disclosure proof.
    #[must_use]
    pub fn into_objects(self) -> BTreeSet<fgit_types::GitOid> {
        self.objects
    }
}

impl CanonicalBody for PermittedObjectClosure {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/admission-object-closure/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("admission-object-closure");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_git_oid_set("permitted-object-closure.objects", &self.objects)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let objects = input
            .read_canonical_set("permitted-object-closure.objects", Decoder::read_git_oid)?
            .into_iter()
            .collect();
        Ok(Self { objects })
    }
}

/// The canonical ref delta recorded by one commit materialization.
///
/// A `None` value means deletion; a present OID means replacement.  It has a
/// separate domain from the resulting state so an old state cannot be replayed
/// where the audit trail expects a change set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CanonicalRefDelta {
    changes: BTreeMap<RefName, Option<fgit_types::GitOid>>,
}

impl CanonicalRefDelta {
    fn from_effects(effects: &BTreeMap<RefName, RefEffect>) -> Self {
        let changes = effects
            .iter()
            .map(|(name, effect)| {
                let value = match effect {
                    RefEffect::Set(oid) => Some(*oid),
                    RefEffect::Delete => None,
                };
                (name.clone(), value)
            })
            .collect();
        Self { changes }
    }

    /// Derives the canonical ref delta from a folded transaction report.
    pub fn from_fold(fold: &TransactionFoldReport) -> Result<Self, RefusalCode> {
        let effects = fold
            .effects()
            .ok_or(RefusalCode::ConflictingSemanticEffects)?;
        Ok(Self::from_effects(&effects.refs))
    }

    /// Computes the domain-pinned canonical root for this ref delta.
    pub fn root(&self) -> Result<Digest, RefusalCode> {
        canonical_ref_delta_root(self)
    }

    /// Reference updates and deletions recorded by this delta.
    #[must_use]
    pub const fn changes(&self) -> &BTreeMap<RefName, Option<fgit_types::GitOid>> {
        &self.changes
    }

    /// Applies this authenticated ref delta to `state`, enforcing the exact
    /// same HEAD and ref-namespace checks as commit preparation.
    pub fn apply_to(&self, state: CanonicalRefState) -> Result<CanonicalRefState, RefusalCode> {
        let effects = self
            .changes
            .iter()
            .map(|(name, value)| {
                let effect = match value {
                    Some(oid) => RefEffect::Set(*oid),
                    None => RefEffect::Delete,
                };
                (name.clone(), effect)
            })
            .collect();
        state.into_applied(&effects)
    }
}

impl CanonicalBody for CanonicalRefDelta {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/admission-ref-delta/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("admission-ref-delta");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_ref_map("ref-delta.changes", &self.changes, |encoder, oid| {
            encoder.write_option(oid.as_ref(), |encoder, oid| {
                encoder.write_git_oid(oid);
                Ok(())
            })
        })
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let changes = input
            .read_canonical_map("ref-delta.changes", Decoder::read_ref_name, |decoder| {
                decoder.read_option("ref-delta.value", Decoder::read_git_oid)
            })?
            .into_iter()
            .collect();
        Ok(Self { changes })
    }
}

/// Computes the domain-pinned commitment used in an authority head's
/// `ref_root`.
pub fn canonical_ref_state_root(state: &CanonicalRefState) -> Result<Digest, RefusalCode> {
    canonical_body_root(state)
}

/// Computes the ref-state commitment selected by an authenticated repository
/// configuration.
///
/// The legacy layout commits to the complete canonical state body.  The
/// historical V1 Merkle layouts commit only to sorted direct refs; their
/// decoded HEAD target is NOT authenticated. V2 commits to an explicit HEAD
/// leaf (including its absence) followed by the sorted direct refs. Historical
/// roots retain their original meaning; live node materialization refuses V1.
/// The canonical map already enforces uniqueness and raw name ordering.
pub fn ref_state_root(
    layout: RootLayoutVersion,
    state: &CanonicalRefState,
) -> Result<Digest, RefusalCode> {
    match layout {
        RootLayoutVersion::LegacyWholeBody => canonical_ref_state_root(state),
        RootLayoutVersion::RefStateMerkleV1
        | RootLayoutVersion::RefStateAndObjectClosureMerkleV1 => {
            Ok(fgit_crypto::ref_map_merkle_root(state.refs()))
        }
        RootLayoutVersion::AuthorityBoundForgePositionMerkleV2
        | RootLayoutVersion::RefStateMerkleV2
        | RootLayoutVersion::RefStateAndObjectClosureMerkleV2
        | RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2 => {
            fgit_crypto::ref_map_merkle_root_v2(state.refs(), state.head_target())
                .map_err(|_| RefusalCode::InternalInvariantBreach)
        }
    }
}

/// Computes the layout-selected commitment for an RCR's staged object closure.
///
/// Under [`RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2`] (`6`),
/// returns the domain-separated Merkle apex over `closure.objects()`; under
/// earlier layouts (`0, 1, 2, 4, 5`), returns the historical whole-body
/// [`permitted_object_closure_root`].
pub fn object_closure_root(
    layout: RootLayoutVersion,
    closure: &PermittedObjectClosure,
) -> Result<Digest, RefusalCode> {
    if layout.commits_authority_object_closure_merkle() {
        Ok(fgit_crypto::object_set_merkle_root(closure.objects()))
    } else {
        permitted_object_closure_root(closure)
    }
}

/// Computes the layout-selected commitment for `forge_position_root`.
///
/// Under [`RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`] (`3`),
/// returns the cardinality-wrapped `forge-position-merkle` v2.0 root over all
/// entries in `state`; under earlier layouts (`0, 1, 2, 4, 5, 6`), returns the
/// exact historical whole-body canonical digest.
pub fn forge_position_root(
    layout: RootLayoutVersion,
    state: &fgit_codec::CanonicalForgePositionState,
) -> Result<Digest, RefusalCode> {
    if layout.commits_authority_forge_position_merkle() {
        let mut leaves = Vec::with_capacity(state.entries().len());
        for entry in state.entries() {
            leaves.push(
                fgit_crypto::ForgePositionLeafV2::try_new(
                    entry.stream(),
                    entry.predecessor_position(),
                    entry.event_count(),
                    entry.event_batch_root(),
                )
                .map_err(|_| RefusalCode::EvidenceInvalid)?,
            );
        }
        fgit_crypto::forge_position_merkle_root_v2(&leaves)
            .map_err(|_| RefusalCode::EvidenceInvalid)
    } else {
        canonical_body_root(state)
    }
}

/// Computes the domain-pinned commitment recorded as an RCR object closure.
///
/// # This value is also a content address, and that constrains its migration
///
/// It is not only the commitment an RCR publishes. The same digest is the
/// immutable key the validated closure frame is staged under, and the key the
/// materializer later reads it back by — `record.object_closure_root` is
/// returned as the lookup key by `select_authority_closure_in` and the decoded
/// body is required to re-derive it. So this function's output has two roles
/// that must agree, and a layout that changed it would have to move the staging
/// key in the same step.
///
/// That is why the object closure did **not** migrate to a Merkle commitment
/// alongside [`RootLayoutVersion::RefStateAndObjectClosureMerkleV1`], the way
/// [`ref_state_root`] migrated the ref state. The ref side can do it because
/// its frame is staged under the same layout-selected root it is read back by;
/// the closure side selects its root before the head's layout has been
/// resolved. Migrating it is a real change to that ordering, not a change to
/// this function.
pub fn permitted_object_closure_root(
    closure: &PermittedObjectClosure,
) -> Result<Digest, RefusalCode> {
    canonical_body_root(closure)
}

fn canonical_ref_delta_root(delta: &CanonicalRefDelta) -> Result<Digest, RefusalCode> {
    canonical_body_root(delta)
}

fn canonical_body_root<Body>(body: &Body) -> Result<Digest, RefusalCode>
where
    Body: CanonicalBody,
{
    let identity =
        body_id(&CryptoBodyIdentity, body).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    Ok(Digest::new(identity.algorithm(), *identity.digest()))
}

/// Immutable backing for canonical admission commitments.
///
/// The backing is an object store, not an authority source: it stages and
/// resolves content-addressed bodies, while only the authenticated authority
/// head selects which ref-state root is canonical.  Implementations must
/// return the body named by `root`; [`CanonicalAdmissionProjection`] verifies
/// that relationship again before evaluating a request.
pub trait CanonicalAdmissionStore {
    /// Resolves a staged ref-state body by its canonical root.
    fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode>;

    /// Stages a ref-state body under the supplied canonical root.
    fn stage_ref_state(&self, root: Digest, state: CanonicalRefState) -> Result<(), RefusalCode>;

    /// Resolves a staged permitted-object closure by its canonical root.
    fn resolve_permitted_object_closure(
        &self,
        root: Digest,
    ) -> Result<PermittedObjectClosure, RefusalCode>;

    /// Stages a permitted-object closure under its canonical root.
    fn stage_permitted_object_closure(
        &self,
        root: Digest,
        closure: PermittedObjectClosure,
    ) -> Result<(), RefusalCode>;

    /// Resolves the hidden-ref visibility policy the authenticated head
    /// selects through its configuration root (frankengit-jkbo).
    ///
    /// The store owns the carrier dispatch — an inline rule list on a legacy
    /// configuration body, or a `policy_root` indirection into a separate
    /// `HiddenRefPolicyBody` — so the projection consumes the built policy and
    /// never learns which carrier served it. A store that holds a policy
    /// under this root but cannot resolve or parse it refuses (fail closed);
    /// a store that holds no policy under this root answers an empty policy.
    ///
    /// There is deliberately no default implementation: every store decides
    /// explicitly, because a default empty answer is how "this repository
    /// hides nothing" silently becomes a served lie.
    fn resolve_hidden_ref_policy(
        &self,
        configuration_root: Digest,
    ) -> Result<RefVisibility, RefusalCode>;
}

/// Immutable non-ref evidence consumed by admission materialization.
///
/// This is supplied by the policy/invariant/outbox owners.  The projection
/// computes the ref state, delta, and closure itself; accepting an unrelated
/// bare digest here would make this layer invent policy or effect evidence it
/// does not own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitEvidence {
    /// Principal/capability snapshot that authorized this commit.
    pub principal_snapshot_id: PrincipalSnapshotId,
    /// Root over forge events (empty for the receive-only slice).
    pub forge_event_batch_root: Digest,
    /// Root over policy evaluation evidence.
    pub policy_decision_root: Digest,
    /// Root over invariant checks for the candidate.
    pub invariant_evidence_root: Digest,
    /// Root over external-effect obligations created by this candidate.
    pub outbox_effect_root: Digest,
    /// Root over retention changes created by this candidate.
    pub retention_delta_root: Digest,
}

/// Policy and evidence owner used by the production projection.
pub trait AdmissionEvidence {
    /// Produces evidence for a committing fold at this exact basis.
    fn commit_evidence(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
    ) -> Result<CommitEvidence, RefusalCode>;

    /// Produces the immutable refusal evidence for this exact basis and code.
    fn refusal_evidence(
        &self,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode>;
}

/// Prepare the canonical successor bodies and RCR for one folded commit.
///
/// This is pure over the exact folded request, authenticated basis, resolved
/// current ref state, validated closure, and evidence.  It does not stage or
/// publish anything.  A synchronous projection and an asynchronous durable
/// adapter therefore share the only code that turns effects into a successor
/// ref root, closure root, ref-delta root, and RCR fields.
pub fn prepare_canonical_commit(
    basis: &PublicationBasis,
    request: &TransactionRequest,
    fold: &TransactionFoldReport,
    closure: &ValidatedClosure,
    current: CanonicalRefState,
    root_layout: RootLayoutVersion,
    evidence: CommitEvidence,
) -> Result<PreparedCanonicalCommit<'static>, RefusalCode> {
    prepare_canonical_commit_reusing_closure(
        basis,
        request,
        fold,
        closure,
        current,
        root_layout,
        evidence,
        None,
    )
}

/// Prepares a commit with optional, previously verified closure computation.
///
/// Every field of the supplied closure must match the opaque preparation.
/// A root alone, matching object count, allocation address or earlier basis
/// never permits reuse. A mismatch follows the ordinary validation path and
/// preserves its refusal ordering. Ref effects, evidence, request identity and
/// every resulting RCR field are still prepared independently for this command.
/// The old preparation is consumed, so a hit transfers its body and optional
/// encoded frame without copying either.
pub fn prepare_canonical_commit_reusing_closure(
    basis: &PublicationBasis,
    request: &TransactionRequest,
    fold: &TransactionFoldReport,
    closure: &ValidatedClosure,
    current: CanonicalRefState,
    root_layout: RootLayoutVersion,
    evidence: CommitEvidence,
    reusable: Option<PreparedCanonicalClosure>,
) -> Result<PreparedCanonicalCommit<'static>, RefusalCode> {
    prepare_canonical_commit_for_layout_reusing_closure(
        basis,
        request,
        fold,
        closure,
        current,
        root_layout,
        None,
        evidence,
        reusable,
    )
}

/// Prepares a canonical commit, uniting `inherited_closure` with `closure` and
/// computing the cumulative Merkle root whenever `root_layout` commits an
/// authority-bound object-closure Merkle tree (`AuthorityBoundObjectClosureMerkleV2`).
///
/// The incoming `ValidatedClosure` is still checked against its own
/// [`permitted_object_closure_root`] first so quarantine validation cannot be
/// bypassed on any layout. On `AuthorityBoundObjectClosureMerkleV2`, a
/// non-genesis `basis` (`latest_committed_rcr_id.is_some()`) requires
/// `inherited_closure` to be `Some` and fails closed otherwise.
pub fn prepare_canonical_commit_for_layout_reusing_closure(
    basis: &PublicationBasis,
    request: &TransactionRequest,
    fold: &TransactionFoldReport,
    closure: &ValidatedClosure,
    current: CanonicalRefState,
    root_layout: RootLayoutVersion,
    inherited_closure: Option<&PermittedObjectClosure>,
    evidence: CommitEvidence,
    reusable: Option<PreparedCanonicalClosure>,
) -> Result<PreparedCanonicalCommit<'static>, RefusalCode> {
    prepare_canonical_commit_from_ref_state(
        basis,
        request,
        fold,
        closure,
        ref_staging::RefStateInput::Owned(current),
        root_layout,
        inherited_closure,
        evidence,
        reusable,
    )
}

fn prepare_canonical_commit_from_ref_state<'state>(
    basis: &PublicationBasis,
    request: &TransactionRequest,
    fold: &TransactionFoldReport,
    closure: &ValidatedClosure,
    current: ref_staging::RefStateInput<'state>,
    root_layout: RootLayoutVersion,
    inherited_closure: Option<&PermittedObjectClosure>,
    evidence: CommitEvidence,
    reusable: Option<PreparedCanonicalClosure>,
) -> Result<PreparedCanonicalCommit<'state>, RefusalCode> {
    let effects = fold
        .effects()
        .ok_or(RefusalCode::ConflictingSemanticEffects)?;
    if !effects.forge.is_empty() || !effects.retention.is_empty() || !effects.outbox.is_empty() {
        return Err(RefusalCode::ConflictingSemanticEffects);
    }

    let next_ref_state = current.apply(&effects.refs)?;
    let ref_root = ref_state_root(root_layout, next_ref_state.state())?;
    let empty_inherited = PermittedObjectClosure::default();
    let effective_inherited = if root_layout.commits_authority_object_closure_merkle() {
        match inherited_closure {
            Some(inherited) => Some(inherited),
            None if basis.body().latest_committed_rcr_id.is_none() => Some(&empty_inherited),
            None => return Err(RefusalCode::ObjectClosureIncomplete),
        }
    } else {
        None
    };
    let object_closure = match reusable
        .filter(|prepared| prepared.matches_for_layout(closure, root_layout, effective_inherited))
    {
        Some(prepared) => prepared,
        None => {
            let incoming = PermittedObjectClosure::new(closure.objects.clone());
            let incoming_root = permitted_object_closure_root(&incoming)?;
            if incoming_root != closure.object_closure_root {
                return Err(RefusalCode::ObjectClosureIncomplete);
            }
            if let Some(inherited) = effective_inherited {
                let mut united_set = inherited.objects.clone();
                united_set.extend(closure.objects.iter().copied());
                let united = PermittedObjectClosure::new(united_set);
                let root = object_closure_root(root_layout, &united)?;
                PreparedCanonicalClosure {
                    closure: united,
                    root,
                    root_layout,
                    validated_input_root: incoming_root,
                    validated_input_objects: closure.objects.clone(),
                    inherited_objects: Some(inherited.objects.clone()),
                    frame: None,
                }
            } else {
                PreparedCanonicalClosure {
                    closure: incoming,
                    root: incoming_root,
                    root_layout,
                    validated_input_root: incoming_root,
                    validated_input_objects: closure.objects.clone(),
                    inherited_objects: None,
                    frame: None,
                }
            }
        }
    };
    let object_closure_root = object_closure.root;

    let ref_delta_root = canonical_ref_delta_root(&CanonicalRefDelta::from_effects(&effects.refs))?;
    let roots = ResultingRoots {
        ref_root,
        forge_position_root: basis.body().forge_position_root,
        retention_root: basis.body().retention_root,
        outbox_root: basis.body().outbox_root,
        policy_epoch: basis.body().policy_epoch,
        compaction_generation_link: None,
    };
    let materialization = CommitMaterialization {
        record: RepositoryCommitRecord {
            repository_id: request.repository,
            // `PublicationPlan` owns final sequence and predecessor stamping.
            // These values only satisfy the complete RCR shape before it is
            // handed to that plan; they are never identified.
            repository_sequence: RepositorySequence::FIRST,
            parent_rcr_id: None,
            tx_id: request.tx_id,
            principal_snapshot_id: evidence.principal_snapshot_id,
            canonical_request_digest: request.canonical_request_digest,
            ref_delta_root,
            resulting_ref_root: roots.ref_root,
            object_closure_root,
            forge_event_batch_root: evidence.forge_event_batch_root,
            resulting_forge_position_root: roots.forge_position_root,
            policy_epoch: roots.policy_epoch,
            policy_decision_root: evidence.policy_decision_root,
            invariant_evidence_root: evidence.invariant_evidence_root,
            outbox_effect_root: evidence.outbox_effect_root,
            retention_delta_root: evidence.retention_delta_root,
        },
        roots,
    };
    Ok(PreparedCanonicalCommit {
        next_ref_state,
        object_closure,
        materialization,
    })
}

/// Production implementation of [`AdmissionProjection`].
///
/// It resolves the state selected by the supplied authenticated head, verifies
/// its content-addressed root, applies the folded ref effects, then stages the
/// successor body before returning the same successor root to chronicle.  It
/// never reads a connection-local ref map or treats staged objects as
/// canonical visibility.
#[derive(Clone, Debug)]
pub struct CanonicalAdmissionProjection<Store, Evidence> {
    store: Store,
    evidence: Evidence,
}

impl<Store, Evidence> CanonicalAdmissionProjection<Store, Evidence> {
    /// Connects a canonical immutable object store to its policy/evidence
    /// provider.  Authority-head publication remains the caller's CAS path.
    #[must_use]
    pub const fn new(store: Store, evidence: Evidence) -> Self {
        Self { store, evidence }
    }

    /// Stages canonical genesis/import state and returns the corresponding
    /// ref and closure roots.  [`initialize_canonical_repository`] is the
    /// matching root-last authority publication path.
    pub fn stage_initial_state(
        &self,
        refs: CanonicalRefState,
        closure: PermittedObjectClosure,
    ) -> Result<CanonicalCommitments, RefusalCode>
    where
        Store: CanonicalAdmissionStore,
    {
        let ref_root = canonical_ref_state_root(&refs)?;
        let object_closure_root = permitted_object_closure_root(&closure)?;
        self.store.stage_ref_state(ref_root, refs)?;
        self.store
            .stage_permitted_object_closure(object_closure_root, closure)?;
        Ok(CanonicalCommitments {
            ref_root,
            object_closure_root,
        })
    }

    fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode>
    where
        Store: CanonicalAdmissionStore,
    {
        let state = self.store.resolve_ref_state(root)?;
        if canonical_ref_state_root(&state)? == root {
            Ok(state)
        } else {
            Err(RefusalCode::InternalInvariantBreach)
        }
    }
}

/// The two canonical commitments produced together for import or a validated
/// receive.  The ref root enters the authority head; the closure root enters
/// the RCR that commits the receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalCommitments {
    /// Root selected by an authority head.
    pub ref_root: Digest,
    /// Root recorded in the committing RCR.
    pub object_closure_root: Digest,
}

/// First authority head plus the canonical commitments staged before it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalGenesis {
    /// The exact initial head published through authority initialization.
    pub head: RepositoryAuthorityHeadBody,
    /// The separately recorded ref and closure commitments.
    pub commitments: CanonicalCommitments,
}

/// Stages canonical import state, computes the initial `ref_root` with the
/// same code used for later commits, then publishes the first authority head.
///
/// The closure root has no head field by design: it belongs to the RCR for a
/// validated receive.  It is staged here so import and steady-state use one
/// canonical closure format rather than two incompatible definitions.
pub fn initialize_canonical_repository<Authority, Store, Evidence>(
    authority: &Authority,
    head_key: &HeadKey,
    mut head: RepositoryAuthorityHeadBody,
    projection: &CanonicalAdmissionProjection<Store, Evidence>,
    refs: CanonicalRefState,
    closure: PermittedObjectClosure,
) -> Result<CanonicalGenesis, CanonicalGenesisFailure>
where
    Authority: AuthorityStore + ?Sized,
    Store: CanonicalAdmissionStore,
{
    let commitments = projection
        .stage_initial_state(refs, closure)
        .map_err(CanonicalGenesisFailure::Refusal)?;
    head.ref_root = commitments.ref_root;
    initialize_repository(authority, head_key, &head)
        .map_err(CanonicalGenesisFailure::Authority)?;
    Ok(CanonicalGenesis { head, commitments })
}

/// Failure while staging import commitments or publishing the initial head.
#[derive(Debug)]
pub enum CanonicalGenesisFailure {
    /// A canonical state or closure could not be staged.
    Refusal(RefusalCode),
    /// Authority refused the initial root-last publication.
    Authority(OutcomeFailure),
}

impl Display for CanonicalGenesisFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(code) => write!(formatter, "canonical genesis refused: {code:?}"),
            Self::Authority(failure) => {
                write!(formatter, "canonical genesis authority failure: {failure}")
            }
        }
    }
}

impl<Store, Evidence> AdmissionSnapshotProjection for CanonicalAdmissionProjection<Store, Evidence>
where
    Store: CanonicalAdmissionStore,
{
    fn snapshot(
        &self,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, RefusalCode> {
        let authenticated_body = authenticated
            .body()
            .map_err(|_| RefusalCode::AuthorityReceiptInvalid)?;
        if authenticated_body != *basis.body() {
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let state = self.resolve_ref_state(authenticated_body.ref_root)?;
        // The visibility policy is resolved from the configuration the
        // authenticated head selects, through the store's carrier dispatch
        // (frankengit-jkbo). A store that holds an unresolvable policy refuses
        // the whole snapshot rather than serving an unfiltered view.
        let hidden_refs = self
            .store
            .resolve_hidden_ref_policy(authenticated_body.configuration_root)?;
        Ok(AdmissionSnapshot {
            refs: state.refs,
            head_target: state.head_target,
            forge_positions: BTreeMap::new(),
            retention: BTreeSet::new(),
            outbox: BTreeMap::new(),
            hidden_refs,
            tag_peels: BTreeMap::new(),
        })
    }
}

impl<Store, Evidence> AdmissionProjection for CanonicalAdmissionProjection<Store, Evidence>
where
    Store: CanonicalAdmissionStore,
    Evidence: AdmissionEvidence,
{
    fn supports_ref_microbatching(&self) -> bool {
        true
    }

    fn materialize_batch_commit(
        &self,
        state: &microbatch::BatchRefState,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        closure: &ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure> {
        microbatch::materialize_canonical(
            self,
            state.basis(),
            state.refs().clone(),
            request,
            fold,
            closure,
        )
    }

    fn materialize_commit(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        closure: &ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure> {
        let current = self
            .resolve_ref_state(basis.body().ref_root)
            .map_err(ProjectionFailure::Unavailable)?;
        microbatch::materialize_canonical(self, basis, current, request, fold, closure)
    }

    fn materialize_refusal(
        &self,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode> {
        self.evidence.refusal_evidence(basis, tx_id, code)
    }
}

impl<Authority, Store, Evidence> AsyncAdmissionProjection<Authority>
    for CanonicalAdmissionProjection<Store, Evidence>
where
    Authority: AsyncAuthorityStore + ?Sized,
    Store: CanonicalAdmissionStore + Sync,
    Evidence: AdmissionEvidence + Sync,
{
    fn supports_ref_microbatching(&self) -> bool {
        true
    }

    fn materialize_batch_commit_async<'a>(
        &'a self,
        _authority: &'a Authority,
        _cx: &'a Authority::Context,
        state: &'a microbatch::BatchRefState,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(AdmissionProjection::materialize_batch_commit(
            self, state, request, fold, closure,
        ))
    }

    fn snapshot_async<'a>(
        &'a self,
        _authority: &'a Authority,
        _cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a {
        std::future::ready(
            AdmissionSnapshotProjection::snapshot(self, basis, authenticated)
                .map_err(ProjectionFailure::Refuse),
        )
    }

    fn materialize_commit_async<'a>(
        &'a self,
        _authority: &'a Authority,
        _cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(self.materialize_commit(basis, request, fold, closure))
    }

    fn materialize_refusal_async<'a>(
        &'a self,
        _authority: &'a Authority,
        _cx: &'a Authority::Context,
        basis: &'a PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(
            self.materialize_refusal(basis, tx_id, code)
                .map_err(ProjectionFailure::Refuse),
        )
    }
}

/// The stable session-to-transaction mapping returned by admission.
///
/// `tx_ids` are in original wire command order, even though the sealed
/// semantic request sorts its ref commands canonically.  That distinction is
/// intentional: request identity is order-independent for independent ref
/// targets, while report-status is wire-order observable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionMapping {
    /// Whether the receive session is one all-or-nothing transaction.
    pub atomic: bool,
    /// One `TxId` for an atomic session, or one `TxId` per command otherwise.
    pub tx_ids: Vec<TxId>,
}

/// A terminal outcome attached to one receive command in wire order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandOutcome {
    /// The `TxId` whose authenticated decision controls this status.
    pub tx_id: TxId,
    /// Authenticated terminal decision.  This is never inferred from pack
    /// receipt or from a successful staging write.
    pub terminal: fgit_authority::TerminalOutcome,
}

/// Authenticated outcome of one receive session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionResult {
    /// Explicit atomic/non-atomic transaction mapping.
    pub session: SessionMapping,
    /// Per-command terminal outcomes in receive wire order.
    pub commands: Vec<CommandOutcome>,
}

impl AdmissionResult {
    /// Converts only authenticated terminal outcomes into receive-pack status
    /// records.  This method is intentionally the sole route from admission
    /// to `report-status`; a successful pack handoff has no corresponding API.
    #[must_use]
    pub fn command_statuses(&self) -> Vec<ReceiveCommandStatus> {
        self.commands
            .iter()
            .map(|command| status_from_terminal(command.terminal.outcome))
            .collect()
    }

    /// Produces report-status packets after every command has a terminal
    /// authority outcome.  The caller retains ownership of the receive limits
    /// selected at protocol admission.
    pub fn report_packets(
        &self,
        request: &ReceiveRequest,
        limits: &fgit_wire::receive::ReceiveLimits,
    ) -> Result<Vec<Packet>, ReceiveError> {
        report_status(request, UnpackStatus::Ok, &self.command_statuses(), limits)
    }
}

/// Typed failure before a reportable terminal outcome exists.
#[derive(Debug)]
pub enum AdmissionError {
    /// The receive core refused before it could produce a validated receive.
    ///
    /// This deliberately retains the complete wire-owned vocabulary.  The
    /// node's asynchronous transport wrapper must not collapse a structural,
    /// validation, cancellation, or authoritative handoff refusal into an
    /// invented admission or wire error.
    Receive(ReceiveError),
    /// The configured command or retry bound is invalid.
    InvalidLimit,
    /// The receive request does not match the configured repository format.
    ObjectFormatMismatch,
    /// The receive request exceeds the bounded transaction lowerer.
    CommandLimitExceeded { limit: usize },
    /// Repeating ordered push options into independent requests exceeds the
    /// bounded lowering allocation, before any transaction is sealed.
    PushOptionWorkExceeded { limit: usize, observed: usize },
    /// The complete recovery descriptor exceeds its independent byte ceiling.
    SessionDescriptorBytesExceeded { limit: usize, observed: usize },
    /// A bounded ref chunk exceeded the canonical decision-batch byte budget.
    MicrobatchBytesExceeded { limit: usize, observed: usize },
    /// Conversion from validated wire ref bytes unexpectedly failed.
    RefName(fgit_types::TypeRefusal),
    /// Request canonicalization refused the lowered semantic request.
    Request(fgit_authority::RequestRefusal),
    /// Sealing/refusal-record staging failed.
    Seal(Box<SealFailure>),
    /// Canonical transaction identity derivation refused an input.
    Identity(Box<fgit_authority::IdentityRefusal>),
    /// Authority did not have a repository head to authenticate.
    HeadAbsent,
    /// Authority head authentication or reading failed.
    Authority(AuthorityFailure),
    /// Authority head bytes were not a canonical head body.
    HeadCodec(fgit_codec::CodecRefusal),
    /// An authenticated head receipt and its decoded body name different
    /// generations, so no materializer is allowed to treat either as a basis.
    HeadGenerationMismatch {
        /// Generation declared by the authenticated receipt.
        receipt: fgit_types::HeadGeneration,
        /// Generation carried by the decoded head body.
        body: fgit_types::HeadGeneration,
    },
    /// The head identity could not be computed or did not have its pinned type.
    HeadIdentity(fgit_codec::CodecRefusal),
    /// Chronicle refused a batch/head pair before it reached the CAS.
    Chronicle(fgit_chronicle::ChronicleRefusal),
    /// A policy transition could not retain exact canonical revocation state.
    RevocationTransition(Box<fgit_authority::CapabilityRevocationTransitionRefusal>),
    /// Publication or replay refused to answer.
    Outcome(Box<OutcomeFailure>),
    /// Asynchronous projection material was unavailable before a terminal
    /// decision could be published.
    AsyncProjectionUnavailable(RefusalCode),
    /// Synchronous projection material was unavailable after sealing but
    /// before head CAS, so this exact transaction remains undecided and
    /// retryable.
    ProjectionUnavailable {
        /// The sealed transaction that was left undecided.
        tx_id: Box<TxId>,
        /// The unavailable material's typed refusal code.
        code: RefusalCode,
    },
    /// A materializer gave a commit record inconsistent with the sealed request.
    MaterializationMismatch(&'static str),
    /// A sealed merge's own parts do not describe one merge.
    ///
    /// Distinct from [`Self::MaterializationMismatch`], which reports that a
    /// materialization disagreed with the record built from it. This one is
    /// earlier and about the caller's own inputs: the attempt, the effect
    /// package, and the validated closure are three views of a single merge,
    /// and admission refuses before sealing when they disagree.
    ///
    /// It is a pre-seal rejection under `NORMATIVE_PROTOCOL_CONTRACTS.md`
    /// section 5.1 rather than a published refusal, and deliberately so: with
    /// no coherent request there is no canonical request digest, so there is
    /// no `TxId` under which a refusal could be published.
    MergeIncoherent {
        /// Which part disagreed.
        field: &'static str,
    },
    /// A terminal decision published but its `TxId` could not be resolved.
    PublishedOutcomeMissing,
    /// A pre-CAS duplicate verdict omitted the terminal outcome for this request.
    AlreadyDecidedOutcomeMissing,
    /// Bounded re-planning made no terminal decision.
    CasReplanLimitExceeded { limit: usize },
    /// Another transaction was published after the validation, and the caller
    /// asked to validate again
    /// ([`BasisBoundValidatedReceive::returning_a_moved_basis`]). The sealed
    /// transaction stays undecided.
    ValidationBasisMoved,
}

impl Display for AdmissionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Receive(error) => Display::fmt(error, formatter),
            Self::InvalidLimit => formatter.write_str("invalid receive admission limit"),
            Self::ObjectFormatMismatch => {
                formatter.write_str("receive quarantine format differs from repository format")
            }
            Self::CommandLimitExceeded { limit } => {
                write!(
                    formatter,
                    "receive command count exceeds admission limit {limit}"
                )
            }
            Self::PushOptionWorkExceeded { limit, observed } => write!(
                formatter,
                "push option lowering needs {observed} bytes; the limit is {limit}; reduce the command count or push options"
            ),
            Self::SessionDescriptorBytesExceeded { limit, observed } => write!(
                formatter,
                "receive session recovery descriptor needs {observed} bytes; the limit is {limit}; shorten ref names or push options, or split the push"
            ),
            Self::MicrobatchBytesExceeded { limit, observed } => write!(
                formatter,
                "receive microbatch needs {observed} canonical bytes; limit is {limit}",
            ),
            Self::RefName(refusal) => write!(formatter, "receive ref name refused: {refusal}"),
            Self::Request(refusal) => write!(formatter, "semantic request refused: {refusal}"),
            Self::Seal(failure) => {
                write!(formatter, "sealing or refusal staging failed: {failure}")
            }
            Self::Identity(refusal) => write!(formatter, "transaction identity refused: {refusal}"),
            Self::HeadAbsent => formatter.write_str("repository authority head is absent"),
            Self::Authority(failure) => write!(formatter, "authority failure: {failure}"),
            Self::HeadCodec(refusal) => {
                write!(formatter, "authority head decode refused: {refusal}")
            }
            Self::HeadGenerationMismatch { receipt, body } => write!(
                formatter,
                "authority head receipt generation {} disagrees with decoded body generation {}",
                receipt.get(),
                body.get()
            ),
            Self::HeadIdentity(refusal) => {
                write!(formatter, "authority head identity refused: {refusal}")
            }
            Self::Chronicle(refusal) => {
                write!(formatter, "chronicle publication refused: {refusal}")
            }
            Self::RevocationTransition(refusal) => {
                write!(
                    formatter,
                    "policy revocation carry-forward refused: {refusal}"
                )
            }
            Self::Outcome(failure) => {
                write!(formatter, "terminal outcome resolution failed: {failure}")
            }
            Self::AsyncProjectionUnavailable(code) => write!(
                formatter,
                "asynchronous admission projection was unavailable before publication: {code:?}"
            ),
            Self::ProjectionUnavailable { tx_id, code } => write!(
                formatter,
                "admission projection was unavailable for sealed transaction {tx_id:?} before publication: {code:?}"
            ),
            Self::MergeIncoherent { field } => {
                write!(formatter, "sealed merge parts disagree about {field}")
            }
            Self::MaterializationMismatch(field) => {
                write!(formatter, "materializer supplied inconsistent {field}")
            }
            Self::PublishedOutcomeMissing => {
                formatter.write_str("published transaction has no authenticated terminal outcome")
            }
            Self::AlreadyDecidedOutcomeMissing => formatter
                .write_str("pre-CAS duplicate verdict omitted the authenticated terminal outcome"),
            Self::CasReplanLimitExceeded { limit } => {
                write!(formatter, "head CAS re-plan limit {limit} exhausted")
            }
            Self::ValidationBasisMoved => formatter.write_str(
                "other transactions were published while this one was being checked, and nothing was decided; send the same request with the same key again",
            ),
        }
    }
}

impl Error for AdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Receive(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ReceiveError> for AdmissionError {
    fn from(error: ReceiveError) -> Self {
        Self::Receive(error)
    }
}

impl From<AuthorityFailure> for AdmissionError {
    fn from(failure: AuthorityFailure) -> Self {
        Self::Authority(failure)
    }
}

impl From<fgit_authority::RequestRefusal> for AdmissionError {
    fn from(refusal: fgit_authority::RequestRefusal) -> Self {
        Self::Request(refusal)
    }
}

impl From<SealFailure> for AdmissionError {
    fn from(failure: SealFailure) -> Self {
        Self::Seal(Box::new(failure))
    }
}

impl From<fgit_authority::IdentityRefusal> for AdmissionError {
    fn from(refusal: fgit_authority::IdentityRefusal) -> Self {
        Self::Identity(Box::new(refusal))
    }
}

impl From<fgit_chronicle::ChronicleRefusal> for AdmissionError {
    fn from(refusal: fgit_chronicle::ChronicleRefusal) -> Self {
        Self::Chronicle(refusal)
    }
}

impl From<fgit_authority::CapabilityRevocationTransitionRefusal> for AdmissionError {
    fn from(refusal: fgit_authority::CapabilityRevocationTransitionRefusal) -> Self {
        Self::RevocationTransition(Box::new(refusal))
    }
}

impl From<OutcomeFailure> for AdmissionError {
    fn from(failure: OutcomeFailure) -> Self {
        Self::Outcome(Box::new(failure))
    }
}

/// Lowers a structurally validated receive session, seals each resulting
/// request, evaluates it against a fresh authenticated basis, and publishes
/// only through the exact-head CAS.
pub fn admit_validated_receive<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    validated: &ValidatedReceive,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    admit_input(
        store,
        context,
        &receive_input(validated),
        limits,
        projection,
    )
}

/// Admits a production receive whose validator proof is bound to one exact
/// authority basis.
///
/// Unlike [`admit_validated_receive`], every attempted publication basis must
/// match the basis retained by validation. A CAS replan therefore produces the
/// typed stale-authority refusal instead of reusing an external-base closure
/// authorized under the predecessor head.
pub fn admit_basis_bound_validated_receive<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    validated: &BasisBoundValidatedReceive,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    admit_input(
        store,
        context,
        &basis_bound_receive_input(validated),
        limits,
        projection,
    )
}

/// Admit one already-planned session against the authority.
///
/// The single blocking driver. Both public entrypoints reach the authority
/// through it, so receive-pack and source-import admission share not only the
/// per-attempt decisions but the session's control flow — the atomic/per-command
/// split, the order of attempts, and how their outcomes are assembled.
fn admit_input<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    let plan = plan_session(context, input, limits)?;
    let terminals = if plan.atomic {
        SessionTerminals::Atomic(admit_one(
            store,
            context,
            input.closure,
            input.validation_basis,
            &plan.lowered[0],
            projection,
            limits,
        )?)
    } else if projection.supports_ref_microbatching() {
        let mut outcomes = Vec::with_capacity(plan.lowered.len());
        microbatch::admit_non_atomic(
            store,
            context,
            input,
            &plan,
            limits,
            projection,
            &mut outcomes,
        )?;
        SessionTerminals::PerCommand(outcomes)
    } else {
        let mut outcomes = Vec::with_capacity(plan.lowered.len());
        let mut current_validation_basis = input.validation_basis;
        for request in &plan.lowered {
            let outcome = admit_one(
                store,
                context,
                input.closure,
                current_validation_basis,
                request,
                projection,
                limits,
            )?;
            if matches!(
                outcome.outcome,
                fgit_types::DecisionOutcome::Committed { .. }
            ) {
                current_validation_basis = None;
            }
            outcomes.push(outcome);
        }
        SessionTerminals::PerCommand(outcomes)
    };
    Ok(assemble_result(plan, terminals))
}

// --- the shared decision core ---------------------------------------------
//
// Everything in this section is synchronous and touches no `AuthorityStore`.
// It is what the blocking and asynchronous admission surfaces have in common:
// the order the checks run in, which refusal code each branch selects, what
// becomes canonical, and what a losing candidate may conclude. The two
// surfaces differ only in how they wait for the store.
//
// This split is load-bearing rather than stylistic. AGENTS.md §10 requires a
// normative rule to live in one authoritative location, and §5.2's terminality
// and replan rules are exactly such rules. A mechanical `async fn` + `.await`
// sweep over the publication path would have produced a second copy of each,
// free to drift.

/// The plan for a single admission attempt, decided before any publication.
///
/// A refusal and a commit are the only two outcomes an attempt can plan, and
/// the choice between them is made once, here, for both surfaces.
#[derive(Debug)]
enum PlannedPublication {
    /// Publish a terminal refusal carrying this code.
    Refuse(RefusalCode),
    /// Publish the commit this materialization describes.
    ///
    /// Boxed because a materialization carries an RCR and its successor roots
    /// while the refusing arm carries one code; inlining it would make every
    /// refusal pay for the width of a commit.
    Commit(Box<CommitMaterialization>),
}

/// A folded commit whose successor bodies still need materialization.
///
/// The request and fold were derived from one authenticated basis by the
/// shared planner.  The asynchronous driver may await immutable staging for
/// this value, but it must not redo snapshot selection, intent evaluation, or
/// refusal-code selection around that wait.
struct PreparedCommit {
    request: TransactionRequest,
    fold: TransactionFoldReport,
}

/// The part of a publication decision that does not perform successor-body
/// materialization.
enum PublicationPreparation {
    /// Snapshot or fold selected this terminal refusal.
    Refuse(RefusalCode),
    /// The fold committed; a projection must now materialize its immutable
    /// successor bodies before the authority driver can publish it.
    ///
    /// Boxed for the same reason [`PlannedPublication::Commit`] is: a prepared
    /// commit carries a whole `TransactionRequest` and its fold report — 616
    /// bytes against the refusing arm's one — so inlining it would make every
    /// refusal pay the width of a commit.
    Commit(Box<PreparedCommit>),
}

/// Derive the publication basis from an authenticated head.
///
/// The basis identity is derived from the head body itself, so a basis can
/// never name a head that was not authenticated. Shared so that both surfaces
/// bind the same identity to the same bytes.
fn basis_from_authenticated(
    authenticated: &AuthenticatedHead,
) -> Result<PublicationBasis, AdmissionError> {
    let body = authenticated.body().map_err(|failure| match failure {
        fgit_authority::HeadBodyRefusal::Codec(refusal) => AdmissionError::HeadCodec(refusal),
        fgit_authority::HeadBodyRefusal::GenerationMismatch { receipt, body } => {
            AdmissionError::HeadGenerationMismatch { receipt, body }
        }
    })?;
    let id = body_id(&CryptoBodyIdentity, &body)
        .map_err(AdmissionError::HeadIdentity)
        .and_then(|id| {
            fgit_types::RepositoryAuthorityHeadId::from_internal_object_id(id)
                .map_err(|refusal| AdmissionError::HeadIdentity(refusal.into()))
        })?;
    Ok(PublicationBasis::new(id, body))
}

/// Open a projection at one authenticated basis and evaluate the sealed
/// request to its pre-materialization decision.
///
/// Snapshot and fold refusal codes are selected here, once, before either
/// blocking or asynchronous materialization starts.  This is the load-bearing
/// portion of the shared decision core: moving it into an async caller would
/// let receive-pack and source import drift on §5.2 terminality rules.
fn prepare_publication<Projection>(
    projection: &Projection,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    authenticated: &AuthenticatedHead,
    lowered: &LoweredRequest,
    closure: &ValidatedClosure,
    validation_basis: Option<ValidationBasis>,
    tx_id: TxId,
) -> Result<PublicationPreparation, AdmissionError>
where
    Projection: AdmissionSnapshotProjection + ?Sized,
{
    if let Some(validation) = validation_basis
        && validation.head != basis.id()
    {
        return validation.moved();
    }
    let snapshot = match projection.snapshot(basis, authenticated) {
        Ok(snapshot) => snapshot,
        Err(code) => return Ok(PublicationPreparation::Refuse(code)),
    };
    prepare_publication_from_snapshot(context, lowered, closure, tx_id, &snapshot)
}

/// Whether any command in this request names a ref hidden from its principal.
///
/// Evaluated before the fold, so a hidden target never reaches ref-state
/// evaluation and cannot be distinguished by timing or by which later check
/// would have refused it. Both the blocking and asynchronous surfaces reach the
/// fold through `prepare_publication_from_snapshot`, so this one call covers
/// both rather than duplicating the rule.
fn hides_any_target(
    snapshot: &AdmissionSnapshot,
    semantic: &fgit_authority::SemanticRequest,
) -> bool {
    semantic
        .ref_commands()
        .iter()
        .any(|command| snapshot.hidden_refs.hides(command.name.as_bytes()))
}

/// Evaluate one exact admission snapshot with the shared transaction model.
///
/// The blocking and asynchronous projection surfaces both call this after
/// obtaining an immutable snapshot. Keeping fold evaluation here means their
/// only difference is how that snapshot was loaded and successor frames were
/// staged.
fn prepare_publication_from_snapshot(
    context: &AdmissionContext,
    lowered: &LoweredRequest,
    closure: &ValidatedClosure,
    tx_id: TxId,
    snapshot: &AdmissionSnapshot,
) -> Result<PublicationPreparation, AdmissionError> {
    let model_request = model_request(context, &lowered.semantic, tx_id, closure)?;
    Ok(
        match prepare_publication_fold(
            context,
            &lowered.semantic,
            &model_request,
            snapshot,
            lowered.pre_fold_refusal,
        ) {
            Err(code) => PublicationPreparation::Refuse(code),
            Ok(fold) => PublicationPreparation::Commit(Box::new(PreparedCommit {
                request: model_request,
                fold,
            })),
        },
    )
}

/// Fold an already complete request without taking its object closure away
/// from its owner. Session batching can reuse that allocation across commands.
fn prepare_publication_fold(
    context: &AdmissionContext,
    semantic: &fgit_authority::SemanticRequest,
    model_request: &TransactionRequest,
    snapshot: &AdmissionSnapshot,
    pre_fold_refusal: Option<RefusalCode>,
) -> Result<TransactionFoldReport, RefusalCode> {
    if hides_any_target(snapshot, semantic) {
        return Err(RefusalCode::HiddenRefUnauthorized);
    }
    if let Some(code) = pre_fold_refusal {
        return Err(code);
    }
    // A required protection verdict must exist before publication can proceed.
    // Compilation and evaluation errors are typed refusals, never skipped checks.
    if let Some(target) = &snapshot.head_target
        && let Some(code) = crate::policy_bridge::receive_refusal(
            target,
            context.principal_id,
            &snapshot.refs,
            semantic.ref_commands(),
        )
    {
        return Err(code);
    }
    let fold = IntentEvaluator::new().evaluate(snapshot.as_fold_basis(), model_request);
    match &fold.outcome {
        FoldOutcome::Aborted { code, .. } => Err(*code),
        FoldOutcome::Folded(_) => Ok(fold),
    }
}

/// Open and evaluate an exact authenticated basis through an asynchronous
/// projection. The driver calls this once per CAS attempt, including every
/// replan, rather than treating a cache mismatch as a terminal refusal.
async fn prepare_publication_async<S, Projection>(
    projection: &Projection,
    authority: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    authenticated: &AuthenticatedHead,
    lowered: &LoweredRequest,
    closure: &ValidatedClosure,
    validation_basis: Option<ValidationBasis>,
    tx_id: TxId,
) -> Result<PublicationPreparation, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    // A receive validated at another head is refused unless its validator
    // committed to its authority and this head commits to the same one: then
    // the validator would decide identically here, so the CAS loser
    // revalidates instead of being refused (section 5.2, x2mv.4.27). Without
    // a commitment the rule stays the conservative refusal, before any
    // snapshot work.
    let stale = validation_basis.filter(|validation| validation.head != basis.id());
    if let Some(validation) = stale
        && validation.authority.is_none()
    {
        return validation.moved();
    }
    let snapshot = match projection
        .snapshot_async(authority, cx, basis, authenticated)
        .await
    {
        Ok(snapshot) => snapshot,
        Err(AsyncProjectionFailure::Refuse(code)) => {
            return Ok(PublicationPreparation::Refuse(code));
        }
        Err(AsyncProjectionFailure::Unavailable(code)) => {
            return Err(AdmissionError::AsyncProjectionUnavailable(code));
        }
    };
    if let Some(validation) = stale
        && validation.authority != projection.validation_authority(basis)
    {
        return validation.moved();
    }
    prepare_publication_from_snapshot(context, lowered, closure, tx_id, &snapshot)
}

/// Translate one projection materialization result into the shared publication
/// vocabulary.
///
/// The blocking driver uses this classifier; the asynchronous sibling uses
/// [`complete_async_commit_materialization`]. Both preserve the distinction
/// between a terminal projection refusal and unavailable pre-CAS material.
fn complete_commit_materialization(
    materialization: Result<CommitMaterialization, ProjectionFailure>,
    tx_id: TxId,
) -> Result<PlannedPublication, AdmissionError> {
    match materialization {
        Ok(materialization) => Ok(PlannedPublication::Commit(Box::new(materialization))),
        Err(ProjectionFailure::Refuse(code)) => Ok(PlannedPublication::Refuse(code)),
        Err(ProjectionFailure::Unavailable(code)) => Err(AdmissionError::ProjectionUnavailable {
            tx_id: Box::new(tx_id),
            code,
        }),
    }
}

/// Translate an asynchronous materialization result without converting an
/// unavailable durable dependency into a terminal refusal.
fn complete_async_commit_materialization(
    materialization: Result<CommitMaterialization, ProjectionFailure>,
) -> Result<PlannedPublication, AdmissionError> {
    match materialization {
        Ok(materialization) => Ok(PlannedPublication::Commit(Box::new(materialization))),
        Err(ProjectionFailure::Refuse(code)) => Ok(PlannedPublication::Refuse(code)),
        Err(ProjectionFailure::Unavailable(code)) => {
            Err(AdmissionError::AsyncProjectionUnavailable(code))
        }
    }
}

/// Decide and synchronously materialize one publication attempt.
///
/// This is the blocking sibling of the asynchronous driver's prepare/await/
/// completion sequence.  It intentionally uses the same preparation and
/// completion functions, so the only difference between the two surfaces is
/// how successor-body materialization waits.
fn plan_publication<Projection>(
    projection: &Projection,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    authenticated: &AuthenticatedHead,
    lowered: &LoweredRequest,
    closure: &ValidatedClosure,
    validation_basis: Option<ValidationBasis>,
    tx_id: TxId,
) -> Result<PlannedPublication, AdmissionError>
where
    Projection: AdmissionProjection + ?Sized,
{
    let preparation = prepare_publication(
        projection,
        context,
        basis,
        authenticated,
        lowered,
        closure,
        validation_basis,
        tx_id,
    )?;
    Ok(match preparation {
        PublicationPreparation::Refuse(code) => PlannedPublication::Refuse(code),
        PublicationPreparation::Commit(prepared) => complete_commit_materialization(
            projection.materialize_commit(basis, &prepared.request, &prepared.fold, closure),
            tx_id,
        )?,
    })
}

/// Validate a commit materialization and seal it into a publication.
///
/// The validation is the part that must not drift: it is what stops a
/// projection from materializing an RCR for a different repository, a
/// different transaction, or a different request than the one that was sealed.
fn prepare_commit_publication(
    context: &AdmissionContext,
    basis: &PublicationBasis,
    tx_id: TxId,
    semantic: &fgit_authority::SemanticRequest,
    expected_object_closure_root: Digest,
    materialization: CommitMaterialization,
    cumulative_outcomes: &CumulativeOutcomes,
    expected_head_token: fgit_authority::AuthorityVersionToken,
) -> Result<fgit_chronicle::VerifiedPublication, AdmissionError> {
    validate_commit_materialization(
        context,
        basis,
        tx_id,
        semantic,
        expected_object_closure_root,
        &materialization,
    )?;
    let mut plan = PublicationPlan::open(basis.clone())?;
    plan.commit(materialization.record);
    Ok(plan.seal(
        &CryptoBodyIdentity,
        materialization.roots,
        cumulative_outcomes,
        expected_head_token,
    )?)
}

/// Build the refusal record this attempt will publish.
///
/// Two projections can answer the same refusal code differently: the code
/// and a materialized evidence body. The two failure shapes below
/// are distinguished here: a projection that echoes the code back has failed
/// to materialize, while one that answers with a different code has replaced
/// the policy decision. Neither is allowed to silently become the published
/// refusal.
fn prepare_refusal_record<Projection>(
    projection: &Projection,
    basis: &PublicationBasis,
    seal_id: TransactionSealId,
    tx_id: TxId,
    code: RefusalCode,
) -> Result<RefusalRecordBody, AdmissionError>
where
    Projection: AdmissionProjection + ?Sized,
{
    refusal_record_from_materialization(
        basis,
        seal_id,
        tx_id,
        code,
        projection.materialize_refusal(basis, tx_id, code),
    )
}

/// Bind one materialized refusal into its immutable record.
///
/// The synchronous and asynchronous projection boundaries both pass through
/// this exact policy-replacement check.  An async materializer cannot replace
/// the selected refusal code merely because it awaited durable evidence.
fn refusal_record_from_materialization(
    basis: &PublicationBasis,
    seal_id: TransactionSealId,
    tx_id: TxId,
    code: RefusalCode,
    materialization: Result<RefusalMaterialization, RefusalCode>,
) -> Result<RefusalRecordBody, AdmissionError> {
    let materialization = materialization.map_err(|fallback| {
        if fallback == code {
            AdmissionError::MaterializationMismatch("refusal materialization")
        } else {
            AdmissionError::MaterializationMismatch("refusal policy replacement")
        }
    })?;
    let sequence = basis.open_decision_sequence()?;
    Ok(RefusalRecordBody {
        tx_id,
        seal_id,
        decision_sequence: sequence,
        code,
        policy_epoch: materialization.policy_epoch,
        detail: materialization.detail,
        evidence_root: materialization.evidence_root,
    })
}

/// Asynchronously materialize and bind a terminal refusal record.
///
/// Only acquiring the refusal evidence is asynchronous.  The policy
/// replacement check and canonical record construction remain in
/// [`refusal_record_from_materialization`], shared with the blocking path.
async fn prepare_refusal_record_async<S, Projection>(
    projection: &Projection,
    authority: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    seal_id: TransactionSealId,
    tx_id: TxId,
    code: RefusalCode,
) -> Result<RefusalRecordBody, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    let materialization = projection
        .materialize_refusal_async(authority, cx, basis, tx_id, code)
        .await;
    match materialization {
        Ok(materialization) => {
            refusal_record_from_materialization(basis, seal_id, tx_id, code, Ok(materialization))
        }
        Err(AsyncProjectionFailure::Refuse(fallback)) => {
            refusal_record_from_materialization(basis, seal_id, tx_id, code, Err(fallback))
        }
        Err(AsyncProjectionFailure::Unavailable(unavailable)) => {
            Err(AdmissionError::AsyncProjectionUnavailable(unavailable))
        }
    }
}

/// The immutable key and canonical bytes of a refusal record.
fn refusal_body_bytes(
    refusal: &RefusalRecordBody,
) -> Result<(fgit_authority::ImmutableKey, Vec<u8>), AdmissionError> {
    let key = fgit_authority::body_key(IdentityDomain::RefusalRecord, refusal)?;
    let bytes = encode_body(refusal).map_err(AdmissionError::HeadCodec)?;
    Ok((key, bytes))
}

/// Seal a staged refusal record into the publication that carries it.
///
/// The successor roots are carried forward from the basis: a refusal publishes
/// a decision, never new repository content.
fn seal_refusal_publication(
    basis: &PublicationBasis,
    refusal: &RefusalRecordBody,
    cumulative_outcomes: &CumulativeOutcomes,
    expected_head_token: fgit_authority::AuthorityVersionToken,
) -> Result<fgit_chronicle::VerifiedPublication, AdmissionError> {
    let refusal_id = refusal_record_id(refusal)?;
    let mut plan = PublicationPlan::open(basis.clone())?;
    plan.refuse(refusal.tx_id, refusal.code, refusal_id);
    let roots = ResultingRoots::carried_forward(basis);
    Ok(plan.seal(
        &CryptoBodyIdentity,
        roots,
        cumulative_outcomes,
        expected_head_token,
    )?)
}

/// The `TxId` whose terminal decision this publication settles.
fn publication_tx_id(
    publication: &fgit_chronicle::VerifiedPublication,
) -> Result<TxId, AdmissionError> {
    publication
        .batch()
        .decisions
        .first()
        .map(|decision| decision.tx_id)
        .ok_or(AdmissionError::PublishedOutcomeMissing)
}

/// One receive session, lowered and sealed, ready to be admitted.
struct SessionPlan {
    atomic: bool,
    lowered: Vec<LoweredRequest>,
    tx_ids: Vec<TxId>,
    command_count: usize,
}

/// Validate and lower a receive session into the requests that will be
/// admitted, deriving each transaction identity.
///
/// Every input check happens here, before any store contact, so both surfaces
/// refuse a malformed session identically and without having touched the
/// authority.
fn plan_session(
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    limits: AdmissionLimits,
) -> Result<SessionPlan, AdmissionError> {
    plan_session_checked(context, input, limits, &|| Ok(()))
}

fn plan_session_checked(
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    limits: AdmissionLimits,
    checkpoint: &(impl Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<SessionPlan, AdmissionError> {
    checkpoint().map_err(AdmissionError::AsyncProjectionUnavailable)?;
    limits.validate()?;
    validate_admission_input(context, input, limits)?;
    let lowered = lower_input_checked(context, input, checkpoint)?;
    let tx_ids = lowered
        .iter()
        .map(|request| {
            checkpoint().map_err(AdmissionError::AsyncProjectionUnavailable)?;
            derive_tx_id(context, request)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SessionPlan {
        atomic: input.atomic,
        lowered,
        tx_ids,
        command_count: input.updates.len(),
    })
}

/// The terminal outcomes a session produced.
///
/// The two shapes are distinct types rather than a `Vec` plus a length rule,
/// so an atomic session cannot be assembled from per-command outcomes or the
/// reverse — the invalid pairing is unrepresentable instead of checked.
enum SessionTerminals {
    /// One decision governs every command in the session.
    Atomic(fgit_authority::TerminalOutcome),
    /// One decision per lowered command, in wire order.
    PerCommand(Vec<fgit_authority::TerminalOutcome>),
}

/// Attach terminal decisions to the session's commands in wire order.
fn assemble_result(plan: SessionPlan, terminals: SessionTerminals) -> AdmissionResult {
    let SessionPlan {
        atomic,
        tx_ids,
        command_count,
        ..
    } = plan;
    let mut commands = Vec::with_capacity(command_count);
    match terminals {
        SessionTerminals::Atomic(terminal) => {
            commands.resize(
                command_count,
                CommandOutcome {
                    tx_id: tx_ids[0],
                    terminal,
                },
            );
        }
        SessionTerminals::PerCommand(outcomes) => {
            for (terminal, tx_id) in outcomes.into_iter().zip(&tx_ids) {
                commands.push(CommandOutcome {
                    tx_id: *tx_id,
                    terminal,
                });
            }
        }
    }
    AdmissionResult {
        session: SessionMapping { atomic, tx_ids },
        commands,
    }
}

fn validate_admission_input(
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    limits: AdmissionLimits,
) -> Result<(), AdmissionError> {
    if input.object_format != context.object_format {
        return Err(AdmissionError::ObjectFormatMismatch);
    }
    let command_limit = limits.command_limit(input.atomic);
    if input.updates.len() > command_limit {
        return Err(AdmissionError::CommandLimitExceeded {
            limit: command_limit,
        });
    }
    if input.updates.is_empty() {
        return Err(AdmissionError::CommandLimitExceeded { limit: 0 });
    }
    let copies = if input.atomic { 1 } else { input.updates.len() };
    let option_bytes = session_option_work(input.push_options.iter().map(Vec::as_slice), copies);
    if option_bytes > MAX_SESSION_OPTION_COPY_BYTES {
        return Err(AdmissionError::PushOptionWorkExceeded {
            limit: MAX_SESSION_OPTION_COPY_BYTES,
            observed: option_bytes,
        });
    }
    // The provenance declared a shape; the commands must actually have it. This
    // catches a caller whose receipt and command list disagree, on either path.
    if input.deletes_only != input.declared_delete_only {
        return Err(AdmissionError::MaterializationMismatch(
            input.delete_only_label,
        ));
    }
    Ok(())
}

/// Build the sealed semantic requests for one admission session.
///
/// Both admission paths reach the authority through this function, over
/// already-lowered ref commands. `RECEIVE_ADMISSION_SCHEMA` is deliberately the
/// schema for both: the schema names the *shape of the decision* — ref commands
/// admitted against an authority head — not the transport that carried it. A
/// separate schema per provenance would give the same refs two transaction
/// identities and split one canonical history in half, which is precisely what
/// §5.2's single stable identity derivation forbids.
#[cfg(test)]
fn lower_input(
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
) -> Result<Vec<LoweredRequest>, AdmissionError> {
    lower_input_checked(context, input, &|| Ok(()))
}

fn lower_input_checked(
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    checkpoint: &(impl Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<Vec<LoweredRequest>, AdmissionError> {
    let push_options = input
        .push_options
        .iter()
        .cloned()
        .map(fgit_authority::PushOption::new)
        .collect::<Result<Vec<_>, _>>()?;
    if input.atomic {
        let commands = input
            .updates
            .iter()
            .map(|update| {
                checkpoint().map_err(AdmissionError::AsyncProjectionUnavailable)?;
                lower_ref_update(update.old, update.new, update.ref_name, update.force)
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(vec![LoweredRequest {
            semantic: fgit_authority::SemanticRequest::build(
                RECEIVE_ADMISSION_SCHEMA,
                context.object_format,
                true,
                commands,
                push_options,
                Vec::new(),
            )?,
            idempotency_key: context.idempotency_key.clone(),
            pre_fold_refusal: input
                .command_refusals
                .and_then(|map| map.values().next().copied()),
        }]);
    }

    input
        .updates
        .iter()
        .enumerate()
        .map(|(index, update)| {
            checkpoint().map_err(AdmissionError::AsyncProjectionUnavailable)?;
            Ok(LoweredRequest {
                semantic: fgit_authority::SemanticRequest::build(
                    RECEIVE_ADMISSION_SCHEMA,
                    context.object_format,
                    false,
                    vec![lower_ref_update(
                        update.old,
                        update.new,
                        update.ref_name,
                        update.force,
                    )?],
                    push_options.clone(),
                    Vec::new(),
                )?,
                idempotency_key: non_atomic_key(&context.idempotency_key, index)?,
                pre_fold_refusal: input
                    .command_refusals
                    .and_then(|map| map.get(&index).copied()),
            })
        })
        .collect()
}

/// Lower one ref update into the authority's typed command.
///
/// Shared by receive-pack and source-import admission. Both paths reach the
/// authority through this one function, so a given `(old, new, name, force)` tuple
/// lowers to the same `RefCommand` regardless of how it arrived — which is what
/// makes the two paths produce identical semantic requests, and therefore
/// identical decision records, for the same refs. A second lowering would let
/// the two drift silently in exactly the way a shared identity must not.
fn lower_ref_update(
    old: AnyGitOid,
    new: AnyGitOid,
    ref_name: &[u8],
    force: bool,
) -> Result<fgit_authority::RefCommand, AdmissionError> {
    let name = RefName::try_new(ref_name).map_err(AdmissionError::RefName)?;
    let expected_old = if old.is_zero() {
        fgit_authority::ExpectedOld::Absent
    } else {
        fgit_authority::ExpectedOld::Exactly(old)
    };
    // A zero new ID deletes even when old is zero. Keep the absent assertion
    // above: the ordinary fold records an identity no-op for an absent ref,
    // and an expected-old mismatch for a present one. Dropping the command
    // would lose a client-visible field from the sealed request (l6mb).
    let proposed_new = if new.is_zero() {
        fgit_authority::ProposedNew::Delete
    } else {
        fgit_authority::ProposedNew::Update(new)
    };
    Ok(fgit_authority::RefCommand {
        name,
        expected_old,
        proposed_new,
        // Receive-pack and ordinary imports default to false. An explicitly
        // requested source rewrite binds its intent here; current policy still
        // decides permission, and the exact expected predecessor is unchanged.
        force,
    })
}

fn derive_tx_id(
    context: &AdmissionContext,
    request: &LoweredRequest,
) -> Result<TxId, AdmissionError> {
    seal_attempt(context, request)
        .derive()
        .map(|(tx_id, _)| tx_id)
        .map_err(Into::into)
}

fn seal_attempt(context: &AdmissionContext, request: &LoweredRequest) -> SealAttempt {
    SealAttempt {
        tenant_id: context.tenant_id,
        repository_id: context.repository_id,
        authenticated_principal_id: context.principal_id,
        idempotency_key: request.idempotency_key.clone(),
        request: request.semantic.clone(),
    }
}

fn non_atomic_key(base: &IdempotencyKey, index: usize) -> Result<IdempotencyKey, AdmissionError> {
    let index = u64::try_from(index).map_err(|_| AdmissionError::InvalidLimit)?;
    let digest = base.digest();
    let mut bytes = Vec::with_capacity(31 + digest.bytes().len() + size_of::<u64>());
    bytes.extend_from_slice(b"fgit/receive/non-atomic/v1/");
    bytes.extend_from_slice(digest.bytes().as_bytes());
    bytes.extend_from_slice(&index.to_be_bytes());
    IdempotencyKey::new(bytes).map_err(AdmissionError::from)
}

fn admit_one<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    closure: &ValidatedClosure,
    validation_basis: Option<ValidationBasis>,
    lowered: &LoweredRequest,
    projection: &Projection,
    limits: AdmissionLimits,
) -> Result<fgit_authority::TerminalOutcome, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    let attempt = seal_attempt(context, lowered);
    let admission = seal_request(store, &attempt)?;
    let tx_id = admission.tx_id();
    if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome(
        store,
        &context.head_key,
        context.tenant_id,
        context.repository_id,
        tx_id,
    )? {
        return Ok(terminal);
    }

    let mut witness_coord = witness_cas::CasWitnessCoordinator::for_semantic_request(
        &lowered.semantic,
        fgit_witness::retry::PriorityClass::Foreground,
        context.repository_id.as_bytes(),
    );
    let mut prev_basis_obs: Option<fgit_witness::ladder::Observations> = None;

    for replan in 0..limits.max_cas_replans {
        // The pre-loop probe already covered the first attempt. Every later
        // replan must resolve a terminal decision that won the preceding CAS.
        if replan != 0
            && let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome(
                store,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )?
        {
            return Ok(terminal);
        }
        let (basis, receipt, authenticated) = read_basis(store, &context.head_key)?;
        let current_obs = fgit_witness::ladder::Observations::from_pairs([(
            fgit_witness::footprint::Scope::Generation,
            basis
                .id()
                .as_internal_object_id()
                .digest()
                .as_bytes()
                .to_vec(),
        )]);
        if replan != 0 {
            let before = prev_basis_obs.as_ref().unwrap_or(&current_obs);
            let concurrent_fp = fgit_witness::footprint::Footprint::from_scopes([
                fgit_witness::footprint::Scope::Generation,
            ]);
            let _ = witness_coord.on_cas_loss(
                u32::try_from(replan).unwrap_or(u32::MAX),
                lowered,
                before,
                &current_obs,
                &concurrent_fp,
            );
        }
        prev_basis_obs = Some(current_obs);
        let cumulative_outcomes =
            collect_cumulative_outcomes_from_authenticated_capsule_checkpoint(
                store,
                &CryptoBodyIdentity,
                &context.head_key,
                &authenticated,
            )?;
        if cumulative_outcomes.observed() != receipt.token() {
            continue;
        }
        let terminal = match plan_publication(
            projection,
            context,
            &basis,
            &authenticated,
            lowered,
            closure,
            validation_basis,
            tx_id,
        )? {
            PlannedPublication::Refuse(code) => publish_refusal(
                store,
                context,
                &basis,
                receipt.token(),
                admission.seal_id(),
                tx_id,
                code,
                projection,
                &cumulative_outcomes,
            )?,
            PlannedPublication::Commit(materialization) => publish_commit(
                store,
                context,
                &basis,
                receipt.token(),
                tx_id,
                &lowered.semantic,
                closure.object_closure_root,
                *materialization,
                &cumulative_outcomes,
            )?,
        };
        if let Some(terminal) = terminal {
            return Ok(terminal);
        }
    }
    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    })
}

pub(crate) fn read_basis<S>(
    store: &S,
    head_key: &HeadKey,
) -> Result<
    (
        PublicationBasis,
        fgit_authority::HeadReadReceipt,
        AuthenticatedHead,
    ),
    AdmissionError,
>
where
    S: AuthorityStore + ?Sized,
{
    let receipt = match store.read_head(head_key)? {
        HeadRead::Present(receipt) => receipt,
        HeadRead::Absent => return Err(AdmissionError::HeadAbsent),
    };
    let authenticated = store.authenticate_head_receipt(&receipt)?;
    let basis = basis_from_authenticated(&authenticated)?;
    Ok((basis, receipt, authenticated))
}

fn model_request(
    context: &AdmissionContext,
    semantic: &fgit_authority::SemanticRequest,
    tx_id: TxId,
    closure: &ValidatedClosure,
) -> Result<TransactionRequest, AdmissionError> {
    model_request_with_promised_closure(context, semantic, tx_id, closure.objects.clone())
}

fn model_request_with_promised_closure(
    context: &AdmissionContext,
    semantic: &fgit_authority::SemanticRequest,
    tx_id: TxId,
    promised_closure: BTreeSet<GitOid>,
) -> Result<TransactionRequest, AdmissionError> {
    let intents = semantic
        .ref_commands()
        .iter()
        .map(|command| {
            let expected = match command.expected_old {
                fgit_authority::ExpectedOld::Absent => ExpectedRefState::Absent,
                fgit_authority::ExpectedOld::Exactly(oid) => ExpectedRefState::Exact(oid),
                fgit_authority::ExpectedOld::Unspecified => ExpectedRefState::Any,
            };
            let intent = match command.proposed_new {
                fgit_authority::ProposedNew::Delete => RefIntent::Delete {
                    name: command.name.clone(),
                    expected,
                },
                fgit_authority::ProposedNew::Update(new) => RefIntent::Update {
                    name: command.name.clone(),
                    expected,
                    new,
                    force: command.force,
                },
            };
            Intent::Ref(intent)
        })
        .collect();
    Ok(TransactionRequest {
        tx_id,
        tenant: context.tenant_id,
        repository: context.repository_id,
        principal: context.principal_id,
        schema: semantic.request_schema(),
        // This model key is deliberately fixed: `fgit-txn` evaluates typed
        // intents only.  The raw client key is bound once, exclusively, by the
        // authority `SealAttempt` above and never reinterpreted here.
        idempotency_key: ModelIdempotencyKey::new(AsciiSlug::from_static("receive")),
        canonical_request_digest: fgit_authority::canonical_request_digest(semantic)
            .map_err(|failure| AdmissionError::Seal(Box::new(failure.into())))?,
        statements: vec![Statement {
            intents,
            mismatch_policy: fgit_types::MismatchPolicy::TxnAbort,
        }],
        promised_closure,
        atomic: semantic.atomic(),
        durability: DurabilityProfile::CanonicalSource,
    })
}

pub(crate) fn publish_commit<S>(
    store: &S,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    expected: fgit_authority::AuthorityVersionToken,
    tx_id: TxId,
    semantic: &fgit_authority::SemanticRequest,
    expected_object_closure_root: Digest,
    materialization: CommitMaterialization,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AuthorityStore + ?Sized,
{
    let publication = prepare_commit_publication(
        context,
        basis,
        tx_id,
        semantic,
        expected_object_closure_root,
        materialization,
        cumulative_outcomes,
        expected,
    )?;
    outcome_after_publish(store, context, expected, &publication, cumulative_outcomes)
}

fn validate_commit_materialization(
    context: &AdmissionContext,
    basis: &PublicationBasis,
    tx_id: TxId,
    semantic: &fgit_authority::SemanticRequest,
    expected_object_closure_root: Digest,
    materialization: &CommitMaterialization,
) -> Result<(), AdmissionError> {
    let record = &materialization.record;
    if record.repository_id != context.repository_id {
        return Err(AdmissionError::MaterializationMismatch("RCR repository"));
    }
    if record.tx_id != tx_id {
        return Err(AdmissionError::MaterializationMismatch(
            "RCR transaction identity",
        ));
    }
    if record.canonical_request_digest
        != fgit_authority::canonical_request_digest(semantic)
            .map_err(|failure| AdmissionError::Seal(Box::new(failure.into())))?
    {
        return Err(AdmissionError::MaterializationMismatch(
            "RCR request digest",
        ));
    }
    if record.object_closure_root != expected_object_closure_root {
        return Err(AdmissionError::MaterializationMismatch(
            "RCR object closure root",
        ));
    }
    if record.resulting_ref_root != materialization.roots.ref_root {
        return Err(AdmissionError::MaterializationMismatch(
            "resulting ref root",
        ));
    }
    if record.policy_epoch != materialization.roots.policy_epoch {
        return Err(AdmissionError::MaterializationMismatch("policy epoch"));
    }
    // CONTINUATION AGAINST THE AUTHENTICATED BASIS. Lowered admission
    // requests are ref-only: the fold refuses any forge, retention, or
    // outbox effect before a materialization can exist, so the only correct
    // carried-forward values are EXACTLY the authenticated basis's. A
    // projection that fabricates a stream position, retention state, outbox
    // state, policy epoch, or compaction link would otherwise publish those
    // into the canonical head unchallenged — record-vs-roots agreement
    // cannot catch it because the fabrication matches itself.
    if materialization.roots.forge_position_root != basis.body().forge_position_root {
        return Err(AdmissionError::MaterializationMismatch(
            "carried forge position root",
        ));
    }
    if materialization.roots.retention_root != basis.body().retention_root {
        return Err(AdmissionError::MaterializationMismatch(
            "carried retention root",
        ));
    }
    if materialization.roots.outbox_root != basis.body().outbox_root {
        return Err(AdmissionError::MaterializationMismatch(
            "carried outbox root",
        ));
    }
    if materialization.roots.policy_epoch != basis.body().policy_epoch {
        return Err(AdmissionError::MaterializationMismatch(
            "carried policy epoch",
        ));
    }
    if materialization.roots.compaction_generation_link.is_some() {
        return Err(AdmissionError::MaterializationMismatch(
            "compaction generation link",
        ));
    }
    if record.resulting_forge_position_root != basis.body().forge_position_root {
        return Err(AdmissionError::MaterializationMismatch(
            "RCR resulting forge position root",
        ));
    }
    if record.resulting_forge_position_root != materialization.roots.forge_position_root {
        return Err(AdmissionError::MaterializationMismatch(
            "resulting forge root",
        ));
    }
    Ok(())
}

pub(crate) fn publish_refusal<S, Projection>(
    store: &S,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    expected: fgit_authority::AuthorityVersionToken,
    seal_id: TransactionSealId,
    tx_id: TxId,
    code: RefusalCode,
    projection: &Projection,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AuthorityStore + ?Sized,
    Projection: AdmissionProjection + ?Sized,
{
    let refusal = prepare_refusal_record(projection, basis, seal_id, tx_id, code)?;
    let (key, bytes) = refusal_body_bytes(&refusal)?;
    store.put_if_absent(&key, &bytes)?;

    let publication = seal_refusal_publication(basis, &refusal, cumulative_outcomes, expected)?;
    outcome_after_publish(store, context, expected, &publication, cumulative_outcomes)
}

fn refusal_record_id(record: &RefusalRecordBody) -> Result<RefusalRecordId, AdmissionError> {
    body_id(&CryptoBodyIdentity, record)
        .map_err(AdmissionError::HeadIdentity)
        .and_then(|id| {
            RefusalRecordId::from_internal_object_id(id)
                .map_err(|refusal| AdmissionError::HeadIdentity(refusal.into()))
        })
}

/// Selects the already-canonical terminal outcome for this publication's `TxId`.
///
/// A pre-CAS duplicate is a successful idempotent retry: returning a fresh
/// lookup result or replanning it could conceal the existing terminal decision.
fn already_decided_terminal(
    tx_id: TxId,
    decided: Vec<(TxId, fgit_authority::TerminalOutcome)>,
) -> Result<fgit_authority::TerminalOutcome, AdmissionError> {
    decided
        .into_iter()
        .find_map(|(decided_tx_id, terminal)| (decided_tx_id == tx_id).then_some(terminal))
        .ok_or(AdmissionError::AlreadyDecidedOutcomeMissing)
}

fn outcome_after_publish<S>(
    store: &S,
    context: &AdmissionContext,
    expected: fgit_authority::AuthorityVersionToken,
    publication: &fgit_chronicle::VerifiedPublication,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AuthorityStore + ?Sized,
{
    let tx_id = publication_tx_id(publication)?;
    match publish_with_cumulative(
        store,
        &context.head_key,
        expected,
        publication,
        context.tenant_id,
        cumulative_outcomes,
    )? {
        PublicationVerdict::Published(_) | PublicationVerdict::Lost(_) => {
            match fgit_authority::resolve_outcome(
                store,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )? {
                OutcomeLookup::Decided(terminal) => Ok(Some(terminal)),
                OutcomeLookup::Undecided => Ok(None),
            }
        }
        PublicationVerdict::AlreadyDecided { decided } => {
            Ok(Some(already_decided_terminal(tx_id, decided)?))
        }
    }
}

fn status_from_terminal(outcome: DecisionOutcome) -> ReceiveCommandStatus {
    match outcome {
        DecisionOutcome::Committed { .. } => ReceiveCommandStatus::Ok,
        DecisionOutcome::Refused { code, .. } => ReceiveCommandStatus::Rejected {
            message: refusal_message(code).to_vec(),
        },
    }
}

const fn refusal_message(code: RefusalCode) -> &'static [u8] {
    match code {
        // HiddenRefUnauthorized shares these bytes deliberately: a hidden ref
        // must be indistinguishable from one the principal's view says does not
        // exist. A distinctive message would let a client probe a name and learn
        // the hidden namespace one query at a time. The code is still recorded
        // as 0x0206 in the decision record -- internal audit and wire disclosure
        // are different surfaces. Merged into one arm so the identity is stated
        // by the code rather than only asserted in a comment.
        RefusalCode::ExpectedOldRefMismatch | RefusalCode::HiddenRefUnauthorized => b"stale info",
        RefusalCode::AtomicTransactionAborted => b"atomic transaction aborted",
        RefusalCode::ObjectClosureIncomplete => b"object closure incomplete",
        RefusalCode::PackFramingInvalid => b"pack validation failed",
        RefusalCode::ProtectedRefTransitionDenied => b"protected ref denied",
        RefusalCode::ForceNotPermitted => b"force not permitted",
        RefusalCode::NonFastForwardRefused => b"non-fast-forward",
        RefusalCode::RefNameInvalid => b"invalid ref name",
        // Upstream receive-pack's exact wording for a directory/file conflict.
        RefusalCode::RefNameConflict => b"refname conflict",
        // Upstream receive-pack's exact wording when a shallow push requires a
        // commit parent missing from this principal's visible history.
        RefusalCode::ShallowUpdateNotAllowed => b"shallow update not allowed",
        _ => b"admission refused",
    }
}

#[cfg(test)]
mod hidden_ref_disclosure_tests {
    use super::{RefVisibility, hides_any_target, refusal_message};
    use fgit_types::RefusalCode;

    // The acceptance for frankengit-eeb8 is byte-identity on what the CLIENT
    // sees, not on the refusal variant. A test asserting the variant passes
    // while the wire still leaks, so these compare the emitted bytes.

    #[test]
    fn a_hidden_ref_emits_the_same_bytes_as_a_ref_that_does_not_exist() {
        assert_eq!(
            refusal_message(RefusalCode::HiddenRefUnauthorized),
            refusal_message(RefusalCode::ExpectedOldRefMismatch),
            "a hidden ref must be indistinguishable on the wire from an unknown one"
        );
    }

    #[test]
    fn the_comparison_is_not_vacuous_because_genuinely_different_refusals_differ() {
        // Without this control the assertion above is satisfied by a
        // refusal_message that returns one constant for everything.
        assert_ne!(
            refusal_message(RefusalCode::ExpectedOldRefMismatch),
            refusal_message(RefusalCode::ForceNotPermitted),
            "distinct refusals must stay distinct, or byte-identity proves nothing"
        );
    }

    #[test]
    fn the_internal_code_is_still_hidden_ref_unauthorized() {
        // Internal audit and wire disclosure are different surfaces: the code
        // is recorded even though its bytes are deliberately generic.
        assert_eq!(RefusalCode::HiddenRefUnauthorized.code_point(), 0x0206);
        assert!(
            !refusal_message(RefusalCode::HiddenRefUnauthorized)
                .windows(6)
                .any(|window| window.eq_ignore_ascii_case(b"hidden")),
            "the emitted bytes must not name the hidden-ref condition"
        );
    }

    #[test]
    fn an_empty_policy_hides_no_target_and_a_rule_hides_exactly_its_match() {
        let mut snapshot = crate::AdmissionSnapshot::default();
        assert!(snapshot.hidden_refs.is_empty());
        snapshot
            .hidden_refs
            .push_rule(b"refs/internal", &fgit_wire::WireLimits::default())
            .expect("a fixed valid hide rule");
        assert!(snapshot.hidden_refs.hides(b"refs/internal/secret"));
        assert!(
            !snapshot.hidden_refs.hides(b"refs/heads/main"),
            "the permitted twin: a visible ref must stay visible"
        );
    }

    #[test]
    fn a_default_snapshot_carries_an_empty_policy_so_behaviour_is_preserved() {
        assert_eq!(
            crate::AdmissionSnapshot::default().hidden_refs,
            RefVisibility::new(),
            "adding the carrier must not hide anything by default"
        );
    }

    fn guard_context() -> crate::AdmissionContext {
        crate::AdmissionContext {
            head_key: fgit_authority::HeadKey::new(b"fg/head/eeb8-hidden".to_vec())
                .expect("a fixed valid head key"),
            tenant_id: fgit_types::TenantId::from_bytes([1; 16]),
            repository_id: fgit_types::RepositoryId::from_bytes([2; 16]),
            principal_id: fgit_types::PrincipalId::from_bytes([3; 16]),
            idempotency_key: fgit_authority::IdempotencyKey::new(b"eeb8-session".to_vec())
                .expect("a bounded retry key"),
            object_format: fgit_types::GitHashAlgorithm::Sha1,
        }
    }

    fn guard_oid(nibble: char) -> fgit_wire::AnyGitOid {
        fgit_types::GitOid::from_hex(
            fgit_types::GitHashAlgorithm::Sha1,
            &core::iter::repeat_n(nibble, 40).collect::<String>(),
        )
        .expect("a fixed SHA-1 object id")
    }

    /// One atomic create naming `name`, lowered exactly as production lowers it.
    fn guard_lowered(name: &[u8]) -> crate::LoweredRequest {
        let command = crate::lower_ref_update(guard_oid('0'), guard_oid('1'), name, false)
            .expect("a fixed valid ref update lowers");
        crate::LoweredRequest {
            semantic: fgit_authority::SemanticRequest::build(
                fgit_authority::RECEIVE_ADMISSION_SCHEMA,
                fgit_types::GitHashAlgorithm::Sha1,
                true,
                vec![command],
                Vec::new(),
                Vec::new(),
            )
            .expect("a single-command request canonicalizes"),
            idempotency_key: guard_context().idempotency_key,
            pre_fold_refusal: None,
        }
    }

    fn guard_snapshot_hiding(rule: &[u8]) -> crate::AdmissionSnapshot {
        let mut snapshot = crate::AdmissionSnapshot::default();
        snapshot
            .hidden_refs
            .push_rule(rule, &fgit_wire::WireLimits::default())
            .expect("a fixed valid hide rule");
        snapshot
    }

    fn guard_tx_id() -> fgit_types::TxId {
        fgit_types::TxId::from_digest(
            fgit_types::DigestAlgorithmId::try_new(super::FIXTURE_ALGORITHM_CODE_POINT)
                .expect("the reserved fixture algorithm slot"),
            fgit_types::CANONICAL_CODEC_VERSION,
            fgit_types::DigestBytes::try_new(&[9; 32]).expect("a 32-byte fixture body"),
        )
    }

    fn guard_closure() -> crate::ValidatedClosure {
        crate::ValidatedClosure {
            object_closure_root: fgit_types::Digest::new(
                fgit_types::DigestAlgorithmId::try_new(super::FIXTURE_ALGORITHM_CODE_POINT)
                    .expect("the reserved fixture algorithm slot"),
                fgit_types::DigestBytes::try_new(&[7; 32]).expect("a 32-byte fixture body"),
            ),
            objects: core::iter::once(
                fgit_types::GitOid::from_hex(
                    fgit_types::GitHashAlgorithm::Sha1,
                    &core::iter::repeat_n('1', 40).collect::<String>(),
                )
                .expect("a fixed SHA-1 object id"),
            )
            .collect(),
        }
    }

    fn guard_refusal_record_id() -> fgit_types::RefusalRecordId {
        fgit_types::RefusalRecordId::from_digest(
            fgit_types::DigestAlgorithmId::try_new(super::FIXTURE_ALGORITHM_CODE_POINT)
                .expect("the reserved fixture algorithm slot"),
            fgit_types::CANONICAL_CODEC_VERSION,
            fgit_types::DigestBytes::try_new(&[5; 32]).expect("a 32-byte fixture body"),
        )
    }

    fn guard_emitted(code: RefusalCode) -> fgit_wire::receive::ReceiveCommandStatus {
        crate::status_from_terminal(fgit_types::DecisionOutcome::Refused {
            code,
            refusal_record_id: guard_refusal_record_id(),
        })
    }

    #[test]
    fn the_emitted_status_for_a_hidden_target_matches_an_unknown_one_byte_for_byte() {
        // Acceptance lines 3 and 4 together, through the real emit path rather
        // than by composing two facts about refusal_message. status_from_terminal
        // is what turns a terminal decision into the bytes a client sees.
        let hidden = guard_emitted(RefusalCode::HiddenRefUnauthorized);
        let unknown = guard_emitted(RefusalCode::ExpectedOldRefMismatch);

        assert_eq!(
            hidden, unknown,
            "the status a client receives must not distinguish a hidden ref from an unknown one"
        );
        assert!(
            matches!(
                &hidden,
                fgit_wire::receive::ReceiveCommandStatus::Rejected { message }
                    if message.as_slice() == b"stale info"
            ),
            "and it must be the ordinary stale-info rejection, not some third shape"
        );
    }

    #[test]
    fn the_emitted_comparison_is_not_vacuous() {
        // Without this the equality above is satisfied by a status_from_terminal
        // that returns one constant for every refusal.
        assert_ne!(
            guard_emitted(RefusalCode::ForceNotPermitted),
            guard_emitted(RefusalCode::ExpectedOldRefMismatch),
            "genuinely different refusals must still emit differently"
        );
    }

    /// Builds the snapshot's policy the way production will: from the ordered
    /// rule list stored in the head-selected configuration body, rather than
    /// from a rule handed straight to the test.
    ///
    /// The list is round-tripped through the codec on the way, so this cannot
    /// pass on a rule list that would not survive being stored. The stored form
    /// is what production reads.
    fn guard_snapshot_from_stored_configuration(rules: &[&[u8]]) -> crate::AdmissionSnapshot {
        let configuration = fgit_codec::RepositoryConfigurationBody {
            root_layout: fgit_types::layout::RootLayoutVersion::RefStateMerkleV1,
            object_format: fgit_types::GitHashAlgorithm::Sha1,
            hidden_ref_rules: rules.iter().map(|rule| rule.to_vec()).collect(),
        };
        let encoded =
            fgit_codec::encode_body(&configuration).expect("the fixed configuration encodes");
        let stored = fgit_codec::decode_body::<fgit_codec::RepositoryConfigurationBody>(
            &encoded,
            fgit_codec::DecodeLimits::DEFAULT,
        )
        .expect("the stored configuration decodes");

        let mut snapshot = crate::AdmissionSnapshot::default();
        for rule in &stored.hidden_ref_rules {
            snapshot
                .hidden_refs
                .push_rule(rule, &fgit_wire::WireLimits::default())
                .expect("a stored rule that will not parse must not be silently skipped");
        }
        snapshot
    }

    #[test]
    fn a_rule_list_stored_in_the_configuration_body_drives_the_guard() {
        // THE SEAM. Until now nothing connected the two halves of this work: the
        // codec tests prove a rule list encodes and decodes, and the tests above
        // prove the guard refuses given a policy built by hand. Neither shows
        // that a policy sourced from the STORED configuration reaches the guard
        // at all, which is the only thing that makes the feature real.
        let prepared = crate::prepare_publication_from_snapshot(
            &guard_context(),
            &guard_lowered(b"refs/internal/secret"),
            &guard_closure(),
            guard_tx_id(),
            &guard_snapshot_from_stored_configuration(&[
                b"refs/internal",
                b"!refs/internal/public",
            ]),
        )
        .expect("the guard produces a decision rather than an error");

        assert!(
            matches!(
                prepared,
                crate::PublicationPreparation::Refuse(RefusalCode::HiddenRefUnauthorized)
            ),
            "a target hidden by the stored configuration must be refused"
        );
    }

    #[test]
    fn the_negation_stored_after_the_hide_rule_still_re_exposes_at_the_guard() {
        // Permitted twin, and the order proof in one. The stored list is the
        // SAME as above; only the target changes to the name the trailing
        // negation re-exposes. `hides` is last-match-wins, so if stored order
        // were lost anywhere along the chain -- a canonical-set encoding that
        // sorted the rules, a reversed loop, a set-valued field -- the negation
        // would stop winning and this would refuse.
        //
        // It is also the non-degeneracy control for the test above: without it,
        // that assertion is satisfied by a guard that refuses every push.
        let prepared = crate::prepare_publication_from_snapshot(
            &guard_context(),
            &guard_lowered(b"refs/internal/public"),
            &guard_closure(),
            guard_tx_id(),
            &guard_snapshot_from_stored_configuration(&[
                b"refs/internal",
                b"!refs/internal/public",
            ]),
        )
        .expect("the guard produces a decision rather than an error");

        assert!(
            !matches!(
                prepared,
                crate::PublicationPreparation::Refuse(RefusalCode::HiddenRefUnauthorized)
            ),
            "a name the stored negation re-exposes must not be refused as hidden"
        );
    }

    #[test]
    fn a_command_naming_a_hidden_ref_is_refused_by_the_decision_function() {
        // Acceptance line 2, observed rather than composed. The five tests above
        // check refusal_message and the policy predicate in isolation; this one
        // drives prepare_publication_from_snapshot, which is what production
        // reaches from both the blocking and asynchronous surfaces.
        let prepared = crate::prepare_publication_from_snapshot(
            &guard_context(),
            &guard_lowered(b"refs/internal/secret"),
            &guard_closure(),
            guard_tx_id(),
            &guard_snapshot_hiding(b"refs/internal"),
        )
        .expect("the guard produces a decision rather than an error");

        assert!(
            matches!(
                prepared,
                crate::PublicationPreparation::Refuse(RefusalCode::HiddenRefUnauthorized)
            ),
            "a hidden target must be refused with the internal code"
        );
    }

    #[test]
    fn the_permitted_twin_a_visible_ref_is_not_refused_as_hidden() {
        // Without this, the test above is satisfied by a guard that refuses
        // every command. The visible ref may still be refused by the fold for
        // ordinary reasons; what must never happen is HiddenRefUnauthorized.
        let prepared = crate::prepare_publication_from_snapshot(
            &guard_context(),
            &guard_lowered(b"refs/heads/main"),
            &guard_closure(),
            guard_tx_id(),
            &guard_snapshot_hiding(b"refs/internal"),
        )
        .expect("the guard produces a decision rather than an error");

        assert!(
            !matches!(
                prepared,
                crate::PublicationPreparation::Refuse(RefusalCode::HiddenRefUnauthorized)
            ),
            "a ref the principal may see must never be refused as hidden"
        );
    }

    const _: fn() = || {
        // hides_any_target is exercised end-to-end by the admission suites; this
        // keeps its signature honest if the semantic shape changes.
        let _ = hides_any_target;
    };
}

// Non-production fixture identity: this reserved tag deliberately has no registered digest width.
const FIXTURE_ALGORITHM_CODE_POINT: u16 = 0xfff1;
const _: () = assert!(FIXTURE_ALGORITHM_CODE_POINT >= 0xfff0);

// --- the asynchronous admission surface -----------------------------------
//
// The sibling of the blocking surface above, for a backend that implements
// [`AsyncAuthorityStore`] only — `fgit-authority-fsqlite` is the one that
// motivated it, reached through `fgit-node`.
//
// These are siblings rather than layers, in the sense `fgit-authority`'s own
// async contract uses: they delegate every decision to the same core, so
// neither can conclude something the other would not about the same store
// answers. What differs is only how they wait. In particular the CAS replan
// loop below selects refusal codes, orders its checks, and interprets an
// ambiguous publication through `plan_publication`, `prepare_*` and
// `outcome_after_publish_async`'s shared deciders — not through a second copy
// of §5.2.
//
// The projection stays synchronous on purpose. `fgit-node` materializes
// canonical ref state from the authority ahead of admission and the projection
// reads only that materialized record, so nothing here needs to block on I/O
// inside a projection call.

/// Lower, seal, evaluate, and publish a validated receive session,
/// asynchronously.
///
/// The asynchronous sibling of [`admit_validated_receive`]. It plans the
/// session with the same [`plan_session`] and assembles its result with the
/// same [`assemble_result`], so a session that the blocking surface refuses
/// before touching the store is refused here identically and just as early.
pub async fn admit_validated_receive_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    validated: &ValidatedReceive,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    admit_input_async(
        store,
        cx,
        context,
        &receive_input(validated),
        limits,
        projection,
    )
    .await
}

/// Asynchronously admits a production receive whose validation proof is bound
/// to one authority basis.
///
/// This is the exact asynchronous sibling of
/// [`admit_basis_bound_validated_receive`]: every retry rereads the basis and
/// refuses before projection work if it differs from the validation witness.
pub async fn admit_basis_bound_validated_receive_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    validated: &BasisBoundValidatedReceive,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    admit_input_async(
        store,
        cx,
        context,
        &basis_bound_receive_input(validated),
        limits,
        projection,
    )
    .await
}

/// Admit one already-planned session against the authority, asynchronously.
///
/// The single asynchronous driver, and the sibling of [`admit_input`].
async fn admit_input_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    limits: AdmissionLimits,
    projection: &Projection,
) -> Result<AdmissionResult, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    let plan = plan_session(context, input, limits)?;
    let terminals = if plan.atomic {
        SessionTerminals::Atomic(
            admit_one_async(
                store,
                cx,
                context,
                input.closure,
                input.validation_basis,
                &plan.lowered[0],
                projection,
                limits,
            )
            .await?,
        )
    } else if projection.supports_ref_microbatching() {
        let mut outcomes = Vec::with_capacity(plan.lowered.len());
        microbatch::admit_non_atomic_async(
            store,
            cx,
            context,
            input,
            &plan,
            limits,
            projection,
            &mut outcomes,
        )
        .await?;
        SessionTerminals::PerCommand(outcomes)
    } else {
        let mut outcomes = Vec::with_capacity(plan.lowered.len());
        let mut current_validation_basis = input.validation_basis;
        for request in &plan.lowered {
            let outcome = admit_one_async(
                store,
                cx,
                context,
                input.closure,
                current_validation_basis,
                request,
                projection,
                limits,
            )
            .await?;
            if matches!(
                outcome.outcome,
                fgit_types::DecisionOutcome::Committed { .. }
            ) {
                current_validation_basis = None;
            }
            outcomes.push(outcome);
        }
        SessionTerminals::PerCommand(outcomes)
    };
    Ok(assemble_result(plan, terminals))
}

/// A recent terminal may be recoverable before an unavailable or bounded older
/// history is reached. Only these collection failures permit that narrower
/// replay; authentication, cancellation, conflicts and root failures remain
/// faults. An undecided replay never substitutes for the missing full witness.
pub(crate) const fn collect_terminal_retryable(error: &OutcomeFailure) -> bool {
    matches!(
        error,
        OutcomeFailure::ReplayBoundExceeded { .. } | OutcomeFailure::StreamBodyMissing { .. }
    )
}

/// Admit one sealed transaction against a fresh basis, asynchronously.
///
/// The asynchronous sibling of [`admit_one`]. Each replan resolves terminal
/// membership from the same authenticated cumulative witness used to prepare
/// publication, allowing retained checkpoints to avoid a separate genesis
/// replay. §5.2's rule that a CAS loser reuses and revalidates *without changing the sealed request* is
/// preserved by sealing once, before the loop, exactly as the blocking sibling
/// does.
async fn admit_one_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    closure: &ValidatedClosure,
    validation_basis: Option<ValidationBasis>,
    lowered: &LoweredRequest,
    projection: &Projection,
    limits: AdmissionLimits,
) -> Result<fgit_authority::TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    let attempt = seal_attempt(context, lowered);
    let admission = fgit_authority::seal_request_staged_for_head_publication_async(
        store,
        cx,
        &attempt,
        "receive transaction key binding and seal staged before SyncedFull head publication",
    )
    .await?;
    let tx_id = admission.tx_id();
    let mut witness_coord = witness_cas::CasWitnessCoordinator::for_semantic_request(
        &lowered.semantic,
        fgit_witness::retry::PriorityClass::Foreground,
        context.repository_id.as_bytes(),
    );
    let mut prev_basis_obs: Option<fgit_witness::ladder::Observations> = None;
    for replan in 0..limits.max_cas_replans {
        let (basis, receipt, authenticated) =
            read_basis_async(store, cx, &context.head_key).await?;
        let current_obs = fgit_witness::ladder::Observations::from_pairs([(
            fgit_witness::footprint::Scope::Generation,
            basis
                .id()
                .as_internal_object_id()
                .digest()
                .as_bytes()
                .to_vec(),
        )]);
        if replan != 0 {
            let before = prev_basis_obs.as_ref().unwrap_or(&current_obs);
            let concurrent_fp = fgit_witness::footprint::Footprint::from_scopes([
                fgit_witness::footprint::Scope::Generation,
            ]);
            let _ = witness_coord.on_cas_loss(
                u32::try_from(replan).unwrap_or(u32::MAX),
                lowered,
                before,
                &current_obs,
                &concurrent_fp,
            );
        }
        prev_basis_obs = Some(current_obs);
        let cumulative_outcomes = match projection
            .collect_cumulative_outcomes_async(store, cx, &context.head_key, &authenticated)
            .await
        {
            Ok(cumulative) => cumulative,
            Err(error) => {
                if collect_terminal_retryable(&error)
                    && let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
                        store,
                        cx,
                        &context.head_key,
                        context.tenant_id,
                        context.repository_id,
                        tx_id,
                    )
                    .await?
                {
                    return Ok(terminal);
                }
                return Err(error.into());
            }
        };
        if cumulative_outcomes.observed() != receipt.token() {
            continue;
        }
        match fgit_authority::resolve_outcome_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            receipt.token(),
            context.tenant_id,
            context.repository_id,
            tx_id,
            &cumulative_outcomes,
        )
        .await?
        {
            Some(OutcomeLookup::Decided(terminal)) => return Ok(terminal),
            Some(OutcomeLookup::Undecided) => {}
            None => continue,
        }
        projection
            .publication_checkpoint(cx)
            .map_err(AdmissionError::AsyncProjectionUnavailable)?;
        let preparation = prepare_publication_async(
            projection,
            store,
            cx,
            context,
            &basis,
            &authenticated,
            lowered,
            closure,
            validation_basis,
            tx_id,
        )
        .await?;
        let mut expected_object_closure_root = closure.object_closure_root;
        let planned = match preparation {
            PublicationPreparation::Commit(prepared) => {
                expected_object_closure_root = projection
                    .expected_commit_closure_root(&basis, closure)
                    .map_err(AdmissionError::AsyncProjectionUnavailable)?;
                complete_async_commit_materialization(
                    projection
                        .materialize_commit_async(
                            store,
                            cx,
                            &basis,
                            &prepared.request,
                            &prepared.fold,
                            closure,
                        )
                        .await,
                )?
            }
            PublicationPreparation::Refuse(code) => PlannedPublication::Refuse(code),
        };
        projection
            .publication_checkpoint(cx)
            .map_err(AdmissionError::AsyncProjectionUnavailable)?;
        let terminal = match planned {
            PlannedPublication::Refuse(code) => {
                publish_refusal_async(
                    store,
                    cx,
                    context,
                    &basis,
                    receipt.token(),
                    admission.seal_id(),
                    tx_id,
                    code,
                    projection,
                    &cumulative_outcomes,
                )
                .await?
            }
            PlannedPublication::Commit(materialization) => {
                publish_commit_async(
                    store,
                    cx,
                    context,
                    &basis,
                    receipt.token(),
                    tx_id,
                    &lowered.semantic,
                    expected_object_closure_root,
                    *materialization,
                    &cumulative_outcomes,
                )
                .await?
            }
        };
        if let Some(terminal) = terminal {
            return Ok(terminal);
        }
    }
    if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
        store,
        cx,
        &context.head_key,
        context.tenant_id,
        context.repository_id,
        tx_id,
    )
    .await?
    {
        return Ok(terminal);
    }
    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    })
}

/// Read and authenticate the current head, asynchronously.
///
/// The asynchronous sibling of [`read_basis`]. The basis is derived by the
/// shared [`basis_from_authenticated`], so both surfaces bind the same identity
/// to the same authenticated bytes.
pub(crate) async fn read_basis_async<S>(
    store: &S,
    cx: &S::Context,
    head_key: &HeadKey,
) -> Result<
    (
        PublicationBasis,
        fgit_authority::HeadReadReceipt,
        AuthenticatedHead,
    ),
    AdmissionError,
>
where
    S: AsyncAuthorityStore + ?Sized,
{
    let receipt = match store.read_head(cx, head_key).await? {
        HeadRead::Present(receipt) => receipt,
        HeadRead::Absent => return Err(AdmissionError::HeadAbsent),
    };
    let authenticated = store.authenticate_head_receipt(cx, &receipt).await?;
    let basis = basis_from_authenticated(&authenticated)?;
    Ok((basis, receipt, authenticated))
}

/// Publish a committed fold through the exact-head CAS, asynchronously.
///
/// The asynchronous sibling of [`publish_commit`]. The materialization is
/// validated and sealed by the shared [`prepare_commit_publication`], so a
/// materialization the blocking surface rejects is rejected here for the same
/// reason.
pub(crate) async fn publish_commit_async<S>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    expected: fgit_authority::AuthorityVersionToken,
    tx_id: TxId,
    semantic: &fgit_authority::SemanticRequest,
    expected_object_closure_root: Digest,
    materialization: CommitMaterialization,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
{
    let publication = prepare_commit_publication(
        context,
        basis,
        tx_id,
        semantic,
        expected_object_closure_root,
        materialization,
        cumulative_outcomes,
        expected,
    )?;
    outcome_after_publish_async(
        store,
        cx,
        context,
        expected,
        &publication,
        cumulative_outcomes,
    )
    .await
}

/// Stage a refusal record and publish its terminal decision, asynchronously.
///
/// The asynchronous sibling of [`publish_refusal`], with the same ordering: the
/// refusal record is staged before the head moves, so a reader that observes
/// the decision can always resolve the record it names.
pub(crate) async fn publish_refusal_async<S, Projection>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    expected: fgit_authority::AuthorityVersionToken,
    seal_id: TransactionSealId,
    tx_id: TxId,
    code: RefusalCode,
    projection: &Projection,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    Projection: AsyncAdmissionProjection<S> + ?Sized,
{
    let refusal =
        prepare_refusal_record_async(projection, store, cx, basis, seal_id, tx_id, code).await?;
    let (key, bytes) = refusal_body_bytes(&refusal)?;
    store
        .put_if_absent_staged_for_head_publication(
            cx,
            &key,
            &bytes,
            "refusal record body staged immediately before SyncedFull head publication",
        )
        .await?;

    let publication = seal_refusal_publication(basis, &refusal, cumulative_outcomes, expected)?;
    projection
        .publication_checkpoint(cx)
        .map_err(AdmissionError::AsyncProjectionUnavailable)?;
    outcome_after_publish_async(
        store,
        cx,
        context,
        expected,
        &publication,
        cumulative_outcomes,
    )
    .await
}

/// Interpret the result of a publication attempt, asynchronously.
///
/// The asynchronous sibling of [`outcome_after_publish`], and it makes the same
/// three-way reading of a conditional replacement:
///
/// - a win **or** a lost race resolves the transaction authoritatively, because
///   a loser may still have been decided by the candidate that beat it;
/// - a transaction that was already terminal before anything was attempted
///   yields that standing decision, never a fresh one.
///
/// `Ok(None)` means the transaction is still undecided and the caller may
/// replan. It never means "not committed": §5.2 forbids concluding
/// non-commitment from an ambiguous response.
async fn outcome_after_publish_async<S>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    expected: fgit_authority::AuthorityVersionToken,
    publication: &fgit_chronicle::VerifiedPublication,
    cumulative_outcomes: &CumulativeOutcomes,
) -> Result<Option<fgit_authority::TerminalOutcome>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
{
    let tx_id = publication_tx_id(publication)?;
    match fgit_chronicle::publish_with_cumulative_async(
        store,
        cx,
        &context.head_key,
        expected,
        publication,
        context.tenant_id,
        cumulative_outcomes,
    )
    .await?
    {
        PublicationVerdict::Published(_) | PublicationVerdict::Lost(_) => {
            match fgit_authority::resolve_outcome_async(
                store,
                cx,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )
            .await?
            {
                OutcomeLookup::Decided(terminal) => Ok(Some(terminal)),
                OutcomeLookup::Undecided => Ok(None),
            }
        }
        PublicationVerdict::AlreadyDecided { decided } => {
            Ok(Some(already_decided_terminal(tx_id, decided)?))
        }
    }
}

#[cfg(test)]
mod tests {
    #![forbid(unsafe_code)]

    mod absent_delete;
    mod borrowed_ref_state;
    mod option_work;
    mod prepared_closure;
    mod receive_batch;
    mod source_import_bound;

    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::rc::Rc;

    use fgit_authority::{
        AuthorityOpKind, AuthorityVersionToken, DuplicateDelivery, FaultDirective, FaultKind,
        FaultPlan, FaultableAuthorityStore, HeadKey, HeadReadReceipt, MemoryAuthorityStore,
        OpIndex, StoreInstanceId, initialize_repository, resolve_outcome,
    };
    use fgit_codec::{
        RepositoryAuthorityHeadBody, RepositoryCommitRecord, decode_body, encode_body,
    };
    use fgit_reference::effect::{FoldOutcome, RefEffect};
    use fgit_types::{
        DigestAlgorithmId, DigestBytes, HeadGeneration, PolicyEpoch, PrincipalSnapshotId,
        RegistryEpoch, RepositorySequence,
    };
    use fgit_wire::Capability;
    use fgit_wire::receive::ReceiveCommand;

    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum FixtureMaterializationMutation {
        ForgePositionRoot,
        RetentionRoot,
        OutboxRoot,
        PolicyEpoch,
        CompactionGenerationLink,
        RecordForgePositionRoot,
    }

    #[derive(Default)]
    struct FixtureProjection {
        reject_commit: bool,
        materialization_mutation: Option<FixtureMaterializationMutation>,
        refs: BTreeMap<RefName, fgit_types::GitOid>,
        forge_positions: BTreeMap<
            fgit_reference::intent::ForgeStreamId,
            fgit_reference::intent::ForgeStreamPosition,
        >,
        retention: BTreeSet<fgit_reference::intent::RetentionRoot>,
        outbox: BTreeMap<fgit_reference::intent::OutboxDeliveryKey, Digest>,
    }

    impl AdmissionSnapshotProjection for FixtureProjection {
        fn snapshot(
            &self,
            _basis: &PublicationBasis,
            _authenticated: &AuthenticatedHead,
        ) -> Result<AdmissionSnapshot, RefusalCode> {
            Ok(AdmissionSnapshot {
                refs: self.refs.clone(),
                head_target: None,
                forge_positions: self.forge_positions.clone(),
                retention: self.retention.clone(),
                outbox: self.outbox.clone(),
                hidden_refs: RefVisibility::new(),
                tag_peels: BTreeMap::new(),
            })
        }
    }

    impl AdmissionProjection for FixtureProjection {
        fn materialize_commit(
            &self,
            basis: &PublicationBasis,
            request: &TransactionRequest,
            fold: &TransactionFoldReport,
            closure: &ValidatedClosure,
        ) -> Result<CommitMaterialization, ProjectionFailure> {
            if self.reject_commit {
                return Err(ProjectionFailure::Refuse(
                    RefusalCode::ProtectedRefTransitionDenied,
                ));
            }
            if !matches!(fold.outcome, FoldOutcome::Folded(_)) {
                return Err(ProjectionFailure::Refuse(
                    RefusalCode::ConflictingSemanticEffects,
                ));
            }
            let roots = ResultingRoots {
                ref_root: digest(2),
                // Continuation is checked against the basis now, so even the
                // fixture must carry the real carried-forward values; only
                // ref_root is this projection's own decision.
                forge_position_root: basis.body().forge_position_root,
                retention_root: basis.body().retention_root,
                outbox_root: basis.body().outbox_root,
                policy_epoch: basis.body().policy_epoch,
                compaction_generation_link: None,
            };
            let mut materialization = CommitMaterialization {
                record: RepositoryCommitRecord {
                    repository_id: request.repository,
                    repository_sequence: RepositorySequence::FIRST,
                    parent_rcr_id: None,
                    tx_id: request.tx_id,
                    principal_snapshot_id: principal_snapshot(),
                    canonical_request_digest: request.canonical_request_digest,
                    ref_delta_root: digest(7),
                    resulting_ref_root: roots.ref_root,
                    object_closure_root: closure.object_closure_root,
                    forge_event_batch_root: digest(8),
                    resulting_forge_position_root: roots.forge_position_root,
                    policy_epoch: roots.policy_epoch,
                    policy_decision_root: digest(9),
                    invariant_evidence_root: digest(10),
                    outbox_effect_root: digest(11),
                    retention_delta_root: digest(12),
                },
                roots,
            };
            match self.materialization_mutation {
                Some(FixtureMaterializationMutation::ForgePositionRoot) => {
                    materialization.roots.forge_position_root = digest(3);
                    materialization.record.resulting_forge_position_root =
                        materialization.roots.forge_position_root;
                }
                Some(FixtureMaterializationMutation::RetentionRoot) => {
                    materialization.roots.retention_root = digest(4);
                }
                Some(FixtureMaterializationMutation::OutboxRoot) => {
                    materialization.roots.outbox_root = digest(5);
                }
                Some(FixtureMaterializationMutation::PolicyEpoch) => {
                    materialization.roots.policy_epoch =
                        PolicyEpoch::try_new(2).expect("fixture policy epoch is valid");
                    materialization.record.policy_epoch = materialization.roots.policy_epoch;
                }
                Some(FixtureMaterializationMutation::CompactionGenerationLink) => {
                    materialization.roots.compaction_generation_link = Some(digest(6));
                }
                Some(FixtureMaterializationMutation::RecordForgePositionRoot) => {
                    materialization.record.resulting_forge_position_root = digest(7);
                }
                None => {}
            }
            Ok(materialization)
        }

        fn materialize_refusal(
            &self,
            basis: &PublicationBasis,
            _tx_id: TxId,
            _code: RefusalCode,
        ) -> Result<RefusalMaterialization, RefusalCode> {
            Ok(RefusalMaterialization {
                policy_epoch: basis.body().policy_epoch,
                detail: "fixture policy refusal".to_owned(),
                evidence_root: digest(13),
            })
        }
    }

    struct FixtureValidator;

    impl QuarantineValidator for FixtureValidator {
        fn validate(
            &self,
            request: &ReceiveRequest,
            _pack: Option<&QuarantinedPack>,
            receipt: &QuarantineReceipt,
            _deadline: &mut impl Deadline,
        ) -> Result<ValidatedClosure, RefusalCode> {
            if request.requires_pack() && receipt.object_count == 0 {
                return Err(RefusalCode::ObjectClosureIncomplete);
            }
            let objects = request
                .commands
                .iter()
                .filter(|command| !command.new.is_zero())
                .map(|command| command.new)
                .collect();
            Ok(ValidatedClosure {
                object_closure_root: digest(14),
                objects,
            })
        }
    }

    struct DeadlineProbeValidator {
        calls: Cell<usize>,
    }

    impl DeadlineProbeValidator {
        const fn new() -> Self {
            Self {
                calls: Cell::new(0),
            }
        }
    }

    impl QuarantineValidator for DeadlineProbeValidator {
        fn validate(
            &self,
            _request: &ReceiveRequest,
            _pack: Option<&QuarantinedPack>,
            _receipt: &QuarantineReceipt,
            deadline: &mut impl Deadline,
        ) -> Result<ValidatedClosure, RefusalCode> {
            self.calls.set(self.calls.get() + 1);
            if !deadline.checkpoint() {
                return Err(RefusalCode::CancellationInProgress);
            }
            Ok(ValidatedClosure {
                object_closure_root: digest(14),
                objects: BTreeSet::new(),
            })
        }
    }

    /// A canonical backing that injects exactly one pre-CAS ref-state staging
    /// failure. The second call stages normally, which makes the retry twin
    /// distinguish an undecided seal from a terminal refusal.
    #[derive(Clone, Default)]
    struct FailOnceCanonicalStore {
        refs: Rc<RefCell<BTreeMap<Digest, CanonicalRefState>>>,
        closures: Rc<RefCell<BTreeMap<Digest, PermittedObjectClosure>>>,
        policies: Rc<RefCell<BTreeMap<Digest, RefVisibility>>>,
        fail_next_ref_stage: Rc<Cell<bool>>,
    }

    impl FailOnceCanonicalStore {
        fn fail_next_ref_stage(&self) {
            self.fail_next_ref_stage.set(true);
        }

        fn stage_hidden_ref_policy(&self, configuration_root: Digest, policy: RefVisibility) {
            self.policies
                .borrow_mut()
                .insert(configuration_root, policy);
        }
    }

    impl CanonicalAdmissionStore for FailOnceCanonicalStore {
        fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode> {
            self.refs
                .borrow()
                .get(&root)
                .cloned()
                .ok_or(RefusalCode::EvidenceMissing)
        }

        fn stage_ref_state(
            &self,
            root: Digest,
            state: CanonicalRefState,
        ) -> Result<(), RefusalCode> {
            if self.fail_next_ref_stage.replace(false) {
                return Err(RefusalCode::EvidenceMissing);
            }
            self.refs.borrow_mut().insert(root, state);
            Ok(())
        }

        fn resolve_permitted_object_closure(
            &self,
            root: Digest,
        ) -> Result<PermittedObjectClosure, RefusalCode> {
            self.closures
                .borrow()
                .get(&root)
                .cloned()
                .ok_or(RefusalCode::EvidenceMissing)
        }

        fn stage_permitted_object_closure(
            &self,
            root: Digest,
            closure: PermittedObjectClosure,
        ) -> Result<(), RefusalCode> {
            self.closures.borrow_mut().insert(root, closure);
            Ok(())
        }
        fn resolve_hidden_ref_policy(
            &self,
            configuration_root: Digest,
        ) -> Result<RefVisibility, RefusalCode> {
            // A root the fixture never staged a policy under honestly has no
            // policy; a staged policy is served exactly as stored.
            Ok(self
                .policies
                .borrow()
                .get(&configuration_root)
                .cloned()
                .unwrap_or_else(RefVisibility::new))
        }
    }

    struct CanonicalFixtureEvidence;

    impl AdmissionEvidence for CanonicalFixtureEvidence {
        fn commit_evidence(
            &self,
            _basis: &PublicationBasis,
            _request: &TransactionRequest,
            _fold: &TransactionFoldReport,
        ) -> Result<CommitEvidence, RefusalCode> {
            Ok(CommitEvidence {
                principal_snapshot_id: principal_snapshot(),
                forge_event_batch_root: digest(8),
                policy_decision_root: digest(9),
                invariant_evidence_root: digest(10),
                outbox_effect_root: digest(11),
                retention_delta_root: digest(12),
            })
        }

        fn refusal_evidence(
            &self,
            basis: &PublicationBasis,
            _tx_id: TxId,
            _code: RefusalCode,
        ) -> Result<RefusalMaterialization, RefusalCode> {
            Ok(RefusalMaterialization {
                policy_epoch: basis.body().policy_epoch,
                detail: "canonical fixture policy refusal".to_owned(),
                evidence_root: digest(13),
            })
        }
    }

    fn digest(seed: u8) -> Digest {
        Digest::new(
            DigestAlgorithmId::try_new(super::FIXTURE_ALGORITHM_CODE_POINT)
                .expect("nonzero corpus fixture algorithm slot"),
            DigestBytes::try_new(&[seed; 32]).expect("32-byte corpus fixture body"),
        )
    }

    fn principal_snapshot() -> PrincipalSnapshotId {
        PrincipalSnapshotId::from_digest(
            DigestAlgorithmId::try_new(super::FIXTURE_ALGORITHM_CODE_POINT)
                .expect("nonzero corpus fixture algorithm slot"),
            fgit_types::CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[15; 32]).expect("32-byte corpus fixture body"),
        )
    }

    fn oid(seed: u8) -> fgit_types::GitOid {
        fgit_types::GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([seed; 20]))
    }

    fn context() -> AdmissionContext {
        AdmissionContext {
            head_key: HeadKey::new(b"fg/head/test-repository".to_vec()).expect("valid head key"),
            tenant_id: TenantId::from_bytes([1; 16]),
            repository_id: RepositoryId::from_bytes([2; 16]),
            principal_id: PrincipalId::from_bytes([3; 16]),
            idempotency_key: IdempotencyKey::new(b"session-idempotency-key".to_vec())
                .expect("bounded key"),
            object_format: GitObjectFormat::Sha1,
        }
    }

    fn genesis(context: &AdmissionContext) -> RepositoryAuthorityHeadBody {
        RepositoryAuthorityHeadBody {
            repository_id: context.repository_id,
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root: digest(1),
            forge_position_root: digest(16),
            outcome_index_root: digest(17),
            retention_root: digest(18),
            outbox_root: digest(19),
            configuration_root: digest(20),
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        }
    }

    fn store_with_genesis(context: &AdmissionContext) -> MemoryAuthorityStore {
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(77));
        initialize_repository(&store, &context.head_key, &genesis(context))
            .expect("genesis head initializes");
        store
    }

    fn completion(commands: Vec<ReceiveCommand>, atomic: bool) -> ValidatedReceive {
        let mut capabilities = vec![Capability {
            name: b"report-status".to_vec(),
            value: None,
        }];
        if atomic {
            capabilities.push(Capability {
                name: b"atomic".to_vec(),
                value: None,
            });
        }
        let request = ReceiveRequest {
            commands,
            capabilities,
            push_options: vec![b"ci.skip=false".to_vec()],
            certificate: None,
        };
        let receipt = QuarantineReceipt {
            object_format: GitObjectFormat::Sha1,
            object_count: 1,
            pack_bytes: 64,
            delete_only: false,
        };
        let mut deadline = || true;
        let closure = FixtureValidator
            .validate(&request, None, &receipt, &mut deadline)
            .expect("fixture closure validates");
        ValidatedReceive {
            request,
            receipt,
            closure,
            command_refusals: BTreeMap::new(),
        }
    }

    fn canonical_store_with_genesis(
        context: &AdmissionContext,
    ) -> (
        MemoryAuthorityStore,
        FailOnceCanonicalStore,
        CanonicalAdmissionProjection<FailOnceCanonicalStore, CanonicalFixtureEvidence>,
    ) {
        let state = CanonicalRefState::default();
        let ref_root =
            canonical_ref_state_root(&state).expect("empty canonical ref state has a root");
        let staging = FailOnceCanonicalStore::default();
        staging
            .stage_ref_state(ref_root, state)
            .expect("genesis ref state stages before the injected fault");

        let mut head = genesis(context);
        head.ref_root = ref_root;
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(78));
        initialize_repository(&store, &context.head_key, &head)
            .expect("canonical genesis head initializes");
        let projection =
            CanonicalAdmissionProjection::new(staging.clone(), CanonicalFixtureEvidence);
        (store, staging, projection)
    }

    #[test]
    fn a_directory_file_refname_conflict_is_refused_and_its_twins_are_admitted() {
        // Upstream receive-pack refuses `a` beside `a/b` ("refname conflict"):
        // no Git ref backend can hold both, so a clone of such a state fails.
        let name = |text: &[u8]| RefName::try_new(text).expect("fixture ref name is valid");
        let set = |text: &[u8], n: u8| (name(text), RefEffect::Set(oid(n)));
        let delete = |text: &[u8]| (name(text), RefEffect::Delete);
        let state = |names: &[&[u8]]| {
            CanonicalRefState::new(names.iter().map(|text| (name(text), oid(40))).collect())
        };
        let nested = state(&[b"refs/heads/topic/octopus", b"refs/heads/main"]);
        let flat = state(&[b"refs/heads/a", b"refs/heads/main"]);

        for (before, effects, why) in [
            (
                &nested,
                vec![set(b"refs/heads/topic", 41)],
                "a file beside an existing directory",
            ),
            (
                &flat,
                vec![set(b"refs/heads/a/b", 41)],
                "a directory beside an existing file",
            ),
            (
                &flat,
                vec![set(b"refs/heads/a/b/c", 41)],
                "a deeper directory beside a file",
            ),
            (
                &state(&[b"refs/heads/main"]),
                vec![set(b"refs/heads/x", 41), set(b"refs/heads/x/y", 42)],
                "both halves created in one transaction",
            ),
        ] {
            assert_eq!(
                before.apply(&effects.into_iter().collect()),
                Err(RefusalCode::RefNameConflict),
                "{why} must be refused"
            );
        }

        // Near-identical permitted twins.
        for (before, effects, why) in [
            (
                &nested,
                vec![
                    set(b"refs/heads/topic", 41),
                    delete(b"refs/heads/topic/octopus"),
                ],
                "the file created in the transaction that deletes the directory",
            ),
            (
                &nested,
                vec![set(b"refs/heads/topicx", 41)],
                "a sibling sharing a byte prefix",
            ),
            (
                &nested,
                vec![set(b"refs/heads/topic-x", 41)],
                "a sibling sorting inside the run",
            ),
            (
                &flat,
                vec![set(b"refs/heads/ab/c", 41)],
                "a directory beside a non-prefix file",
            ),
            (
                &flat,
                vec![set(b"refs/heads/a", 42)],
                "an update of the existing file",
            ),
            (
                &nested,
                vec![set(b"refs/heads/topic/other", 41)],
                "a second file in the directory",
            ),
        ] {
            let effects: BTreeMap<RefName, RefEffect> = effects.into_iter().collect();
            let after = before
                .apply(&effects)
                .unwrap_or_else(|code| panic!("{why} must be admitted, refused {code:?}"));
            for (ref_name, effect) in &effects {
                let expected = match effect {
                    RefEffect::Set(value) => Some(value),
                    RefEffect::Delete => None,
                };
                assert_eq!(after.refs().get(ref_name), expected, "{why}");
            }
        }
    }

    #[test]
    fn canonical_head_target_is_authority_bound_and_round_trips() {
        let main = RefName::try_new(b"refs/heads/main").expect("main is a valid branch ref");
        let topic = RefName::try_new(b"refs/heads/topic").expect("topic is a valid branch ref");
        let refs = BTreeMap::from([(main.clone(), oid(31)), (topic, oid(32))]);
        let without_head = CanonicalRefState::new(refs.clone());
        let with_head = CanonicalRefState::new_with_head_target(refs, main.clone())
            .expect("a branch target is a valid canonical HEAD");

        assert_eq!(with_head.head_target(), Some(&main));
        assert_ne!(
            canonical_ref_state_root(&without_head).expect("state has a root"),
            canonical_ref_state_root(&with_head).expect("state has a root"),
            "the authority ref root must bind the advertised HEAD target"
        );

        let frame = encode_body(&with_head).expect("HEAD-bearing state encodes");
        let decoded: CanonicalRefState =
            decode_body(&frame, fgit_codec::DecodeLimits::DEFAULT).expect("state decodes");
        assert_eq!(decoded, with_head);
    }

    #[test]
    fn canonical_projection_carries_the_authority_bound_head_target() {
        let context = context();
        let main = RefName::try_new(b"refs/heads/main").expect("main is a valid branch ref");
        let state = CanonicalRefState::new_with_head_target(
            BTreeMap::from([(main.clone(), oid(35))]),
            main.clone(),
        )
        .expect("a populated branch HEAD is canonical");
        let ref_root = canonical_ref_state_root(&state).expect("canonical state has a root");
        let staging = FailOnceCanonicalStore::default();
        staging
            .stage_ref_state(ref_root, state)
            .expect("HEAD-bearing state stages");

        let mut head = genesis(&context);
        head.ref_root = ref_root;
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(79));
        initialize_repository(&store, &context.head_key, &head)
            .expect("HEAD-bearing canonical genesis initializes");
        let projection = CanonicalAdmissionProjection::new(staging, CanonicalFixtureEvidence);
        let (basis, _receipt, authenticated) =
            read_basis(&store, &context.head_key).expect("head reads at one authenticated basis");

        let snapshot = projection
            .snapshot(&basis, &authenticated)
            .expect("canonical projection accepts its authenticated basis");
        assert_eq!(snapshot.head_target.as_ref(), Some(&main));
        assert_eq!(snapshot.refs.get(&main), Some(&oid(35)));
    }

    #[test]
    fn canonical_projection_resolves_the_hidden_ref_policy_the_head_selects() {
        let context = context();
        let main = RefName::try_new(b"refs/heads/main").expect("main is a valid branch ref");
        let state = CanonicalRefState::new_with_head_target(
            BTreeMap::from([(main.clone(), oid(35))]),
            main,
        )
        .expect("a populated branch HEAD is canonical");
        let ref_root = canonical_ref_state_root(&state).expect("canonical state has a root");
        let staging = FailOnceCanonicalStore::default();
        staging
            .stage_ref_state(ref_root, state)
            .expect("HEAD-bearing state stages");

        // The genesis head selects configuration_root digest(20); stage the
        // policy beneath exactly that root, the way the head-selected
        // configuration names it in production.
        let mut policy = RefVisibility::new();
        policy
            .push_rule(b"refs/private", &fgit_wire::WireLimits::default())
            .expect("a fixed valid hide rule");
        let configuration_root = digest(20);
        staging.stage_hidden_ref_policy(configuration_root, policy);

        let mut head = genesis(&context);
        head.ref_root = ref_root;
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(80));
        initialize_repository(&store, &context.head_key, &head)
            .expect("canonical genesis initializes");
        let projection = CanonicalAdmissionProjection::new(staging, CanonicalFixtureEvidence);
        let (basis, _receipt, authenticated) =
            read_basis(&store, &context.head_key).expect("head reads at one authenticated basis");

        let snapshot = projection
            .snapshot(&basis, &authenticated)
            .expect("the projection resolves the selected policy");
        assert!(
            snapshot.hidden_refs.hides(b"refs/private/secret"),
            "the stored policy hides its target through the projection"
        );
        assert!(
            !snapshot.hidden_refs.hides(b"refs/heads/main"),
            "the permitted twin stays visible"
        );
    }

    /// A store whose policy cannot be resolved fails the snapshot closed
    /// rather than serving an unfiltered view.
    #[test]
    fn canonical_projection_fails_closed_when_the_policy_is_unresolvable() {
        struct PolicyRefusingStore(FailOnceCanonicalStore);

        impl CanonicalAdmissionStore for PolicyRefusingStore {
            fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode> {
                self.0.resolve_ref_state(root)
            }
            fn stage_ref_state(
                &self,
                root: Digest,
                state: CanonicalRefState,
            ) -> Result<(), RefusalCode> {
                self.0.stage_ref_state(root, state)
            }
            fn resolve_permitted_object_closure(
                &self,
                root: Digest,
            ) -> Result<PermittedObjectClosure, RefusalCode> {
                self.0.resolve_permitted_object_closure(root)
            }
            fn stage_permitted_object_closure(
                &self,
                root: Digest,
                closure: PermittedObjectClosure,
            ) -> Result<(), RefusalCode> {
                self.0.stage_permitted_object_closure(root, closure)
            }
            fn resolve_hidden_ref_policy(
                &self,
                _configuration_root: Digest,
            ) -> Result<RefVisibility, RefusalCode> {
                Err(RefusalCode::EvidenceInvalid)
            }
        }

        let context = context();
        let main = RefName::try_new(b"refs/heads/main").expect("main is a valid branch ref");
        let state = CanonicalRefState::new_with_head_target(
            BTreeMap::from([(main.clone(), oid(35))]),
            main,
        )
        .expect("a populated branch HEAD is canonical");
        let ref_root = canonical_ref_state_root(&state).expect("canonical state has a root");
        let staging = FailOnceCanonicalStore::default();
        staging
            .stage_ref_state(ref_root, state)
            .expect("HEAD-bearing state stages");

        let mut head = genesis(&context);
        head.ref_root = ref_root;
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(81));
        initialize_repository(&store, &context.head_key, &head)
            .expect("canonical genesis initializes");
        let projection = CanonicalAdmissionProjection::new(
            PolicyRefusingStore(staging),
            CanonicalFixtureEvidence,
        );
        let (basis, _receipt, authenticated) =
            read_basis(&store, &context.head_key).expect("head reads at one authenticated basis");

        let Err(code) = projection.snapshot(&basis, &authenticated) else {
            panic!("an unresolvable policy must refuse the snapshot, not serve it unfiltered");
        };
        assert_eq!(code, RefusalCode::EvidenceInvalid);
    }

    #[test]
    fn canonical_head_rejects_non_branch_targets_and_target_deletion() {
        let tag = RefName::try_new(b"refs/tags/v1").expect("tag ref syntax is valid");
        assert_eq!(
            CanonicalRefState::new_with_head_target(BTreeMap::new(), tag),
            Err(RefusalCode::RefNameInvalid),
            "HEAD must not target a non-branch namespace"
        );

        let main = RefName::try_new(b"refs/heads/main").expect("main is a valid branch ref");
        let topic = RefName::try_new(b"refs/heads/topic").expect("topic is a valid branch ref");
        let state = CanonicalRefState::new_with_head_target(
            BTreeMap::from([(main.clone(), oid(33)), (topic.clone(), oid(34))]),
            main.clone(),
        )
        .expect("branch target is permitted");

        let delete_head = BTreeMap::from([(main, RefEffect::Delete)]);
        assert_eq!(
            state.apply(&delete_head),
            Err(RefusalCode::ProtectedRefTransitionDenied),
            "receive-pack must refuse deletion of the branch HEAD names"
        );

        let delete_topic = BTreeMap::from([(topic.clone(), RefEffect::Delete)]);
        let next = state
            .apply(&delete_topic)
            .expect("deleting a non-HEAD branch remains permitted");
        assert_eq!(next.head_target(), state.head_target());
        assert!(!next.refs().contains_key(&topic));
    }

    fn create(ref_name: &[u8], new: u8) -> ReceiveCommand {
        ReceiveCommand {
            old: oid(0),
            new: oid(new),
            ref_name: ref_name.to_vec(),
        }
    }

    fn update(ref_name: &[u8], old: u8, new: u8) -> ReceiveCommand {
        ReceiveCommand {
            old: oid(old),
            new: oid(new),
            ref_name: ref_name.to_vec(),
        }
    }

    #[test]
    fn fabricated_carried_roots_are_refused_before_publication() {
        let permitted_context = context();
        let permitted_store = store_with_genesis(&permitted_context);
        let permitted = completion(vec![create(b"refs/heads/permitted", 20)], true);
        assert!(
            admit_validated_receive(
                &permitted_store,
                &permitted_context,
                &permitted,
                AdmissionLimits::default(),
                &FixtureProjection::default(),
            )
            .is_ok(),
            "the unmodified carried-forward basis is the permitted twin"
        );

        for (mutation, expected_field) in [
            (
                FixtureMaterializationMutation::ForgePositionRoot,
                "carried forge position root",
            ),
            (
                FixtureMaterializationMutation::RetentionRoot,
                "carried retention root",
            ),
            (
                FixtureMaterializationMutation::OutboxRoot,
                "carried outbox root",
            ),
            (
                FixtureMaterializationMutation::PolicyEpoch,
                "carried policy epoch",
            ),
            (
                FixtureMaterializationMutation::CompactionGenerationLink,
                "compaction generation link",
            ),
            (
                FixtureMaterializationMutation::RecordForgePositionRoot,
                "RCR resulting forge position root",
            ),
        ] {
            let context = context();
            let store = store_with_genesis(&context);
            let projection = FixtureProjection {
                materialization_mutation: Some(mutation),
                ..FixtureProjection::default()
            };
            let completion = completion(vec![create(b"refs/heads/main", 21)], true);

            let refusal = match admit_validated_receive(
                &store,
                &context,
                &completion,
                AdmissionLimits::default(),
                &projection,
            ) {
                Err(refusal) => refusal,
                Ok(_) => panic!("{mutation:?} must not reach publication"),
            };
            assert!(
                matches!(
                    refusal,
                    AdmissionError::MaterializationMismatch(field) if field == expected_field
                ),
                "{mutation:?} must identify its violated continuation, got {refusal:?}"
            );

            let receipt = match store.read_head(&context.head_key).expect("head reads") {
                HeadRead::Present(receipt) => receipt,
                HeadRead::Absent => panic!("materialization refusal must not remove the head"),
            };
            let body: RepositoryAuthorityHeadBody =
                decode_body(receipt.body(), fgit_codec::DecodeLimits::DEFAULT)
                    .expect("head remains canonical");
            assert_eq!(
                body.latest_repository_sequence, None,
                "{mutation:?} must fail before publishing a commit"
            );
        }
    }

    #[test]
    fn head_generation_skew_is_authority_integrity_not_materializer_blame() {
        let context = context();
        let receipt_generation = HeadGeneration::try_new(2).expect("fixture generation is valid");
        let body_generation = HeadGeneration::try_new(3).expect("fixture generation is valid");
        let mut body = genesis(&context);
        body.generation = body_generation;
        let authenticated = AuthenticatedHead::new(
            HeadReadReceipt::new(
                context.head_key,
                AuthorityVersionToken::from_opaque_bytes(
                    [0xA5; fgit_authority::VERSION_TOKEN_BYTES],
                ),
                receipt_generation,
                fgit_codec::encode_body(&body).expect("fixture head encodes"),
            ),
            StoreInstanceId::from_raw(77),
        );

        match basis_from_authenticated(&authenticated) {
            Err(AdmissionError::HeadGenerationMismatch { receipt, body }) => {
                assert_eq!(receipt, receipt_generation);
                assert_eq!(body, body_generation);
            }
            Err(other) => panic!("generation skew must retain its authority cause, got {other:?}"),
            Ok(_) => panic!("generation-skewed authenticated head must not form a basis"),
        }
    }

    #[test]
    fn one_atomic_push_commits_once_and_same_seal_retries() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let completion = completion(vec![create(b"refs/heads/main", 21)], true);

        let first = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("first admission commits");
        let retry = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("identical retry resolves its seal");

        assert_eq!(first.session, retry.session);
        assert_eq!(first.commands, retry.commands);
        assert!(matches!(
            first.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let head = match store.read_head(&context.head_key).expect("head reads") {
            HeadRead::Present(receipt) => receipt,
            HeadRead::Absent => panic!("committed push must leave a head"),
        };
        let body: RepositoryAuthorityHeadBody =
            decode_body(head.body(), fgit_codec::DecodeLimits::DEFAULT).expect("head decodes");
        assert_eq!(
            body.latest_decision_sequence,
            Some(fgit_types::DecisionSequence::FIRST)
        );
        assert_eq!(
            body.latest_repository_sequence,
            Some(RepositorySequence::FIRST)
        );
    }

    #[test]
    fn already_decided_returns_the_existing_terminal_outcome_for_its_txid() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let completion = completion(vec![create(b"refs/heads/main", 61)], true);
        let admitted = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("fixture admission commits once");

        let tx_id = admitted.session.tx_ids[0];
        let terminal = admitted.commands[0].terminal;
        assert_eq!(
            already_decided_terminal(tx_id, vec![(tx_id, terminal)])
                .expect("a duplicate must surface its existing terminal outcome"),
            terminal
        );
        assert!(matches!(
            already_decided_terminal(tx_id, Vec::new()),
            Err(AdmissionError::AlreadyDecidedOutcomeMissing)
        ));
    }

    #[test]
    fn post_cas_disconnect_is_answered_only_by_txid_lookup() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let completion = completion(vec![create(b"refs/heads/main", 22)], true);

        let admitted = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("CAS can commit before response delivery");
        let recovered = resolve_outcome(
            &store,
            &context.head_key,
            context.tenant_id,
            context.repository_id,
            admitted.session.tx_ids[0],
        )
        .expect("TxId outcome lookup succeeds after disconnect");
        assert_eq!(
            recovered,
            OutcomeLookup::Decided(admitted.commands[0].terminal)
        );
    }

    #[test]
    fn cas_loser_resolves_and_retries_the_same_sealed_request() {
        // Transcript, by operation kind, since 812f9667 published with the
        // carried cumulative outcomes: [1] put_if_absent, [2] immutable read,
        // [3..4] head reads, [5] receipt authentication, [6] projection head
        // read, [7..8] staged batch and ref frames, [9] post-staging basis
        // re-read, [10] authentication of that receipt before the carried
        // outcome set may stand in for a history scan -- so the publication
        // CAS is operation 11, with the post-stamp outcome fold reading the
        // exact carried stream afterwards.  Keeping that transcript explicit
        // makes a changed authority call graph fail this planted-race test
        // instead of silently skipping it.
        const PUBLISH_CAS_OPERATION: OpIndex = OpIndex::from_raw(11);
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let completion = completion(vec![create(b"refs/heads/main", 31)], true);
        store.install_fault_plan(FaultPlan::explicit(vec![
            FaultDirective::new(
                PUBLISH_CAS_OPERATION,
                FaultKind::DuplicateRequest {
                    deliver: DuplicateDelivery::Second,
                },
            )
            .only_for(AuthorityOpKind::CompareExchangeHead),
        ]));

        let observed_loser = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("duplicate CAS response resolves through TxId replay");
        let retry = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("same sealed request retries without a second decision");

        let faults = store.fault_log();
        assert_eq!(faults.len(), 1);
        assert_eq!(
            faults.records()[0].at,
            PUBLISH_CAS_OPERATION,
            "the planted duplication must reach the publication CAS"
        );
        assert_eq!(
            faults.records()[0].op_kind,
            AuthorityOpKind::CompareExchangeHead
        );
        assert!(faults.records()[0].effect_reached);
        assert_eq!(observed_loser.session, retry.session);
        assert_eq!(observed_loser.commands, retry.commands);
    }

    #[test]
    fn atomic_stale_ref_refuses_every_command_without_a_commit() {
        let context = context();
        let store = store_with_genesis(&context);
        let mut projection = FixtureProjection::default();
        projection.refs.insert(
            RefName::try_new(b"refs/heads/main").expect("valid ref"),
            oid(9),
        );
        let completion = completion(
            vec![
                create(b"refs/heads/topic", 23),
                update(b"refs/heads/main", 8, 24),
            ],
            true,
        );

        let result = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("stale atomic request records one refusal");

        assert_eq!(result.session.tx_ids.len(), 1);
        assert!(result.commands.iter().all(|command| {
            matches!(
                command.terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            )
        }));
        assert!(
            result
                .command_statuses()
                .iter()
                .all(|status| matches!(status, ReceiveCommandStatus::Rejected { .. }))
        );
        let head = match store.read_head(&context.head_key).expect("head reads") {
            HeadRead::Present(receipt) => receipt,
            HeadRead::Absent => panic!("refusal advances the decision head"),
        };
        let body: RepositoryAuthorityHeadBody =
            decode_body(head.body(), fgit_codec::DecodeLimits::DEFAULT).expect("head decodes");
        assert_eq!(body.latest_repository_sequence, None);
    }

    #[test]
    fn atomic_materializer_refusal_leaves_no_partial_commit() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection {
            reject_commit: true,
            ..FixtureProjection::default()
        };
        let completion = completion(
            vec![create(b"refs/heads/one", 32), create(b"refs/heads/two", 33)],
            true,
        );

        let result = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("terminal policy refusal is published atomically");

        assert!(result.commands.iter().all(|command| {
            matches!(
                command.terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ProtectedRefTransitionDenied,
                    ..
                }
            )
        }));
        let head = match store.read_head(&context.head_key).expect("head reads") {
            HeadRead::Present(receipt) => receipt,
            HeadRead::Absent => panic!("refusal advances the decision head"),
        };
        let body: RepositoryAuthorityHeadBody =
            decode_body(head.body(), fgit_codec::DecodeLimits::DEFAULT).expect("head decodes");
        assert_eq!(body.latest_repository_sequence, None);
    }

    #[test]
    fn atomic_staging_fault_leaves_every_command_undecided_then_retries() {
        // Transcript since f09d bound carried-forward roots to the
        // authenticated basis: [1] seal-body put_if_absent, [2] head read,
        // [3] outcome-index read, [4] basis head read, [5] receipt
        // authentication, [6] projection head read.  The first `put_if_absent`
        // in `publish_decisions` therefore stages the decision batch at
        // operation seven, with the second staged frame at eight, the
        // post-staging basis re-read at nine, and the publication CAS at ten.
        // A lost request at seven is deliberately before the publication CAS:
        // the body may not be a decision merely because it was prepared for
        // publication.
        const STAGE_BATCH_OPERATION: OpIndex = OpIndex::from_raw(7);

        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let completion = completion(
            vec![create(b"refs/heads/one", 35), create(b"refs/heads/two", 36)],
            true,
        );
        let lowered = lower_input(&context, &receive_input(&completion))
            .expect("atomic request lowers before the injected store failure");
        let tx_id = derive_tx_id(&context, &lowered[0]).expect("transaction id derives");
        store.install_fault_plan(FaultPlan::explicit(vec![
            FaultDirective::new(STAGE_BATCH_OPERATION, FaultKind::LoseRequest)
                .only_for(AuthorityOpKind::PutIfAbsent),
        ]));

        assert!(
            admit_validated_receive(
                &store,
                &context,
                &completion,
                AdmissionLimits::default(),
                &projection,
            )
            .is_err(),
            "a before-effect staging loss cannot report a terminal receive result"
        );
        let faults = store.fault_log();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults.records()[0].at, STAGE_BATCH_OPERATION);
        assert_eq!(faults.records()[0].op_kind, AuthorityOpKind::PutIfAbsent);
        assert!(!faults.records()[0].effect_reached);
        assert_eq!(
            resolve_outcome(
                &store,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )
            .expect("undecided outcome lookup succeeds"),
            OutcomeLookup::Undecided,
            "an unstaged atomic candidate must not decide either wire command"
        );
        let head = match store.read_head(&context.head_key).expect("head reads") {
            HeadRead::Present(receipt) => receipt,
            HeadRead::Absent => panic!("the genesis head remains visible"),
        };
        let body: RepositoryAuthorityHeadBody =
            decode_body(head.body(), fgit_codec::DecodeLimits::DEFAULT).expect("head decodes");
        assert_eq!(body.latest_decision_sequence, None);
        assert_eq!(body.latest_repository_sequence, None);

        let retry = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("the same atomic seal remains retryable after the staging loss");
        assert_eq!(retry.session.tx_ids, vec![tx_id]);
        assert!(retry.commands.iter().all(|command| {
            command.tx_id == tx_id
                && matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })
        }));
    }

    #[test]
    fn canonical_pre_cas_stage_failure_leaves_its_seal_undecided_then_retries() {
        let context = context();
        let mut completion = completion(vec![create(b"refs/heads/main", 37)], true);
        completion.closure.object_closure_root = permitted_object_closure_root(
            &PermittedObjectClosure::new(completion.closure.objects.clone()),
        )
        .expect("the canonical closure commitment derives");
        let lowered = lower_input(&context, &receive_input(&completion))
            .expect("the canonical retry request lowers");
        let tx_id = derive_tx_id(&context, &lowered[0])
            .expect("the canonical retry transaction identity derives");
        let (store, staging, projection) = canonical_store_with_genesis(&context);
        let before = match store
            .read_head(&context.head_key)
            .expect("genesis head reads")
        {
            HeadRead::Present(receipt) => receipt.token(),
            HeadRead::Absent => panic!("canonical setup initialized the genesis head"),
        };

        staging.fail_next_ref_stage();
        let failure = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect_err("a pre-CAS canonical staging failure cannot publish a terminal refusal");
        assert!(
            matches!(
                failure,
                AdmissionError::ProjectionUnavailable {
                    tx_id: ref failed_tx_id,
                    code: RefusalCode::EvidenceMissing,
                } if failed_tx_id.as_ref() == &tx_id
            ),
            "the unavailable result must name the sealed retryable transaction, got {failure:?}"
        );
        assert_eq!(
            resolve_outcome(
                &store,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )
            .expect("undecided canonical outcome lookup succeeds"),
            OutcomeLookup::Undecided,
            "a stage failure before head CAS must leave the sealed transaction undecided"
        );
        let after = match store
            .read_head(&context.head_key)
            .expect("head reads after the failed stage")
        {
            HeadRead::Present(receipt) => receipt.token(),
            HeadRead::Absent => panic!("a pre-CAS failure cannot remove the genesis head"),
        };
        assert_eq!(
            after, before,
            "a pre-CAS canonical stage failure must not advance the authority head"
        );

        let retry = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("the identical sealed request retries after staging becomes available");
        assert_eq!(retry.session.tx_ids, vec![tx_id]);
        assert!(matches!(
            retry.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(
            resolve_outcome(
                &store,
                &context.head_key,
                context.tenant_id,
                context.repository_id,
                tx_id,
            )
            .expect("retry outcome lookup succeeds"),
            OutcomeLookup::Decided(retry.commands[0].terminal),
            "the retry must publish the only terminal decision for the original seal"
        );
    }

    #[test]
    fn non_atomic_session_has_replayable_per_ref_outcomes() {
        let context = context();
        let store = store_with_genesis(&context);
        let mut projection = FixtureProjection::default();
        projection.refs.insert(
            RefName::try_new(b"refs/heads/main").expect("valid ref"),
            oid(9),
        );
        let completion = completion(
            vec![
                create(b"refs/heads/topic", 25),
                update(b"refs/heads/main", 8, 26),
            ],
            false,
        );

        let result = admit_validated_receive(
            &store,
            &context,
            &completion,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("non-atomic session decides each command");

        assert_eq!(result.session.tx_ids.len(), 2);
        assert_ne!(result.session.tx_ids[0], result.session.tx_ids[1]);
        assert!(matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(matches!(
            result.commands[1].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }
        ));
        assert_eq!(
            result.command_statuses(),
            vec![
                ReceiveCommandStatus::Ok,
                ReceiveCommandStatus::Rejected {
                    message: b"stale info".to_vec(),
                },
            ]
        );
    }

    #[test]
    fn zero_pair_lowers_to_a_conditional_delete_and_nearby_create_proceeds() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let mut absent_delete = completion(
            vec![ReceiveCommand {
                old: oid(0),
                new: oid(0),
                ref_name: b"refs/heads/main".to_vec(),
            }],
            true,
        );
        absent_delete.receipt.delete_only = true;
        let deleted = admit_validated_receive(
            &store,
            &context,
            &absent_delete,
            AdmissionLimits::default(),
            &projection,
        )
        .expect("a zero pair is an absent-ref deletion, not malformed framing");
        assert_eq!(deleted.command_statuses(), vec![ReceiveCommandStatus::Ok]);

        let permitted = completion(vec![create(b"refs/heads/main", 27)], true);
        let context = AdmissionContext {
            idempotency_key: IdempotencyKey::new(b"nearby-create".to_vec()).unwrap(),
            ..context
        };
        assert!(
            admit_validated_receive(
                &store,
                &context,
                &permitted,
                AdmissionLimits::default(),
                &projection,
            )
            .is_ok()
        );
    }

    #[test]
    fn validation_requires_quarantined_pack_and_delete_only_twin_is_permitted() {
        let creation = completion(vec![create(b"refs/heads/main", 34)], true);
        let mut deadline = || true;
        assert_eq!(
            validate_receive(
                creation.request(),
                None,
                creation.receipt(),
                &FixtureValidator,
                &mut deadline,
            ),
            Err(RefusalCode::ObjectClosureIncomplete)
        );

        let delete = ReceiveRequest {
            commands: vec![ReceiveCommand {
                old: oid(9),
                new: oid(0),
                ref_name: b"refs/heads/main".to_vec(),
            }],
            capabilities: Vec::new(),
            push_options: Vec::new(),
            certificate: None,
        };
        let delete_receipt = QuarantineReceipt {
            object_format: GitObjectFormat::Sha1,
            object_count: 0,
            pack_bytes: 0,
            delete_only: true,
        };
        assert!(
            validate_receive(
                &delete,
                None,
                &delete_receipt,
                &FixtureValidator,
                &mut deadline,
            )
            .is_ok()
        );
    }

    #[test]
    fn validation_deadline_stops_work_and_reaches_the_validator() {
        let delete = ReceiveRequest {
            commands: vec![ReceiveCommand {
                old: oid(9),
                new: oid(0),
                ref_name: b"refs/heads/main".to_vec(),
            }],
            capabilities: Vec::new(),
            push_options: Vec::new(),
            certificate: None,
        };
        let receipt = QuarantineReceipt {
            object_format: GitObjectFormat::Sha1,
            object_count: 0,
            pack_bytes: 0,
            delete_only: true,
        };
        let validator = DeadlineProbeValidator::new();

        let mut expired_before_validation = || false;
        assert_eq!(
            validate_receive(
                &delete,
                None,
                &receipt,
                &validator,
                &mut expired_before_validation,
            ),
            Err(RefusalCode::CancellationInProgress)
        );
        assert_eq!(
            validator.calls.get(),
            0,
            "an expired deadline must refuse before validator work"
        );

        let mut checkpoints = [true, false].into_iter();
        let mut expires_in_validator = || checkpoints.next().unwrap_or(false);
        assert_eq!(
            validate_receive(
                &delete,
                None,
                &receipt,
                &validator,
                &mut expires_in_validator,
            ),
            Err(RefusalCode::CancellationInProgress)
        );
        assert_eq!(
            validator.calls.get(),
            1,
            "the same deadline must reach validation after admission's checkpoint"
        );

        let mut live_deadline = || true;
        assert!(validate_receive(&delete, None, &receipt, &validator, &mut live_deadline,).is_ok());
        assert_eq!(
            validator.calls.get(),
            2,
            "the live twin must reach validation"
        );
    }

    #[test]
    fn command_ceiling_refuses_before_lowering_and_permitted_twin_proceeds() {
        let context = context();
        let store = store_with_genesis(&context);
        let projection = FixtureProjection::default();
        let over = completion(
            vec![create(b"refs/heads/one", 28), create(b"refs/heads/two", 29)],
            true,
        );
        let one = AdmissionLimits {
            max_commands: 1,
            max_cas_replans: 1,
        };
        assert!(matches!(
            admit_validated_receive(&store, &context, &over, one, &projection,),
            Err(AdmissionError::CommandLimitExceeded { limit: 1 })
        ));

        let permitted = completion(vec![create(b"refs/heads/one", 28)], true);
        assert!(admit_validated_receive(&store, &context, &permitted, one, &projection,).is_ok());
    }

    #[test]
    fn receive_validation_authority_survives_pure_checkpoint_advance_and_detects_policy_or_closure_changes()
     {
        let context = context();
        let store = store_with_genesis(&context);
        let HeadRead::Present(receipt) = store.read_head(&context.head_key).unwrap() else {
            panic!("genesis head missing");
        };
        let authenticated = store.authenticate_head_receipt(&receipt).unwrap();
        let base_body = authenticated.body().unwrap();
        let base_id = RepositoryAuthorityHeadId::from_internal_object_id(
            body_id(&CryptoBodyIdentity, &base_body).unwrap(),
        )
        .unwrap();
        let base_basis = PublicationBasis::new(base_id, base_body.clone());
        let closure_root = digest(7);
        let mut visible_roots = BTreeSet::new();
        visible_roots.insert(oid(11));

        let baseline = ReceiveValidationAuthority::new(&base_basis, &closure_root, &visible_roots);

        // Pure outcome-checkpoint advance changes only generation/predecessor/last_checkpoint_id.
        let mut checkpointed_body = base_body.clone();
        checkpointed_body.generation = checkpointed_body.generation.next().unwrap();
        checkpointed_body.predecessor_head_id = Some(base_id);
        checkpointed_body.last_checkpoint_id = Some(fgit_codec::harness::capsule_id());
        let checkpointed_id = RepositoryAuthorityHeadId::from_internal_object_id(
            body_id(&CryptoBodyIdentity, &checkpointed_body).unwrap(),
        )
        .unwrap();
        let checkpointed_basis = PublicationBasis::new(checkpointed_id, checkpointed_body);
        assert_eq!(
            ReceiveValidationAuthority::new(&checkpointed_basis, &closure_root, &visible_roots),
            baseline,
            "pure outcome-checkpoint advance must preserve ReceiveValidationAuthority for concurrent pushes"
        );

        // Every authoritative input still invalidates the commitment.
        assert_ne!(
            ReceiveValidationAuthority::new(&base_basis, &digest(8), &visible_roots),
            baseline,
            "closure_root change must invalidate ReceiveValidationAuthority"
        );
        let mut alt_visible = visible_roots.clone();
        alt_visible.insert(oid(12));
        assert_ne!(
            ReceiveValidationAuthority::new(&base_basis, &closure_root, &alt_visible),
            baseline,
            "visible_roots change must invalidate ReceiveValidationAuthority"
        );
        let mut cfg_changed = base_body.clone();
        cfg_changed.configuration_root = digest(99);
        let cfg_basis = PublicationBasis::new(base_id, cfg_changed);
        assert_ne!(
            ReceiveValidationAuthority::new(&cfg_basis, &closure_root, &visible_roots),
            baseline,
            "configuration_root change must invalidate ReceiveValidationAuthority"
        );
        let mut ret_changed = base_body.clone();
        ret_changed.retention_root = digest(98);
        let ret_basis = PublicationBasis::new(base_id, ret_changed);
        assert_ne!(
            ReceiveValidationAuthority::new(&ret_basis, &closure_root, &visible_roots),
            baseline,
            "retention_root change must invalidate ReceiveValidationAuthority"
        );
        let mut pol_changed = base_body.clone();
        pol_changed.policy_epoch = pol_changed.policy_epoch.next().unwrap();
        let pol_basis = PublicationBasis::new(base_id, pol_changed);
        assert_ne!(
            ReceiveValidationAuthority::new(&pol_basis, &closure_root, &visible_roots),
            baseline,
            "policy_epoch change must invalidate ReceiveValidationAuthority"
        );
        let mut fmt_changed = base_body;
        fmt_changed.format_registry_epoch = fmt_changed.format_registry_epoch.next().unwrap();
        let fmt_basis = PublicationBasis::new(base_id, fmt_changed);
        assert_ne!(
            ReceiveValidationAuthority::new(&fmt_basis, &closure_root, &visible_roots),
            baseline,
            "format_registry_epoch change must invalidate ReceiveValidationAuthority"
        );
    }
}
