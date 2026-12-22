#![forbid(unsafe_code)]
//! Typed transaction-intent evaluation and target-disjoint normal-form folding.
//!
//! A client submits [`fgit_reference::intent::TransactionRequest`] values: typed
//! intents and their asserted preconditions, never caller-computed effects or
//! resulting roots. [`IntentEvaluator`] evaluates those intents in source order
//! against one pinned basis. [`IntentEvaluator`] selects the basis entries
//! addressed by those intents when that reduces copying, then delegates evaluation
//! and target-disjoint [`NetEffects`] normal form to `fgit-reference`'s single
//! source of truth. The fold's working copy therefore follows the request
//! footprint instead of including every unrelated ref, stream and delivery.
//!
//! ## Mismatch and refusal vocabulary
//!
//! * A ref precondition mismatch is
//!   [`RefusalCode::ExpectedOldRefMismatch`].
//! * A forge position mismatch is [`RefusalCode::ForgeTransitionInvalid`]; an
//!   exhausted position is [`RefusalCode::ResourceBudgetExceeded`].
//! * Reusing an outbox delivery key with different canonical parameters is
//!   [`RefusalCode::EffectIdempotencyKeyReuse`].
//! * [`RefusalCode::ConflictingSemanticEffects`] is reserved for validation of
//!   a caller-supplied malformed report with two surviving non-forge mappings
//!   for one target. It cannot arise from typed intent evaluation: the
//!   reference normal-form types are target-disjoint by construction.
//!
//! The statement's [`fgit_types::vocabulary::MismatchPolicy`] decides whether an ordinary precondition
//! mismatch becomes an explicit absorbed no-op, a statement-local error, or a
//! transaction abort. A transaction abort has no effects and maps every source
//! intent, including intents after the triggering one, to
//! [`IntentDisposition::TransactionAborted`].
//!
//! The sparse projection is differentially checked against folding the full
//! basis, including complete source-intent dispositions and canonical bytes.
//! It does not replace the reference folder's evaluation rules or narrow any
//! admission policy, authorization, namespace or object-closure checks.

pub mod adaptive_window;
pub mod combiner;
pub mod derivation_receipt;
pub mod lanes;
mod sparse;

use std::collections::{BTreeMap, BTreeSet};

use fgit_codec::{CodecRefusal, Encoder};
use fgit_reference::effect::{
    AbsorptionReason, EffectTarget, FoldBasis, FoldOutcome, FoldReport, IntentDisposition,
    IntentMapping, NetEffectFolder, NetEffects, RefEffect, ReferenceFolder, RetentionEffect,
};
use fgit_reference::intent::{
    ForgeEventKind, ForgeStreamId, IntentAddress, OutboxDeliveryKey, RetentionClass, RetentionRoot,
    TransactionRequest,
};
use fgit_reference::state::RepositoryState;
use fgit_types::Digest;
use fgit_types::native::GitOid;
use fgit_types::refs::RefName;
use fgit_types::vocabulary::RefusalCode;

pub use derivation_receipt::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, DerivationRefusal,
    IntentDerivationEntry, NormalFormDerivationReceipt, forge_event_family_tag, intent_family_tag,
};
pub use fgit_reference::effect::{
    FoldOutcome as TransactionFoldOutcome, FoldReport as TransactionFoldReport,
};

/// The observable state a transaction reads and leaves behind.
///
/// FG-008's second acceptance line is
/// `apply(normal_form, basis) == evaluator-final-workspace`, and that sentence
/// needs a workspace to be a value before it can be an assertion. This is that
/// value: every target class [`NetEffects`] can carry, and nothing else.
///
/// It exists because the normal form is **target-disjoint and unordered** while
/// evaluation is **ordered with read-your-own-writes**. Those two produce the
/// same end state only if folding preserved semantics, and that is a property
/// worth executing rather than assuming.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Workspace {
    /// Ref values.
    pub refs: BTreeMap<RefName, GitOid>,
    /// Events appended per forge stream, in append order.
    pub forge: BTreeMap<ForgeStreamId, Vec<ForgeEventKind>>,
    /// Retention roots currently held.
    pub retention: BTreeSet<RetentionRoot>,
    /// Outbox deliveries owed, by delivery key.
    pub outbox: BTreeMap<OutboxDeliveryKey, Digest>,
}

/// Apply a net-effect normal form to a basis.
///
/// The inverse direction of the fold: given the target-disjoint effects the
/// evaluator produced, reconstruct the state they describe.
///
/// # Order independence
///
/// Each effect is applied to a distinct target, so no effect can observe
/// another's result and the outcome cannot depend on iteration order. That is
/// the whole point of the normal form and the reason plan §16.3 forbids
/// hash-map iteration order from being publication semantics. Iteration here is
/// over `BTreeMap`/`BTreeSet` anyway, so the traversal is deterministic even
/// though the result does not depend on it.
///
/// # What this does NOT do
///
/// It does not re-evaluate. Preconditions were checked during evaluation
/// against the pinned basis, and re-checking them here would be a second,
/// drifting copy of semantics that already exist. Applying a normal form built
/// against a *different* basis is therefore a caller error and produces a state
/// nobody promised — the fold and the apply must share one pinned basis.
#[must_use]
pub fn apply_net_effects(basis: &Workspace, effects: &NetEffects) -> Workspace {
    let mut after = basis.clone();

    for (name, effect) in &effects.refs {
        match effect {
            RefEffect::Set(oid) => {
                after.refs.insert(name.clone(), *oid);
            }
            RefEffect::Delete => {
                after.refs.remove(name);
            }
        }
    }

    // Forge events append rather than replace: a stream is a log, and the
    // normal form carries the events this transaction adds, not the whole
    // history.
    for (stream, events) in &effects.forge {
        after
            .forge
            .entry(*stream)
            .or_default()
            .extend(events.iter().cloned());
    }

    for (root, effect) in &effects.retention {
        match effect {
            RetentionEffect::Add => {
                after.retention.insert(*root);
            }
            RetentionEffect::Remove => {
                after.retention.remove(root);
            }
        }
    }

    for (key, parameters) in &effects.outbox {
        after.outbox.insert(*key, *parameters);
    }

    after
}

/// Wire revision of [`canonical_fold_bytes`]'s normal-form payload.
pub const NORMAL_FORM_FORMAT_VERSION: u16 = 1;

/// Pure evaluator for typed transaction intents.
///
/// The evaluator contains no mutable state, reads no ambient state, and has no
/// API that accepts caller-computed [`NetEffects`]. Its result is therefore a
/// deterministic function of the pinned basis and source-ordered request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntentEvaluator;

impl IntentEvaluator {
    /// Creates a pure intent evaluator.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Folds a request against its pinned root projection through the reference
    /// folder, bounding copied basis state by the request's intent count.
    ///
    /// When the whole basis is already that small, fold it directly. Otherwise
    /// select only exact addressed targets. Every current intent reads its own
    /// target, so this preserves source order, read-your-own-writes, first
    /// refusal and the total source map without scanning unrelated repository
    /// state. Callers retain their request-size and cancellation boundaries.
    #[must_use]
    pub fn evaluate(&self, basis: FoldBasis<'_>, request: &TransactionRequest) -> FoldReport {
        if sparse::full_basis_fits_request(basis, request) {
            ReferenceFolder.fold(basis, request)
        } else {
            let selected = sparse::SparseBasis::select(basis, request);
            ReferenceFolder.fold(selected.as_basis(), request)
        }
    }

    /// Folds against the current authority-head roots of the reference-model
    /// state. This is a projection of the one canonical head, not a second
    /// mutable source of truth.
    #[must_use]
    pub fn evaluate_state(
        &self,
        state: &RepositoryState,
        request: &TransactionRequest,
    ) -> FoldReport {
        let roots = state.roots();
        self.evaluate(
            FoldBasis {
                refs: &roots.refs,
                forge_positions: &roots.forge_positions,
                retention: &roots.retention,
                outbox: &roots.outbox,
            },
            request,
        )
    }

    /// Validates that a report is a total, source-ordered, target-disjoint
    /// normal form for `request`.
    ///
    /// This is intentionally an invariant check rather than a way to submit
    /// effects. Only [`Self::evaluate`] creates effects from client commands.
    pub fn validate_report(
        &self,
        request: &TransactionRequest,
        report: &FoldReport,
    ) -> Result<(), RefusalCode> {
        validate_report(request, report)
    }
}

impl NetEffectFolder for IntentEvaluator {
    fn fold(&self, basis: FoldBasis<'_>, request: &TransactionRequest) -> FoldReport {
        self.evaluate(basis, request)
    }
}

/// Why canonical normal-form bytes could not be produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalFoldRefusal {
    /// The supplied report does not satisfy the normal-form invariant.
    Semantic(RefusalCode),
    /// A component could not be represented in the canonical codec.
    Codec(CodecRefusal),
}

impl From<CodecRefusal> for CanonicalFoldRefusal {
    fn from(value: CodecRefusal) -> Self {
        Self::Codec(value)
    }
}

/// Encodes one validated fold report into its deterministic canonical payload.
///
/// The payload is deliberately not a client request format. It is evidence of
/// how a request folded, domain-labelled by the `fgit-txn/normal-form` marker
/// and versioned by [`NORMAL_FORM_FORMAT_VERSION`]. Map-like effect families
/// are passed through `fgit-codec`'s canonical-map writer, which refuses an
/// ambiguous duplicate key before writing bytes.
pub fn canonical_fold_bytes(
    request: &TransactionRequest,
    report: &FoldReport,
) -> Result<Vec<u8>, CanonicalFoldRefusal> {
    IntentEvaluator
        .validate_report(request, report)
        .map_err(CanonicalFoldRefusal::Semantic)?;

    let mut out = Encoder::new();
    out.write_raw(b"fgit-txn/normal-form");
    out.write_scalar(NORMAL_FORM_FORMAT_VERSION);
    match &report.outcome {
        FoldOutcome::Folded(effects) => {
            out.write_raw_byte(1);
            write_effects(&mut out, effects)?;
        }
        FoldOutcome::Aborted { code, at } => {
            out.write_raw_byte(2);
            write_refusal_code(&mut out, *code);
            write_address(&mut out, *at)?;
        }
    }
    out.write_sequence("intent-mappings", &report.mappings, write_mapping)?;
    Ok(out.into_bytes())
}

/// Encodes target-disjoint normal effects without source-attribution entries.
///
/// This is the stable byte representation for consumers that need to compare
/// the folded effect set across equivalent input orderings. It intentionally
/// excludes [`FoldReport::mappings`], whose source order is evidence and must
/// remain in the caller's original command order.
pub fn canonical_effect_bytes(effects: &NetEffects) -> Result<Vec<u8>, CodecRefusal> {
    let mut out = Encoder::new();
    out.write_raw(b"fgit-txn/net-effects");
    out.write_scalar(NORMAL_FORM_FORMAT_VERSION);
    write_effects(&mut out, effects)?;
    Ok(out.into_bytes())
}

/// Encodes the forge partition of a target-disjoint normal form.
///
/// This intentionally has its own framing from [`canonical_effect_bytes`]:
/// a forge-evidence body must not commit ref, retention, or outbox effects
/// merely because they happened to share the same transaction.
pub fn canonical_forge_effect_bytes(effects: &NetEffects) -> Result<Vec<u8>, CodecRefusal> {
    let mut out = Encoder::new();
    out.write_raw(b"fgit-txn/forge-effects");
    out.write_scalar(NORMAL_FORM_FORMAT_VERSION);
    write_forge_effects(&mut out, effects)?;
    Ok(out.into_bytes())
}

/// Encodes the outbox partition of a target-disjoint normal form.
pub fn canonical_outbox_effect_bytes(effects: &NetEffects) -> Result<Vec<u8>, CodecRefusal> {
    let mut out = Encoder::new();
    out.write_raw(b"fgit-txn/outbox-effects");
    out.write_scalar(NORMAL_FORM_FORMAT_VERSION);
    write_outbox_effects(&mut out, effects)?;
    Ok(out.into_bytes())
}

/// Encodes the retention partition of a target-disjoint normal form.
pub fn canonical_retention_effect_bytes(effects: &NetEffects) -> Result<Vec<u8>, CodecRefusal> {
    let mut out = Encoder::new();
    out.write_raw(b"fgit-txn/retention-effects");
    out.write_scalar(NORMAL_FORM_FORMAT_VERSION);
    write_retention_effects(&mut out, effects)?;
    Ok(out.into_bytes())
}

fn target_is_surviving(effects: &NetEffects, target: &EffectTarget) -> bool {
    match target {
        EffectTarget::Ref(name) => effects.refs.contains_key(name),
        EffectTarget::ForgeStream(stream) => effects.forge.contains_key(stream),
        EffectTarget::Retention(root) => effects.retention.contains_key(root),
        EffectTarget::Outbox(key) => effects.outbox.contains_key(key),
    }
}

fn validate_report(request: &TransactionRequest, report: &FoldReport) -> Result<(), RefusalCode> {
    if !report.is_total_for(request) {
        return Err(RefusalCode::InternalInvariantBreach);
    }
    if !report
        .mappings
        .iter()
        .map(|mapping| mapping.address)
        .eq(request.addressed_intents().map(|(address, _)| address))
    {
        return Err(RefusalCode::InternalInvariantBreach);
    }

    match &report.outcome {
        FoldOutcome::Aborted { at, .. } => {
            if !request
                .addressed_intents()
                .any(|(address, _)| address == *at)
                || !report.mappings.iter().all(|mapping| {
                    matches!(mapping.disposition, IntentDisposition::TransactionAborted)
                })
            {
                return Err(RefusalCode::InternalInvariantBreach);
            }
        }
        FoldOutcome::Folded(effects) => {
            let mut survivors = BTreeSet::new();
            let mut single_writer_targets = BTreeSet::new();
            for mapping in &report.mappings {
                if let IntentDisposition::Surviving(target) = &mapping.disposition {
                    if !target_is_surviving(effects, target) {
                        return Err(RefusalCode::InternalInvariantBreach);
                    }
                    if !matches!(target, EffectTarget::ForgeStream(_))
                        && !single_writer_targets.insert(target.clone())
                    {
                        return Err(RefusalCode::ConflictingSemanticEffects);
                    }
                    survivors.insert(target.clone());
                }
            }
            if !effect_targets(effects).is_subset(&survivors) {
                return Err(RefusalCode::InternalInvariantBreach);
            }
        }
    }
    Ok(())
}

fn effect_targets(effects: &NetEffects) -> BTreeSet<EffectTarget> {
    effects
        .refs
        .keys()
        .cloned()
        .map(EffectTarget::Ref)
        .chain(effects.forge.keys().copied().map(EffectTarget::ForgeStream))
        .chain(
            effects
                .retention
                .keys()
                .copied()
                .map(EffectTarget::Retention),
        )
        .chain(effects.outbox.keys().copied().map(EffectTarget::Outbox))
        .collect()
}

fn write_effects(out: &mut Encoder, effects: &NetEffects) -> Result<(), CodecRefusal> {
    write_ref_effects(out, effects)?;
    write_forge_effects(out, effects)?;
    write_retention_effects(out, effects)?;
    write_outbox_effects(out, effects)
}

fn write_ref_effects(out: &mut Encoder, effects: &NetEffects) -> Result<(), CodecRefusal> {
    let refs: Vec<_> = effects
        .refs
        .iter()
        .map(|(name, effect)| (name.clone(), *effect))
        .collect();
    out.write_canonical_map(
        "normal-form.refs",
        &refs,
        |writer, name| writer.write_ref_name(name),
        |writer, effect| {
            write_ref_effect(writer, *effect);
            Ok(())
        },
    )
}

fn write_forge_effects(out: &mut Encoder, effects: &NetEffects) -> Result<(), CodecRefusal> {
    let forge: Vec<_> = effects
        .forge
        .iter()
        .map(|(stream, events)| (*stream, events.clone()))
        .collect();
    out.write_canonical_map(
        "normal-form.forge",
        &forge,
        |writer, stream| write_stream_id(writer, *stream),
        |writer, events| writer.write_sequence("forge-events", events, write_forge_event),
    )
}

fn write_retention_effects(out: &mut Encoder, effects: &NetEffects) -> Result<(), CodecRefusal> {
    let retention: Vec<_> = effects
        .retention
        .iter()
        .map(|(root, effect)| (*root, *effect))
        .collect();
    out.write_canonical_map(
        "normal-form.retention",
        &retention,
        |writer, root| {
            write_retention_root(writer, *root);
            Ok(())
        },
        |writer, effect| {
            write_retention_effect(writer, *effect);
            Ok(())
        },
    )
}

fn write_outbox_effects(out: &mut Encoder, effects: &NetEffects) -> Result<(), CodecRefusal> {
    let outbox: Vec<_> = effects
        .outbox
        .iter()
        .map(|(key, parameters)| (*key, *parameters))
        .collect();
    out.write_canonical_map(
        "normal-form.outbox",
        &outbox,
        |writer, key| write_outbox_key(writer, *key),
        |writer, parameters| writer.write_digest(parameters),
    )
}

fn write_ref_effect(out: &mut Encoder, effect: RefEffect) {
    match effect {
        RefEffect::Set(oid) => {
            out.write_raw_byte(1);
            out.write_git_oid(&oid);
        }
        RefEffect::Delete => out.write_raw_byte(2),
    }
}

fn write_retention_effect(out: &mut Encoder, effect: RetentionEffect) {
    out.write_raw_byte(match effect {
        RetentionEffect::Add => 1,
        RetentionEffect::Remove => 2,
    });
}

fn write_mapping(out: &mut Encoder, mapping: &IntentMapping) -> Result<(), CodecRefusal> {
    write_address(out, mapping.address)?;
    match &mapping.disposition {
        IntentDisposition::Surviving(target) => {
            out.write_raw_byte(1);
            write_target(out, target)?;
        }
        IntentDisposition::Absorbed(reason) => {
            out.write_raw_byte(2);
            out.write_raw_byte(absorption_code(*reason));
        }
        IntentDisposition::StatementError(code) => {
            out.write_raw_byte(3);
            write_refusal_code(out, *code);
        }
        IntentDisposition::TransactionAborted => out.write_raw_byte(4),
    }
    Ok(())
}

fn write_address(out: &mut Encoder, address: IntentAddress) -> Result<(), CodecRefusal> {
    write_index(out, "statement-index", address.statement.0)?;
    write_index(out, "intent-index", address.intent.0)
}

fn write_index(out: &mut Encoder, field: &'static str, index: usize) -> Result<(), CodecRefusal> {
    let index = u32::try_from(index).map_err(|_| CodecRefusal::ValueUnrepresentable {
        field,
        observed: u64::try_from(index).unwrap_or(u64::MAX),
        limit: u64::from(u32::MAX),
    })?;
    out.write_scalar(index);
    Ok(())
}

fn write_target(out: &mut Encoder, target: &EffectTarget) -> Result<(), CodecRefusal> {
    match target {
        EffectTarget::Ref(name) => {
            out.write_raw_byte(1);
            out.write_ref_name(name)?;
        }
        EffectTarget::ForgeStream(stream) => {
            out.write_raw_byte(2);
            write_stream_id(out, *stream)?;
        }
        EffectTarget::Retention(root) => {
            out.write_raw_byte(3);
            write_retention_root(out, *root);
        }
        EffectTarget::Outbox(key) => {
            out.write_raw_byte(4);
            write_outbox_key(out, *key)?;
        }
    }
    Ok(())
}

fn write_stream_id(out: &mut Encoder, stream: ForgeStreamId) -> Result<(), CodecRefusal> {
    out.write_text("ForgeStreamId", stream.label().as_str())
}

fn write_outbox_key(out: &mut Encoder, key: OutboxDeliveryKey) -> Result<(), CodecRefusal> {
    out.write_text("OutboxDeliveryKey", key.label().as_str())
}

fn write_retention_root(out: &mut Encoder, root: RetentionRoot) {
    out.write_git_oid(&root.object);
    out.write_raw_byte(match root.class {
        RetentionClass::ReferencedByRef => 1,
        RetentionClass::LegalHold => 2,
        RetentionClass::GraceTombstone => 3,
    });
}

fn write_forge_event(out: &mut Encoder, event: &ForgeEventKind) -> Result<(), CodecRefusal> {
    match event {
        ForgeEventKind::PullRequestOpened {
            pull_request,
            target,
        } => {
            out.write_raw_byte(1);
            out.write_text("ForgeEntityId", pull_request.label().as_str())?;
            out.write_ref_name(target)?;
        }
        ForgeEventKind::PullRequestMerged {
            pull_request,
            target,
        } => {
            out.write_raw_byte(2);
            out.write_text("ForgeEntityId", pull_request.label().as_str())?;
            out.write_ref_name(target)?;
        }
        ForgeEventKind::PullRequestClosed { pull_request } => {
            out.write_raw_byte(3);
            out.write_text("ForgeEntityId", pull_request.label().as_str())?;
        }
        ForgeEventKind::PullRequestUpdated {
            pull_request,
            target,
        } => {
            // A new required tag, never a reinterpretation of an opening.
            // Established event tags and their field encodings remain intact.
            out.write_raw_byte(4);
            out.write_text("ForgeEntityId", pull_request.label().as_str())?;
            out.write_ref_name(target)?;
        }
        ForgeEventKind::PullRequestReviewed { review, target } => {
            out.write_raw_byte(5);
            out.write_text("ForgeEntityId", review.label().as_str())?;
            out.write_ref_name(target)?;
        }
        ForgeEventKind::ReviewProtectionChanged { policy } => {
            out.write_raw_byte(7);
            out.write_text("ForgeEntityId", policy.label().as_str())?;
        }
        ForgeEventKind::IssueChanged { issue } => {
            out.write_raw_byte(6);
            out.write_text("ForgeEntityId", issue.label().as_str())?;
        }
        ForgeEventKind::DiscussionChanged { discussion } => {
            out.write_raw_byte(13);
            out.write_text("ForgeEntityId", discussion.label().as_str())?;
        }
        ForgeEventKind::MilestoneChanged { milestone } => {
            out.write_raw_byte(11);
            out.write_text("ForgeEntityId", milestone.label().as_str())?;
        }
        ForgeEventKind::NotificationPreferenceChanged { preference } => {
            out.write_raw_byte(12);
            out.write_text("ForgeEntityId", preference.label().as_str())?;
        }
        ForgeEventKind::AgentCredentialChanged { credential } => {
            out.write_raw_byte(14);
            out.write_text("ForgeEntityId", credential.label().as_str())?;
        }
        ForgeEventKind::PullRequestLabelsChanged { labels } => {
            out.write_raw_byte(15);
            out.write_text("ForgeEntityId", labels.label().as_str())?;
        }
        ForgeEventKind::PlaneChannelSequenceAdvanced { channel } => {
            out.write_raw_byte(16);
            out.write_text("ForgeEntityId", channel.label().as_str())?;
        }
        ForgeEventKind::ReleaseChanged { release } => {
            out.write_raw_byte(17);
            out.write_text("ForgeEntityId", release.label().as_str())?;
        }
        ForgeEventKind::AttachmentChanged { attachment } => {
            out.write_raw_byte(18);
            out.write_text("ForgeEntityId", attachment.label().as_str())?;
        }
        ForgeEventKind::PrincipalTokenChanged { token } => {
            out.write_raw_byte(19);
            out.write_text("ForgeEntityId", token.label().as_str())?;
        }
        ForgeEventKind::DeployKeyChanged { deploy_key } => {
            out.write_raw_byte(20);
            out.write_text("ForgeEntityId", deploy_key.label().as_str())?;
        }
        ForgeEventKind::OrganisationChanged { organisation } => {
            out.write_raw_byte(21);
            out.write_text("ForgeEntityId", organisation.label().as_str())?;
        }
        ForgeEventKind::TeamChanged { team } => {
            out.write_raw_byte(22);
            out.write_text("ForgeEntityId", team.label().as_str())?;
        }
        ForgeEventKind::AccountChanged { account } => {
            out.write_raw_byte(23);
            out.write_text("ForgeEntityId", account.label().as_str())?;
        }
        ForgeEventKind::RepositoryOwnershipChanged { ownership } => {
            out.write_raw_byte(24);
            out.write_text("ForgeEntityId", ownership.label().as_str())?;
        }
        ForgeEventKind::RepositoryAccessChanged { access } => {
            out.write_raw_byte(25);
            out.write_text("ForgeEntityId", access.label().as_str())?;
        }
        ForgeEventKind::ExternalSubjectLinkChanged { link } => {
            out.write_raw_byte(26);
            out.write_text("ForgeEntityId", link.label().as_str())?;
        }
        ForgeEventKind::PrincipalLifecycleChanged { lifecycle } => {
            out.write_raw_byte(27);
            out.write_text("ForgeEntityId", lifecycle.label().as_str())?;
        }
        ForgeEventKind::EvidenceExchangePolicyChanged { policy } => {
            out.write_raw_byte(28);
            out.write_text("ForgeEntityId", policy.label().as_str())?;
        }
        ForgeEventKind::ForeignEvidenceImported { evidence } => {
            out.write_raw_byte(29);
            out.write_text("ForgeEntityId", evidence.label().as_str())?;
        }
        ForgeEventKind::VerifierKeyChanged { verifier_key } => {
            out.write_raw_byte(30);
            out.write_text("ForgeEntityId", verifier_key.label().as_str())?;
        }
        ForgeEventKind::AutonomousMergePolicyChanged { policy } => {
            out.write_raw_byte(31);
            out.write_text("ForgeEntityId", policy.label().as_str())?;
        }
        ForgeEventKind::WorkflowCheckObserved { check, source } => {
            out.write_raw_byte(8);
            out.write_text("ForgeEntityId", check.label().as_str())?;
            out.write_ref_name(source)?;
        }
        ForgeEventKind::PullRequestCommented { conversation } => {
            out.write_raw_byte(9);
            out.write_text("ForgeEntityId", conversation.label().as_str())?;
        }
        ForgeEventKind::MergeQueueChanged { queue, target } => {
            out.write_raw_byte(10);
            out.write_text("ForgeEntityId", queue.label().as_str())?;
            out.write_ref_name(target)?;
        }
    }
    Ok(())
}

fn write_refusal_code(out: &mut Encoder, code: RefusalCode) {
    out.write_scalar(code.code_point());
}

const fn absorption_code(reason: AbsorptionReason) -> u8 {
    match reason {
        AbsorptionReason::IdentityEffect => 1,
        AbsorptionReason::OverwrittenBySucceedingIntent => 2,
        AbsorptionReason::InverseCancelled => 3,
        AbsorptionReason::PreconditionMismatchNoOp => 4,
        AbsorptionReason::DuplicateIdenticalDelivery => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("issue_normal_form_tests.rs");
    include!("milestone_normal_form_tests.rs");
    include!("discussion_normal_form_tests.rs");
    include!("notification_normal_form_tests.rs");
    include!("agent_credential_normal_form_tests.rs");
    include!("pull_request_labels_normal_form_tests.rs");
    include!("workflow_check_normal_form_tests.rs");
    include!("pull_request_comment_normal_form_tests.rs");
    include!("merge_queue_normal_form_tests.rs");

    use std::collections::BTreeMap;

    use fgit_reference::harness::{IdentityMint, RequestBuilder, label};
    use fgit_reference::intent::{
        ForgeEntityId, ForgeIntent, ForgeStreamPosition, IdempotencyKey, Intent, IntentIndex,
        OutboxIntent, RefIntent, Statement, StatementIndex,
    };
    use fgit_reference::refs::ExpectedRefState;
    use fgit_reference::state::{
        GenesisConfiguration, PolicySnapshot, PrincipalCapabilities, RepositoryState,
    };
    use fgit_types::hash::Digest;
    use fgit_types::label::{SchemaFamily, SchemaId};
    use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1};
    use fgit_types::numeric::{PolicyEpoch, RegistryEpoch};
    use fgit_types::refs::RefName;
    use fgit_types::vocabulary::MismatchPolicy;

    type EmptyBasis = (
        BTreeMap<RefName, GitOid>,
        BTreeMap<ForgeStreamId, ForgeStreamPosition>,
        BTreeSet<RetentionRoot>,
        BTreeMap<OutboxDeliveryKey, Digest>,
    );

    const fn oid(seed: u8) -> GitOid {
        GitOid::Sha1(GitOidSha1::from_bytes([seed; GitOidSha1::LEN]))
    }

    const fn schema() -> SchemaId {
        SchemaId::new(SchemaFamily::from_static("fgit/txn-test"), 1, 0)
    }

    fn name(value: &str) -> RefName {
        RefName::try_new(value.as_bytes())
            .unwrap_or_else(|error| panic!("test ref name {value:?} was invalid: {error}"))
    }

    fn request(statements: Vec<Statement>) -> TransactionRequest {
        let mut mint = IdentityMint::new(91);
        let tenant = mint.tenant();
        let repository = mint.repository();
        let principal = mint.principal();
        let mut builder = RequestBuilder::new(
            tenant,
            repository,
            principal,
            schema(),
            IdempotencyKey::new(label("txn-test")),
        );
        for statement in statements {
            builder = builder.statement(statement.mismatch_policy, statement.intents);
        }
        builder.build(&mut mint)
    }

    fn empty_basis() -> EmptyBasis {
        (
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    fn basis_of<'a>(
        refs: &'a BTreeMap<RefName, GitOid>,
        forge: &'a BTreeMap<ForgeStreamId, ForgeStreamPosition>,
        retention: &'a BTreeSet<RetentionRoot>,
        outbox: &'a BTreeMap<OutboxDeliveryKey, Digest>,
    ) -> FoldBasis<'a> {
        FoldBasis {
            refs,
            forge_positions: forge,
            retention,
            outbox,
        }
    }

    fn update(target: &str, expected: ExpectedRefState, new: GitOid) -> Intent {
        Intent::Ref(RefIntent::Update {
            name: name(target),
            expected,
            new,
            force: false,
        })
    }

    fn simple_request() -> TransactionRequest {
        request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![update("refs/heads/main", ExpectedRefState::Absent, oid(2))],
        }])
    }

    fn folded(report: FoldReport) -> NetEffects {
        match report.outcome {
            FoldOutcome::Folded(effects) => effects,
            FoldOutcome::Aborted { code, .. } => panic!("unexpected aborted report: {code:?}"),
        }
    }

    #[test]
    fn folds_read_your_own_writes_to_one_target_disjoint_effect() {
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![
                update("refs/heads/main", ExpectedRefState::Absent, oid(2)),
                update("refs/heads/main", ExpectedRefState::Exact(oid(2)), oid(3)),
            ],
        }]);
        let (refs, forge, retention, outbox) = empty_basis();
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        let effects = folded(report.clone());

        assert_eq!(
            effects.refs,
            BTreeMap::from([(name("refs/heads/main"), RefEffect::Set(oid(3)))])
        );
        assert_eq!(effects.target_count(), 1);
        assert_eq!(
            report.mappings[0].disposition,
            IntentDisposition::Absorbed(AbsorptionReason::OverwrittenBySucceedingIntent)
        );
        assert_eq!(
            report.mappings[1].disposition,
            IntentDisposition::Surviving(EffectTarget::Ref(name("refs/heads/main")))
        );
        assert!(report.is_total_for(&request));
    }

    #[test]
    fn repeated_evaluation_produces_identical_normal_form() {
        let request = simple_request();
        let (refs, forge, retention, outbox) = empty_basis();
        let basis = basis_of(&refs, &forge, &retention, &outbox);
        let first = IntentEvaluator.evaluate(basis, &request);
        let second =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);

        assert_eq!(first, second, "a pinned normal-form fold must be pure");
        assert_eq!(
            canonical_fold_bytes(&request, &first).expect("first report is valid"),
            canonical_fold_bytes(&request, &second).expect("second report is valid"),
            "canonical normal form must be idempotent under repeated evaluation"
        );
    }

    #[test]
    fn shuffled_independent_intents_have_identical_canonical_normal_form() {
        let intents = vec![
            update("refs/heads/main", ExpectedRefState::Absent, oid(1)),
            update("refs/heads/dev", ExpectedRefState::Absent, oid(2)),
            update("refs/heads/release", ExpectedRefState::Absent, oid(3)),
        ];
        let left = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: intents.clone(),
        }]);
        let right = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![intents[2].clone(), intents[0].clone(), intents[1].clone()],
        }]);
        let (refs, forge, retention, outbox) = empty_basis();
        let evaluator = IntentEvaluator;
        let left_report = evaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &left);
        let right_report = evaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &right);

        assert_eq!(left_report.effects(), right_report.effects());
        assert_eq!(
            canonical_effect_bytes(left_report.effects().expect("left report folded"))
                .expect("left effects are canonical"),
            canonical_effect_bytes(right_report.effects().expect("right report folded"))
                .expect("right effects are canonical"),
            "canonical effect bytes may not depend on input map construction order"
        );
    }

    #[test]
    fn evidence_partitions_commit_only_their_own_effect_class() {
        let mut effects = NetEffects::default();
        let stream = ForgeStreamId::new(label("evidence-forge"));
        effects.forge.insert(
            stream,
            vec![ForgeEventKind::PullRequestClosed {
                pull_request: ForgeEntityId::new(label("evidence-pr")),
            }],
        );
        let forge_only =
            canonical_forge_effect_bytes(&effects).expect("forge partition encodes canonically");
        let outbox_with_forge =
            canonical_outbox_effect_bytes(&effects).expect("empty outbox partition encodes");
        let retention_with_forge =
            canonical_retention_effect_bytes(&effects).expect("empty retention partition encodes");

        effects.outbox.insert(
            OutboxDeliveryKey::new(label("evidence-outbox")),
            Digest::new(
                fgit_codec::harness::algorithm(),
                fgit_types::DigestBytes::try_new(&[0x44; 32])
                    .expect("fixture digest width is valid"),
            ),
        );
        assert_eq!(
            canonical_forge_effect_bytes(&effects).expect("forge partition remains canonical"),
            forge_only,
            "an outbox change cannot change forge evidence bytes"
        );
        assert_ne!(
            canonical_outbox_effect_bytes(&effects).expect("outbox partition changes"),
            outbox_with_forge,
            "the outbox partition commits its own delivery"
        );

        effects.retention.insert(
            RetentionRoot {
                object: oid(9),
                class: RetentionClass::ReferencedByRef,
            },
            RetentionEffect::Add,
        );
        assert_eq!(
            canonical_forge_effect_bytes(&effects).expect("forge partition remains canonical"),
            forge_only,
            "a retention change cannot change forge evidence bytes"
        );
        assert_ne!(
            canonical_retention_effect_bytes(&effects).expect("retention partition changes"),
            retention_with_forge,
            "the retention partition commits its own delta"
        );
    }

    #[test]
    fn no_op_mismatch_has_an_explicit_absorption() {
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::NoOp,
            intents: vec![update(
                "refs/heads/main",
                ExpectedRefState::Exact(oid(9)),
                oid(2),
            )],
        }]);
        let (mut refs, forge, retention, outbox) = empty_basis();
        refs.insert(name("refs/heads/main"), oid(1));
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        assert_eq!(report.effects(), Some(&NetEffects::default()));
        assert_eq!(
            report.mappings[0].disposition,
            IntentDisposition::Absorbed(AbsorptionReason::PreconditionMismatchNoOp)
        );
    }

    #[test]
    fn repeated_same_state_ref_intents_are_each_identity_noops() {
        let absent = name("refs/heads/absent");
        let existing = name("refs/heads/existing");
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![
                Intent::Ref(RefIntent::Delete {
                    name: absent.clone(),
                    expected: ExpectedRefState::Any,
                }),
                Intent::Ref(RefIntent::Delete {
                    name: absent.clone(),
                    expected: ExpectedRefState::Any,
                }),
                Intent::Ref(RefIntent::Delete {
                    name: absent,
                    expected: ExpectedRefState::Any,
                }),
                update(
                    "refs/heads/existing",
                    ExpectedRefState::Exact(oid(7)),
                    oid(7),
                ),
                update(
                    "refs/heads/existing",
                    ExpectedRefState::Exact(oid(7)),
                    oid(7),
                ),
                update(
                    "refs/heads/existing",
                    ExpectedRefState::Exact(oid(7)),
                    oid(7),
                ),
            ],
        }]);
        let (mut refs, forge, retention, outbox) = empty_basis();
        refs.insert(existing, oid(7));

        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);

        assert_eq!(report.effects(), Some(&NetEffects::default()));
        assert!(report.mappings.iter().all(|mapping| {
            mapping.disposition == IntentDisposition::Absorbed(AbsorptionReason::IdentityEffect)
        }));
        assert!(report.is_total_for(&request));
    }

    #[test]
    fn statement_error_mismatch_is_local_and_later_intents_continue() {
        let request = request(vec![
            Statement {
                mismatch_policy: MismatchPolicy::StatementError,
                intents: vec![update(
                    "refs/heads/main",
                    ExpectedRefState::Exact(oid(9)),
                    oid(2),
                )],
            },
            Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![update("refs/heads/dev", ExpectedRefState::Absent, oid(3))],
            },
        ]);
        let (mut refs, forge, retention, outbox) = empty_basis();
        refs.insert(name("refs/heads/main"), oid(1));
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        assert_eq!(
            report.mappings[0].disposition,
            IntentDisposition::StatementError(RefusalCode::ExpectedOldRefMismatch)
        );
        assert_eq!(
            report
                .effects()
                .and_then(|effects| effects.refs.get(&name("refs/heads/dev"))),
            Some(&RefEffect::Set(oid(3)))
        );
    }

    #[test]
    fn transaction_abort_maps_every_source_intent() {
        let request = request(vec![
            Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![update(
                    "refs/heads/main",
                    ExpectedRefState::Exact(oid(9)),
                    oid(2),
                )],
            },
            Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![update("refs/heads/dev", ExpectedRefState::Absent, oid(3))],
            },
        ]);
        let (mut refs, forge, retention, outbox) = empty_basis();
        refs.insert(name("refs/heads/main"), oid(1));
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        assert_eq!(
            report.outcome,
            FoldOutcome::Aborted {
                code: RefusalCode::ExpectedOldRefMismatch,
                at: IntentAddress {
                    statement: StatementIndex(0),
                    intent: IntentIndex(0),
                },
            }
        );
        assert!(
            report.mappings.iter().all(|mapping| matches!(
                mapping.disposition,
                IntentDisposition::TransactionAborted
            ))
        );
        assert!(report.is_total_for(&request));
    }

    #[test]
    fn forge_position_mismatch_obeys_every_statement_policy() {
        let stream = ForgeStreamId::new(label("forge-mismatch"));
        let event = ForgeEventKind::PullRequestClosed {
            pull_request: ForgeEntityId::new(label("pr-mismatch")),
        };
        for policy in MismatchPolicy::ALL {
            let request = request(vec![Statement {
                mismatch_policy: *policy,
                intents: vec![Intent::Forge(ForgeIntent {
                    stream,
                    expected_position: ForgeStreamPosition::GENESIS,
                    event: event.clone(),
                })],
            }]);
            let (refs, mut forge, retention, outbox) = empty_basis();
            forge.insert(stream, ForgeStreamPosition::new(1));
            let report =
                IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);

            match policy {
                MismatchPolicy::NoOp => assert_eq!(
                    report.mappings[0].disposition,
                    IntentDisposition::Absorbed(AbsorptionReason::PreconditionMismatchNoOp)
                ),
                MismatchPolicy::StatementError => assert_eq!(
                    report.mappings[0].disposition,
                    IntentDisposition::StatementError(RefusalCode::ForgeTransitionInvalid)
                ),
                MismatchPolicy::TxnAbort => assert!(matches!(
                    report.outcome,
                    FoldOutcome::Aborted {
                        code: RefusalCode::ForgeTransitionInvalid,
                        ..
                    }
                )),
            }
        }
    }

    #[test]
    fn outbox_key_conflict_obeys_every_statement_policy() {
        let key = OutboxDeliveryKey::new(label("outbox-mismatch"));
        let mut mint = IdentityMint::new(72);
        let first_parameters = mint.digest();
        let replacement_parameters = mint.digest();
        for policy in MismatchPolicy::ALL {
            let request = request(vec![Statement {
                mismatch_policy: *policy,
                intents: vec![Intent::Outbox(OutboxIntent {
                    delivery_key: key,
                    parameters: replacement_parameters,
                })],
            }]);
            let (refs, forge, retention, mut outbox) = empty_basis();
            outbox.insert(key, first_parameters);
            let report =
                IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);

            match policy {
                MismatchPolicy::NoOp => assert_eq!(
                    report.mappings[0].disposition,
                    IntentDisposition::Absorbed(AbsorptionReason::PreconditionMismatchNoOp)
                ),
                MismatchPolicy::StatementError => assert_eq!(
                    report.mappings[0].disposition,
                    IntentDisposition::StatementError(RefusalCode::EffectIdempotencyKeyReuse)
                ),
                MismatchPolicy::TxnAbort => assert!(matches!(
                    report.outcome,
                    FoldOutcome::Aborted {
                        code: RefusalCode::EffectIdempotencyKeyReuse,
                        ..
                    }
                )),
            }
        }
    }

    #[test]
    fn public_report_validator_refuses_duplicate_surviving_target() {
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![
                update("refs/heads/main", ExpectedRefState::Absent, oid(1)),
                update("refs/heads/main", ExpectedRefState::Exact(oid(1)), oid(2)),
            ],
        }]);
        let (refs, forge, retention, outbox) = empty_basis();
        let mut report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        report.mappings[0].disposition =
            IntentDisposition::Surviving(EffectTarget::Ref(name("refs/heads/main")));

        assert_eq!(
            IntentEvaluator.validate_report(&request, &report),
            Err(RefusalCode::ConflictingSemanticEffects)
        );
    }

    #[test]
    fn ambiguous_duplicate_outbox_value_aborts_through_public_evaluator() {
        let mut mint = IdentityMint::new(81);
        let key = OutboxDeliveryKey::new(label("delivery"));
        let first_parameters = mint.digest();
        let replacement_parameters = mint.digest();
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![
                Intent::Outbox(OutboxIntent {
                    delivery_key: key,
                    parameters: first_parameters,
                }),
                Intent::Outbox(OutboxIntent {
                    delivery_key: key,
                    parameters: replacement_parameters,
                }),
            ],
        }]);
        let (refs, forge, retention, outbox) = empty_basis();
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);

        assert_eq!(
            report.outcome,
            FoldOutcome::Aborted {
                code: RefusalCode::EffectIdempotencyKeyReuse,
                at: IntentAddress {
                    statement: StatementIndex(0),
                    intent: IntentIndex(1),
                },
            }
        );
    }

    #[test]
    fn outbox_identical_delivery_is_permitted_twin_of_conflict() {
        let mut mint = IdentityMint::new(77);
        let key = OutboxDeliveryKey::new(label("delivery"));
        let parameters = mint.digest();
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![
                Intent::Outbox(OutboxIntent {
                    delivery_key: key,
                    parameters,
                }),
                Intent::Outbox(OutboxIntent {
                    delivery_key: key,
                    parameters,
                }),
            ],
        }]);
        let (refs, forge, retention, outbox) = empty_basis();
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
        assert_eq!(
            report
                .effects()
                .and_then(|effects| effects.outbox.get(&key)),
            Some(&parameters)
        );
        assert_eq!(
            report.mappings[1].disposition,
            IntentDisposition::Absorbed(AbsorptionReason::DuplicateIdenticalDelivery)
        );
    }

    #[test]
    fn evaluate_state_reads_the_authority_head_projection() {
        let mut mint = IdentityMint::new(31);
        let tenant = mint.tenant();
        let repository = mint.repository();
        let principal = mint.principal();
        let state = RepositoryState::genesis(GenesisConfiguration {
            tenant,
            repository,
            object_format: GitHashAlgorithm::Sha1,
            genesis_head_id: mint.head(),
            policy: PolicySnapshot {
                epoch: PolicyEpoch::FIRST,
                protected_scopes: BTreeSet::new(),
                principals: BTreeMap::from([(principal, PrincipalCapabilities::default())]),
                max_intents_per_transaction: 64,
                supported_schemas: BTreeSet::from([schema()]),
                supported_durability: BTreeSet::new(),
            },
            format_registry_epoch: RegistryEpoch::FIRST,
        });
        let request = RequestBuilder::new(
            tenant,
            repository,
            principal,
            schema(),
            IdempotencyKey::new(label("state-projection")),
        )
        .statement(
            MismatchPolicy::TxnAbort,
            vec![update("refs/heads/main", ExpectedRefState::Absent, oid(1))],
        )
        .build(&mut mint);
        let report = IntentEvaluator.evaluate_state(&state, &request);
        assert_eq!(
            report
                .effects()
                .and_then(|effects| effects.refs.get(&name("refs/heads/main"))),
            Some(&RefEffect::Set(oid(1)))
        );
        assert_eq!(IntentEvaluator.validate_report(&request, &report), Ok(()));
    }

    #[test]
    fn bounded_generated_intents_produce_total_deterministic_reports() {
        for seed in 0_u8..64 {
            let initial = oid(seed.wrapping_add(1));
            let replacement = oid(seed.wrapping_add(65));
            let expected = if seed & 1 == 0 {
                ExpectedRefState::Exact(initial)
            } else {
                ExpectedRefState::Absent
            };
            let request = request(vec![Statement {
                mismatch_policy: match seed % 3 {
                    0 => MismatchPolicy::NoOp,
                    1 => MismatchPolicy::StatementError,
                    _ => MismatchPolicy::TxnAbort,
                },
                intents: vec![
                    update("refs/heads/main", expected, replacement),
                    Intent::Forge(ForgeIntent {
                        stream: ForgeStreamId::new(label("stream")),
                        expected_position: ForgeStreamPosition::GENESIS,
                        event: ForgeEventKind::PullRequestOpened {
                            pull_request: ForgeEntityId::new(label("pr")),
                            target: name("refs/heads/main"),
                        },
                    }),
                ],
            }]);
            let (mut refs, forge, retention, outbox) = empty_basis();
            refs.insert(name("refs/heads/main"), initial);
            let first =
                IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
            let second =
                IntentEvaluator.evaluate(basis_of(&refs, &forge, &retention, &outbox), &request);
            assert_eq!(first, second, "nondeterministic result for seed {seed}");
            assert!(
                first.is_total_for(&request),
                "incomplete result for seed {seed}"
            );
            assert_eq!(
                IntentEvaluator.validate_report(&request, &first),
                Ok(()),
                "invalid normal form for seed {seed}"
            );
        }
    }

    #[test]
    fn agent_credential_event_has_the_reference_tag_and_exact_canonical_bytes() {
        let event = ForgeEventKind::AgentCredentialChanged {
            credential: ForgeEntityId::new(label("agent-credential/7")),
        };
        // The independently defined reference trace freezes this literal too.
        // Never reinterpret a historical tag or omit the entity from a seal.
        let literal = b"\x0e\0\0\0\x12agent-credential/7";
        let mut encoder = Encoder::new();
        write_forge_event(&mut encoder, &event).unwrap();
        assert_eq!(encoder.as_bytes(), literal);
        assert_eq!(event.required_ref_effect(), None);

        let stream = ForgeStreamId::new(label("agent-credential/7"));
        let make = |event| {
            request(vec![Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![Intent::Forge(ForgeIntent {
                    stream,
                    expected_position: ForgeStreamPosition::new(1),
                    event,
                })],
            }])
        };
        let (refs, mut positions, retention, outbox) = empty_basis();
        positions.insert(stream, ForgeStreamPosition::new(1));
        let original = make(event.clone());
        let evaluate = |request: &TransactionRequest| {
            IntentEvaluator.evaluate(basis_of(&refs, &positions, &retention, &outbox), request)
        };
        let report = evaluate(&original);
        IntentEvaluator.validate_report(&original, &report).unwrap();
        assert!(report.is_total_for(&original));
        let effects = report.effects().unwrap();
        assert!(effects.refs.is_empty());
        assert_eq!(effects.forge.get(&stream), Some(&vec![event]));
        let bytes = canonical_fold_bytes(&original, &report).unwrap();
        assert_eq!(
            bytes,
            canonical_fold_bytes(&original, &evaluate(&original)).unwrap()
        );
        let different = make(ForgeEventKind::AgentCredentialChanged {
            credential: ForgeEntityId::new(label("agent-credential/8")),
        });
        assert_ne!(
            bytes,
            canonical_fold_bytes(&different, &evaluate(&different)).unwrap()
        );
    }

    #[test]
    fn pull_request_update_is_distinct_and_requires_no_ref_movement() {
        let entity = ForgeEntityId::new(label("native-pr"));
        let target = name("refs/heads/main");
        let events = [
            ForgeEventKind::PullRequestOpened {
                pull_request: entity,
                target: target.clone(),
            },
            ForgeEventKind::PullRequestMerged {
                pull_request: entity,
                target: target.clone(),
            },
            ForgeEventKind::PullRequestClosed {
                pull_request: entity,
            },
            ForgeEventKind::PullRequestUpdated {
                pull_request: entity,
                target,
            },
        ];
        let mut encodings = BTreeSet::new();
        for (index, event) in events.iter().enumerate() {
            let mut encoder = Encoder::new();
            write_forge_event(&mut encoder, event).unwrap();
            let bytes = encoder.into_bytes();
            assert_eq!(bytes[0], u8::try_from(index + 1).unwrap());
            assert!(encodings.insert(bytes));
            assert_eq!(event.entity(), entity);
            assert_eq!(event.required_ref_effect().is_some(), index == 1);
        }
        let stream = ForgeStreamId::new(label("native-pr"));
        let request = request(vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![Intent::Forge(ForgeIntent {
                stream,
                expected_position: ForgeStreamPosition::new(1),
                event: events[3].clone(),
            })],
        }]);
        let (refs, mut positions, retention, outbox) = empty_basis();
        positions.insert(stream, ForgeStreamPosition::new(1));
        let report =
            IntentEvaluator.evaluate(basis_of(&refs, &positions, &retention, &outbox), &request);
        IntentEvaluator.validate_report(&request, &report).unwrap();
        let effects = report.effects().unwrap();
        assert!(effects.refs.is_empty());
        assert_eq!(effects.forge.get(&stream), Some(&vec![events[3].clone()]));
        canonical_fold_bytes(&request, &report).unwrap();
    }
}
