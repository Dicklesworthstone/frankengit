#![forbid(unsafe_code)]
//! Canonical SHA-256-bound [`NormalFormDerivationReceipt`] audit wrapper over
//! [`IntentEvaluator`] and `fgit-reference`'s single-source-of-truth
//! [`FoldReport`] (`frankengit-a2e66`, `AGENTS.md §5.3`).
//!
//! This module NEVER implements a second competing normal-form evaluator:
//! every semantic fold delegates strictly to [`IntentEvaluator::evaluate`]
//! (`fgit_reference::effect::ReferenceFolder`). It wraps the resulting
//! [`FoldReport`] with a deterministic, tamper-evident derivation receipt
//! mapping every source intent across all `ForgeEventKind` entity families,
//! Git refs, retention roots, and outbox deliveries to its surviving net
//! effect or explicit absorption/error/abort cause.

use std::collections::BTreeSet;
use std::fmt;

use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
use fgit_reference::effect::{
    AbsorptionReason, EffectTarget, FoldBasis, FoldOutcome, FoldReport, IntentDisposition,
};
use fgit_reference::intent::{
    ForgeEventKind, Intent, IntentAddress, IntentIndex, StatementIndex, TransactionRequest,
};
use fgit_types::vocabulary::RefusalCode;

use crate::{CanonicalFoldRefusal, IntentEvaluator, canonical_effect_bytes, canonical_fold_bytes};

/// Wire version of [`NormalFormDerivationReceipt`].
pub const DERIVATION_RECEIPT_VERSION: u16 = 1;

/// Domain separation prefix for [`NormalFormDerivationReceipt::receipt_sha256`].
pub const DERIVATION_RECEIPT_DOMAIN: &[u8] = b"frankengit/txn-normal-form-derivation-receipt/v1\0";

/// Typed refusal returned when deriving or verifying a [`NormalFormDerivationReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivationRefusal {
    /// Underlying semantic or canonical-codec refusal from [`canonical_fold_bytes`].
    CanonicalFold(CanonicalFoldRefusal),
    /// Source intent count did not match the mapping count in [`FoldReport`].
    MappingCountMismatch { expected: usize, observed: usize },
    /// Expected sequential source intent address did not match the recorded entry.
    AddressOrderMismatch {
        source_index: usize,
        expected: IntentAddress,
        observed: IntentAddress,
    },
    /// Stored `canonical_fold_sha256` disagreed with freshly encoded fold bytes.
    FoldDigestMismatch,
    /// Stored `canonical_effects_sha256` disagreed with freshly encoded net-effect bytes.
    EffectsDigestMismatch,
    /// Stored `receipt_sha256` disagreed with recomputed domain-separated receipt hash.
    ReceiptDigestMismatch,
    /// Receipt summary counts or abort metadata disagreed with the entries/report.
    SummaryMismatch { detail: &'static str },
}

impl fmt::Display for DerivationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanonicalFold(err) => write!(f, "canonical fold refused: {err:?}"),
            Self::MappingCountMismatch { expected, observed } => write!(
                f,
                "derivation receipt mapping count mismatch: expected {expected}, observed {observed}"
            ),
            Self::AddressOrderMismatch {
                source_index,
                expected,
                observed,
            } => write!(
                f,
                "derivation receipt address order mismatch at index {source_index}: expected {expected:?}, observed {observed:?}"
            ),
            Self::FoldDigestMismatch => {
                f.write_str("derivation receipt canonical_fold_sha256 mismatch")
            }
            Self::EffectsDigestMismatch => {
                f.write_str("derivation receipt canonical_effects_sha256 mismatch")
            }
            Self::ReceiptDigestMismatch => {
                f.write_str("derivation receipt SHA-256 commitment mismatch")
            }
            Self::SummaryMismatch { detail } => {
                write!(f, "derivation receipt summary mismatch: {detail}")
            }
        }
    }
}

impl std::error::Error for DerivationRefusal {}

impl From<CanonicalFoldRefusal> for DerivationRefusal {
    fn from(value: CanonicalFoldRefusal) -> Self {
        Self::CanonicalFold(value)
    }
}

/// Canonical family tag for one [`ForgeEventKind`] variant.
#[must_use]
pub const fn forge_event_family_tag(kind: &ForgeEventKind) -> &'static str {
    match kind {
        ForgeEventKind::PullRequestOpened { .. }
        | ForgeEventKind::PullRequestMerged { .. }
        | ForgeEventKind::PullRequestClosed { .. }
        | ForgeEventKind::PullRequestUpdated { .. }
        | ForgeEventKind::PullRequestReviewed { .. } => "pull_request",
        ForgeEventKind::IssueChanged { .. } => "issue",
        ForgeEventKind::ReviewProtectionChanged { .. } => "review_protection",
        ForgeEventKind::WorkflowCheckObserved { .. } => "workflow_check",
        ForgeEventKind::PullRequestCommented { .. } => "pull_request_comment",
        ForgeEventKind::MergeQueueChanged { .. } => "merge_queue",
        ForgeEventKind::DiscussionChanged { .. } => "discussion",
        ForgeEventKind::MilestoneChanged { .. } => "milestone",
        ForgeEventKind::NotificationPreferenceChanged { .. } => "notification",
        ForgeEventKind::AgentCredentialChanged { .. } => "agent_credential",
        ForgeEventKind::PullRequestLabelsChanged { .. } => "pull_request_labels",
        ForgeEventKind::PlaneChannelSequenceAdvanced { .. } => "plane_channel",
        ForgeEventKind::ReleaseChanged { .. } => "release",
        ForgeEventKind::AttachmentChanged { .. } => "attachment",
        ForgeEventKind::PrincipalTokenChanged { .. } => "principal_token",
        ForgeEventKind::DeployKeyChanged { .. } => "deploy_key",
        ForgeEventKind::OrganisationChanged { .. } => "organisation",
        ForgeEventKind::TeamChanged { .. } => "team",
        ForgeEventKind::AccountChanged { .. } => "account",
        ForgeEventKind::RepositoryOwnershipChanged { .. } => "repository_ownership",
        ForgeEventKind::RepositoryAccessChanged { .. } => "repository_access",
        ForgeEventKind::ExternalSubjectLinkChanged { .. } => "external_subject_link",
        ForgeEventKind::PrincipalLifecycleChanged { .. } => "principal_lifecycle",
        ForgeEventKind::EvidenceExchangePolicyChanged { .. } => "evidence_exchange_policy",
        ForgeEventKind::ForeignEvidenceImported { .. } => "foreign_evidence",
        ForgeEventKind::VerifierKeyChanged { .. } => "verifier_key",
        ForgeEventKind::AutonomousMergePolicyChanged { .. } => "autonomous_merge_policy",
    }
}

/// Canonical family tag for any source [`Intent`].
#[must_use]
pub const fn intent_family_tag(intent: &Intent) -> &'static str {
    match intent {
        Intent::Ref(_) => "ref",
        Intent::Forge(forge) => forge_event_family_tag(&forge.event),
        Intent::Retention(_) => "retention",
        Intent::Outbox(_) => "outbox",
    }
}

/// Total 1-to-1 derivation entry for one source intent in a [`TransactionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentDerivationEntry {
    /// Zero-based flattened source intent index across `request.statements`.
    pub source_index: usize,
    /// Exact `(statement_index, intent_index)` coordinate.
    pub address: IntentAddress,
    /// Entity/effect family tag of the source intent.
    pub family: &'static str,
    /// Surviving net-effect target or explicit absorption/error/abort disposition.
    pub disposition: IntentDisposition,
}

/// Canonical SHA-256-committed audit receipt proving every source intent's
/// exact derivation through `fgit-reference`'s target-disjoint normal form
/// (`frankengit-a2e66`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalFormDerivationReceipt {
    /// Schema version (`DERIVATION_RECEIPT_VERSION`).
    pub version: u16,
    /// Total flattened source intents evaluated.
    pub request_intent_count: usize,
    /// Number of intents contributing a surviving effect.
    pub surviving_count: usize,
    /// Number of intents absorbed with an explicit [`AbsorptionReason`].
    pub absorbed_count: usize,
    /// Number of intents yielding a statement-local error.
    pub statement_error_count: usize,
    /// True iff the transaction aborted with zero surviving effects.
    pub aborted: bool,
    /// First refusal code if `aborted == true`.
    pub abort_code: Option<RefusalCode>,
    /// Triggering source intent address if `aborted == true`.
    pub abort_at: Option<IntentAddress>,
    /// Canonical sorted set of entity/effect families present in the batch.
    pub entity_families_touched: BTreeSet<&'static str>,
    /// Exact 1-to-1 mapping for every source intent in source order.
    pub entries: Vec<IntentDerivationEntry>,
    /// SHA-256 over [`canonical_fold_bytes`] (includes ordered source attribution).
    pub canonical_fold_sha256: [u8; 32],
    /// SHA-256 over [`canonical_effect_bytes`] when folded (`None` when aborted).
    /// Order-independent across Church-Rosser confluent permutations!
    pub canonical_effects_sha256: Option<[u8; 32]>,
    /// Domain-separated SHA-256 binding all receipt fields and entries.
    pub receipt_sha256: [u8; 32],
}

impl NormalFormDerivationReceipt {
    /// Builds and commits a [`NormalFormDerivationReceipt`] strictly from one
    /// validated [`FoldReport`] produced by [`IntentEvaluator::evaluate`].
    pub fn from_fold_report(
        request: &TransactionRequest,
        report: &FoldReport,
    ) -> Result<Self, DerivationRefusal> {
        let fold_bytes = canonical_fold_bytes(request, report)?;
        let canonical_fold_sha256 = sha256_bytes(&fold_bytes);

        let (aborted, abort_code, abort_at, canonical_effects_sha256) = match &report.outcome {
            FoldOutcome::Folded(effects) => {
                let eff_bytes =
                    canonical_effect_bytes(effects).map_err(CanonicalFoldRefusal::Codec)?;
                (false, None, None, Some(sha256_bytes(&eff_bytes)))
            }
            FoldOutcome::Aborted { code, at } => (true, Some(*code), Some(*at), None),
        };

        let mut expected_intents: Vec<(IntentAddress, &'static str)> = Vec::new();
        for (stmt_idx, stmt) in request.statements.iter().enumerate() {
            for (intent_idx, intent) in stmt.intents.iter().enumerate() {
                expected_intents.push((
                    IntentAddress {
                        statement: StatementIndex(stmt_idx),
                        intent: IntentIndex(intent_idx),
                    },
                    intent_family_tag(intent),
                ));
            }
        }

        if expected_intents.len() != report.mappings.len() {
            return Err(DerivationRefusal::MappingCountMismatch {
                expected: expected_intents.len(),
                observed: report.mappings.len(),
            });
        }

        let mut entries = Vec::with_capacity(expected_intents.len());
        let mut entity_families_touched = BTreeSet::new();
        let mut surviving_count = 0_usize;
        let mut absorbed_count = 0_usize;
        let mut statement_error_count = 0_usize;

        for (source_index, ((expected_addr, family), mapping)) in expected_intents
            .into_iter()
            .zip(report.mappings.iter())
            .enumerate()
        {
            if mapping.address != expected_addr {
                return Err(DerivationRefusal::AddressOrderMismatch {
                    source_index,
                    expected: expected_addr,
                    observed: mapping.address,
                });
            }
            entity_families_touched.insert(family);
            match &mapping.disposition {
                IntentDisposition::Surviving(_) => surviving_count += 1,
                IntentDisposition::Absorbed(_) => absorbed_count += 1,
                IntentDisposition::StatementError(_) => statement_error_count += 1,
                IntentDisposition::TransactionAborted => {}
            }
            entries.push(IntentDerivationEntry {
                source_index,
                address: mapping.address,
                family,
                disposition: mapping.disposition.clone(),
            });
        }

        let mut receipt = Self {
            version: DERIVATION_RECEIPT_VERSION,
            request_intent_count: entries.len(),
            surviving_count,
            absorbed_count,
            statement_error_count,
            aborted,
            abort_code,
            abort_at,
            entity_families_touched,
            entries,
            canonical_fold_sha256,
            canonical_effects_sha256,
            receipt_sha256: [0_u8; 32],
        };
        receipt.receipt_sha256 = receipt.recompute_receipt_sha256();
        Ok(receipt)
    }

    /// Independently re-verifies every commitment, count, source mapping, and
    /// canonical digest against `(request, report)`.
    pub fn verify(
        &self,
        request: &TransactionRequest,
        report: &FoldReport,
    ) -> Result<(), DerivationRefusal> {
        let expected = Self::from_fold_report(request, report)?;
        if self.version != expected.version {
            return Err(DerivationRefusal::SummaryMismatch {
                detail: "receipt version differs",
            });
        }
        if self.canonical_fold_sha256 != expected.canonical_fold_sha256 {
            return Err(DerivationRefusal::FoldDigestMismatch);
        }
        if self.canonical_effects_sha256 != expected.canonical_effects_sha256 {
            return Err(DerivationRefusal::EffectsDigestMismatch);
        }
        if self.request_intent_count != expected.request_intent_count
            || self.entries.len() != expected.entries.len()
        {
            return Err(DerivationRefusal::MappingCountMismatch {
                expected: expected.request_intent_count,
                observed: self.entries.len(),
            });
        }
        if self.surviving_count != expected.surviving_count
            || self.absorbed_count != expected.absorbed_count
            || self.statement_error_count != expected.statement_error_count
            || self.aborted != expected.aborted
            || self.abort_code != expected.abort_code
            || self.abort_at != expected.abort_at
            || self.entity_families_touched != expected.entity_families_touched
            || self.entries != expected.entries
        {
            return Err(DerivationRefusal::SummaryMismatch {
                detail: "receipt entries or counts disagree with canonical fold report",
            });
        }
        if self.receipt_sha256 != self.recompute_receipt_sha256()
            || self.receipt_sha256 != expected.receipt_sha256
        {
            return Err(DerivationRefusal::ReceiptDigestMismatch);
        }
        Ok(())
    }

    /// Recomputes the domain-separated SHA-256 commitment over all fields and entries.
    #[must_use]
    pub fn recompute_receipt_sha256(&self) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(DERIVATION_RECEIPT_DOMAIN);
        h.update(&self.version.to_be_bytes());
        h.update(&(self.request_intent_count as u64).to_be_bytes());
        h.update(&(self.surviving_count as u64).to_be_bytes());
        h.update(&(self.absorbed_count as u64).to_be_bytes());
        h.update(&(self.statement_error_count as u64).to_be_bytes());
        h.update(&[u8::from(self.aborted)]);
        if let Some(code) = self.abort_code {
            h.update(&[1]);
            h.update(code.as_str().as_bytes());
        }
        h.update(&[0]);
        if let Some(at) = self.abort_at {
            h.update(&[1]);
            h.update(&(at.statement.0 as u64).to_be_bytes());
            h.update(&(at.intent.0 as u64).to_be_bytes());
        } else {
            h.update(&[0]);
        }
        h.update(&self.canonical_fold_sha256);
        match &self.canonical_effects_sha256 {
            Some(eff) => {
                h.update(&[1]);
                h.update(eff);
            }
            None => h.update(&[0]),
        }
        h.update(&(self.entity_families_touched.len() as u64).to_be_bytes());
        for fam in &self.entity_families_touched {
            h.update(&(fam.len() as u64).to_be_bytes());
            h.update(fam.as_bytes());
        }
        h.update(&(self.entries.len() as u64).to_be_bytes());
        for entry in &self.entries {
            h.update(&(entry.source_index as u64).to_be_bytes());
            h.update(&(entry.address.statement.0 as u64).to_be_bytes());
            h.update(&(entry.address.intent.0 as u64).to_be_bytes());
            h.update(&(entry.family.len() as u64).to_be_bytes());
            h.update(entry.family.as_bytes());
            hash_disposition(&mut h, &entry.disposition);
        }
        h.finish()
    }
}

impl IntentEvaluator {
    /// Evaluates `request` strictly through [`Self::evaluate`] (`fgit-reference`
    /// single source of truth) and returns BOTH the canonical [`FoldReport`]
    /// and its verified SHA-256 [`NormalFormDerivationReceipt`].
    pub fn evaluate_with_receipt(
        &self,
        basis: FoldBasis<'_>,
        request: &TransactionRequest,
    ) -> Result<(FoldReport, NormalFormDerivationReceipt), DerivationRefusal> {
        let report = self.evaluate(basis, request);
        let receipt = NormalFormDerivationReceipt::from_fold_report(request, &report)?;
        Ok((report, receipt))
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    sha256_digest(bytes)
}

fn hash_disposition(h: &mut Sha256Hasher, disp: &IntentDisposition) {
    match disp {
        IntentDisposition::Surviving(target) => {
            h.update(&[1]);
            match target {
                EffectTarget::Ref(name) => {
                    h.update(&[1]);
                    h.update(&(name.as_bytes().len() as u64).to_be_bytes());
                    h.update(name.as_bytes());
                }
                EffectTarget::ForgeStream(stream) => {
                    h.update(&[2]);
                    let label = stream.label();
                    let s = label.as_str().as_bytes();
                    h.update(&(s.len() as u64).to_be_bytes());
                    h.update(s);
                }
                EffectTarget::Retention(root) => {
                    h.update(&[3]);
                    h.update(&[root.object.algorithm().as_str().len() as u8]);
                    h.update(root.object.as_bytes());
                    let cls = match root.class {
                        fgit_reference::intent::RetentionClass::ReferencedByRef => 1_u8,
                        fgit_reference::intent::RetentionClass::GraceTombstone => 2_u8,
                        fgit_reference::intent::RetentionClass::LegalHold => 3_u8,
                    };
                    h.update(&[cls]);
                }
                EffectTarget::Outbox(key) => {
                    h.update(&[4]);
                    let label = key.label();
                    let s = label.as_str().as_bytes();
                    h.update(&(s.len() as u64).to_be_bytes());
                    h.update(s);
                }
            }
        }
        IntentDisposition::Absorbed(reason) => {
            h.update(&[2]);
            let code = match reason {
                AbsorptionReason::IdentityEffect => 1_u8,
                AbsorptionReason::OverwrittenBySucceedingIntent => 2_u8,
                AbsorptionReason::InverseCancelled => 3_u8,
                AbsorptionReason::PreconditionMismatchNoOp => 4_u8,
                AbsorptionReason::DuplicateIdenticalDelivery => 5_u8,
            };
            h.update(&[code]);
        }
        IntentDisposition::StatementError(code) => {
            h.update(&[3]);
            h.update(code.as_str().as_bytes());
            h.update(&[0]);
        }
        IntentDisposition::TransactionAborted => {
            h.update(&[4]);
        }
    }
}
