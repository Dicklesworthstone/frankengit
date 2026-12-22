//! Pure coupled forge preparation. Native merges, PR lifecycle commands and
//! reviewer decisions share the full fold, immutable evidence, delivery identity
//! and RCR builder. Only merges may move a ref; metadata/reviews never do.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::SealAttempt;
use fgit_chronicle::{PublicationBasis, ResultingRoots};
use fgit_codec::{
    CanonicalForgePositionState, CanonicalOutboxEffectState, CanonicalOutboxState,
    OutboxDeliveryIdentityInput, RepositoryCommitRecord, derive_outbox_delivery_key,
};
use fgit_forge::event::pull_request::PullRequestAction;
use fgit_forge::event::review::ReviewDecision;
use fgit_forge::{ForgeEvent, ForgeEventBatch, ForgeEventPayload};
use fgit_reference::effect::{FoldBasis, FoldOutcome, RefEffect};
use fgit_reference::intent::{
    ForgeEntityId, ForgeEventKind, ForgeIntent, ForgeStreamId, ForgeStreamPosition, Intent,
    OutboxDeliveryKey, OutboxIntent, TransactionRequest,
};
use fgit_reference::merge_delivery::{MergeDeliveryInput, apply_batch_delivery_transition};
use fgit_types::{AsciiSlug, RefusalCode, RootLayoutVersion, TxId};

use super::legacy::{SealedMerge, check_parts_describe_one_merge};
use crate::evidence::{DecisionEvidenceBodies, evidence_root, principal_snapshot_id};
use crate::{
    AdmissionContext, CanonicalRefState, CommitMaterialization, PermittedObjectClosure,
    ValidatedClosure,
};

/// Bodies resolved and verified at one authenticated authority basis.
#[derive(Clone, Debug)]
pub struct NativeMergeBasis {
    pub refs: CanonicalRefState,
    pub selected_closure: PermittedObjectClosure,
    pub root_layout: RootLayoutVersion,
    pub forge: CanonicalForgePositionState,
    pub outbox: CanonicalOutboxState,
}

/// All immutable bodies produced by one evaluated forge transaction. Nothing
/// here is authoritative until its record and roots win the repository-head CAS.
/// The established type name is retained for existing merge callers.
#[derive(Clone, Debug)]
pub struct PreparedNativeMerge {
    pub refs: CanonicalRefState,
    pub root_layout: RootLayoutVersion,
    pub closure: PermittedObjectClosure,
    pub event: ForgeEventBatch,
    pub forge: CanonicalForgePositionState,
    pub outbox: CanonicalOutboxState,
    pub effect: CanonicalOutboxEffectState,
    pub request: TransactionRequest,
    pub fold: fgit_txn::TransactionFoldReport,
    pub evidence: DecisionEvidenceBodies,
    pub materialization: CommitMaterialization,
}

/// Prepare the existing sealed-package API without accepting caller-minted
/// policy evidence. The original seal, including workspace epoch, is retained.
/// The storage owner must have authenticated all predecessor bodies.
pub fn prepare_native_merge(
    context: &AdmissionContext,
    sealed: &SealedMerge<'_>,
    tx_id: TxId,
    attempt: &SealAttempt,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
) -> Result<PreparedNativeMerge, RefusalCode> {
    check_parts_describe_one_merge(sealed).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if super::seal_attempt_for(context, sealed).map_err(|_| RefusalCode::EvidenceInvalid)?
        != *attempt
    {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if sealed.workspace_epoch_now != sealed.attempt.workspace_epoch {
        return Err(RefusalCode::EvidenceStale);
    }
    prepare_event(
        context,
        &sealed.package.event,
        sealed.closure,
        tx_id,
        attempt,
        basis,
        resolved,
    )
}

/// Shared evaluator and evidence builder. Drivers authenticate the predecessor,
/// enforce the aggregate lifecycle and validate native object bytes first.
/// This function independently verifies roots, scope and the complete normal form.
pub fn prepare_event(
    context: &AdmissionContext,
    event: &ForgeEvent,
    closure: &ValidatedClosure,
    tx_id: TxId,
    attempt: &SealAttempt,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
) -> Result<PreparedNativeMerge, RefusalCode> {
    let aggregate_matches = match &event.payload {
        ForgeEventPayload::AgentCredentialChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::AgentCredential(_))
        }
        ForgeEventPayload::PrincipalTokenChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::PrincipalToken(_))
        }
        ForgeEventPayload::DeployKeyChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::DeployKey(_))
        }
        ForgeEventPayload::OrganisationChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Organisation(_))
        }
        ForgeEventPayload::TeamChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Team(_))
        }
        ForgeEventPayload::AccountChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Account(_))
        }
        ForgeEventPayload::RepositoryOwnershipChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::RepositoryOwnership(_)
            )
        }
        ForgeEventPayload::RepositoryAccessChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::RepositoryAccess(_)
            )
        }
        ForgeEventPayload::ExternalSubjectLinkChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::ExternalSubjectLink(_)
            )
        }
        ForgeEventPayload::PrincipalLifecycleChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::PrincipalLifecycle(_)
            )
        }
        ForgeEventPayload::EvidenceExchangePolicyChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::EvidenceExchangePolicy
            )
        }
        ForgeEventPayload::ForeignEvidenceImportedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::ForeignEvidence(_))
        }
        ForgeEventPayload::VerifierKeyChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::VerifierKey(_))
        }
        ForgeEventPayload::AutonomousMergePolicyChangedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::AutonomousMergePolicy
            )
        }
        ForgeEventPayload::PlaneChannelSequenceAdvancedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::PlaneChannelKey(_))
        }
        ForgeEventPayload::PullRequestReviewedNative(review) => {
            event.aggregate == review.aggregate()
        }
        ForgeEventPayload::IssueChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Issue(_))
        }
        ForgeEventPayload::DiscussionChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Discussion(_))
        }
        ForgeEventPayload::MilestoneChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Milestone(_))
        }
        ForgeEventPayload::ReleaseChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Release(_))
        }
        ForgeEventPayload::AttachmentChangedNative(_) => {
            matches!(event.aggregate, fgit_forge::AggregateId::Attachment(_))
        }
        ForgeEventPayload::NotificationPreferenceChangedNative(change) => {
            fgit_forge::event::notification::NotificationTarget::from_preference_aggregate(
                event.aggregate,
            )
            .is_some_and(|(principal, _)| principal == change.actor)
        }
        ForgeEventPayload::ReviewProtectionChanged(_) => {
            event.aggregate == fgit_forge::AggregateId::ReviewProtection
        }
        ForgeEventPayload::CandidateWorkflowCheckObservedNative(change) => {
            event.aggregate == fgit_forge::AggregateId::WorkflowCheck(change.id())
                && event.version == fgit_forge::AggregateVersion::FIRST
        }
        ForgeEventPayload::WorkflowCheckObservedNative(change) => {
            event.aggregate == fgit_forge::AggregateId::WorkflowCheck(change.id())
                && event.version == fgit_forge::AggregateVersion::FIRST
        }
        ForgeEventPayload::PullRequestCommentedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::PullRequestConversation(_)
            )
        }
        ForgeEventPayload::PullRequestLabelsChangedNative(_)
        | ForgeEventPayload::PullRequestLabelsAddedNative(_) => {
            matches!(
                event.aggregate,
                fgit_forge::AggregateId::PullRequestLabels(_)
            )
        }
        ForgeEventPayload::MergeQueueChangedNative(change) => {
            event.aggregate == fgit_forge::AggregateId::MergeQueue(change.queue_number)
        }
        _ => matches!(event.aggregate, fgit_forge::AggregateId::PullRequest(_)),
    };
    if !aggregate_matches
        || attempt.tenant_id != context.tenant_id
        || attempt.repository_id != context.repository_id
        || attempt.authenticated_principal_id != context.principal_id
        || attempt.idempotency_key != context.idempotency_key
        || attempt
            .derive()
            .map_err(|_| RefusalCode::EvidenceInvalid)?
            .0
            != tx_id
        || !attempt.request.atomic()
    {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if context.repository_id != basis.body().repository_id
        || resolved.forge.repository_id() != context.repository_id
        || resolved.outbox.repository_id() != context.repository_id
        || crate::ref_state_root(resolved.root_layout, &resolved.refs)? != basis.body().ref_root
    {
        return Err(RefusalCode::AuthorityReceiptStale);
    }
    let label = AsciiSlug::try_new("forge_stream", event.aggregate.to_string().as_bytes())
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    let entity = ForgeEntityId::new(label);
    let (kind, required_objects, ref_effect) = match &event.payload {
        ForgeEventPayload::PullRequestLabelsChangedNative(_)
        | ForgeEventPayload::PullRequestLabelsAddedNative(_) => {
            let (actor, _) =
                fgit_forge::event::pull_request_labels::selected_labels(&event.payload)
                    .ok_or(RefusalCode::EvidenceInvalid)?;
            if actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::pull_request::labels::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::PullRequestLabelsChanged { labels: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::AgentCredentialChangedNative(change) => {
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::agent_credentials::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::AgentCredentialChanged { credential: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::PrincipalTokenChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::principal_tokens::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::PrincipalTokenChanged { token: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::DeployKeyChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::deploy_keys::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::DeployKeyChanged { deploy_key: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::OrganisationChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::organisations::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::OrganisationChanged {
                    organisation: entity,
                },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::TeamChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::teams::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::TeamChanged { team: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::AccountChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::accounts::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::AccountChanged { account: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::RepositoryOwnershipChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::repository_ownership::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::RepositoryOwnershipChanged { ownership: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::RepositoryAccessChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::repository_access::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::RepositoryAccessChanged { access: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::ExternalSubjectLinkChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::external_subject_link::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::ExternalSubjectLinkChanged { link: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::PrincipalLifecycleChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::principal_lifecycle::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::PrincipalLifecycleChanged { lifecycle: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::EvidenceExchangePolicyChangedNative(change) => {
            change
                .policy
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::evidence_exchange::verify_policy_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::EvidenceExchangePolicyChanged { policy: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::ForeignEvidenceImportedNative(record) => {
            record
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if record.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::evidence_exchange::verify_foreign_evidence_seal(
                context, event, attempt,
            )?;
            (
                ForgeEventKind::ForeignEvidenceImported { evidence: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::VerifierKeyChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::verifier_keys::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::VerifierKeyChanged {
                    verifier_key: entity,
                },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::AutonomousMergePolicyChangedNative(change) => {
            change
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::autonomous_merge_policy::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::AutonomousMergePolicyChanged { policy: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::MergeQueueChangedNative(change) => {
            if !attempt.request.ref_commands().is_empty() || !closure.objects.is_empty() {
                return Err(RefusalCode::EvidenceInvalid);
            }
            let command = super::native::queue::verify_event_seal(context, event, attempt)?;
            if let fgit_forge::merge_queue::QueueCommandAction::Enqueue {
                pull_request,
                expected_pull_request_version,
                source_ref,
                head_tip,
                expected_target_tip,
                ..
            } = &command.action
            {
                let pull = AsciiSlug::try_new(
                    "forge_stream",
                    fgit_forge::AggregateId::PullRequest(*pull_request)
                        .to_string()
                        .as_bytes(),
                )
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
                if resolved
                    .forge
                    .entry(pull)
                    .map(|entry| entry.successor_position())
                    != Some(expected_pull_request_version.get())
                {
                    return Err(RefusalCode::EvidenceStale);
                }
                if resolved.refs.refs().get(source_ref) != Some(head_tip)
                    || resolved.refs.refs().get(&command.target_ref) != Some(expected_target_tip)
                {
                    return Err(RefusalCode::TargetRefMoved);
                }
            }
            (
                ForgeEventKind::MergeQueueChanged {
                    queue: entity,
                    target: change.target_ref.clone(),
                },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::PullRequestCommentedNative(comment) => {
            comment
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if comment.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || (comment.anchor.is_none() && !closure.objects.is_empty())
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            verify_pull_request_comment_seal(context, event, attempt)?;
            (
                ForgeEventKind::PullRequestCommented {
                    conversation: entity,
                },
                comment.anchor.as_ref().map_or_else(Vec::new, |anchor| {
                    vec![
                        anchor.source_tip,
                        anchor.target_tip,
                        anchor.compared_base,
                        anchor.blob,
                    ]
                }),
                None,
            )
        }
        ForgeEventPayload::CandidateWorkflowCheckObservedNative(change) => {
            let (expected, sealed) =
                super::native::workflow_checks::candidate::proposal(context, &change.record)
                    .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if expected != *event || sealed != *attempt {
                return Err(RefusalCode::EvidenceInvalid);
            }
            let subject = &change.record.subject;
            let pr = AsciiSlug::try_new(
                "forge_stream",
                fgit_forge::AggregateId::PullRequest(subject.pull_request)
                    .to_string()
                    .as_bytes(),
            )
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if subject.policy_epoch != basis.body().policy_epoch
                || resolved
                    .forge
                    .entry(pr)
                    .map(|entry| entry.successor_position())
                    != Some(subject.pull_request_version.get())
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if resolved.refs.refs().get(&subject.source_ref) != Some(&subject.source_tip)
                || resolved.refs.refs().get(&subject.target_ref) != Some(&subject.target_tip)
            {
                return Err(RefusalCode::TargetRefMoved);
            }
            (
                ForgeEventKind::WorkflowCheckObserved {
                    check: entity,
                    source: subject.target_ref.clone(),
                },
                vec![subject.source_tip, subject.target_tip],
                None,
            )
        }
        ForgeEventPayload::WorkflowCheckObservedNative(change) => {
            // Bind the actual event, actor and inline evidence to this exact
            // original seal, not merely to a well-formed request of any kind.
            let source_policy =
                super::native::workflow_checks::verify_event_seal(context, event, attempt)?;
            let tip = resolved.refs.refs().get(&change.record.source_ref);
            // The storage projection already proved the parent path for the
            // explicit ancestry profile at this basis. The pure fold still
            // requires the same reporting branch to exist and names only the
            // original tested commit; it never changes a ref or check subject.
            if tip.is_none()
                || (source_policy
                    == super::native::workflow_checks::WorkflowCheckSourcePolicy::CurrentTip
                    && tip != Some(&change.record.source_commit))
            {
                return Err(RefusalCode::TargetRefMoved);
            }
            (
                ForgeEventKind::WorkflowCheckObserved {
                    check: entity,
                    source: change.record.source_ref.clone(),
                },
                vec![change.record.source_commit],
                None,
            )
        }
        ForgeEventPayload::ReviewProtectionChanged(change) => {
            change
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if change.expected_epoch != basis.body().policy_epoch {
                return Err(RefusalCode::EvidenceStale);
            }
            (
                ForgeEventKind::ReviewProtectionChanged { policy: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::IssueChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if let fgit_forge::event::issue::IssueAction::AddCrossReference {
                target: fgit_forge::event::issue::CrossReferenceTarget::Commit(oid),
                ..
            }
            | fgit_forge::event::issue::IssueAction::RemoveCrossReference {
                target: fgit_forge::event::issue::CrossReferenceTarget::Commit(oid),
            } = &change.action
                && oid.algorithm() != context.object_format
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            verify_issue_seal(context, event, attempt)?;
            // A selected milestone is a second exact predecessor in this same
            // authority basis. Its open-state replay is owned by admission;
            // this independent preparation gate also binds its frontier.
            if let fgit_forge::event::issue::IssueAction::SetMilestone {
                milestone,
                expected_milestone_version,
            } = &change.action
            {
                let milestone_stream = AsciiSlug::try_new(
                    "forge_stream",
                    fgit_forge::AggregateId::Milestone(*milestone)
                        .to_string()
                        .as_bytes(),
                )
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
                if resolved
                    .forge
                    .entry(milestone_stream)
                    .map(|entry| entry.successor_position())
                    != Some(expected_milestone_version.get())
                {
                    return Err(RefusalCode::EvidenceStale);
                }
            }
            (
                ForgeEventKind::IssueChanged { issue: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::DiscussionChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::discussions::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::DiscussionChanged { discussion: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::MilestoneChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::milestones::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::MilestoneChanged { milestone: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::ReleaseChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::releases::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::ReleaseChanged { release: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::AttachmentChangedNative(change) => {
            change
                .action
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::attachments::verify_event_seal(context, event, attempt)?;
            (
                ForgeEventKind::AttachmentChanged { attachment: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::NotificationPreferenceChangedNative(change) => {
            if change.actor != context.principal_id
                || !attempt.request.ref_commands().is_empty()
                || !closure.objects.is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            super::native::notifications::verify_event_seal(context, event, attempt)?;
            let Some((_, target)) =
                fgit_forge::event::notification::NotificationTarget::from_preference_aggregate(
                    event.aggregate,
                )
            else {
                return Err(RefusalCode::EvidenceInvalid);
            };
            let current = notification_subject_version(target, &resolved.forge)?;
            if let fgit_forge::event::notification::NotificationAction::SetReadThrough(Some(
                through,
            )) = change.action
                && through.get() > current
            {
                return Err(RefusalCode::EvidenceStale);
            }
            (
                ForgeEventKind::NotificationPreferenceChanged { preference: entity },
                Vec::new(),
                None,
            )
        }
        ForgeEventPayload::MergeCommittedNative(merge) => {
            merge.validate().map_err(|_| RefusalCode::EvidenceInvalid)?;
            if merge.merge_commit.algorithm() != context.object_format {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if resolved.refs.refs().get(&merge.source_ref) != Some(&merge.source_tip)
                || resolved.refs.refs().get(&merge.target_ref) != Some(&merge.target_tip_before)
            {
                return Err(RefusalCode::TargetRefMoved);
            }
            (
                ForgeEventKind::PullRequestMerged {
                    pull_request: entity,
                    target: merge.target_ref.clone(),
                },
                vec![
                    merge.source_tip,
                    merge.base_tip,
                    merge.target_tip_before,
                    merge.merge_commit,
                ],
                Some((merge.target_ref.clone(), RefEffect::Set(merge.merge_commit))),
            )
        }
        ForgeEventPayload::PullRequestChangedNative(change) => {
            change
                .data
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            if change.actor != context.principal_id
                || change.data.source_tip.algorithm() != context.object_format
                || !attempt.request.ref_commands().is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if let Some(refresh) = verify_pull_request_seal(context, event, attempt)? {
                let queue = AsciiSlug::try_new(
                    "forge_stream",
                    fgit_forge::AggregateId::MergeQueue(refresh.number)
                        .to_string()
                        .as_bytes(),
                )
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
                if basis.body().policy_epoch != refresh.expected_policy_epoch
                    || resolved
                        .forge
                        .entry(queue)
                        .map(|entry| entry.successor_position())
                        != Some(refresh.expected_queue_version.get())
                {
                    return Err(RefusalCode::EvidenceStale);
                }
            }
            // Closing preserves already recorded coordinates even after a
            // branch is deleted. Other lifecycle actions must name both current tips.
            if change.action != PullRequestAction::Close
                && (resolved.refs.refs().get(&change.data.source_ref)
                    != Some(&change.data.source_tip)
                    || resolved.refs.refs().get(&change.data.target_ref)
                        != Some(&change.data.target_tip))
            {
                return Err(RefusalCode::TargetRefMoved);
            }
            let kind = match change.action {
                PullRequestAction::Open => ForgeEventKind::PullRequestOpened {
                    pull_request: entity,
                    target: change.data.target_ref.clone(),
                },
                // The sealed batch retains the exact lifecycle action. Reopen
                // and Retarget are explicit, independently validated metadata
                // transitions; none moves a Git ref.
                PullRequestAction::Update
                | PullRequestAction::Reopen
                | PullRequestAction::Retarget => ForgeEventKind::PullRequestUpdated {
                    pull_request: entity,
                    target: change.data.target_ref.clone(),
                },
                PullRequestAction::Close => ForgeEventKind::PullRequestClosed {
                    pull_request: entity,
                },
            };
            (
                kind,
                vec![change.data.source_tip, change.data.target_tip],
                None,
            )
        }
        ForgeEventPayload::PullRequestReviewedNative(review) => {
            review
                .validate()
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
            let subject = &review.subject;
            if review.actor() != context.principal_id
                || subject.source_tip.algorithm() != context.object_format
                || !attempt.request.ref_commands().is_empty()
            {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if let ReviewDecision::Dismiss { policy_epoch, .. } = review.decision
                && policy_epoch != basis.body().policy_epoch
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if !review.decision.is_retraction() {
                let pr = AsciiSlug::try_new(
                    "forge_stream",
                    fgit_forge::AggregateId::PullRequest(subject.pull_request)
                        .to_string()
                        .as_bytes(),
                )
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
                if subject.policy_epoch != basis.body().policy_epoch
                    || resolved
                        .forge
                        .entry(pr)
                        .map(|entry| entry.successor_position())
                        != Some(subject.pull_request_version.get())
                {
                    return Err(RefusalCode::EvidenceStale);
                }
                if resolved.refs.refs().get(&subject.source_ref) != Some(&subject.source_tip)
                    || resolved.refs.refs().get(&subject.target_ref) != Some(&subject.target_tip)
                {
                    return Err(RefusalCode::TargetRefMoved);
                }
            }
            // Retractions preserve the exact old subject even when stale; the
            // driver has verified the current review-stream predecessor. A
            // dismissal additionally checks current canonical administrators,
            // and requires no old Git object to remain available.
            (
                ForgeEventKind::PullRequestReviewed {
                    review: entity,
                    target: subject.target_ref.clone(),
                },
                if matches!(review.decision, ReviewDecision::Dismiss { .. }) {
                    Vec::new()
                } else {
                    vec![subject.source_tip, subject.target_tip]
                },
                None,
            )
        }
        _ => return Err(RefusalCode::EvidenceInvalid),
    };
    if required_objects
        .iter()
        .any(|oid| !closure.objects.contains(oid))
    {
        return Err(RefusalCode::ObjectClosureIncomplete);
    }
    prepare_coupled_events(
        context,
        CoupledForgeEvents {
            events: ForgeEventBatch::of_one(event.clone()),
            kinds: vec![kind],
            refs: ref_effect.into_iter().collect(),
        },
        closure,
        tx_id,
        attempt,
        basis,
        resolved,
    )
}

/// Domain validators supply an exact event batch and its reference meanings.
/// This internal composition is shared by singleton commands and immediate
/// queue-head landing; it is not an arbitrary public batch-submission API.
pub(in crate::merge) struct CoupledForgeEvents {
    pub events: ForgeEventBatch,
    pub kinds: Vec<ForgeEventKind>,
    pub refs: BTreeMap<fgit_types::RefName, RefEffect>,
}

pub(in crate::merge) fn prepare_coupled_events(
    context: &AdmissionContext,
    input: CoupledForgeEvents,
    closure: &ValidatedClosure,
    tx_id: TxId,
    attempt: &SealAttempt,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
) -> Result<PreparedNativeMerge, RefusalCode> {
    let CoupledForgeEvents {
        events: event,
        kinds,
        refs: expected_refs,
    } = input;
    if super::native::plane_channel::is_valid_coupled_plane_batch(&event) {
        super::native::plane_channel::verify_coupled_plane_seal(context, &event, attempt)?;
    } else if event.events.len() != 1 {
        super::native::queue::validate_publication_shape(&event)?;
    }
    if event.events.is_empty()
        || event.events.len() > 3
        || event.events.len() != kinds.len()
        || attempt.tenant_id != context.tenant_id
        || attempt.repository_id != context.repository_id
        || attempt.authenticated_principal_id != context.principal_id
        || attempt.idempotency_key != context.idempotency_key
        || attempt
            .derive()
            .map_err(|_| RefusalCode::EvidenceInvalid)?
            .0
            != tx_id
        || !attempt.request.atomic()
    {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if context.repository_id != basis.body().repository_id
        || resolved.forge.repository_id() != context.repository_id
        || resolved.outbox.repository_id() != context.repository_id
        || crate::ref_state_root(resolved.root_layout, &resolved.refs)? != basis.body().ref_root
    {
        return Err(RefusalCode::AuthorityReceiptStale);
    }
    let objects = PermittedObjectClosure::new(closure.objects.clone());
    if crate::permitted_object_closure_root(&objects)? != closure.object_closure_root
        || closure
            .objects
            .iter()
            .any(|oid| oid.is_zero() || oid.algorithm() != context.object_format)
    {
        return Err(RefusalCode::ObjectClosureIncomplete);
    }
    let mut forge_intents = Vec::with_capacity(kinds.len());
    let mut expected_forge = BTreeMap::<ForgeStreamId, Vec<ForgeEventKind>>::new();
    for (event, kind) in event.events.iter().zip(kinds) {
        let label = AsciiSlug::try_new("forge_stream", event.aggregate.to_string().as_bytes())
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if kind.entity() != ForgeEntityId::new(label) {
            return Err(RefusalCode::EvidenceInvalid);
        }
        let stream = ForgeStreamId::new(label);
        let held = expected_forge.entry(stream).or_default();
        let original = resolved
            .forge
            .entry(label)
            .map_or(0, |entry| entry.successor_position());
        let predecessor = original
            .checked_add(held.len() as u64)
            .ok_or(RefusalCode::ResourceBudgetExceeded)?;
        if predecessor.checked_add(1) != Some(event.version.get()) {
            return Err(RefusalCode::EvidenceStale);
        }
        forge_intents.push(Intent::Forge(ForgeIntent {
            stream,
            expected_position: ForgeStreamPosition::new(predecessor),
            event: kind.clone(),
        }));
        held.push(kind);
    }
    let event_root = evidence_root(&event)?;
    let effect_class = AsciiSlug::from_static("forge-event");
    let destination = AsciiSlug::from_static("forge-projection");
    let key = derive_outbox_delivery_key(OutboxDeliveryIdentityInput::new(
        context.repository_id,
        effect_class,
        destination,
        event_root,
        tx_id,
        basis.body().latest_committed_rcr_id,
    ))
    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    let effect =
        CanonicalOutboxEffectState::committed(context.repository_id, key, tx_id, event_root);
    let advances = expected_forge
        .iter()
        .map(|(stream, events)| {
            Ok(MergeDeliveryInput::new(
                context.repository_id,
                *stream,
                ForgeStreamPosition::new(
                    resolved
                        .forge
                        .entry(stream.label())
                        .map_or(0, |entry| entry.successor_position()),
                ),
                u32::try_from(events.len()).map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
                event_root,
                effect_class,
                destination,
                event_root,
                tx_id,
                basis.body().latest_committed_rcr_id,
                effect
                    .root()
                    .map_err(|_| RefusalCode::CanonicalFramingInvalid)?,
            ))
        })
        .collect::<Result<Vec<_>, RefusalCode>>()?;
    let transition = apply_batch_delivery_transition(&resolved.forge, &resolved.outbox, &advances)
        .map_err(|_| RefusalCode::ConflictingSemanticEffects)?;
    let mut request = crate::model_request(context, &attempt.request, tx_id, closure)
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    let statement = request
        .statements
        .first_mut()
        .ok_or(RefusalCode::EvidenceInvalid)?;
    statement.intents.extend(forge_intents);
    statement.intents.push(Intent::Outbox(OutboxIntent {
        delivery_key: OutboxDeliveryKey::new(key),
        parameters: event_root,
    }));
    let forge_positions = resolved
        .forge
        .entries()
        .iter()
        .map(|entry| {
            (
                ForgeStreamId::new(entry.stream()),
                ForgeStreamPosition::new(entry.successor_position()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let outbox = resolved
        .outbox
        .entries()
        .iter()
        .map(|entry| {
            (
                OutboxDeliveryKey::new(entry.delivery_key()),
                entry.payload_root(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let retention = BTreeSet::new();
    let evaluator = fgit_txn::IntentEvaluator::new();
    let fold = evaluator.evaluate(
        FoldBasis {
            refs: resolved.refs.refs(),
            forge_positions: &forge_positions,
            retention: &retention,
            outbox: &outbox,
        },
        &request,
    );
    evaluator.validate_report(&request, &fold)?;
    let effects = match &fold.outcome {
        FoldOutcome::Folded(effects) => effects,
        FoldOutcome::Aborted { code, .. } => return Err(*code),
    };
    if effects.refs != expected_refs
        || effects.forge != expected_forge
        || effects.outbox != BTreeMap::from([(OutboxDeliveryKey::new(key), event_root)])
        || !effects.retention.is_empty()
    {
        return Err(RefusalCode::ConflictingSemanticEffects);
    }
    let refs = resolved.refs.apply(&effects.refs)?;
    let evidence = DecisionEvidenceBodies::derive(context, basis, &request, &fold)?;
    let roots = ResultingRoots {
        ref_root: crate::ref_state_root(resolved.root_layout, &refs)?,
        forge_position_root: crate::forge_position_root(
            resolved.root_layout,
            transition.forge_positions(),
        )?,
        outbox_root: transition.outbox_root(),
        retention_root: basis.body().retention_root,
        policy_epoch: match &event.events[0].payload {
            ForgeEventPayload::ReviewProtectionChanged(change) => change.resulting_epoch()?,
            _ => basis.body().policy_epoch,
        },
        compaction_generation_link: None,
    };
    let (committed_closure, committed_closure_root) = if resolved
        .root_layout
        .commits_authority_object_closure_merkle()
    {
        let mut united = resolved.selected_closure.objects().clone();
        united.extend(closure.objects.iter().copied());
        let cumulative = PermittedObjectClosure::new(united);
        let root = crate::object_closure_root(resolved.root_layout, &cumulative)?;
        (cumulative, root)
    } else {
        (objects, closure.object_closure_root)
    };
    let record = RepositoryCommitRecord {
        repository_id: context.repository_id,
        repository_sequence: fgit_types::RepositorySequence::FIRST,
        parent_rcr_id: None,
        tx_id,
        principal_snapshot_id: principal_snapshot_id(evidence.principal_snapshot())?,
        canonical_request_digest: request.canonical_request_digest,
        ref_delta_root: crate::canonical_ref_delta_root(&crate::CanonicalRefDelta::from_effects(
            &effects.refs,
        ))?,
        resulting_ref_root: roots.ref_root,
        object_closure_root: committed_closure_root,
        forge_event_batch_root: event_root,
        resulting_forge_position_root: roots.forge_position_root,
        policy_epoch: basis.body().policy_epoch,
        policy_decision_root: evidence.policy_decision().root()?,
        invariant_evidence_root: evidence_root(evidence.invariant_evidence())?,
        outbox_effect_root: evidence_root(evidence.outbox_effect_batch())?,
        retention_delta_root: evidence_root(evidence.retention_delta())?,
    };
    Ok(PreparedNativeMerge {
        refs,
        root_layout: resolved.root_layout,
        closure: committed_closure,
        event,
        forge: transition.forge_positions().clone(),
        outbox: transition.outbox().clone(),
        effect,
        request,
        fold,
        evidence,
        materialization: CommitMaterialization { record, roots },
    })
}

/// The pure preparer independently checks the acknowledged prefix's upper
/// bound. For PRs, the sum of the lifecycle, conversation and reviewer stream
/// positions is the activity count. This sum does not assign event ordinals:
/// the domain validator still reconstructs their authenticated chronological
/// order and checks the selected prefix and current ref disclosure before CAS.
fn notification_subject_version(
    target: fgit_forge::event::notification::NotificationTarget,
    forge: &CanonicalForgePositionState,
) -> Result<u64, RefusalCode> {
    use fgit_forge::AggregateId;
    use fgit_forge::event::notification::NotificationTarget;

    let label = |aggregate: AggregateId| {
        AsciiSlug::try_new("forge_stream", aggregate.to_string().as_bytes())
            .map_err(|_| RefusalCode::EvidenceInvalid)
    };
    let mut current = forge
        .entry(label(target.aggregate())?)
        .ok_or(RefusalCode::EvidenceMissing)?
        .successor_position();
    if let NotificationTarget::PullRequest(number) = target {
        if let Some(entry) = forge.entry(label(AggregateId::PullRequestConversation(number))?) {
            current = current
                .checked_add(entry.successor_position())
                .ok_or(RefusalCode::ResourceBudgetExceeded)?;
        }
        let prefix = format!("review/{number}/");
        for entry in forge.entries() {
            if let Some(raw) = entry.stream().as_str().strip_prefix(&prefix) {
                let reviewer = fgit_types::PrincipalId::from_hex(raw)
                    .map_err(|_| RefusalCode::EvidenceInvalid)?;
                if label(AggregateId::PullRequestReview {
                    pull_request: number,
                    reviewer,
                })? != entry.stream()
                {
                    return Err(RefusalCode::EvidenceInvalid);
                }
                current = current
                    .checked_add(entry.successor_position())
                    .ok_or(RefusalCode::ResourceBudgetExceeded)?;
            }
        }
    }
    Ok(current)
}

/// An event position may differ from the original commitment only for the
/// explicit additive profiles. Rebuild each supported request exactly; an
/// additive payload alone cannot authorize changing a strict predecessor.
fn verify_issue_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    use fgit_forge::event::issue::{
        IssueAction, IssueAssigneesIntent, IssueCommand, IssueCommentIntent, IssueLabelsIntent,
    };
    use fgit_forge::{AggregateId, AggregateVersion, ExpectedVersion};

    let (AggregateId::Issue(number), ForgeEventPayload::IssueChangedNative(change)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let expected_version = if event.version == AggregateVersion::FIRST {
        ExpectedVersion::NewStream
    } else {
        ExpectedVersion::Exactly(
            AggregateVersion::try_new(event.version.get() - 1)
                .ok_or(RefusalCode::EvidenceInvalid)?,
        )
    };
    let command = IssueCommand {
        number,
        expected_version,
        action: change.action.clone(),
    };
    let (expected, strict) = super::native::issues::proposal(context, &command)
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected != *event {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if strict == *attempt {
        return Ok(());
    }
    let (_, additive) = match &change.action {
        IssueAction::Comment { body } => super::native::issues::append_proposal(
            context,
            &IssueCommentIntent {
                number,
                body: body.clone(),
            },
        ),
        IssueAction::Assign { assignees } => super::native::issues::assignees_proposal(
            context,
            &IssueAssigneesIntent {
                number,
                assignees: assignees.clone(),
            },
        ),
        IssueAction::AddLabels { labels } => super::native::issues::labels_proposal(
            context,
            &IssueLabelsIntent {
                number,
                labels: labels.clone(),
            },
        ),
        _ => return Err(RefusalCode::EvidenceInvalid),
    }
    .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if additive != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod issue_seal_tests;

/// Reconstruct the entire supported seal independently of the append planner.
/// Only an exact match to the explicit append profile may omit a predecessor;
/// the common preparation path still verifies the current conversation frontier.
fn verify_pull_request_comment_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    use fgit_forge::event::pull_request_comment::{
        PullRequestAppendCommentCommand, PullRequestCommentCommand,
    };
    use fgit_forge::{AggregateId, AggregateVersion, ExpectedVersion};

    let (
        AggregateId::PullRequestConversation(number),
        ForgeEventPayload::PullRequestCommentedNative(comment),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let expected_version = if event.version == AggregateVersion::FIRST {
        ExpectedVersion::NewStream
    } else {
        ExpectedVersion::Exactly(
            AggregateVersion::try_new(event.version.get() - 1)
                .ok_or(RefusalCode::EvidenceInvalid)?,
        )
    };
    let command = PullRequestCommentCommand {
        number,
        expected_version,
        body: comment.body.clone(),
        anchor: comment.anchor.clone(),
    };
    let (expected, strict) = super::native::pull_request::comments::proposal(context, &command)
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected != *event {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if strict == *attempt {
        return Ok(());
    }
    let (_, append) = super::native::pull_request::comments::append_proposal(
        context,
        &PullRequestAppendCommentCommand {
            number,
            body: comment.body.clone(),
            anchor: comment.anchor.clone(),
        },
    )
    .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if append != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod pull_comment_seal_tests;

/// Preserve the byte-identical ordinary PR profile while independently checking
/// every guard of the explicitly requested queue-head target refresh. A partial
/// refresh seal cannot fall through as an ordinary metadata update.
fn verify_pull_request_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<Option<super::native::queue::QueueHeadRefreshCommand>, RefusalCode> {
    use fgit_forge::event::pull_request::PullRequestCommand;
    use fgit_forge::{AggregateId, AggregateVersion, ExpectedVersion};

    let (AggregateId::PullRequest(number), ForgeEventPayload::PullRequestChangedNative(change)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let expected_version = if event.version == AggregateVersion::FIRST {
        ExpectedVersion::NewStream
    } else {
        ExpectedVersion::Exactly(
            AggregateVersion::try_new(event.version.get() - 1)
                .ok_or(RefusalCode::EvidenceInvalid)?,
        )
    };
    let command = PullRequestCommand {
        number,
        expected_version,
        action: change.action,
        data: change.data.clone(),
    };
    let (expected, ordinary) = super::native::pull_request::proposal(context, &command)
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected != *event {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if ordinary == *attempt {
        return Ok(None);
    }
    super::native::queue::verify_refresh_event_seal(context, event, attempt).map(Some)
}

#[cfg(test)]
mod queue_refresh_seal_tests;
