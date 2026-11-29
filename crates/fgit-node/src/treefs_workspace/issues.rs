//! Durable repository issues on the node's real authority. Local authenticated
//! commands share metadata publication with PRs; cached coordinates never
//! replace authenticated authority, disclosure policy, or selected payloads.
#[path = "metadata_snapshot.rs"]
pub(super) mod snapshots;

use super::native_merge::NodeNativeMergeProjection;
use crate::{
    AdmissionMaterializationRefusal, LoopbackReceiveSession, NodeReceiveTransportRefusal,
    NodeRequestContext, OneNode,
};
use fgit_admission::merge::native::{issues, objects::MergeObjectLimits};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{OutcomeLookup, TerminalOutcome};
use fgit_forge::{
    IssueNumber,
    event::issue::{IssueAssigneesIntent, IssueCommand, IssueCommentIntent, IssueLabelsIntent},
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{RefusalCode, RepositoryAuthorityHeadId, TxId};

#[derive(Clone, Copy)]
enum IssueSubmission<'a> {
    Exact(&'a IssueCommand),
    AppendComment(&'a IssueCommentIntent),
    AddAssignees(&'a IssueAssigneesIntent),
    AddLabels(&'a IssueLabelsIntent),
}

impl OneNode {
    /// Add the exact label set without selecting an issue predecessor.
    /// Publication revalidates the current issue and bounded set union on every
    /// attempt. The original actor, issue, labels and retry key never change;
    /// terminal recovery cannot re-add labels removed by a later strict edit.
    pub async fn admit_issue_labels_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        intent: &IssueLabelsIntent,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_issue_submission_in(request, session, IssueSubmission::AddLabels(intent), limits)
            .await
    }

    /// Add the exact assignee set without selecting an issue predecessor.
    /// Every attempt revalidates the current issue and its bounded set union;
    /// concurrent additions and unrelated edits retain their ordinary effects.
    /// The actor, issue, additions and retry key stay fixed, and a known terminal
    /// outcome is recovered before new-publication intake or quota checks.
    pub async fn admit_issue_assignees_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        intent: &IssueAssigneesIntent,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_issue_submission_in(
            request,
            session,
            IssueSubmission::AddAssignees(intent),
            limits,
        )
        .await
    }

    /// Publish a version-independent comment through the canonical issue owner.
    /// The issue, body, actor and idempotency key remain fixed across retries;
    /// each new publication attempt validates the current issue state and stamps
    /// its next version. A known outcome is recovered before intake or quota.
    pub async fn admit_issue_comment_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        intent: &IssueCommentIntent,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_issue_submission_in(
            request,
            session,
            IssueSubmission::AppendComment(intent),
            limits,
        )
        .await
    }

    /// Publish a versioned issue command plus its existing outbox obligation.
    /// The session's principal is authenticated by the trusted local boundary;
    /// issue text does not supply identity, authorization or executable code.
    pub async fn admit_issue_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &IssueCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_issue_submission_in(request, session, IssueSubmission::Exact(command), limits)
            .await
    }

    async fn admit_issue_submission_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        submission: IssueSubmission<'_>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let error = |source| NodeReceiveTransportRefusal::Admission(Box::new(source));
        let (_, attempt) = match submission {
            IssueSubmission::Exact(command) => issues::proposal(&context, command),
            IssueSubmission::AppendComment(intent) => issues::append_proposal(&context, intent),
            IssueSubmission::AddAssignees(intent) => issues::assignees_proposal(&context, intent),
            IssueSubmission::AddLabels(intent) => issues::labels_proposal(&context, intent),
        }
        .map_err(error)?;
        let tx = attempt
            .derive()
            .map_err(|_| {
                error(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        // A canonical historical result precedes new-publication intake/quota.
        // Recheck the complete immutable seal/key, never just a key's presence.
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|source| error(source.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|source| error(source.into()))?;
            return Ok((tx, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(error)?
                .with_authenticated_session(authenticated),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = match submission {
            IssueSubmission::Exact(command) => {
                Box::pin(issues::admit_issue_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    limits,
                    &projection,
                ))
                .await
            }
            IssueSubmission::AppendComment(intent) => {
                Box::pin(issues::admit_issue_comment_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    intent,
                    limits,
                    &projection,
                ))
                .await
            }
            IssueSubmission::AddAssignees(intent) => {
                Box::pin(issues::admit_issue_assignees_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    intent,
                    limits,
                    &projection,
                ))
                .await
            }
            IssueSubmission::AddLabels(intent) => {
                Box::pin(issues::admit_issue_labels_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    intent,
                    limits,
                    &projection,
                ))
                .await
            }
        }
        .map_err(error)?;
        Ok((tx, terminal))
    }

    /// Repository-local canonical metadata read. Git hidden-ref policies are
    /// not an issue ACL; a remote adapter must authenticate repository metadata
    /// access before calling this local-operator surface.
    ///
    /// Without a token, select the authenticated current head. With a token,
    /// return that exact retained ancestor, including after ordinary concurrent
    /// publications. The bounded walk refuses policy/configuration/checkpoint
    /// changes and compaction; it never substitutes another snapshot. Nonzero
    /// cursors require the first page's token. No cursor cache or read lease is
    /// created, and reads never change canonical repository state.
    pub async fn read_issues_in(
        &self,
        request: &NodeRequestContext,
        after: u64,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<issues::IssuePage, IssueReadRefusal> {
        validate_page(after, limit, expected_head)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(IssueReadRefusal::Cell)?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|source| IssueReadRefusal::Selection(Box::new(source)))?;
        let selected = snapshots::select(
            &self.authority,
            request.authority(),
            &current.basis,
            expected_head,
            &|| !super::workspace_request_live(request),
        )
        .await?;
        let cache = self.aggregate_history_index_cache();
        let kind = crate::aggregate_history::HistoryKind::Issues;
        let previous = cache
            .lookup(self, kind, selected.id())
            .or_else(|| cache.extension_candidate(self, kind, &selected));
        let (page, index) = issues::read_page_indexed_at(
            &self.authority,
            request.authority(),
            &selected,
            after,
            limit,
            previous.as_deref(),
            cache.index_budget(self),
            &|| !super::workspace_request_live(request),
        )
        .await
        .map_err(|source| IssueReadRefusal::Admission(Box::new(source)))?;
        if let Some(index) = index {
            cache.insert(self, kind, index);
        }
        Ok(page)
    }

    /// Page exact action/comment history and its accompanying issue snapshot
    /// from the same retained head. Later edits, comments, or newly opened
    /// issues do not change either half of an already pinned response.
    pub async fn read_issue_history_in(
        &self,
        request: &NodeRequestContext,
        number: IssueNumber,
        after_version: u64,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<issues::IssueHistoryPage, IssueReadRefusal> {
        validate_page(after_version, limit, expected_head)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(IssueReadRefusal::Cell)?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|source| IssueReadRefusal::Selection(Box::new(source)))?;
        let selected = snapshots::select(
            &self.authority,
            request.authority(),
            &current.basis,
            expected_head,
            &|| !super::workspace_request_live(request),
        )
        .await?;
        let cache = self.aggregate_history_index_cache();
        let kind = crate::aggregate_history::HistoryKind::Issues;
        let previous = cache
            .lookup(self, kind, selected.id())
            .or_else(|| cache.extension_candidate(self, kind, &selected));
        let (page, index) = issues::read_history_indexed_at(
            &self.authority,
            request.authority(),
            &selected,
            number,
            after_version,
            limit,
            previous.as_deref(),
            cache.index_budget(self),
            &|| !super::workspace_request_live(request),
        )
        .await
        .map_err(|source| IssueReadRefusal::Admission(Box::new(source)))?;
        if let Some(index) = index {
            cache.insert(self, kind, index);
        }
        Ok(page)
    }
}
const fn validate_page(
    after: u64,
    limit: u16,
    expected: Option<RepositoryAuthorityHeadId>,
) -> Result<(), IssueReadRefusal> {
    if limit == 0 || limit > 100 {
        return Err(IssueReadRefusal::InvalidLimit);
    }
    if after != 0 && expected.is_none() {
        return Err(IssueReadRefusal::SnapshotRequired);
    }
    Ok(())
}
#[derive(Debug)]
pub enum IssueReadRefusal {
    InvalidLimit,
    SnapshotRequired,
    /// The token is not an available ancestor within the admitted read epoch.
    /// Ordinary intervening publications alone no longer cause this refusal.
    SnapshotMoved,
    Cell(CellRefusal),
    Selection(Box<super::events::ForgeEventReadRefusal>),
    Authority(Box<AdmissionMaterializationRefusal>),
    Admission(Box<AdmissionError>),
}
impl From<snapshots::SnapshotReadRefusal> for IssueReadRefusal {
    fn from(error: snapshots::SnapshotReadRefusal) -> Self {
        match error {
            snapshots::SnapshotReadRefusal::Unavailable => Self::SnapshotMoved,
            snapshots::SnapshotReadRefusal::Admission(error) => Self::Admission(error),
        }
    }
}
impl std::fmt::Display for IssueReadRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "native issue read refused: {self:?}")
    }
}
impl std::error::Error for IssueReadRefusal {}
#[cfg(test)]
#[path = "issues/authentication_tests.rs"]
mod authentication_tests;
#[cfg(test)]
mod tests;
