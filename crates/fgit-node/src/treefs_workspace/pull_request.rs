//! Native PR lifecycle on the real embedded authority. No PR database or
//! caller-minted object proof is introduced. Both code and metadata mutations
//! use the node's existing exact-basis projection and verified object fabric.

mod checks;
mod conversation;
mod fast_forward;
mod history_read;
mod labels;
mod search;
pub use checks::{
    PullRequestCheckEvidence, PullRequestChecksPage, PullRequestChecksReadRefusal,
    WorkflowCheckSummary,
};
pub use conversation::{
    PullRequestCommentView, PullRequestCommentsPage, PullRequestCommentsReadRefusal,
};
pub use search::{PullRequestSearchPage, PullRequestSearchRefusal};
mod preparation;
mod rebase;
pub use rebase::PreparedPullRequestRebaseBundle;
#[path = "reviews.rs"]
mod reviews;
pub use reviews::ReviewedMergePublication;

use std::cell::Cell;

use fgit_admission::merge::native::NativeMergeProjection;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::pull_request::{self, PullRequestPage, PullRequestProjection};
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionLimits, ProjectionFailure, ValidatedClosure,
};
use fgit_authority::{AuthenticatedHead, OutcomeLookup, TerminalOutcome};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::pull_request::PullRequestCommand;
use fgit_git_object::{AcceptanceProfile, ObjectType, ParsedObject, parse_object_body};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitOid, RefusalCode, RepositoryAuthorityHeadId, TxId};
use fgit_wire::visibility::RefVisibility;
use fsqlite_types::cx::Cx;

use super::issues::snapshots;
use super::native_merge::NodeNativeMergeProjection;
use crate::{
    AdmissionMaterializationRefusal, LoopbackReceiveSession, NodeReceiveTransportRefusal,
    NodeRequestContext, OneNode, VerifiedFabricPackSource, async_projection_unavailable,
};

impl OneNode {
    /// Publish an exact-version native PR command and delivery obligation in
    /// one canonical transaction. The local authentication boundary supplies
    /// the principal; this method does not infer it from repository text.
    /// Opening/updating compares both current branch tips. Closing preserves
    /// the recorded data and remains possible after a branch was deleted.
    /// No command here changes a Git ref or introduces a native Git object.
    pub async fn admit_pull_request_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &PullRequestCommand,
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
        let map_error = |error| NodeReceiveTransportRefusal::Admission(Box::new(error));
        let (proposed_event, attempt) =
            pull_request::proposal(&context, command).map_err(map_error)?;
        let tx_id = attempt
            .derive()
            .map_err(|_| {
                map_error(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        // Recover the exact immutable request before applying gates for new
        // publication. A stopped cell or exhausted push quota cannot erase an
        // authenticated terminal outcome. Preserve the core seal/key check.
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| map_error(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| map_error(error.into()))?;
            return Ok((tx_id, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(proposed_event);
        let capacity_guard = self
            .reserve_exact_capacity_write_in(request, authenticated, exact_forge_bytes)
            .await?;
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_error)?
                .with_authenticated_session(authenticated),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = Box::pin(pull_request::admit_pull_request_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(map_error)?;
        self.settle_forge_capacity_guard_in(request, capacity_guard, &terminal, exact_forge_bytes)
            .await;
        // Cancellation after this point cannot erase an authenticated result.
        Ok((tx_id, terminal))
    }

    /// Read native PRs and explicit merge-only receipts at one authenticated
    /// current or retained head. A supplied head selects that exact verified
    /// ancestor across ordinary publications, never a best-effort newer view.
    /// Continuations should retain the first page's token. Without a token,
    /// `after` selects a fresh current window, not a consistent paginated walk.
    ///
    /// CURRENT canonical hidden-ref policy and caller visibility still apply
    /// before disclosure. The ancestry walk refuses policy/configuration,
    /// checkpoint and compaction boundaries. A token is neither a credential
    /// nor a historical-policy bypass; this remains a local read boundary.
    pub async fn read_pull_requests_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: u64,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<PullRequestPage, PullRequestReadRefusal> {
        self.read_pull_requests_filtered_in(request, visibility, after, limit, expected_head, &[])
            .await
    }

    /// Read the native AND-label predicate before applying pagination. The
    /// label state and PR metadata come from one authenticated retained basis;
    /// current disclosure policy continues to govern both branch identities.
    pub async fn read_pull_requests_filtered_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: u64,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
        labels: &[String],
    ) -> Result<PullRequestPage, PullRequestReadRefusal> {
        fgit_forge::event::pull_request_labels::validate_labels(labels).map_err(|_| {
            PullRequestReadRefusal::Admission(Box::new(AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::EvidenceInvalid,
            )))
        })?;
        if limit == 0 || limit > 100 {
            return Err(PullRequestReadRefusal::InvalidLimit);
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(PullRequestReadRefusal::Cell)?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|error| PullRequestReadRefusal::Selection(Box::new(error)))?;
        let selected = snapshots::select(
            &self.authority,
            request.authority(),
            &current.basis,
            expected_head,
            &|| !super::workspace_request_live(request),
        )
        .await
        .map_err(|error| match error {
            snapshots::SnapshotReadRefusal::Unavailable => PullRequestReadRefusal::SnapshotMoved,
            snapshots::SnapshotReadRefusal::Admission(error) => {
                PullRequestReadRefusal::Admission(error)
            }
        })?;
        let visible = |source: &fgit_types::RefName, target: &fgit_types::RefName| {
            [source, target].iter().all(|reference| {
                !visibility.hides(reference.as_bytes())
                    && !current.hidden_refs.hides(reference.as_bytes())
            })
        };
        if let Some(page) = self
            .try_read_pull_requests_from_read_model_in(
                request,
                current.basis.id(),
                &selected,
                after,
                limit,
                labels,
                &visible,
            )
            .await
            .map_err(|code| {
                PullRequestReadRefusal::Admission(Box::new(
                    AdmissionError::AsyncProjectionUnavailable(code),
                ))
            })?
        {
            return Ok(page);
        }
        let (page, index) = self
            .read_pull_request_page_at_in(request, &selected, after, limit, labels, &visible)
            .await
            .map_err(|error| PullRequestReadRefusal::Admission(Box::new(error)))?;
        self.retain_pull_request_history_in(request, index);
        Ok(page)
    }

    /// Walk verified chronicle history (`Decision` and `Checkpoint` edges) from
    /// an already-authenticated current basis to a requested historical head.
    ///
    /// Unlike [`snapshots::select`], which intentionally refuses checkpoint and
    /// policy-epoch boundaries for HTTP pagination cursors, this helper serves
    /// explicit time-travel inspection (`fg at`) while binding every read to
    /// the caller's CURRENT hidden-ref and disclosure policy.
    pub(super) async fn select_historical_basis_from_current_in(
        &self,
        request: &NodeRequestContext,
        current: &fgit_chronicle::PublicationBasis,
        wanted: RepositoryAuthorityHeadId,
    ) -> Result<fgit_chronicle::PublicationBasis, snapshots::SnapshotReadRefusal> {
        if !super::workspace_request_live(request) {
            return Err(AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::CancellationInProgress,
            )
            .into());
        }
        if current.id() == wanted {
            return Ok(current.clone());
        }
        let mut successor = current.body().clone();
        let mut walked = 0_usize;
        loop {
            if !super::workspace_request_live(request) {
                return Err(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CancellationInProgress,
                )
                .into());
            }
            let predecessor = match crate::capsule_history::predecessor_in(
                &self.authority,
                request.authority(),
                &successor,
                &mut walked,
                &|| !super::workspace_request_live(request),
            )
            .await
            {
                Ok(crate::capsule_history::HistoryStep::Genesis) => {
                    return Err(snapshots::SnapshotReadRefusal::Unavailable);
                }
                Ok(
                    crate::capsule_history::HistoryStep::Checkpoint { predecessor, .. }
                    | crate::capsule_history::HistoryStep::Decision { predecessor, .. },
                ) => predecessor,
                Err(AdmissionMaterializationRefusal::Cancelled) => {
                    return Err(AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::CancellationInProgress,
                    )
                    .into());
                }
                Err(AdmissionMaterializationRefusal::Authority(error)) => {
                    return Err(AdmissionError::from(error).into());
                }
                Err(_) => return Err(snapshots::SnapshotReadRefusal::Unavailable),
            };
            if predecessor.id() == wanted {
                return Ok(predecessor);
            }
            successor = predecessor.body().clone();
        }
    }

    /// Read native PRs at a verified historical head across checkpoint and
    /// policy-epoch transitions (`fg at`), while enforcing CURRENT canonical
    /// hidden-ref policy and caller visibility before disclosure.
    pub async fn read_pull_requests_at_historical_head_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: u64,
        limit: u16,
        historical_head: RepositoryAuthorityHeadId,
    ) -> Result<PullRequestPage, PullRequestReadRefusal> {
        if limit == 0 || limit > 100 {
            return Err(PullRequestReadRefusal::InvalidLimit);
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(PullRequestReadRefusal::Cell)?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|error| PullRequestReadRefusal::Selection(Box::new(error)))?;
        let selected = self
            .select_historical_basis_from_current_in(request, &current.basis, historical_head)
            .await
            .map_err(|error| match error {
                snapshots::SnapshotReadRefusal::Unavailable => {
                    PullRequestReadRefusal::SnapshotMoved
                }
                snapshots::SnapshotReadRefusal::Admission(error) => {
                    PullRequestReadRefusal::Admission(error)
                }
            })?;
        let visible = |source: &fgit_types::RefName, target: &fgit_types::RefName| {
            [source, target].iter().all(|reference| {
                !visibility.hides(reference.as_bytes())
                    && !current.hidden_refs.hides(reference.as_bytes())
            })
        };
        let (page, index) = self
            .read_pull_request_page_at_in(request, &selected, after, limit, &[], &visible)
            .await
            .map_err(|error| PullRequestReadRefusal::Admission(Box::new(error)))?;
        self.retain_pull_request_history_in(request, index);
        Ok(page)
    }
}

#[derive(Debug)]
pub enum PullRequestReadRefusal {
    InvalidLimit,
    /// The requested snapshot is not an available ancestor in this read epoch.
    SnapshotMoved,
    Cell(CellRefusal),
    Selection(Box<super::events::ForgeEventReadRefusal>),
    Authority(Box<AdmissionMaterializationRefusal>),
    Admission(Box<AdmissionError>),
}
impl PullRequestReadRefusal {
    /// A transport may ask the client to restart pagination only for this
    /// explicit observation, not for missing/corrupt authority or cancellation.
    #[must_use]
    pub const fn is_snapshot_unavailable(&self) -> bool {
        matches!(self, Self::SnapshotMoved)
    }
}
impl reviews::ReviewReadRefusal {
    /// Preserve the same typed distinction for review pages; never parse an
    /// error string or disguise corrupt evidence as an expired page token.
    #[must_use]
    pub const fn is_snapshot_unavailable(&self) -> bool {
        matches!(self, Self::SnapshotMoved)
    }
}
impl std::fmt::Display for PullRequestReadRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native pull-request read refused: {self:?}")
    }
}
impl std::error::Error for PullRequestReadRefusal {}

impl PullRequestProjection<FsqliteAuthorityStore> for NodeNativeMergeProjection<'_> {
    async fn validate_pull_request_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        command: &'a PullRequestCommand,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        let selected = self
            .inner
            .materializer
            .materialize_exact_in(
                authority,
                cx,
                self.node.repository_id,
                basis,
                authenticated,
                &|| self.merge_checkpoint(cx).is_err(),
            )
            .await
            .map_err(async_projection_unavailable)?;
        let closure = selected.selected_closure().closure();
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.node.fabric,
            object_format: self.node.object_format,
            maximum_object_bytes: self
                .object_limits
                .max_object_bytes
                .min(usize::try_from(self.node.max_object_bytes).unwrap_or(usize::MAX)),
            database_context: cx,
            database_exhaustion: &exhaustion,
            session_is_live: None,
        };
        for tip in [command.data.source_tip, command.data.target_tip] {
            self.merge_checkpoint(cx)
                .map_err(ProjectionFailure::Unavailable)?;
            if tip.is_zero() || tip.algorithm() != self.node.object_format {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
            }
            if !closure.objects().contains(&tip) {
                return Err(ProjectionFailure::Refuse(
                    RefusalCode::ObjectClosureIncomplete,
                ));
            }
            let result = source.read_object(&tip);
            self.merge_checkpoint(cx)
                .map_err(ProjectionFailure::Unavailable)?;
            if exhaustion.get().is_some() {
                return Err(ProjectionFailure::Unavailable(
                    RefusalCode::ResourceBudgetExceeded,
                ));
            }
            let (kind, body) = result.map_err(ProjectionFailure::from_object_read)?;
            if kind != ObjectType::Commit {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
            }
            let ParsedObject::Commit(commit) = parse_object_body(
                kind,
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &source.parse_limits(),
            )
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?
            else {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
            };
            let tree = commit
                .tree_reference()
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| {
                    GitOid::from_hex(self.node.object_format, &value.to_ascii_lowercase()).ok()
                })
                .ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?;
            if !closure.objects().contains(&tree) {
                return Err(ProjectionFailure::Refuse(
                    RefusalCode::ObjectClosureIncomplete,
                ));
            }
        }
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        crate::named_object_closure(closure, &[command.data.source_tip, command.data.target_tip])
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod policy_store_tests;
