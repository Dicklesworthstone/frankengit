//! Queue-bound native replay shares the same authenticated head/PR selection.

use super::{
    AggregateVersion, NodeRequestContext, NodeWorkspaceRefusal, OneNode, PreparationLimits,
    QueueNumber, RefVisibility, RepositoryAuthorityHeadId, ReviewSubject, workspace_request_live,
};
use crate::PreparedRebaseBundle;
use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_types::GitOid;

/// Unpublished linear replay for one exact idle queue head. The original
/// source and target remain unchanged; the target is the sole prerequisite.
#[derive(Debug)]
pub struct PreparedQueueHeadRebaseBundle {
    pub number: QueueNumber,
    pub expected_version: AggregateVersion,
    pub source_head: RepositoryAuthorityHeadId,
    pub subject: ReviewSubject,
    pub preparation: PreparedRebaseBundle,
}

impl OneNode {
    pub async fn prepare_queue_head_rebase_bundle_in(
        &self,
        request: &NodeRequestContext,
        number: QueueNumber,
        expected_version: AggregateVersion,
        subject: &ReviewSubject,
        visibility: &RefVisibility,
        upstream: GitOid,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        empty_policy: EmptyCommitPolicy,
    ) -> Result<PreparedQueueHeadRebaseBundle, NodeWorkspaceRefusal> {
        self.prepare_queue_head_rebase_bundle_with_profile_in(
            request,
            number,
            expected_version,
            subject,
            visibility,
            upstream,
            committer,
            limits,
            empty_policy,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Require an exact queue version/head entry and exact current PR/ref/policy
    /// coordinates at one authority predecessor before returning any artifact.
    /// Conflicts, empty stops and unsupported topology never publish a prefix.
    pub async fn prepare_queue_head_rebase_bundle_with_profile_in(
        &self,
        request: &NodeRequestContext,
        number: QueueNumber,
        expected_version: AggregateVersion,
        subject: &ReviewSubject,
        visibility: &RefVisibility,
        upstream: GitOid,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        empty_policy: EmptyCommitPolicy,
        profile: ReplayProfile,
    ) -> Result<PreparedQueueHeadRebaseBundle, NodeWorkspaceRefusal> {
        committer
            .validate()
            .map_err(NodeWorkspaceRefusal::MergePreparation)?;
        limits
            .validate()
            .map_err(NodeWorkspaceRefusal::MergePreparation)?;
        if upstream.is_zero() || upstream.algorithm() != self.object_format() {
            return Err(NodeWorkspaceRefusal::InvalidWorkspaceCandidate(
                "invalid queue rebase upstream",
            ));
        }
        let source_head = self
            .validate_queue_head_preparation_in(
                request,
                number,
                expected_version,
                subject,
                visibility,
            )
            .await?;
        let prepared = Box::pin(self.prepare_pull_request_rebase_bundle_with_profile_in(
            request,
            subject,
            visibility,
            upstream,
            committer,
            limits,
            empty_policy,
            profile,
        ))
        .await?;
        if prepared.source_head != source_head {
            return Err(NodeWorkspaceRefusal::StaleWorkspaceBase);
        }
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        Ok(PreparedQueueHeadRebaseBundle {
            number,
            expected_version,
            source_head,
            subject: prepared.subject,
            preparation: prepared.preparation,
        })
    }
}
