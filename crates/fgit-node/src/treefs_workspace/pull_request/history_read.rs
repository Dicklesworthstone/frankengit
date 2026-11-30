//! Reuse verified PR history at the caller's already authenticated basis.
//! This never selects another head, carries an authorization decision, or
//! installs coordinates before the enclosing operation has succeeded.

use crate::{NodeRequestContext, OneNode};
use fgit_admission::AdmissionError;
use fgit_admission::merge::native::VerifiedAggregateHistory;
use fgit_admission::merge::native::pull_request::{self, PullRequestPage};
use fgit_chronicle::PublicationBasis;
use fgit_types::RefName;

impl OneNode {
    /// Read one page under the exact basis and current disclosure predicate
    /// selected by the owning operation. The returned optional index is only
    /// pending custody: a later validation, comparison, or page may still fail.
    pub(in crate::treefs_workspace) async fn read_pull_request_page_at_in<V>(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        after: u64,
        limit: u16,
        labels: &[String],
        visible: &V,
    ) -> Result<(PullRequestPage, Option<VerifiedAggregateHistory>), AdmissionError>
    where
        V: Fn(&RefName, &RefName) -> bool + Sync,
    {
        let cache = self.aggregate_history_index_cache();
        let kind = crate::aggregate_history::HistoryKind::PullRequests;
        let previous = cache
            .lookup(self, kind, basis.id())
            .or_else(|| cache.extension_candidate(self, kind, basis));
        pull_request::read_page_filtered_indexed_at(
            &self.authority,
            request.authority(),
            basis,
            after,
            limit,
            labels,
            visible,
            previous.as_deref(),
            cache.index_budget(self),
            &|| !super::super::workspace_request_live(request),
        )
        .await
    }

    /// The caller has completed its whole public operation before this point.
    /// Optional retention cannot turn a late cancelled request into new cache
    /// custody. No cache lock spans any authority or native-object read.
    pub(in crate::treefs_workspace) fn retain_pull_request_history_in(
        &self,
        request: &NodeRequestContext,
        index: Option<VerifiedAggregateHistory>,
    ) {
        if let Some(index) = index
            && super::super::workspace_request_live(request)
        {
            self.aggregate_history_index_cache().insert(
                self,
                crate::aggregate_history::HistoryKind::PullRequests,
                index,
            );
        }
    }
}
