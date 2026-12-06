//! Bounded, advisory cochange evidence from one authenticated source snapshot.

use super::{
    Cell, HistorySource, MergeObjectSource, MergeSourceError, NodeHistoryRefusal,
    NodeRequestContext, OneNode, ParseLimits, RefName, RefVisibility, RepositoryAuthorityHeadId,
    SelectedSource, VerifiedFabricPackSource, failed,
};
use fgit_forge::history::related::{RelatedOptions, RelatedReport, related_source};
use fgit_forge::preparation::{CommitInput, MergeEntry};
use fgit_types::GitOid;

impl OneNode {
    /// Discover current regular files that changed alongside exact seed paths.
    ///
    /// A visible current ref selects the source; an expected head pins it. The
    /// report is deterministic-derived evidence, never a publication or grant.
    /// Native object reads retain the selected closure, request cancellation,
    /// aggregate byte budget, and exact Git identity verification.
    pub async fn read_related_source_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        options: &RelatedOptions,
    ) -> Result<(RepositoryAuthorityHeadId, RelatedReport), NodeHistoryRefusal> {
        options.validate().map_err(failed)?;
        self.with_history_source_in(
            request,
            reference,
            visibility,
            expected_head,
            options.limits,
            |source, tip| related_source(&RelatedSource(source), self.object_format, tip, options),
        )
        .await
    }
}

/// Commit records are bounded before fabric allocation. Tree metadata keeps
/// its separate larger ceiling; both readers share the original total budget.
struct RelatedSource<'a, 'node>(&'a SelectedSource<'node>);

impl RelatedSource<'_, '_> {
    fn with_commit_limit<T>(
        &self,
        operation: impl FnOnce(&SelectedSource<'_>) -> Result<T, MergeSourceError>,
    ) -> Result<T, MergeSourceError> {
        let source = self.0;
        let maximum = source.inner.maximum_object_bytes.min(64 * 1024);
        let bounded = SelectedSource {
            inner: VerifiedFabricPackSource {
                fabric: source.inner.fabric,
                object_format: source.inner.object_format,
                maximum_object_bytes: maximum,
                database_context: source.inner.database_context,
                database_exhaustion: source.inner.database_exhaustion,
                session_is_live: source.inner.session_is_live,
            },
            selected: source.selected,
            ancestry: None,
            limits: ParseLimits {
                max_object_bytes: maximum,
                ..source.limits.clone()
            },
            read_bytes: Cell::new(source.read_bytes.get()),
            budget_failed: Cell::new(source.budget_failed.get()),
        };
        let result = operation(&bounded);
        source.read_bytes.set(bounded.read_bytes.get());
        source.budget_failed.set(bounded.budget_failed.get());
        result
    }
}

impl MergeObjectSource for RelatedSource<'_, '_> {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        self.0.checkpoint()
    }

    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.with_commit_limit(|source| source.commit(id))
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.0.tree(id)
    }

    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.0.blob(id)
    }
}

impl HistorySource for RelatedSource<'_, '_> {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.with_commit_limit(|source| source.commit_body(id))
    }
}

#[cfg(test)]
#[path = "related/tests.rs"]
mod tests;
