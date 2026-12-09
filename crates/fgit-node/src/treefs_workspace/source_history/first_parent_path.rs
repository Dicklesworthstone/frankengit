//! Recent exact-path changes through an authenticated first-parent prefix.
//! The cursor pins a query; it never supplies an object-read capability.

use super::{
    Cell, HistoryError, HistorySource, MergeObjectSource, MergeSourceError, NodeHistoryRefusal,
    NodeRequestContext, OneNode, ParseLimits, RefName, RefVisibility, RepositoryAuthorityHeadId,
    SelectedSource, VerifiedFabricPackSource, failed,
};
use fgit_forge::history::first_parent::path::{
    FirstParentPathOptions, FirstParentPathPage, first_parent_path_history,
};
use fgit_forge::preparation::{CommitInput, MergeEntry};
use fgit_types::GitOid;

/// Commit reads have the 64 KiB metadata ceiling before allocation, while
/// trees retain the selected reader's ordinary object and parser bounds.
/// Every physical metadata read also charges the original reader so splitting
/// the per-object limits cannot double the cumulative source-read allowance.
struct PathSource<'source, 'selection> {
    source: &'source SelectedSource<'selection>,
    metadata: SelectedSource<'selection>,
}

impl PathSource<'_, '_> {
    fn read_metadata<T>(
        &self,
        operation: impl FnOnce(&SelectedSource<'_>) -> Result<T, MergeSourceError>,
    ) -> Result<T, MergeSourceError> {
        self.checkpoint()?;
        let before = self.metadata.read_bytes.get();
        let result = operation(&self.metadata);
        self.source
            .charge_read(self.metadata.read_bytes.get().saturating_sub(before))?;
        self.checkpoint()?;
        result
    }
}

impl MergeObjectSource for PathSource<'_, '_> {
    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        self.source.checkpoint()?;
        self.metadata.checkpoint()
    }

    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
        self.read_metadata(|source| source.commit(id))
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        self.checkpoint()?;
        self.source.tree(id)
    }

    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.checkpoint()?;
        self.source.blob(id)
    }
}

impl HistorySource for PathSource<'_, '_> {
    fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        self.read_metadata(|source| source.commit_body(id))
    }
}

impl OneNode {
    /// Return recent exact file or directory changes against the first parent.
    /// All original parent headers remain in returned records. Skipped prefix
    /// commits and comparison lookahead share the unchanged traversal limits;
    /// no total match count or arbitrary-depth paging is promised.
    pub async fn read_first_parent_path_history_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        options: &FirstParentPathOptions,
    ) -> Result<(RepositoryAuthorityHeadId, FirstParentPathPage), NodeHistoryRefusal> {
        options.validate().map_err(failed)?;
        let mut pinned_head = expected_head;
        if let Some(cursor) = &options.cursor {
            if cursor.reference != *reference || cursor.tip.algorithm() != self.object_format {
                return Err(failed(HistoryError::InvalidOptions));
            }
            if pinned_head.is_some_and(|head| head != cursor.source_head) {
                return Err(NodeHistoryRefusal::SnapshotMoved);
            }
            pinned_head = Some(cursor.source_head);
        }
        self.with_history_source_in(
            request,
            reference,
            visibility,
            pinned_head,
            options.limits,
            |source, tip| {
                if options
                    .cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.tip != tip)
                {
                    return Err(HistoryError::InvalidOptions);
                }
                let maximum = source.inner.maximum_object_bytes.min(64 * 1024);
                let bounded = PathSource {
                    source,
                    metadata: SelectedSource {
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
                        read_bytes: Cell::new(0),
                        budget_failed: Cell::new(false),
                    },
                };
                first_parent_path_history(&bounded, self.object_format, tip, options)
            },
        )
        .await
    }
}

#[cfg(test)]
#[path = "first_parent_path_tests.rs"]
mod tests;
