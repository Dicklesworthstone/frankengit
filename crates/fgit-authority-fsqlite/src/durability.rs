//! Explicit per-transaction WAL commit-durability policy for [`crate::FsqliteAuthorityStore`].
//!
//! Every writable authority connection executes `PRAGMA synchronous = FULL` as
//! its very first statement so every commit flushes the WAL to disk by default
//! (`frankengit-push-ack-before-durable-9kt0k`). Any transaction kind not
//! explicitly opted out is `SyncedFull`.
//!
//! Adding a new [`AuthorityTransactionKind`] variant requires an exhaustive arm
//! in [`commit_sync_mode`] and [`is_publication_transaction`], and unit tests
//! enforce that no publication transaction may ever opt out of commit sync.

/// Recorded opt-out reason for pre-head immutable body staging.
pub const PRE_HEAD_STAGING_DEFERRED_SYNC_REASON: &str = "pre-head immutable body staging covered by the immediately following SyncedFull head publication in the same WAL stream";

/// Every write transaction class executed by [`crate::FsqliteAuthorityStore`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AuthorityTransactionKind {
    /// Initial schema DDL and store-identity establishment on open.
    EstablishSchemaAndIdentity,
    /// Standalone write-once immutable body insert (`put_if_absent`).
    PutImmutableBody,
    /// Standalone batched immutable body insert (`put_if_absent_batch`).
    PutImmutableBodyBatch,
    /// Explicitly opted-out pre-head immutable body staging covered by an
    /// immediately following `SyncedFull` head publication in the same WAL.
    StageImmutableBodyForHeadPublication,
    /// Explicitly opted-out pre-head batched immutable body staging covered by
    /// an immediately following `SyncedFull` head publication in the same WAL.
    StageImmutableBodyBatchForHeadPublication,
    /// Initial repository authority-head creation (`initialize_head`).
    InitializeHead,
    /// Conditional exact-predecessor head replacement (`compare_exchange_head`).
    CompareExchangeHead,
    /// Atomic outcome-index + authority-head publication (`publish_head_with_outcomes`).
    PublishHeadWithOutcomes,
    /// Single-head portable authority restore (`import_portable`).
    PortableImport,
    /// Multi-head portable authority restore (`import_multi_head_portable`).
    MultiHeadImport,
    /// Resumed portable authority restore (`resume_portable_import`).
    MultiHeadResume,
}

/// Complete list of every [`AuthorityTransactionKind`] variant, checked by tests.
pub const ALL_AUTHORITY_TRANSACTION_KINDS: &[AuthorityTransactionKind] = &[
    AuthorityTransactionKind::EstablishSchemaAndIdentity,
    AuthorityTransactionKind::PutImmutableBody,
    AuthorityTransactionKind::PutImmutableBodyBatch,
    AuthorityTransactionKind::StageImmutableBodyForHeadPublication,
    AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication,
    AuthorityTransactionKind::InitializeHead,
    AuthorityTransactionKind::CompareExchangeHead,
    AuthorityTransactionKind::PublishHeadWithOutcomes,
    AuthorityTransactionKind::PortableImport,
    AuthorityTransactionKind::MultiHeadImport,
    AuthorityTransactionKind::MultiHeadResume,
];

/// Commit-time WAL durability mode for one authority write transaction.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CommitSyncMode {
    /// Commit under `PRAGMA synchronous = FULL` (`WalCommitSyncPolicy::PerCommit`).
    SyncedFull,
    /// Explicit opt-out under `PRAGMA synchronous = NORMAL` (`WalCommitSyncPolicy::Deferred`),
    /// permissible only when an immediately following `SyncedFull` head publication
    /// syncs the same WAL file before any caller-visible acknowledgement is sent.
    DeferredCoveredByHeadSync {
        /// Recorded reason explaining which subsequent synced head publication covers this write.
        reason: &'static str,
    },
}

/// One explicitly listed deferred-sync opt-out entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DeferredSyncOptOut {
    /// The opted-out transaction kind.
    pub kind: AuthorityTransactionKind,
    /// Explicit justification naming the covering synced head publication.
    pub reason: &'static str,
}

/// Closed registry of transaction kinds explicitly opted out of per-commit WAL sync.
///
/// Only pre-head immutable staging writes whose WAL frames are flushed by the
/// immediately following `SyncedFull` head publication may appear here.
pub const DEFERRED_SYNC_OPT_OUTS: &[DeferredSyncOptOut] = &[
    DeferredSyncOptOut {
        kind: AuthorityTransactionKind::StageImmutableBodyForHeadPublication,
        reason: PRE_HEAD_STAGING_DEFERRED_SYNC_REASON,
    },
    DeferredSyncOptOut {
        kind: AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication,
        reason: PRE_HEAD_STAGING_DEFERRED_SYNC_REASON,
    },
];

/// Whether `kind` can directly establish or acknowledge durable canonical state
/// without a subsequent synced head publication.
#[must_use]
pub const fn is_publication_transaction(kind: AuthorityTransactionKind) -> bool {
    match kind {
        AuthorityTransactionKind::StageImmutableBodyForHeadPublication
        | AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication => false,
        AuthorityTransactionKind::EstablishSchemaAndIdentity
        | AuthorityTransactionKind::PutImmutableBody
        | AuthorityTransactionKind::PutImmutableBodyBatch
        | AuthorityTransactionKind::InitializeHead
        | AuthorityTransactionKind::CompareExchangeHead
        | AuthorityTransactionKind::PublishHeadWithOutcomes
        | AuthorityTransactionKind::PortableImport
        | AuthorityTransactionKind::MultiHeadImport
        | AuthorityTransactionKind::MultiHeadResume => true,
    }
}

/// Commit-time sync mode for `kind`.
///
/// Exhaustive without a wildcard arm: any newly added variant must be classified
/// explicitly, and defaults to [`CommitSyncMode::SyncedFull`] unless listed in
/// [`DEFERRED_SYNC_OPT_OUTS`].
#[must_use]
pub const fn commit_sync_mode(kind: AuthorityTransactionKind) -> CommitSyncMode {
    match kind {
        AuthorityTransactionKind::StageImmutableBodyForHeadPublication
        | AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication => {
            CommitSyncMode::DeferredCoveredByHeadSync {
                reason: PRE_HEAD_STAGING_DEFERRED_SYNC_REASON,
            }
        }
        AuthorityTransactionKind::EstablishSchemaAndIdentity
        | AuthorityTransactionKind::PutImmutableBody
        | AuthorityTransactionKind::PutImmutableBodyBatch
        | AuthorityTransactionKind::InitializeHead
        | AuthorityTransactionKind::CompareExchangeHead
        | AuthorityTransactionKind::PublishHeadWithOutcomes
        | AuthorityTransactionKind::PortableImport
        | AuthorityTransactionKind::MultiHeadImport
        | AuthorityTransactionKind::MultiHeadResume => CommitSyncMode::SyncedFull,
    }
}

/// Look up an explicit opt-out entry for `kind`, if any.
#[must_use]
pub fn deferred_sync_opt_out(kind: AuthorityTransactionKind) -> Option<DeferredSyncOptOut> {
    DEFERRED_SYNC_OPT_OUTS
        .iter()
        .copied()
        .find(|entry| entry.kind == kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_transaction_is_synced_or_on_the_explicit_opt_out_list() {
        for &kind in ALL_AUTHORITY_TRANSACTION_KINDS {
            match commit_sync_mode(kind) {
                CommitSyncMode::SyncedFull => {
                    assert!(
                        deferred_sync_opt_out(kind).is_none(),
                        "{kind:?} is SyncedFull and must not appear in DEFERRED_SYNC_OPT_OUTS"
                    );
                }
                CommitSyncMode::DeferredCoveredByHeadSync { reason } => {
                    assert!(
                        !is_publication_transaction(kind),
                        "publication transaction {kind:?} may never opt out of commit sync"
                    );
                    assert!(
                        !reason.trim().is_empty(),
                        "deferred opt-out for {kind:?} must carry a non-empty reason"
                    );
                    let listed = deferred_sync_opt_out(kind).unwrap_or_else(|| {
                        panic!(
                            "{kind:?} returned DeferredCoveredByHeadSync without being listed in DEFERRED_SYNC_OPT_OUTS"
                        )
                    });
                    assert_eq!(listed.reason, reason);
                }
            }
        }
    }

    #[test]
    fn opt_out_list_contains_only_valid_non_publication_entries() {
        for entry in DEFERRED_SYNC_OPT_OUTS {
            assert!(!is_publication_transaction(entry.kind));
            assert!(!entry.reason.trim().is_empty());
            assert_eq!(
                commit_sync_mode(entry.kind),
                CommitSyncMode::DeferredCoveredByHeadSync {
                    reason: entry.reason
                }
            );
        }
    }

    #[test]
    fn head_and_outcome_publication_transactions_are_always_synced_full() {
        for kind in [
            AuthorityTransactionKind::EstablishSchemaAndIdentity,
            AuthorityTransactionKind::PutImmutableBody,
            AuthorityTransactionKind::PutImmutableBodyBatch,
            AuthorityTransactionKind::InitializeHead,
            AuthorityTransactionKind::CompareExchangeHead,
            AuthorityTransactionKind::PublishHeadWithOutcomes,
            AuthorityTransactionKind::PortableImport,
            AuthorityTransactionKind::MultiHeadImport,
            AuthorityTransactionKind::MultiHeadResume,
        ] {
            assert_eq!(commit_sync_mode(kind), CommitSyncMode::SyncedFull);
            assert!(is_publication_transaction(kind));
        }
    }
}
