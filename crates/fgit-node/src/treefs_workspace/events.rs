//! Repository-wide canonical forge event feed for local integrations.
mod scoped;
mod selection;
mod wait;
pub use scoped::{ForgeEventDisclosureProfile, ForgeEventReadGrants};

use super::workspace_request_live;
use crate::{AdmissionMaterializationRefusal, NodeRequestContext, OneNode};
use fgit_admission::merge::native::feed::{self, ForgeEventCursor, ForgeEventPage};
use fgit_chronicle::PublicationBasis;
use fgit_types::RepositoryAuthorityHeadId;
use fgit_types::cell::CellRefusal;
use std::sync::Arc;

#[derive(Debug)]
pub enum ForgeEventReadRefusal {
    InvalidLimit,
    InvalidCursor,
    InvalidWait,
    SnapshotMoved,
    NoReadScope,
    ResponseLimit,
    InvalidPage,
    Cancelled,
    Cell(CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    Boundary(Box<fgit_authority::OutcomeFailure>),
    RepositoryBindingMismatch,
    Admission(Box<fgit_admission::AdmissionError>),
}
impl std::fmt::Display for ForgeEventReadRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "forge event feed refused: {self:?}")
    }
}
impl std::error::Error for ForgeEventReadRefusal {}

impl OneNode {
    /// Read committed forge events in repository order from canonical authority
    /// history. A cursor remains valid when the repository advances; supplying
    /// `expected_head` instead freezes pagination to one exact authority head.
    /// This trusted-local read grants no mutation authority and maintains no
    /// second event database or process-local cursor state.
    pub async fn read_forge_events_in(
        &self,
        request: &NodeRequestContext,
        after: Option<(u64, u32)>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<ForgeEventPage, ForgeEventReadRefusal> {
        if limit == 0 || limit > 100 {
            return Err(ForgeEventReadRefusal::InvalidLimit);
        }
        let after = after
            .map(|(repository_sequence, event_index)| {
                ForgeEventCursor::new(repository_sequence, event_index)
                    .map_err(|_| ForgeEventReadRefusal::InvalidCursor)
            })
            .transpose()?;
        let selected = self.event_read_basis_in(request, expected_head).await?;
        self.read_canonical_event_page_in(request, &selected.basis, after, limit)
            .await
    }

    /// Shared by local and authenticated disclosure surfaces. A cache hit is
    /// usable only after the caller selects its own authenticated basis. The
    /// cache contains no event bytes or grants, and selected payloads are
    /// verified again by the admission reader on every request.
    async fn read_canonical_event_page_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        after: Option<ForgeEventCursor>,
        limit: u16,
    ) -> Result<ForgeEventPage, ForgeEventReadRefusal> {
        let cancelled = || !workspace_request_live(request);
        if cancelled() {
            return Err(ForgeEventReadRefusal::Cancelled);
        }
        let cache = self.event_history_index_cache();
        if let Some(index) = cache
            .lookup(self, basis.id())
            .filter(|index| index.covers_cursor(after))
        {
            let page = index
                .read_page_at(
                    &self.authority,
                    request.authority(),
                    basis,
                    after,
                    limit,
                    &cancelled,
                )
                .await
                .map_err(|error| ForgeEventReadRefusal::Admission(Box::new(error)))?;
            if cancelled() {
                return Err(ForgeEventReadRefusal::Cancelled);
            }
            cache.record_hit();
            return Ok(page);
        }
        let budget = cache.index_budget(self);
        let candidate = cache
            .extension_candidate(self, basis)
            .filter(|index| index.covers_cursor(after));
        let extension_attempted = candidate.is_some();
        if budget != 0
            && let Some(previous) = candidate
        {
            // Reuse an old prefix only after verifying every unobserved edge
            // back to its exact source head. Recent polling and old-cursor
            // backfills need not rebuild an unchanged verified prefix merely
            // because multiple publications occurred between requests.
            let extended = previous
                .catch_up_at(
                    &self.authority,
                    request.authority(),
                    basis,
                    budget,
                    &cancelled,
                )
                .await;
            if cancelled() {
                return Err(ForgeEventReadRefusal::Cancelled);
            }
            match extended {
                Ok(Some(index)) => {
                    let index = Arc::new(index);
                    let page = index
                        .read_page_at(
                            &self.authority,
                            request.authority(),
                            basis,
                            after,
                            limit,
                            &cancelled,
                        )
                        .await
                        .map_err(|error| ForgeEventReadRefusal::Admission(Box::new(error)))?;
                    if cancelled() {
                        return Err(ForgeEventReadRefusal::Cancelled);
                    }
                    cache.insert_extended(self, index);
                    return Ok(page);
                }
                Ok(None)
                | Err(fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                    fgit_types::RefusalCode::ResourceBudgetExceeded,
                )) => {}
                Err(error) => {
                    return Err(ForgeEventReadRefusal::Admission(Box::new(error)));
                }
            }
        }
        // Cold resumed reads retain only the suffix through the cursor's full
        // decision batch. Initial reads prove complete history. An earlier
        // cursor can widen coverage without treating a suffix as a full replay.
        // A bounded extension refusal goes straight to the canonical reader;
        // a second optional build would spend more of the same request budget.
        if !extension_attempted
            && budget != 0
            && feed::VerifiedEventIndex::fits_cursor_retention_budget(basis, after, budget)
        {
            let built = match after {
                Some(cursor) => {
                    feed::VerifiedEventIndex::build_from_cursor_at(
                        &self.authority,
                        request.authority(),
                        basis,
                        cursor,
                        budget,
                        &cancelled,
                    )
                    .await
                }
                None => {
                    feed::VerifiedEventIndex::build_at(
                        &self.authority,
                        request.authority(),
                        basis,
                        budget,
                        &cancelled,
                    )
                    .await
                }
            };
            if let Ok(index) = built {
                let index = Arc::new(index);
                let page = index
                    .read_page_at(
                        &self.authority,
                        request.authority(),
                        basis,
                        after,
                        limit,
                        &cancelled,
                    )
                    .await
                    .map_err(|error| ForgeEventReadRefusal::Admission(Box::new(error)))?;
                if !cancelled() {
                    cache.insert(self, index);
                    return Ok(page);
                }
            }
            if cancelled() {
                return Err(ForgeEventReadRefusal::Cancelled);
            }
            // Disabled/oversized or unavailable optional metadata never grants
            // success. Re-enter the unchanged canonical reader with the same
            // remaining request budget; it must establish the requested page.
        }
        feed::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            after,
            limit,
            &cancelled,
        )
        .await
        .map_err(|error| ForgeEventReadRefusal::Admission(Box::new(error)))
    }
}

#[cfg(test)]
mod tests {
    mod cache;
    mod wait;

    use super::*;
    use crate::{LoopbackReceiveSession, NodeConfig};
    use fgit_admission::AdmissionLimits;
    use fgit_authority::{IdempotencyKey, TerminalOutcome};
    use fgit_forge::event::{
        ForgeEventPayload,
        issue::{IssueAction, IssueCommand},
    };
    use fgit_forge::{AggregateVersion, ExpectedVersion, IssueNumber};
    use fgit_types::{
        DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryId, TenantId,
        TxId,
    };
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-forge-feed-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
            NodeConfig::new(
                self.0.join("node"),
                TenantId::from_bytes([0xa1; 16]),
                RepositoryId::from_bytes([0xa2; 16]),
            )
            .with_object_format(format)
            .with_worker_threads(2)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn actor() -> PrincipalId {
        PrincipalId::from_bytes([0xa3; 16])
    }
    fn session(key: &str) -> LoopbackReceiveSession {
        LoopbackReceiveSession::authenticated(
            actor(),
            IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
        )
    }
    fn open() -> IssueCommand {
        IssueCommand {
            number: IssueNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Feed fixture".into(),
                body: "canonical history".into(),
                labels: vec!["integration".into()],
            },
        }
    }
    fn change(version: u64, action: IssueAction) -> IssueCommand {
        IssueCommand {
            number: IssueNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(version).unwrap()),
            action,
        }
    }
    fn publish(node: &OneNode, command: &IssueCommand, key: &str) -> (TxId, TerminalOutcome) {
        let request = node.request_context();
        let result = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &request,
                &session(key),
                command,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(
            matches!(result.1.outcome, DecisionOutcome::Committed { .. }),
            "{result:?}"
        );
        result
    }
    fn page(
        node: &OneNode,
        after: Option<(u64, u32)>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<ForgeEventPage, ForgeEventReadRefusal> {
        let request = node.request_context();
        node.runtime()
            .block_on(node.read_forge_events_in(&request, after, limit, expected_head))
    }
    fn coordinates(cursor: ForgeEventCursor) -> (u64, u32) {
        (cursor.repository_sequence, cursor.event_index)
    }

    #[test]
    fn refusal_vocabulary_distinguishes_input_and_snapshot_movement() {
        assert!(
            ForgeEventReadRefusal::InvalidLimit
                .to_string()
                .contains("InvalidLimit")
        );
        assert!(
            ForgeEventReadRefusal::InvalidCursor
                .to_string()
                .contains("InvalidCursor")
        );
        assert!(
            ForgeEventReadRefusal::SnapshotMoved
                .to_string()
                .contains("SnapshotMoved")
        );
    }

    #[test]
    fn forge_event_feed_is_paginated_append_stable_snapshot_pinnable_and_durable() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = Scratch::new();
            let (mut node, _) = OneNode::init(scratch.config(format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();

            let opened = publish(&node, &open(), "open");
            let comment = change(
                1,
                IssueAction::Comment {
                    body: "first comment".into(),
                },
            );
            let commented = publish(&node, &comment, "comment");

            let first = page(&node, None, 1, None).unwrap();
            assert_eq!(first.events.len(), 1);
            assert_eq!(first.events[0].tx_id, opened.0);
            assert!(matches!(
                first.events[0].event.payload,
                ForgeEventPayload::IssueChangedNative(ref change)
                    if matches!(change.action, IssueAction::Open { .. })
            ));
            let first_cursor = first.events[0].cursor;
            assert_eq!(first.next_after, Some(first_cursor));

            let second = page(
                &node,
                Some(coordinates(first_cursor)),
                1,
                Some(first.source_head),
            )
            .unwrap();
            assert_eq!(second.events.len(), 1);
            assert_eq!(second.events[0].tx_id, commented.0);
            assert!(matches!(
                second.events[0].event.payload,
                ForgeEventPayload::IssueChangedNative(ref change)
                    if matches!(change.action, IssueAction::Comment { .. })
            ));
            assert!(second.next_after.is_none());
            let second_cursor = second.events[0].cursor;

            assert_eq!(publish(&node, &comment, "comment"), commented);
            assert!(
                page(&node, Some(coordinates(second_cursor)), 10, None)
                    .unwrap()
                    .events
                    .is_empty()
            );

            let closed = publish(&node, &change(2, IssueAction::Close), "close");
            assert!(matches!(
                page(
                    &node,
                    Some(coordinates(second_cursor)),
                    10,
                    Some(first.source_head)
                ),
                Err(ForgeEventReadRefusal::SnapshotMoved)
            ));
            let advanced = page(&node, Some(coordinates(second_cursor)), 10, None).unwrap();
            assert_eq!(advanced.events.len(), 1);
            assert_eq!(advanced.events[0].tx_id, closed.0);
            assert!(matches!(
                advanced.events[0].event.payload,
                ForgeEventPayload::IssueChangedNative(ref change)
                    if matches!(change.action, IssueAction::Close)
            ));
            assert!(advanced.events[0].cursor > second_cursor);
            assert!(advanced.next_after.is_none());

            assert!(matches!(
                page(
                    &node,
                    Some((first_cursor.repository_sequence, u32::MAX)),
                    10,
                    None,
                ),
                Err(ForgeEventReadRefusal::Admission(_))
            ));
            assert!(matches!(
                page(&node, Some((0, 0)), 10, None),
                Err(ForgeEventReadRefusal::InvalidCursor)
            ));

            let last_cursor = advanced.events[0].cursor;
            node.shutdown().unwrap();
            let mut reopened = OneNode::open_existing(scratch.config(format)).unwrap();
            reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
            let replay = page(&reopened, Some(coordinates(first_cursor)), 10, None).unwrap();
            assert_eq!(replay.events.len(), 2);
            assert_eq!(replay.events[0].cursor, second_cursor);
            assert_eq!(replay.events[1].cursor, last_cursor);
            assert_eq!(replay.events[0].tx_id, commented.0);
            assert_eq!(replay.events[1].tx_id, closed.0);
            assert!(
                page(&reopened, Some(coordinates(last_cursor)), 10, None)
                    .unwrap()
                    .events
                    .is_empty()
            );
            reopened.shutdown().unwrap();
        }
    }
}
