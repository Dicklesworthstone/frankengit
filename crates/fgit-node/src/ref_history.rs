//! Decision-derived, read-only history of one exact direct reference.
//!
//! Entries are rebuilt from authenticated per-RCR ref states, never local Git
//! logs or a mutable projection database. This is a bounded native safety view,
//! not Git's reflog selector, expiration, or object-retention protocol.

use std::fmt::{self, Display, Formatter};

use fgit_admission::{CanonicalRefDelta, CanonicalRefState, ref_state_root};
use fgit_authority::{
    AsyncAuthorityStore, ImmutableRead, read_repository_incarnation_configuration_async,
};
use fgit_chronicle::{HistoryStep, HistoryStepRefusal, read_history_step_async};
use fgit_codec::{DecodeLimits, decode_body};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{
    DecisionOutcome, DecisionSequence, Digest, GitHashAlgorithm, GitOid, HeadGeneration, RefName,
    RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId, RepositoryIncarnationId,
    RepositorySequence, RootLayoutVersion, TxId,
};
use fgit_wire::visibility::RefVisibility;

use crate::{
    ADMISSION_REF_DELTA_KEY_PREFIX, ADMISSION_REF_STATE_KEY_PREFIX,
    AdmissionMaterializationRefusal, MaterializedAdmission, NodeRefusal, NodeRequestContext,
    OneNode, admission_immutable_key, require_authenticated_head_layout,
};

/// Maximum number of changes returned by one read.
pub const MAX_PAGE_ENTRIES: u16 = 100;
/// Every predecessor edge, including capsules and skipped cursor prefixes, counts.
pub const MAX_HISTORY_EDGES: usize = 4096;
/// Terminal decisions, including refusals and skipped cursor prefixes, count.
pub const MAX_HISTORY_DECISIONS: usize = 65_536;
/// Cumulative canonical ref-state bytes decoded after selecting current authority.
pub const MAX_REF_STATE_BYTES: usize = 64 * 1024 * 1024;

/// Work limits may narrow, but never widen, the native read profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefHistoryLimits {
    pub history_edges: usize,
    pub decisions: usize,
    pub ref_state_bytes: usize,
}

impl Default for RefHistoryLimits {
    fn default() -> Self {
        Self {
            history_edges: MAX_HISTORY_EDGES,
            decisions: MAX_HISTORY_DECISIONS,
            ref_state_bytes: MAX_REF_STATE_BYTES,
        }
    }
}

/// An exact-name query. A noninitial cursor must retain its original authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefHistoryQuery {
    pub limit: u16,
    /// Exclusive decision position, not an offset or wall-clock time.
    pub before_decision: Option<DecisionSequence>,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub limits: RefHistoryLimits,
}

impl Default for RefHistoryQuery {
    fn default() -> Self {
        Self {
            limit: 50,
            before_decision: None,
            expected_head: None,
            limits: RefHistoryLimits::default(),
        }
    }
}

/// One committed change. Absence is explicit for creation and deletion.
/// Source positions identify canonical decisions, not a Git commit's parents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefHistoryEntry {
    pub decision_sequence: DecisionSequence,
    pub repository_sequence: RepositorySequence,
    pub repository_commit_id: RepositoryCommitId,
    pub tx_id: TxId,
    pub old: Option<GitOid>,
    pub new: Option<GitOid>,
}

/// A complete page at one current authority observation, newest change first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefHistoryPage {
    pub source_head: RepositoryAuthorityHeadId,
    pub source_generation: HeadGeneration,
    pub repository_id: RepositoryId,
    pub repository_incarnation_id: RepositoryIncarnationId,
    pub object_format: GitHashAlgorithm,
    pub reference: RefName,
    pub entries: Vec<RefHistoryEntry>,
    /// Continue strictly before this position with the same source head.
    /// This signals unexamined history, not a promise of another matching row.
    pub next_before_decision: Option<DecisionSequence>,
    /// The requested visible history was exhausted. Hidden and never-existing
    /// refs both return an empty complete page without disclosing existence.
    pub history_complete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefHistoryBound {
    HistoryEdges,
    Decisions,
    RefStateBytes,
}

#[derive(Debug)]
pub enum RefHistoryRefusal {
    InvalidQuery(&'static str),
    BoundExceeded(RefHistoryBound),
    Cancelled,
    SnapshotChanged,
    InconsistentHistory(&'static str),
    Cell(CellRefusal),
    Materialization(Box<AdmissionMaterializationRefusal>),
    History(Box<HistoryStepRefusal>),
    CurrentAuthority(Box<NodeRefusal>),
}

impl Display for RefHistoryRefusal {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuery(detail) => write!(out, "invalid_ref_history_query: {detail}"),
            Self::BoundExceeded(bound) => write!(out, "ref_history_limit_exceeded: {bound:?}"),
            Self::Cancelled => out.write_str("ref_history_cancelled"),
            Self::SnapshotChanged => {
                out.write_str("ref_history_snapshot_changed: restart the read")
            }
            Self::InconsistentHistory(field) => {
                write!(out, "ref_history_evidence_mismatch: {field}")
            }
            Self::Cell(error) => Display::fmt(error, out),
            Self::Materialization(error) => Display::fmt(error, out),
            Self::History(error) => Display::fmt(error, out),
            Self::CurrentAuthority(error) => Display::fmt(error, out),
        }
    }
}

impl std::error::Error for RefHistoryRefusal {}

fn materialization(error: AdmissionMaterializationRefusal) -> RefHistoryRefusal {
    match error {
        AdmissionMaterializationRefusal::Cancelled => RefHistoryRefusal::Cancelled,
        error => RefHistoryRefusal::Materialization(Box::new(error)),
    }
}

fn live(request: &NodeRequestContext) -> Result<(), RefHistoryRefusal> {
    if request.is_live() {
        Ok(())
    } else {
        Err(RefHistoryRefusal::Cancelled)
    }
}

fn validate_query(reference: &RefName, query: RefHistoryQuery) -> Result<(), RefHistoryRefusal> {
    if !reference.as_bytes().starts_with(b"refs/") {
        return Err(RefHistoryRefusal::InvalidQuery(
            "a full direct refs/ name is required",
        ));
    }
    if !(1..=MAX_PAGE_ENTRIES).contains(&query.limit) {
        return Err(RefHistoryRefusal::InvalidQuery("page limit must be 1..100"));
    }
    if query.before_decision.is_some() && query.expected_head.is_none() {
        return Err(RefHistoryRefusal::InvalidQuery(
            "continuation requires the original snapshot",
        ));
    }
    if !(1..=MAX_HISTORY_EDGES).contains(&query.limits.history_edges)
        || !(1..=MAX_HISTORY_DECISIONS).contains(&query.limits.decisions)
        || !(1..=MAX_REF_STATE_BYTES).contains(&query.limits.ref_state_bytes)
    {
        return Err(RefHistoryRefusal::InvalidQuery(
            "work limits must fit the bounded read profile",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct ReadBudget {
    edges: usize,
    decisions: usize,
    ref_state_bytes: usize,
    // Reversing adjacent RCRs reuses the previous old state as the next new
    // state. Only one verified tip is retained, never a mutable ref authority.
    cached_tip: Option<(Digest, RootLayoutVersion, Option<GitOid>)>,
    cached_layout: Option<(Digest, RootLayoutVersion)>,
}

impl OneNode {
    /// Read a bounded, deterministic safety history for one exact direct ref.
    ///
    /// The embedding boundary must authenticate repository read access and
    /// supply its disclosure policy. Caller policy can only narrow the current
    /// canonical hidden-ref rules; historical policy never restores access.
    /// Missing bodies, invalid commitments, incarnation changes, exhausted work,
    /// cancellation, and authority movement refuse the entire page.
    ///
    /// Every committed RCR is considered separately, including changes within
    /// one decision batch. Refusal-only decisions, capsules, and unchanged tips
    /// produce no row. An import appears as the importing native decision;
    /// external Git reflog files are not imported or inferred.
    pub async fn ref_history_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        reference: &RefName,
        query: RefHistoryQuery,
    ) -> Result<RefHistoryPage, RefHistoryRefusal> {
        validate_query(reference, query)?;
        live(request)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(RefHistoryRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(materialization)?;
        live(request)?;
        if query
            .expected_head
            .is_some_and(|head| head != selected.basis().id())
        {
            return Err(RefHistoryRefusal::SnapshotChanged);
        }
        let mut budget = ReadBudget::default();
        // Validate the incarnation even for an empty or hidden-ref page. An
        // already-open owner must not relabel a replacement incarnation's data.
        self.ref_history_layout_in(
            request,
            selected.basis().body().configuration_root,
            &mut budget,
        )
        .await?;
        let mut page = RefHistoryPage {
            source_head: selected.basis().id(),
            source_generation: selected.basis().generation(),
            repository_id: self.repository_id(),
            repository_incarnation_id: self.repository_incarnation_id(),
            object_format: self.object_format(),
            reference: reference.clone(),
            entries: Vec::with_capacity(usize::from(query.limit)),
            next_before_decision: None,
            history_complete: true,
        };
        if !visibility.hides(reference.as_bytes())
            && !selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            self.read_ref_history_page_in(
                request,
                &selected,
                reference,
                query,
                &mut budget,
                &mut page,
            )
            .await?;
        }
        self.ensure_ref_history_current_in(request, &selected)
            .await?;
        Ok(page)
    }

    async fn ensure_ref_history_current_in(
        &self,
        request: &NodeRequestContext,
        selected: &MaterializedAdmission,
    ) -> Result<(), RefHistoryRefusal> {
        // This is an observation, not a lock. No part of a historical page is
        // returned if current policy/authority changed during its reconstruction.
        live(request)?;
        let current = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|error| RefHistoryRefusal::CurrentAuthority(Box::new(error)))?;
        live(request)?;
        if current.receipt() != selected.authenticated().receipt() {
            return Err(RefHistoryRefusal::SnapshotChanged);
        }
        Ok(())
    }

    async fn read_ref_history_page_in(
        &self,
        request: &NodeRequestContext,
        selected: &MaterializedAdmission,
        reference: &RefName,
        query: RefHistoryQuery,
        budget: &mut ReadBudget,
        page: &mut RefHistoryPage,
    ) -> Result<(), RefHistoryRefusal> {
        let mut successor = selected.basis().body().clone();
        let cancelled = || !request.is_live();
        loop {
            live(request)?;
            let step = read_history_step_async(
                &self.authority,
                request.authority(),
                &successor,
                &mut budget.edges,
                query.limits.history_edges,
                &cancelled,
            )
            .await
            .map_err(|error| match error {
                HistoryStepRefusal::Cancelled => RefHistoryRefusal::Cancelled,
                HistoryStepRefusal::BoundExceeded { .. } => {
                    RefHistoryRefusal::BoundExceeded(RefHistoryBound::HistoryEdges)
                }
                error => RefHistoryRefusal::History(Box::new(error)),
            })?;
            let (predecessor, batch) = match step {
                HistoryStep::Genesis => return Ok(()),
                HistoryStep::Checkpoint { predecessor, .. } => {
                    successor = predecessor.body().clone();
                    continue;
                }
                HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
            };
            budget.decisions = budget
                .decisions
                .checked_add(batch.decisions.len())
                .filter(|count| *count <= query.limits.decisions)
                .ok_or(RefHistoryRefusal::BoundExceeded(RefHistoryBound::Decisions))?;
            if batch
                .committed_rcrs
                .last()
                .is_some_and(|record| record.resulting_ref_root != successor.ref_root)
            {
                return Err(RefHistoryRefusal::InconsistentHistory("last RCR ref root"));
            }
            let successor_layout = self
                .ref_history_layout_in(request, successor.configuration_root, budget)
                .await?;
            let layout = self
                .ref_history_layout_in(request, predecessor.body().configuration_root, budget)
                .await?;
            if layout != successor_layout {
                return Err(RefHistoryRefusal::InconsistentHistory(
                    "unsupported ref-layout transition",
                ));
            }
            // The shared edge verifier has already bound each committed
            // decision to the corresponding RCR in this exact order.
            if batch
                .committed_rcrs
                .iter()
                .any(|record| record.repository_id != self.repository_id())
            {
                return Err(RefHistoryRefusal::InconsistentHistory("RCR repository"));
            }
            let committed = batch
                .decisions
                .iter()
                .filter_map(|decision| match decision.outcome {
                    DecisionOutcome::Committed {
                        repository_commit_id,
                    } => Some((decision, repository_commit_id)),
                    DecisionOutcome::Refused { .. } => None,
                });
            if batch.committed_rcrs.len() > 1 {
                let mut running_tip = self
                    .ref_history_tip_in(
                        request,
                        reference,
                        predecessor.body().ref_root,
                        layout,
                        query.limits,
                        budget,
                    )
                    .await?;
                let mut transitions = Vec::with_capacity(batch.committed_rcrs.len());
                for (index, record) in batch.committed_rcrs.iter().enumerate() {
                    live(request)?;
                    let previous_root = if index == 0 {
                        predecessor.body().ref_root
                    } else {
                        batch.committed_rcrs[index - 1].resulting_ref_root
                    };
                    let new_tip = if previous_root == record.resulting_ref_root {
                        running_tip
                    } else if let Some(delta) = self
                        .ref_history_delta_in(
                            request,
                            record.ref_delta_root,
                            query.limits,
                            budget,
                        )
                        .await?
                    {
                        let tip = match delta.changes().get(reference) {
                            Some(&value) => value,
                            None => running_tip,
                        };
                        if tip.is_some_and(|oid| oid.algorithm() != self.object_format()) {
                            return Err(RefHistoryRefusal::InconsistentHistory(
                                "native object format",
                            ));
                        }
                        tip
                    } else {
                        self.ref_history_tip_in(
                            request,
                            reference,
                            record.resulting_ref_root,
                            layout,
                            query.limits,
                            budget,
                        )
                        .await?
                    };
                    transitions.push((running_tip, new_tip));
                    running_tip = new_tip;
                }
                let final_tip = self
                    .ref_history_tip_in(
                        request,
                        reference,
                        successor.ref_root,
                        layout,
                        query.limits,
                        budget,
                    )
                    .await?;
                if running_tip != final_tip {
                    return Err(RefHistoryRefusal::InconsistentHistory(
                        "microbatch ref-delta transition",
                    ));
                }
                for ((record, (old, new)), (decision, record_id)) in batch
                    .committed_rcrs
                    .iter()
                    .zip(transitions)
                    .rev()
                    .zip(committed.rev())
                {
                    live(request)?;
                    if query
                        .before_decision
                        .is_some_and(|before| decision.decision_sequence >= before)
                    {
                        continue;
                    }
                    if old == new {
                        continue;
                    }
                    page.entries.push(RefHistoryEntry {
                        decision_sequence: decision.decision_sequence,
                        repository_sequence: record.repository_sequence,
                        repository_commit_id: record_id,
                        tx_id: record.tx_id,
                        old,
                        new,
                    });
                    if page.entries.len() == usize::from(query.limit) {
                        page.next_before_decision = Some(decision.decision_sequence);
                        page.history_complete = false;
                        return Ok(());
                    }
                }
                successor = predecessor.body().clone();
                continue;
            }
            for ((index, record), (decision, record_id)) in batch
                .committed_rcrs
                .iter()
                .enumerate()
                .rev()
                .zip(committed.rev())
            {
                live(request)?;
                if query
                    .before_decision
                    .is_some_and(|before| decision.decision_sequence >= before)
                {
                    continue;
                }
                let previous_root = if index == 0 {
                    predecessor.body().ref_root
                } else {
                    batch.committed_rcrs[index - 1].resulting_ref_root
                };
                if previous_root == record.resulting_ref_root {
                    continue;
                }
                let new = self
                    .ref_history_tip_in(
                        request,
                        reference,
                        record.resulting_ref_root,
                        layout,
                        query.limits,
                        budget,
                    )
                    .await?;
                let old = self
                    .ref_history_tip_in(
                        request,
                        reference,
                        previous_root,
                        layout,
                        query.limits,
                        budget,
                    )
                    .await?;
                if old == new {
                    continue;
                }
                page.entries.push(RefHistoryEntry {
                    decision_sequence: decision.decision_sequence,
                    repository_sequence: record.repository_sequence,
                    repository_commit_id: record_id,
                    tx_id: record.tx_id,
                    old,
                    new,
                });
                if page.entries.len() == usize::from(query.limit) {
                    page.next_before_decision = Some(decision.decision_sequence);
                    page.history_complete = false;
                    return Ok(());
                }
            }
            successor = predecessor.body().clone();
        }
    }

    async fn ref_history_layout_in(
        &self,
        request: &NodeRequestContext,
        root: Digest,
        budget: &mut ReadBudget,
    ) -> Result<RootLayoutVersion, RefHistoryRefusal> {
        live(request)?;
        if let Some((cached, layout)) = budget.cached_layout
            && cached == root
        {
            return Ok(layout);
        }
        let configuration = read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &root,
        )
        .await
        .map_err(|error| {
            materialization(AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                error,
            )))
        })?;
        live(request)?;
        if configuration.repository_incarnation_id != self.repository_incarnation_id()
            || configuration.object_format != self.object_format()
        {
            return Err(RefHistoryRefusal::InconsistentHistory(
                "repository incarnation or object format",
            ));
        }
        require_authenticated_head_layout(configuration.root_layout).map_err(materialization)?;
        budget.cached_layout = Some((root, configuration.root_layout));
        Ok(configuration.root_layout)
    }

    async fn ref_history_tip_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        root: Digest,
        layout: RootLayoutVersion,
        limits: RefHistoryLimits,
        budget: &mut ReadBudget,
    ) -> Result<Option<GitOid>, RefHistoryRefusal> {
        live(request)?;
        if let Some((cached, cached_layout, tip)) = budget.cached_tip
            && cached == root
            && cached_layout == layout
        {
            return Ok(tip);
        }
        let key =
            admission_immutable_key(ADMISSION_REF_STATE_KEY_PREFIX, self.repository_id(), root)
                .map_err(|error| materialization(AdmissionMaterializationRefusal::Key(error)))?;
        let read = AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &key)
            .await
            .map_err(|error| materialization(AdmissionMaterializationRefusal::Authority(error)))?;
        live(request)?;
        let ImmutableRead::Present(frame) = read else {
            return Err(materialization(
                AdmissionMaterializationRefusal::ImmutableAbsent(root),
            ));
        };
        budget.ref_state_bytes = budget
            .ref_state_bytes
            .checked_add(frame.len())
            .filter(|count| *count <= limits.ref_state_bytes)
            .ok_or(RefHistoryRefusal::BoundExceeded(
                RefHistoryBound::RefStateBytes,
            ))?;
        let state =
            decode_body::<CanonicalRefState>(&frame, DecodeLimits::DEFAULT).map_err(|error| {
                materialization(AdmissionMaterializationRefusal::CanonicalFrame(error))
            })?;
        let observed = ref_state_root(layout, &state).map_err(|error| {
            materialization(AdmissionMaterializationRefusal::CanonicalRoot(error))
        })?;
        live(request)?;
        if observed != root {
            return Err(RefHistoryRefusal::InconsistentHistory(
                "ref-state commitment",
            ));
        }
        let tip = state.refs().get(reference).copied();
        if tip.is_some_and(|oid| oid.algorithm() != self.object_format()) {
            return Err(RefHistoryRefusal::InconsistentHistory(
                "native object format",
            ));
        }
        budget.cached_tip = Some((root, layout, tip));
        Ok(tip)
    }

    async fn ref_history_delta_in(
        &self,
        request: &NodeRequestContext,
        root: Digest,
        limits: RefHistoryLimits,
        budget: &mut ReadBudget,
    ) -> Result<Option<CanonicalRefDelta>, RefHistoryRefusal> {
        live(request)?;
        let key =
            admission_immutable_key(ADMISSION_REF_DELTA_KEY_PREFIX, self.repository_id(), root)
                .map_err(|error| materialization(AdmissionMaterializationRefusal::Key(error)))?;
        let read = AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &key)
            .await
            .map_err(|error| materialization(AdmissionMaterializationRefusal::Authority(error)))?;
        live(request)?;
        let ImmutableRead::Present(frame) = read else {
            return Ok(None);
        };
        budget.ref_state_bytes = budget
            .ref_state_bytes
            .checked_add(frame.len())
            .filter(|count| *count <= limits.ref_state_bytes)
            .ok_or(RefHistoryRefusal::BoundExceeded(
                RefHistoryBound::RefStateBytes,
            ))?;
        let delta =
            decode_body::<CanonicalRefDelta>(&frame, DecodeLimits::DEFAULT).map_err(|error| {
                materialization(AdmissionMaterializationRefusal::CanonicalFrame(error))
            })?;
        let observed = delta.root().map_err(|error| {
            materialization(AdmissionMaterializationRefusal::CanonicalRoot(error))
        })?;
        live(request)?;
        if observed != root {
            return Err(RefHistoryRefusal::InconsistentHistory(
                "ref-delta commitment",
            ));
        }
        Ok(Some(delta))
    }
}

#[cfg(test)]
mod tests;
