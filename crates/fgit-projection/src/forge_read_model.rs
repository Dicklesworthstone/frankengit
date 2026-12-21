//! Persistent watermark-bound SQLite read model for canonical issues and PRs
//! (`frankengit-root-doctrine-x2mv.4.7`).
//!
//! Serves `fg issue list`, `fg pr list`, HTTP `/issues`, and HTTP `/api/v1/pulls`
//! without replaying total repository event history on a watermark hit.
//! Filtered PR pages may examine more candidates than they return.
//! - Canonical authority lives exclusively in `RepositoryAuthorityHead` and the
//!   immutable decision stream.
//! - This read model is pinned to one exact
//!   `(repository_id, authority_head, authority_generation, forge_position_root, outbox_root)`
//!   watermark and is atomically rebuildable from scratch at any time.
//! - Incremental maintenance and full rebuild share the exact same pure reducer
//!   [`ForgeReadModelState::apply_event`], guaranteeing byte-identical state.
//! - Authorization / visibility predicates ALWAYS execute before any projected
//!   row is disclosed.
//!
//! # Closed Tie-Break Policy
//! Recorded in [`FORGE_READ_MODEL_TIE_BREAK_POLICY`]:
//! - Issues: `IssueNumber` ascending (`u64`), cursor `number > after`.
//! - Pull requests: `PullRequestNumber` ascending (`u64`), cursor `number > after`;
//!   label AND-filters and caller ref-visibility predicates run BEFORE page limits.
//! - Events within any aggregate fold in contiguous `AggregateVersion` ascending.
//! - Labels: UTF-8 lexicographic byte order (unique).
//! - Assignees: raw 16-byte `PrincipalId` ascending (unique).
//! - Cross-references: `CrossReferenceTarget` canonical variant/id order (unique).

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::path::Path;

use asupersync::Cx;
use fgit_codec::{CodecRefusal, DecodeLimits, Decoder, Encoder, decode_body, encode_body};
use fgit_crypto::sha256_digest;
use fgit_forge::event::issue::{
    CrossReferenceEdge, CrossReferenceTarget, IssueSnapshot, IssueState, apply_event as apply_issue,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestData};
use fgit_forge::event::pull_request_labels::{selected_labels, validate_labels};
use fgit_forge::{
    AggregateId, AggregateVersion, DiscussionNumber, ForgeEvent, ForgeEventPayload, IssueNumber,
    MilestoneNumber, PullRequestNumber,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, HeadGeneration, PrincipalId,
    RefName, RefusalCode, RepositoryAuthorityHeadId, RepositoryId,
};
use sqlmodel_core::{Connection, Row, TransactionMode, TransactionOps, TransactionOptions, Value};
use sqlmodel_frankensqlite::{FrankenConnection, FrankenTransaction};

use crate::session::{ProjectionError, flatten};

/// Generation 1 could count unrelated events during incremental catch-up.
/// Rebuild that disposable image once so its digest agrees with a cold fold.
pub const FORGE_READ_MODEL_SCHEMA_GENERATION: u32 = 2;

/// Recorded closed tie-break policy shared by incremental sync, full rebuild,
/// pagination, and canonical byte-equality verification.
pub const FORGE_READ_MODEL_TIE_BREAK_POLICY: &str = "issues:number_asc;pull_requests:number_asc;events_per_aggregate:version_asc;labels:utf8_byte_asc;assignees:principal_raw_bytes_asc;cross_references:target_variant_then_id_asc;reviews:pr_number_asc_then_reviewer_raw_bytes_asc";

const STATE_CANONICAL_DOMAIN: &[u8] = b"frankengit/projection/forge-read-model/v1\0";
const SCAN_CHUNK_ROWS: i64 = 256;
const CANCEL_CHECK_STRIDE: usize = 64;
const SELECT_WATERMARK: &str = "SELECT repository_id, authority_head, authority_generation, \
    forge_position_root, outbox_root, schema_generation, events_applied \
    FROM fgit_forge_rm_watermark WHERE singleton = 1";

// Native list bounds, including candidates rejected by PR visibility/labels.
const MAX_PAGE: u16 = 100;
const MAX_SCAN_ROWS: usize = 65_536;
const MAX_SCAN_BYTES: usize = 128 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 32 * 1024 * 1024;

/// Typed errors emitted by [`ForgeReadModelStore`].
#[derive(Debug)]
pub enum ForgeReadModelError {
    /// Underlying `sqlmodel-frankensqlite` / transaction error.
    Storage(ProjectionError),
    /// Canonical body encode/decode failure on a stored or offered event frame.
    Codec(CodecRefusal),
    /// Event stream violated canonical aggregate transition rules.
    ForgeRefusal(RefusalCode),
    /// Stored SQLite row failed schema/integrity decoding.
    CorruptStore(String),
    /// Stored schema generation disagrees with [`FORGE_READ_MODEL_SCHEMA_GENERATION`].
    SchemaGenerationMismatch { stored: u32, expected: u32 },
    /// Stored watermark did not match the caller's exact authority head.
    WatermarkMismatch,
    /// Cooperative cancellation was observed before completion.
    Cancelled,
}

impl fmt::Display for ForgeReadModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(err) => write!(f, "forge read model storage error: {err}"),
            Self::Codec(err) => write!(f, "forge read model codec error: {err}"),
            Self::ForgeRefusal(code) => write!(f, "forge read model event refusal: {code:?}"),
            Self::CorruptStore(msg) => write!(f, "forge read model corrupt store: {msg}"),
            Self::SchemaGenerationMismatch { stored, expected } => write!(
                f,
                "forge read model schema mismatch: stored={stored} expected={expected}"
            ),
            Self::WatermarkMismatch => f.write_str("forge read model watermark mismatch"),
            Self::Cancelled => f.write_str("forge read model operation cancelled"),
        }
    }
}

impl std::error::Error for ForgeReadModelError {}

impl From<ProjectionError> for ForgeReadModelError {
    fn from(value: ProjectionError) -> Self {
        match value {
            ProjectionError::Cancelled { .. } => Self::Cancelled,
            other => Self::Storage(other),
        }
    }
}

impl From<CodecRefusal> for ForgeReadModelError {
    fn from(value: CodecRefusal) -> Self {
        Self::Codec(value)
    }
}

/// Exact authority position pinned by the persisted forge read model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForgeReadModelWatermark {
    pub repository_id: RepositoryId,
    pub authority_head: RepositoryAuthorityHeadId,
    pub authority_generation: HeadGeneration,
    pub forge_position_root: Digest,
    pub outbox_root: Digest,
    pub schema_generation: u32,
    /// Number of issue, PR and PR-label events folded through this head.
    pub events_applied: u64,
}

/// Complete projected PR row matching `fgit_admission::merge::native::pull_request::PullRequestView`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedPullRequestRow {
    pub number: PullRequestNumber,
    pub event: ForgeEvent,
    pub data: Option<PullRequestData>,
    pub opened_by: Option<PrincipalId>,
    pub last_metadata_actor: Option<PrincipalId>,
    pub labels: Vec<String>,
    pub labels_version: Option<AggregateVersion>,
    pub labels_actor: Option<PrincipalId>,
    /// Exact frame of the most recent `PullRequestChangedNative` event, kept so
    /// merged PRs preserve their full `PullRequestData` across SQLite round-trips.
    latest_metadata_event: Option<ForgeEvent>,
}

impl ProjectedPullRequestRow {
    /// Source and target ref names governing caller visibility.
    #[must_use]
    pub const fn visibility_refs(&self) -> Option<(&RefName, &RefName)> {
        match &self.event.payload {
            ForgeEventPayload::PullRequestChangedNative(change) => {
                Some((&change.data.source_ref, &change.data.target_ref))
            }
            ForgeEventPayload::MergeCommittedNative(merge) => {
                Some((&merge.source_ref, &merge.target_ref))
            }
            _ => None,
        }
    }
}

/// Bounded issue page served from one pinned watermark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedIssuePage {
    pub source_head: RepositoryAuthorityHeadId,
    pub issues: Vec<IssueSnapshot>,
    pub next_after: Option<u64>,
}

/// Bounded pull-request page served from one pinned watermark after visibility
/// and label filtering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedPullRequestPage {
    pub source_head: RepositoryAuthorityHeadId,
    pub pull_requests: Vec<ProjectedPullRequestRow>,
    pub next_after: Option<u64>,
}

/// Pure deterministic in-memory state shared verbatim by incremental delta
/// application and full rebuild from the canonical decision stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForgeReadModelState {
    pub issues: BTreeMap<IssueNumber, IssueSnapshot>,
    pub pull_requests: BTreeMap<PullRequestNumber, ProjectedPullRequestRow>,
    /// Tracks PR label aggregates that arrived before or alongside a PR row.
    pending_pr_labels: BTreeMap<PullRequestNumber, (Vec<String>, AggregateVersion, PrincipalId)>,
}

impl ForgeReadModelState {
    /// Creates an empty forge read-model state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one canonical [`ForgeEvent`] into the deterministic aggregate state.
    ///
    /// # Errors
    ///
    /// Refuses non-contiguous versions, conflicting openers, or illegal issue/PR
    /// state transitions.
    pub fn apply_event(&mut self, event: &ForgeEvent) -> Result<(), RefusalCode> {
        match (event.aggregate, &event.payload) {
            (AggregateId::Issue(number), ForgeEventPayload::IssueChangedNative(_)) => {
                let next = apply_issue(self.issues.get(&number), event)?;
                self.issues.insert(number, next);
                Ok(())
            }
            (
                AggregateId::PullRequest(number),
                ForgeEventPayload::PullRequestChangedNative(change),
            ) => {
                if let Some(existing) = self.pull_requests.get_mut(&number) {
                    if !existing
                        .event
                        .version
                        .is_immediate_predecessor_of(event.version)
                    {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    if change.action == PullRequestAction::Open {
                        if let Some(prev_opener) = existing.opened_by
                            && prev_opener != change.actor
                        {
                            return Err(RefusalCode::EvidenceInvalid);
                        }
                        existing.opened_by = Some(change.actor);
                    }
                    existing.event = event.clone();
                    existing.data = Some(change.data.clone());
                    existing.last_metadata_actor = Some(change.actor);
                    existing.latest_metadata_event = Some(event.clone());
                } else {
                    if event.version != AggregateVersion::FIRST
                        || change.action != PullRequestAction::Open
                    {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    let (labels, labels_version, labels_actor) =
                        self.pending_pr_labels.remove(&number).map_or_else(
                            || (Vec::new(), None, None),
                            |(l, v, a)| (l, Some(v), Some(a)),
                        );
                    self.pull_requests.insert(
                        number,
                        ProjectedPullRequestRow {
                            number,
                            event: event.clone(),
                            data: Some(change.data.clone()),
                            opened_by: Some(change.actor),
                            last_metadata_actor: Some(change.actor),
                            labels,
                            labels_version,
                            labels_actor,
                            latest_metadata_event: Some(event.clone()),
                        },
                    );
                }
                Ok(())
            }
            (AggregateId::PullRequest(number), ForgeEventPayload::MergeCommittedNative(merge)) => {
                if let Some(existing) = self.pull_requests.get_mut(&number) {
                    if !existing
                        .event
                        .version
                        .is_immediate_predecessor_of(event.version)
                    {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    if let Some(data) = &existing.data
                        && !data.matches_merge(merge)
                    {
                        return Err(RefusalCode::EvidenceInvalid);
                    }
                    existing.event = event.clone();
                } else {
                    if event.version != AggregateVersion::FIRST {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    if self.pending_pr_labels.contains_key(&number) {
                        return Err(RefusalCode::EvidenceInvalid);
                    }
                    self.pull_requests.insert(
                        number,
                        ProjectedPullRequestRow {
                            number,
                            event: event.clone(),
                            data: None,
                            opened_by: None,
                            last_metadata_actor: None,
                            labels: Vec::new(),
                            labels_version: None,
                            labels_actor: None,
                            latest_metadata_event: None,
                        },
                    );
                }
                Ok(())
            }
            (
                AggregateId::PullRequestLabels(number),
                ForgeEventPayload::PullRequestLabelsChangedNative(_)
                | ForgeEventPayload::PullRequestLabelsAddedNative(_),
            ) => {
                let (actor, labels) =
                    selected_labels(&event.payload).ok_or(RefusalCode::EvidenceInvalid)?;
                if let Some(existing) = self.pull_requests.get_mut(&number) {
                    if existing.data.is_none() {
                        return Err(RefusalCode::EvidenceInvalid);
                    }
                    if let Some(prev_ver) = existing.labels_version {
                        if !prev_ver.is_immediate_predecessor_of(event.version) {
                            return Err(RefusalCode::EvidenceStale);
                        }
                    } else if event.version != AggregateVersion::FIRST {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    existing.labels = labels.to_vec();
                    existing.labels_version = Some(event.version);
                    existing.labels_actor = Some(actor);
                } else {
                    if let Some((_, prev_ver, _)) = self.pending_pr_labels.get(&number) {
                        if !prev_ver.is_immediate_predecessor_of(event.version) {
                            return Err(RefusalCode::EvidenceStale);
                        }
                    } else if event.version != AggregateVersion::FIRST {
                        return Err(RefusalCode::EvidenceStale);
                    }
                    self.pending_pr_labels
                        .insert(number, (labels.to_vec(), event.version, actor));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Canonical byte representation of `(watermark, issues, pull_requests)` in
    /// the closed total order recorded in [`FORGE_READ_MODEL_TIE_BREAK_POLICY`].
    pub fn canonical_bytes(
        &self,
        watermark: &ForgeReadModelWatermark,
    ) -> Result<Vec<u8>, CodecRefusal> {
        let mut out = Vec::new();
        out.extend_from_slice(STATE_CANONICAL_DOMAIN);
        write_watermark_bytes(&mut out, watermark);
        out.extend_from_slice(&(self.issues.len() as u64).to_be_bytes());
        for issue in self.issues.values() {
            let encoded = encode_issue_snapshot(issue)?;
            out.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
            out.extend_from_slice(&encoded);
        }
        out.extend_from_slice(&(self.pull_requests.len() as u64).to_be_bytes());
        for pr in self.pull_requests.values() {
            let encoded = encode_pr_row(pr)?;
            out.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }
}

/// Persistent SQLite-backed watermarked forge read model on `sqlmodel-frankensqlite`.
pub struct ForgeReadModelStore {
    conn: FrankenConnection,
    read_pin: Option<ForgeReadModelWatermark>,
}

impl ForgeReadModelStore {
    /// Opens or creates a persistent forge read-model database at `path`.
    pub async fn open(cx: &Cx, path: &Path) -> Result<Self, ForgeReadModelError> {
        check_live(cx)?;
        let path_str = path.to_str().ok_or_else(|| {
            ForgeReadModelError::CorruptStore("non-utf8 projection path".to_owned())
        })?;
        let conn = FrankenConnection::open_file(path_str)
            .map_err(|err| ForgeReadModelError::Storage(ProjectionError::Sql(err)))?;
        Self::initialize(cx, conn).await
    }

    /// Opens an in-memory database (intended for tests and differential checks).
    pub async fn open_in_memory(cx: &Cx) -> Result<Self, ForgeReadModelError> {
        check_live(cx)?;
        let conn = FrankenConnection::open_memory()
            .map_err(|err| ForgeReadModelError::Storage(ProjectionError::Sql(err)))?;
        Self::initialize(cx, conn).await
    }

    async fn initialize(cx: &Cx, conn: FrankenConnection) -> Result<Self, ForgeReadModelError> {
        let store = Self {
            conn,
            read_pin: None,
        };
        if let Err(error) = store.configure_and_install(cx).await {
            store.close(cx).await?;
            return Err(error);
        }
        Ok(store)
    }

    async fn configure_and_install(&self, cx: &Cx) -> Result<(), ForgeReadModelError> {
        // Best-effort WAL pragma for file-backed stores (no-op for :memory:).
        let _ = flatten(
            self.conn.execute(cx, "PRAGMA journal_mode=WAL", &[]).await,
            "forge_rm_pragma_wal",
        );
        let _ = flatten(
            self.conn
                .execute(cx, "PRAGMA synchronous=NORMAL", &[])
                .await,
            "forge_rm_pragma_sync",
        );
        for sql in install_statements() {
            check_live(cx)?;
            flatten(self.conn.execute(cx, sql, &[]).await, "forge_rm_install")?;
        }
        Ok(())
    }

    /// Loads the persisted watermark, if initialized.
    pub async fn load_watermark(
        &self,
        cx: &Cx,
    ) -> Result<Option<ForgeReadModelWatermark>, ForgeReadModelError> {
        check_live(cx)?;
        let row = flatten(
            self.conn.query_one(cx, SELECT_WATERMARK, &[]).await,
            "forge_rm_load_watermark",
        )?;
        row.as_ref().map(decode_watermark_row).transpose()
    }

    /// Require this exact watermark inside subsequent page and export transactions.
    /// A rebuild or delta does not move the pin. Callers must explicitly reselect it.
    pub fn pin_reads_to(&mut self, expected: ForgeReadModelWatermark) {
        self.read_pin = Some(expected);
    }

    // The node's file gate is process-local. Hold one database snapshot from
    // marker validation through the last filtered chunk, even for empty pages.
    async fn read_snapshot<T>(
        &self,
        cx: &Cx,
        expected_head: Option<RepositoryAuthorityHeadId>,
        read: impl AsyncFnOnce(
            &FrankenTransaction<'_>,
            ForgeReadModelWatermark,
        ) -> Result<T, ForgeReadModelError>,
    ) -> Result<T, ForgeReadModelError> {
        check_live(cx)?;
        let options = TransactionOptions::new().with_mode(TransactionMode::Deferred);
        let tx = flatten(
            self.conn.begin_with_options(cx, options).await,
            "forge_rm_read_begin",
        )?;
        let result = async {
            let wm = transaction_watermark(&tx, cx).await?;
            if expected_head.is_some_and(|head| wm.authority_head != head)
                || self.read_pin.is_some_and(|pin| wm != pin)
            {
                return Err(ForgeReadModelError::WatermarkMismatch);
            }
            read(&tx, wm).await
        }
        .await;
        flatten(tx.rollback(cx).await, "forge_rm_read_end")?;
        check_live(cx)?;
        result
    }

    /// Atomically replaces all derived issue/PR rows and the pinned watermark.
    pub async fn rebuild_from_state(
        &self,
        cx: &Cx,
        watermark: &ForgeReadModelWatermark,
        state: &ForgeReadModelState,
    ) -> Result<(), ForgeReadModelError> {
        check_live(cx)?;
        if !state.pending_pr_labels.is_empty() {
            return Err(ForgeReadModelError::ForgeRefusal(
                RefusalCode::EvidenceMissing,
            ));
        }
        let tx = flatten(self.conn.begin(cx).await, "forge_rm_rebuild_begin")?;
        let write_result: Result<(), ForgeReadModelError> = async {
            flatten(
                tx.execute(cx, "DELETE FROM fgit_forge_rm_issues", &[])
                    .await,
                "forge_rm_clear_issues",
            )?;
            flatten(
                tx.execute(cx, "DELETE FROM fgit_forge_rm_pull_requests", &[])
                    .await,
                "forge_rm_clear_prs",
            )?;
            flatten(
                tx.execute(cx, "DELETE FROM fgit_forge_rm_watermark", &[])
                    .await,
                "forge_rm_clear_watermark",
            )?;
            for (idx, (key, issue)) in state.issues.iter().enumerate() {
                if idx.is_multiple_of(CANCEL_CHECK_STRIDE) {
                    check_live(cx)?;
                }
                if *key != issue.number {
                    return Err(ForgeReadModelError::CorruptStore(
                        "issue key mismatch".into(),
                    ));
                }
                let encoded = encode_issue_snapshot(issue)?;
                let number = i64::try_from(issue.number.get())
                    .map_err(|_| ForgeReadModelError::CorruptStore("issue number > i64".into()))?;
                flatten(
                    tx.execute(
                        cx,
                        "INSERT INTO fgit_forge_rm_issues (number, version, state_tag, payload) \
                         VALUES (?1, ?2, ?3, ?4)",
                        &[
                            Value::BigInt(number),
                            Value::BigInt(i64::try_from(issue.version.get()).unwrap_or(i64::MAX)),
                            Value::Text(issue_state_tag(issue.state).to_owned()),
                            Value::Bytes(encoded),
                        ],
                    )
                    .await,
                    "forge_rm_insert_issue",
                )?;
            }
            for (idx, (key, pr)) in state.pull_requests.iter().enumerate() {
                if idx.is_multiple_of(CANCEL_CHECK_STRIDE) {
                    check_live(cx)?;
                }
                if *key != pr.number {
                    return Err(ForgeReadModelError::CorruptStore("PR key mismatch".into()));
                }
                let encoded = encode_pr_row(pr)?;
                let number = i64::try_from(pr.number.get())
                    .map_err(|_| ForgeReadModelError::CorruptStore("pr number > i64".into()))?;
                flatten(
                    tx.execute(
                        cx,
                        "INSERT INTO fgit_forge_rm_pull_requests (number, version, payload) \
                         VALUES (?1, ?2, ?3)",
                        &[
                            Value::BigInt(number),
                            Value::BigInt(
                                i64::try_from(pr.event.version.get()).unwrap_or(i64::MAX),
                            ),
                            Value::Bytes(encoded),
                        ],
                    )
                    .await,
                    "forge_rm_insert_pr",
                )?;
            }
            upsert_watermark(&tx, cx, watermark).await?;
            Ok(())
        }
        .await;
        match write_result {
            Ok(()) => {
                flatten(tx.commit(cx).await, "forge_rm_rebuild_commit")?;
                Ok(())
            }
            Err(err) => {
                flatten(tx.rollback(cx).await, "forge_rm_rebuild_rollback")?;
                Err(err)
            }
        }
    }

    /// Incrementally applies `events` on top of the exact persisted predecessor
    /// watermark in ONE atomic SQLite transaction, touching ONLY affected
    /// aggregate rows.
    pub async fn apply_incremental_events(
        &self,
        cx: &Cx,
        expected_predecessor_head: RepositoryAuthorityHeadId,
        next_watermark: &ForgeReadModelWatermark,
        events: &[ForgeEvent],
    ) -> Result<(), ForgeReadModelError> {
        check_live(cx)?;
        let tx = flatten(self.conn.begin(cx).await, "forge_rm_inc_begin")?;
        let apply_result: Result<(), ForgeReadModelError> = async {
            let current = transaction_watermark(&tx, cx).await?;
            if current.repository_id != next_watermark.repository_id
                || current.authority_head != expected_predecessor_head
                || current.authority_generation >= next_watermark.authority_generation
            {
                return Err(ForgeReadModelError::WatermarkMismatch);
            }

            let mut working = ForgeReadModelState::new();
            let mut touched_issues = std::collections::BTreeSet::new();
            let mut touched_prs = std::collections::BTreeSet::new();

            for (idx, event) in events.iter().enumerate() {
                if idx.is_multiple_of(CANCEL_CHECK_STRIDE) {
                    check_live(cx)?;
                }
                match event.aggregate {
                    AggregateId::Issue(num) => {
                        if touched_issues.insert(num) {
                            let n = i64::try_from(num.get()).map_err(|_| {
                                ForgeReadModelError::CorruptStore("issue number > i64".into())
                            })?;
                            if let Some(existing_row) = flatten(
                                tx.query_one(
                                    cx,
                                    "SELECT number, payload FROM fgit_forge_rm_issues WHERE number = ?1",
                                    &[Value::BigInt(n)],
                                )
                                .await,
                                "forge_rm_inc_read_issue",
                            )? {
                                working.issues.insert(num, stored_issue(&existing_row)?);
                            }
                        }
                    }
                    AggregateId::PullRequest(num) | AggregateId::PullRequestLabels(num)
                        if touched_prs.insert(num) =>
                    {
                        let n = i64::try_from(num.get()).map_err(|_| {
                            ForgeReadModelError::CorruptStore("pr number > i64".into())
                        })?;
                        if let Some(existing_row) = flatten(
                            tx.query_one(
                                cx,
                                "SELECT number, payload FROM fgit_forge_rm_pull_requests WHERE number = ?1",
                                &[Value::BigInt(n)],
                            )
                            .await,
                            "forge_rm_inc_read_pr",
                        )? {
                            working.pull_requests.insert(num, stored_pr(&existing_row)?);
                        }
                    }
                    _ => {}
                }
                working
                    .apply_event(event)
                    .map_err(ForgeReadModelError::ForgeRefusal)?;
            }

            if !working.pending_pr_labels.is_empty() {
                return Err(ForgeReadModelError::ForgeRefusal(RefusalCode::EvidenceMissing));
            }
            for num in touched_issues {
                if let Some(issue) = working.issues.get(&num) {
                    let encoded = encode_issue_snapshot(issue)?;
                    let n = i64::try_from(num.get()).map_err(|_| {
                        ForgeReadModelError::CorruptStore("issue number > i64".into())
                    })?;
                    flatten(
                        tx.execute(
                            cx,
                            "INSERT INTO fgit_forge_rm_issues (number, version, state_tag, payload) \
                             VALUES (?1, ?2, ?3, ?4) \
                             ON CONFLICT(number) DO UPDATE SET \
                             version = excluded.version, \
                             state_tag = excluded.state_tag, \
                             payload = excluded.payload",
                            &[
                                Value::BigInt(n),
                                Value::BigInt(
                                    i64::try_from(issue.version.get()).unwrap_or(i64::MAX),
                                ),
                                Value::Text(issue_state_tag(issue.state).to_owned()),
                                Value::Bytes(encoded),
                            ],
                        )
                        .await,
                        "forge_rm_inc_upsert_issue",
                    )?;
                }
            }
            for num in touched_prs {
                if let Some(pr) = working.pull_requests.get(&num) {
                    let encoded = encode_pr_row(pr)?;
                    let n = i64::try_from(num.get()).map_err(|_| {
                        ForgeReadModelError::CorruptStore("pr number > i64".into())
                    })?;
                    flatten(
                        tx.execute(
                            cx,
                            "INSERT INTO fgit_forge_rm_pull_requests (number, version, payload) \
                             VALUES (?1, ?2, ?3) \
                             ON CONFLICT(number) DO UPDATE SET \
                             version = excluded.version, \
                             payload = excluded.payload",
                            &[
                                Value::BigInt(n),
                                Value::BigInt(
                                    i64::try_from(pr.event.version.get()).unwrap_or(i64::MAX),
                                ),
                                Value::Bytes(encoded),
                            ],
                        )
                        .await,
                        "forge_rm_inc_upsert_pr",
                    )?;
                }
            }
            upsert_watermark(&tx, cx, next_watermark).await?;
            Ok(())
        }
        .await;
        match apply_result {
            Ok(()) => {
                flatten(tx.commit(cx).await, "forge_rm_inc_commit")?;
                Ok(())
            }
            Err(err) => {
                flatten(tx.rollback(cx).await, "forge_rm_inc_rollback")?;
                Err(err)
            }
        }
    }

    /// Reads one bounded issue page pinned to `expected_head` in `O(limit)`.
    pub async fn read_issues_page(
        &self,
        cx: &Cx,
        expected_head: RepositoryAuthorityHeadId,
        after: u64,
        limit: u16,
    ) -> Result<ProjectedIssuePage, ForgeReadModelError> {
        let mut budget = PageBudget::new(limit)?;
        self.read_snapshot(cx, Some(expected_head), async |tx, _| {
            let after_i64 = i64::try_from(after).unwrap_or(i64::MAX);
            let fetch = i64::from(limit) + 1;
            let rows = flatten(
                tx.query(
                    cx,
                    "SELECT number, payload FROM fgit_forge_rm_issues \
                     WHERE number > ?1 ORDER BY number ASC LIMIT ?2",
                    &[Value::BigInt(after_i64), Value::BigInt(fetch)],
                )
                .await,
                "forge_rm_read_issues",
            )?;
            let more = rows.len() > usize::from(limit);
            let mut issues = Vec::with_capacity(rows.len().min(usize::from(limit)));
            for row in rows {
                check_live(cx)?;
                let size = budget.scan(&row)?;
                let issue = stored_issue(&row)?;
                if issues.len() < usize::from(limit) {
                    budget.retain(size)?;
                    issues.push(issue);
                }
            }
            let next_after = if more {
                issues.last().map(|issue| issue.number.get())
            } else {
                None
            };
            Ok(ProjectedIssuePage {
                source_head: expected_head,
                issues,
                next_after,
            })
        })
        .await
    }

    /// Reads one bounded pull-request page pinned to `expected_head`, applying
    /// caller visibility (`visible`) and `required_labels` BEFORE pagination.
    pub async fn read_pull_requests_page<V>(
        &self,
        cx: &Cx,
        expected_head: RepositoryAuthorityHeadId,
        after: u64,
        limit: u16,
        required_labels: &[String],
        visible: &V,
    ) -> Result<ProjectedPullRequestPage, ForgeReadModelError>
    where
        V: Fn(&RefName, &RefName) -> bool + Sync,
    {
        let mut budget = PageBudget::new(limit)?;
        self.read_snapshot(cx, Some(expected_head), async |tx, _| {
            let mut cursor = i64::try_from(after).unwrap_or(i64::MAX);
            let mut selected = Vec::with_capacity(usize::from(limit));
            let mut more = false;
            // The unfiltered case usually needs only one query and a lookahead.
            // Expand the chunk size only when the predicate skips candidates.
            let mut fetch = i64::from(limit) + 1;
            loop {
                check_live(cx)?;
                let rows = flatten(
                    tx.query(
                        cx,
                        "SELECT number, payload FROM fgit_forge_rm_pull_requests \
                         WHERE number > ?1 ORDER BY number ASC LIMIT ?2",
                        &[Value::BigInt(cursor), Value::BigInt(fetch)],
                    )
                    .await,
                    "forge_rm_read_prs",
                )?;
                if rows.is_empty() {
                    break;
                }
                let chunk_len = rows.len();
                for row in rows {
                    check_live(cx)?;
                    let size = budget.scan(&row)?;
                    let pr = stored_pr(&row)?;
                    cursor = int_col(&row, "number")?;
                    let Some((source_ref, target_ref)) = pr.visibility_refs() else {
                        continue;
                    };
                    if !visible(source_ref, target_ref) {
                        continue;
                    }
                    if !required_labels
                        .iter()
                        .all(|label| pr.labels.binary_search(label).is_ok())
                    {
                        continue;
                    }
                    if selected.len() == usize::from(limit) {
                        more = true;
                        break;
                    }
                    budget.retain(size)?;
                    selected.push(pr);
                }
                if more || (chunk_len as i64) < fetch {
                    break;
                }
                fetch = SCAN_CHUNK_ROWS;
            }
            let next_after = if more {
                selected.last().map(|pr| pr.number.get())
            } else {
                None
            };
            Ok(ProjectedPullRequestPage {
                source_head: expected_head,
                pull_requests: selected,
                next_after,
            })
        })
        .await
    }

    /// Exports the complete canonical byte image of the persisted SQLite read
    /// model in closed tie-break order for byte-identical reconciliation proofs.
    pub async fn canonical_state_bytes(&self, cx: &Cx) -> Result<Vec<u8>, ForgeReadModelError> {
        self.read_snapshot(cx, None, async |tx, wm| {
            let mut state = ForgeReadModelState::new();
            let issue_rows = flatten(
                tx.query(
                    cx,
                    "SELECT number, payload FROM fgit_forge_rm_issues ORDER BY number ASC",
                    &[],
                )
                .await,
                "forge_rm_export_issues",
            )?;
            for row in issue_rows {
                check_live(cx)?;
                let issue = stored_issue(&row)?;
                state.issues.insert(issue.number, issue);
            }
            let pr_rows = flatten(
                tx.query(
                    cx,
                    "SELECT number, payload FROM fgit_forge_rm_pull_requests ORDER BY number ASC",
                    &[],
                )
                .await,
                "forge_rm_export_prs",
            )?;
            for row in pr_rows {
                check_live(cx)?;
                let pr = stored_pr(&row)?;
                state.pull_requests.insert(pr.number, pr);
            }
            state.canonical_bytes(&wm).map_err(Into::into)
        })
        .await
    }

    /// Lowercase hex SHA-256 commitment over [`Self::canonical_state_bytes`].
    pub async fn reconciliation_sha256_hex(&self, cx: &Cx) -> Result<String, ForgeReadModelError> {
        let bytes = self.canonical_state_bytes(cx).await?;
        let digest = sha256_digest(&bytes);
        check_live(cx)?;
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        Ok(hex)
    }

    /// Explicitly closes the underlying `FrankenConnection`.
    pub async fn close(self, cx: &Cx) -> Result<(), ForgeReadModelError> {
        self.conn
            .close(cx)
            .await
            .map_err(|err| ForgeReadModelError::Storage(ProjectionError::Sql(err)))
    }
}

fn check_live(cx: &Cx) -> Result<(), ForgeReadModelError> {
    cx.checkpoint().map_err(|_| ForgeReadModelError::Cancelled)
}

struct PageBudget {
    rows_left: usize,
    scan_left: usize,
    page_left: usize,
}

impl PageBudget {
    const EXHAUSTED: ForgeReadModelError =
        ForgeReadModelError::ForgeRefusal(RefusalCode::ResourceBudgetExceeded);

    fn new(limit: u16) -> Result<Self, ForgeReadModelError> {
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Self::EXHAUSTED);
        }
        Ok(Self {
            rows_left: MAX_SCAN_ROWS,
            scan_left: MAX_SCAN_BYTES,
            page_left: MAX_PAGE_BYTES,
        })
    }

    fn scan(&mut self, row: &Row) -> Result<usize, ForgeReadModelError> {
        let size = payload(row)?.len();
        self.rows_left = self.rows_left.checked_sub(1).ok_or(Self::EXHAUSTED)?;
        self.scan_left = self.scan_left.checked_sub(size).ok_or(Self::EXHAUSTED)?;
        Ok(size)
    }

    fn retain(&mut self, size: usize) -> Result<(), ForgeReadModelError> {
        self.page_left = self.page_left.checked_sub(size).ok_or(Self::EXHAUSTED)?;
        Ok(())
    }
}

fn payload(row: &Row) -> Result<&[u8], ForgeReadModelError> {
    row.get_by_name("payload")
        .and_then(Value::as_bytes)
        .ok_or_else(|| ForgeReadModelError::CorruptStore("missing row payload".into()))
}

fn stored_issue(row: &Row) -> Result<IssueSnapshot, ForgeReadModelError> {
    let issue = decode_issue_snapshot(payload(row)?)?;
    if i64::try_from(issue.number.get()).ok() != Some(int_col(row, "number")?) {
        return Err(ForgeReadModelError::CorruptStore(
            "issue key mismatch".into(),
        ));
    }
    Ok(issue)
}

fn stored_pr(row: &Row) -> Result<ProjectedPullRequestRow, ForgeReadModelError> {
    let pr = decode_pr_row(payload(row)?)?;
    if i64::try_from(pr.number.get()).ok() != Some(int_col(row, "number")?) {
        return Err(ForgeReadModelError::CorruptStore("PR key mismatch".into()));
    }
    Ok(pr)
}

const fn install_statements() -> [&'static str; 3] {
    [
        "CREATE TABLE IF NOT EXISTS fgit_forge_rm_watermark (\
         singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
         repository_id BLOB NOT NULL,\
         authority_head BLOB NOT NULL,\
         authority_generation INTEGER NOT NULL,\
         forge_position_root BLOB NOT NULL,\
         outbox_root BLOB NOT NULL,\
         schema_generation INTEGER NOT NULL,\
         events_applied INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS fgit_forge_rm_issues (\
         number INTEGER PRIMARY KEY,\
         version INTEGER NOT NULL,\
         state_tag TEXT NOT NULL,\
         payload BLOB NOT NULL)",
        "CREATE TABLE IF NOT EXISTS fgit_forge_rm_pull_requests (\
         number INTEGER PRIMARY KEY,\
         version INTEGER NOT NULL,\
         payload BLOB NOT NULL)",
    ]
}

async fn transaction_watermark<T: TransactionOps>(
    tx: &T,
    cx: &Cx,
) -> Result<ForgeReadModelWatermark, ForgeReadModelError> {
    let row = flatten(
        tx.query_one(cx, SELECT_WATERMARK, &[]).await,
        "forge_rm_tx_watermark",
    )?
    .ok_or(ForgeReadModelError::WatermarkMismatch)?;
    decode_watermark_row(&row)
}

async fn upsert_watermark<T: TransactionOps>(
    tx: &T,
    cx: &Cx,
    wm: &ForgeReadModelWatermark,
) -> Result<(), ForgeReadModelError> {
    let head_bytes = encode_head_id(wm.authority_head);
    let forge_root_bytes = encode_digest(&wm.forge_position_root);
    let outbox_root_bytes = encode_digest(&wm.outbox_root);
    flatten(
        tx.execute(
            cx,
            "INSERT INTO fgit_forge_rm_watermark \
             (singleton, repository_id, authority_head, authority_generation, \
              forge_position_root, outbox_root, schema_generation, events_applied) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(singleton) DO UPDATE SET \
             repository_id = excluded.repository_id, \
             authority_head = excluded.authority_head, \
             authority_generation = excluded.authority_generation, \
             forge_position_root = excluded.forge_position_root, \
             outbox_root = excluded.outbox_root, \
             schema_generation = excluded.schema_generation, \
             events_applied = excluded.events_applied",
            &[
                Value::Bytes(wm.repository_id.as_bytes().to_vec()),
                Value::Bytes(head_bytes),
                Value::BigInt(
                    i64::try_from(wm.authority_generation.get()).map_err(|_| {
                        ForgeReadModelError::CorruptStore("generation > i64".into())
                    })?,
                ),
                Value::Bytes(forge_root_bytes),
                Value::Bytes(outbox_root_bytes),
                Value::BigInt(i64::from(wm.schema_generation)),
                Value::BigInt(
                    i64::try_from(wm.events_applied).map_err(|_| {
                        ForgeReadModelError::CorruptStore("event count > i64".into())
                    })?,
                ),
            ],
        )
        .await,
        "forge_rm_upsert_wm",
    )?;
    Ok(())
}

fn decode_watermark_row(row: &Row) -> Result<ForgeReadModelWatermark, ForgeReadModelError> {
    let repo_bytes = blob_col(row, "repository_id")?;
    let repo_arr: [u8; 16] = repo_bytes
        .as_slice()
        .try_into()
        .map_err(|_| ForgeReadModelError::CorruptStore("bad repository_id len".into()))?;
    let head = decode_head_id(&blob_col(row, "authority_head")?)?;
    let gen_raw = int_col(row, "authority_generation")?;
    let gen_u64 = u64::try_from(gen_raw)
        .map_err(|_| ForgeReadModelError::CorruptStore("negative generation".into()))?;
    let authority_generation = HeadGeneration::try_new(gen_u64)
        .map_err(|_| ForgeReadModelError::CorruptStore("zero generation".into()))?;
    let forge_position_root = decode_digest(&blob_col(row, "forge_position_root")?)?;
    let outbox_root = decode_digest(&blob_col(row, "outbox_root")?)?;
    let schema_raw = int_col(row, "schema_generation")?;
    let schema_generation = u32::try_from(schema_raw)
        .map_err(|_| ForgeReadModelError::CorruptStore("bad schema_generation".into()))?;
    if schema_generation != FORGE_READ_MODEL_SCHEMA_GENERATION {
        return Err(ForgeReadModelError::SchemaGenerationMismatch {
            stored: schema_generation,
            expected: FORGE_READ_MODEL_SCHEMA_GENERATION,
        });
    }
    let events_raw = int_col(row, "events_applied")?;
    let events_applied = u64::try_from(events_raw)
        .map_err(|_| ForgeReadModelError::CorruptStore("negative events_applied".into()))?;
    Ok(ForgeReadModelWatermark {
        repository_id: RepositoryId::from_bytes(repo_arr),
        authority_head: head,
        authority_generation,
        forge_position_root,
        outbox_root,
        schema_generation,
        events_applied,
    })
}

fn blob_col(row: &Row, name: &str) -> Result<Vec<u8>, ForgeReadModelError> {
    row.get_by_name(name)
        .and_then(Value::as_bytes)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| ForgeReadModelError::CorruptStore(format!("missing blob column {name}")))
}

fn int_col(row: &Row, name: &str) -> Result<i64, ForgeReadModelError> {
    row.get_by_name(name)
        .and_then(Value::as_i64)
        .ok_or_else(|| ForgeReadModelError::CorruptStore(format!("missing int column {name}")))
}

const fn issue_state_tag(state: IssueState) -> &'static str {
    match state {
        IssueState::Open => "open",
        IssueState::Closed => "closed",
    }
}

fn encode_digest(digest: &Digest) -> Vec<u8> {
    let bytes = digest.bytes().as_bytes();
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.extend_from_slice(&digest.algorithm().code_point().to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

fn decode_digest(raw: &[u8]) -> Result<Digest, ForgeReadModelError> {
    if raw.len() < 3 {
        return Err(ForgeReadModelError::CorruptStore("truncated digest".into()));
    }
    let alg_u16 = u16::from_be_bytes([raw[0], raw[1]]);
    let alg = DigestAlgorithmId::try_new(alg_u16)
        .map_err(|_| ForgeReadModelError::CorruptStore("invalid digest alg".into()))?;
    let bytes = DigestBytes::try_new(&raw[2..])
        .map_err(|_| ForgeReadModelError::CorruptStore("invalid digest bytes".into()))?;
    Ok(Digest::new(alg, bytes))
}

fn encode_head_id(head: RepositoryAuthorityHeadId) -> Vec<u8> {
    let id = head.as_internal_object_id();
    let raw = id.digest().as_bytes();
    let mut out = Vec::with_capacity(2 + raw.len());
    out.extend_from_slice(&id.algorithm().code_point().to_be_bytes());
    out.extend_from_slice(raw);
    out
}

fn decode_head_id(raw: &[u8]) -> Result<RepositoryAuthorityHeadId, ForgeReadModelError> {
    if raw.len() < 3 {
        return Err(ForgeReadModelError::CorruptStore(
            "truncated head id".into(),
        ));
    }
    let alg_u16 = u16::from_be_bytes([raw[0], raw[1]]);
    let alg = DigestAlgorithmId::try_new(alg_u16)
        .map_err(|_| ForgeReadModelError::CorruptStore("invalid head alg".into()))?;
    let bytes = DigestBytes::try_new(&raw[2..])
        .map_err(|_| ForgeReadModelError::CorruptStore("invalid head digest".into()))?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        alg,
        CANONICAL_CODEC_VERSION,
        bytes,
    ))
}

fn write_watermark_bytes(out: &mut Vec<u8>, wm: &ForgeReadModelWatermark) {
    out.extend_from_slice(wm.repository_id.as_bytes());
    let head = encode_head_id(wm.authority_head);
    out.extend_from_slice(&(head.len() as u32).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(&wm.authority_generation.get().to_be_bytes());
    let forge = encode_digest(&wm.forge_position_root);
    out.extend_from_slice(&(forge.len() as u32).to_be_bytes());
    out.extend_from_slice(&forge);
    let outbox = encode_digest(&wm.outbox_root);
    out.extend_from_slice(&(outbox.len() as u32).to_be_bytes());
    out.extend_from_slice(&outbox);
    out.extend_from_slice(&wm.schema_generation.to_be_bytes());
    out.extend_from_slice(&wm.events_applied.to_be_bytes());
}

fn encode_issue_snapshot(issue: &IssueSnapshot) -> Result<Vec<u8>, CodecRefusal> {
    let mut enc = Encoder::new();
    enc.write_scalar(issue.number.get());
    enc.write_scalar(issue.version.get());
    enc.write_bytes("title", issue.title.as_bytes())?;
    enc.write_bytes("body", issue.body.as_bytes())?;
    enc.write_scalar(u32::try_from(issue.labels.len()).unwrap_or(u32::MAX));
    for label in &issue.labels {
        enc.write_bytes("label", label.as_bytes())?;
    }
    enc.write_scalar(u32::try_from(issue.assignees.len()).unwrap_or(u32::MAX));
    for assignee in &issue.assignees {
        enc.write_opaque_id(assignee.as_bytes());
    }
    enc.write_scalar(match issue.state {
        IssueState::Open => 0_u8,
        IssueState::Closed => 1_u8,
    });
    enc.write_bool(issue.locked);
    enc.write_option(issue.milestone.as_ref(), |out, m| {
        out.write_scalar(m.get());
        Ok(())
    })?;
    enc.write_scalar(u32::try_from(issue.cross_references.len()).unwrap_or(u32::MAX));
    for edge in &issue.cross_references {
        match &edge.target {
            CrossReferenceTarget::PullRequest(n) => {
                enc.write_scalar(1_u8);
                enc.write_scalar(n.get());
            }
            CrossReferenceTarget::Issue(n) => {
                enc.write_scalar(2_u8);
                enc.write_scalar(n.get());
            }
            CrossReferenceTarget::Discussion(n) => {
                enc.write_scalar(3_u8);
                enc.write_scalar(n.get());
            }
            CrossReferenceTarget::Commit(oid) => {
                enc.write_scalar(4_u8);
                enc.write_git_oid(oid);
            }
        }
        enc.write_opaque_id(edge.added_by.as_bytes());
        enc.write_scalar(edge.added_at_version.get());
        enc.write_bytes("note", edge.note.as_bytes())?;
    }
    enc.write_opaque_id(issue.opened_by.as_bytes());
    enc.write_opaque_id(issue.last_actor.as_bytes());
    enc.write_scalar(issue.comments);
    Ok(enc.into_bytes())
}

fn decode_issue_snapshot(raw: &[u8]) -> Result<IssueSnapshot, ForgeReadModelError> {
    let mut dec = Decoder::new(raw, DecodeLimits::DEFAULT);
    let number = IssueNumber::try_new(dec.read_scalar::<u64>("number")?)
        .ok_or_else(|| ForgeReadModelError::CorruptStore("zero issue number".into()))?;
    let version = AggregateVersion::try_new(dec.read_scalar::<u64>("version")?)
        .ok_or_else(|| ForgeReadModelError::CorruptStore("zero issue version".into()))?;
    let title = std::str::from_utf8(dec.read_bytes("title")?)
        .map_err(|_| ForgeReadModelError::CorruptStore("non-utf8 title".into()))?
        .to_owned();
    let body = std::str::from_utf8(dec.read_bytes("body")?)
        .map_err(|_| ForgeReadModelError::CorruptStore("non-utf8 body".into()))?
        .to_owned();
    let label_count = dec.read_scalar::<u32>("labels")? as usize;
    let mut labels = Vec::with_capacity(label_count.min(64));
    for _ in 0..label_count {
        let label = std::str::from_utf8(dec.read_bytes("label")?)
            .map_err(|_| ForgeReadModelError::CorruptStore("non-utf8 label".into()))?
            .to_owned();
        labels.push(label);
    }
    let assignee_count = dec.read_scalar::<u32>("assignees")? as usize;
    let mut assignees = Vec::with_capacity(assignee_count.min(64));
    for _ in 0..assignee_count {
        assignees.push(PrincipalId::from_bytes(dec.read_opaque_id("assignee")?));
    }
    let state = match dec.read_scalar::<u8>("state")? {
        0 => IssueState::Open,
        1 => IssueState::Closed,
        _ => {
            return Err(ForgeReadModelError::CorruptStore(
                "invalid issue state".into(),
            ));
        }
    };
    let locked = dec.read_bool("locked")?;
    let milestone = dec.read_option("milestone", |input| {
        let n = input.read_scalar::<u64>("milestone_number")?;
        MilestoneNumber::try_new(n).ok_or(CodecRefusal::VariantUnknown {
            field: "milestone_number",
            observed: 0,
            offset: 0,
        })
    })?;
    let xref_count = dec.read_scalar::<u32>("cross_references")? as usize;
    let mut cross_references = Vec::with_capacity(xref_count.min(64));
    for _ in 0..xref_count {
        let target = match dec.read_scalar::<u8>("xref_kind")? {
            1 => CrossReferenceTarget::PullRequest(
                PullRequestNumber::try_new(dec.read_scalar::<u64>("pr")?)
                    .ok_or_else(|| ForgeReadModelError::CorruptStore("zero pr xref".into()))?,
            ),
            2 => CrossReferenceTarget::Issue(
                IssueNumber::try_new(dec.read_scalar::<u64>("issue")?)
                    .ok_or_else(|| ForgeReadModelError::CorruptStore("zero issue xref".into()))?,
            ),
            3 => CrossReferenceTarget::Discussion(
                DiscussionNumber::try_new(dec.read_scalar::<u64>("discussion")?).ok_or_else(
                    || ForgeReadModelError::CorruptStore("zero discussion xref".into()),
                )?,
            ),
            4 => CrossReferenceTarget::Commit(dec.read_git_oid()?),
            _ => {
                return Err(ForgeReadModelError::CorruptStore(
                    "invalid xref kind".into(),
                ));
            }
        };
        let added_by = PrincipalId::from_bytes(dec.read_opaque_id("added_by")?);
        let added_at_version =
            AggregateVersion::try_new(dec.read_scalar::<u64>("added_at_version")?)
                .ok_or_else(|| ForgeReadModelError::CorruptStore("zero xref version".into()))?;
        let note = std::str::from_utf8(dec.read_bytes("note")?)
            .map_err(|_| ForgeReadModelError::CorruptStore("non-utf8 xref note".into()))?
            .to_owned();
        cross_references.push(CrossReferenceEdge {
            target,
            added_by,
            added_at_version,
            note,
        });
    }
    let opened_by = PrincipalId::from_bytes(dec.read_opaque_id("opened_by")?);
    let last_actor = PrincipalId::from_bytes(dec.read_opaque_id("last_actor")?);
    let comments = dec.read_scalar::<u64>("comments")?;
    dec.finish()?;
    Ok(IssueSnapshot {
        number,
        version,
        title,
        body,
        labels,
        assignees,
        state,
        locked,
        milestone,
        cross_references,
        opened_by,
        last_actor,
        comments,
    })
}

fn encode_pr_row(pr: &ProjectedPullRequestRow) -> Result<Vec<u8>, CodecRefusal> {
    let mut enc = Encoder::new();
    enc.write_scalar(pr.number.get());
    let event_frame = encode_body(&pr.event)?;
    enc.write_bytes("event_frame", &event_frame)?;
    enc.write_option(pr.latest_metadata_event.as_ref(), |out, meta_event| {
        let frame = encode_body(meta_event)?;
        out.write_bytes("metadata_event_frame", &frame)
    })?;
    enc.write_option(pr.opened_by.as_ref(), |out, p| {
        out.write_opaque_id(p.as_bytes());
        Ok(())
    })?;
    enc.write_scalar(u32::try_from(pr.labels.len()).unwrap_or(u32::MAX));
    for label in &pr.labels {
        enc.write_bytes("label", label.as_bytes())?;
    }
    enc.write_option(pr.labels_version.as_ref(), |out, v| {
        out.write_scalar(v.get());
        Ok(())
    })?;
    enc.write_option(pr.labels_actor.as_ref(), |out, p| {
        out.write_opaque_id(p.as_bytes());
        Ok(())
    })?;
    Ok(enc.into_bytes())
}

fn decode_pr_row(raw: &[u8]) -> Result<ProjectedPullRequestRow, ForgeReadModelError> {
    let mut dec = Decoder::new(raw, DecodeLimits::DEFAULT);
    let number = PullRequestNumber::try_new(dec.read_scalar::<u64>("number")?)
        .ok_or_else(|| ForgeReadModelError::CorruptStore("zero pr number".into()))?;
    let event: ForgeEvent = decode_body(dec.read_bytes("event_frame")?, DecodeLimits::DEFAULT)?;
    let latest_metadata_event: Option<ForgeEvent> =
        dec.read_option("metadata_event_frame", |input| {
            let bytes = input.read_bytes("metadata_event_frame")?;
            decode_body(bytes, DecodeLimits::DEFAULT)
        })?;
    let opened_by = dec.read_option("opened_by", |input| {
        Ok(PrincipalId::from_bytes(input.read_opaque_id("opened_by")?))
    })?;
    let label_count = dec.read_scalar::<u32>("labels")? as usize;
    let mut labels = Vec::with_capacity(label_count.min(64));
    for _ in 0..label_count {
        let label = std::str::from_utf8(dec.read_bytes("label")?)
            .map_err(|_| ForgeReadModelError::CorruptStore("non-utf8 pr label".into()))?
            .to_owned();
        labels.push(label);
    }
    let labels_version = dec.read_option("labels_version", |input| {
        let v = input.read_scalar::<u64>("labels_version")?;
        AggregateVersion::try_new(v).ok_or(CodecRefusal::VariantUnknown {
            field: "labels_version",
            observed: 0,
            offset: 0,
        })
    })?;
    let labels_actor = dec.read_option("labels_actor", |input| {
        Ok(PrincipalId::from_bytes(
            input.read_opaque_id("labels_actor")?,
        ))
    })?;
    dec.finish()?;
    validate_labels(&labels)?;
    let aggregate = AggregateId::PullRequest(number);
    if event.aggregate != aggregate
        || latest_metadata_event
            .as_ref()
            .is_some_and(|meta| meta.aggregate != aggregate)
        || labels_actor.is_some() != labels_version.is_some()
        || (labels_version.is_none() && !labels.is_empty())
    {
        return Err(ForgeReadModelError::CorruptStore(
            "inconsistent PR identity or labels".into(),
        ));
    }
    match (&event.payload, &latest_metadata_event) {
        (ForgeEventPayload::PullRequestChangedNative(_), Some(meta)) if meta == &event => {}
        (ForgeEventPayload::MergeCommittedNative(_), None)
            if event.version == AggregateVersion::FIRST && labels_version.is_none() => {}
        (ForgeEventPayload::MergeCommittedNative(merge), Some(meta))
            if meta.version.is_immediate_predecessor_of(event.version)
                && matches!(&meta.payload, ForgeEventPayload::PullRequestChangedNative(change) if change.data.matches_merge(merge)) =>
            {}
        _ => {
            return Err(ForgeReadModelError::CorruptStore(
                "inconsistent PR metadata".into(),
            ));
        }
    }
    let (data, last_metadata_actor) = match &latest_metadata_event {
        Some(ForgeEvent {
            payload: ForgeEventPayload::PullRequestChangedNative(change),
            ..
        }) => (Some(change.data.clone()), Some(change.actor)),
        None => (None, None),
        Some(_) => {
            return Err(ForgeReadModelError::CorruptStore(
                "unexpected metadata event payload".into(),
            ));
        }
    };
    Ok(ProjectedPullRequestRow {
        number,
        event,
        data,
        opened_by,
        last_metadata_actor,
        labels,
        labels_version,
        labels_actor,
        latest_metadata_event,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_forge::event::NativeMerge;
    use fgit_forge::event::issue::{IssueAction, IssueEdit, NativeIssueEvent};
    use fgit_forge::event::pull_request::NativePullRequestEvent;
    use fgit_forge::event::pull_request_labels::NativePullRequestLabelsEvent;
    use fgit_types::{GitHashAlgorithm, GitOid};

    fn test_cx() -> Cx {
        fgit_runtime::boot::RuntimeProfile::deterministic()
            .build()
            .expect("runtime profile")
            .request_cx(fgit_runtime::meter::BudgetClass::Request)
    }

    fn digest(byte: u8) -> Digest {
        Digest::new(
            DigestAlgorithmId::try_new(2).unwrap(),
            DigestBytes::try_new(&[byte; 32]).unwrap(),
        )
    }

    fn head_id(byte: u8) -> RepositoryAuthorityHeadId {
        RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[byte; 32]).unwrap(),
        )
    }

    fn oid(seed: u8) -> GitOid {
        let hex = format!("{seed:02x}").repeat(20);
        GitOid::from_hex(GitHashAlgorithm::Sha1, &hex).unwrap()
    }

    fn page_fixture() -> (ForgeReadModelWatermark, ForgeReadModelState) {
        let actor = PrincipalId::from_bytes([1; 16]);
        let mut state = ForgeReadModelState::new();
        for n in 1..=3 {
            state
                .apply_event(&ForgeEvent {
                    aggregate: AggregateId::Issue(IssueNumber::try_new(n).unwrap()),
                    version: AggregateVersion::FIRST,
                    payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                        actor,
                        action: IssueAction::Open {
                            title: format!("Issue {n}"),
                            body: String::new(),
                            labels: vec![],
                        },
                    }),
                })
                .unwrap();
            state
                .apply_event(&ForgeEvent {
                    aggregate: AggregateId::PullRequest(PullRequestNumber::try_new(n).unwrap()),
                    version: AggregateVersion::FIRST,
                    payload: ForgeEventPayload::PullRequestChangedNative(NativePullRequestEvent {
                        actor,
                        action: PullRequestAction::Open,
                        data: PullRequestData {
                            source_ref: RefName::try_new(format!("refs/heads/pr-{n}").as_bytes())
                                .unwrap(),
                            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                            source_tip: oid(1),
                            target_tip: oid(2),
                            title: format!("PR {n}"),
                            body: String::new(),
                        },
                    }),
                })
                .unwrap();
        }
        let wm = ForgeReadModelWatermark {
            repository_id: RepositoryId::from_bytes([0xab; 16]),
            authority_head: head_id(1),
            authority_generation: HeadGeneration::FIRST,
            forge_position_root: digest(1),
            outbox_root: digest(2),
            schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
            events_applied: 6,
        };
        (wm, state)
    }

    #[test]
    fn stored_frames_refuse_trailing_bytes_broken_label_order_and_mixed_pr_identity() {
        let (_, state) = page_fixture();
        let mut issue = encode_issue_snapshot(&state.issues[&IssueNumber::FIRST]).unwrap();
        issue.push(0);
        assert!(matches!(
            decode_issue_snapshot(&issue),
            Err(ForgeReadModelError::Codec(_))
        ));
        let first = &state.pull_requests[&PullRequestNumber::FIRST];
        let mut bytes = encode_pr_row(first).unwrap();
        assert_eq!(&decode_pr_row(&bytes).unwrap(), first);
        bytes.push(0);
        assert!(matches!(
            decode_pr_row(&bytes),
            Err(ForgeReadModelError::Codec(_))
        ));
        let mut other = first.clone();
        other.number = PullRequestNumber::try_new(2).unwrap();
        assert!(matches!(
            decode_pr_row(&encode_pr_row(&other).unwrap()),
            Err(ForgeReadModelError::CorruptStore(_))
        ));
        let mut labels = first.clone();
        labels.labels_version = Some(AggregateVersion::FIRST);
        labels.labels_actor = first.opened_by;
        labels.labels = vec!["b".into(), "a".into()];
        assert!(matches!(
            decode_pr_row(&encode_pr_row(&labels).unwrap()),
            Err(ForgeReadModelError::Codec(_))
        ));
        labels.labels.sort();
        assert_eq!(
            decode_pr_row(&encode_pr_row(&labels).unwrap()).unwrap(),
            labels
        );
    }

    #[test]
    fn page_budget_charges_filtered_candidates_separately_from_retained_bytes() {
        let row = Row::new(vec!["payload".into()], vec![Value::Bytes(vec![1, 2])]);
        let mut budget = PageBudget {
            rows_left: 2,
            scan_left: 4,
            page_left: 2,
        };
        budget.scan(&row).unwrap();
        let size = budget.scan(&row).unwrap();
        budget.retain(size).unwrap();
        assert!(budget.retain(1).is_err());
        budget.rows_left = 1;
        assert!(budget.scan(&row).is_err());
        budget.scan_left = size;
        budget.rows_left = 0;
        assert!(budget.scan(&row).is_err());
    }

    #[test]
    fn pages_check_lookahead_and_keys_but_only_reconciliation_reads_both_tables() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = test_cx();
            let (wm, state) = page_fixture();
            let store = ForgeReadModelStore::open_in_memory(&cx).await.unwrap();
            store.rebuild_from_state(&cx, &wm, &state).await.unwrap();
            let head = wm.authority_head;
            let first_issue = encode_issue_snapshot(&state.issues[&IssueNumber::FIRST]).unwrap();
            flatten(
                store
                    .conn
                    .execute(
                        &cx,
                        "UPDATE fgit_forge_rm_issues SET payload = ?1 WHERE number = 3",
                        &[Value::Bytes(first_issue)],
                    )
                    .await,
                "plant_issue_key_mismatch",
            )
            .unwrap();
            let first = store.read_issues_page(&cx, head, 0, 1).await.unwrap();
            assert_eq!(first.next_after, Some(1));
            assert_eq!(first.issues, [state.issues[&IssueNumber::FIRST].clone()]);
            // Key 3 is the lookahead for this page and the first row of the next.
            for after in [1, 2] {
                assert!(matches!(
                    store.read_issues_page(&cx, head, after, 1).await,
                    Err(ForgeReadModelError::CorruptStore(_))
                ));
            }
            assert!(matches!(
                store.reconciliation_sha256_hex(&cx).await,
                Err(ForgeReadModelError::CorruptStore(_))
            ));
            let next = ForgeReadModelWatermark {
                authority_head: head_id(2),
                authority_generation: HeadGeneration::try_new(2).unwrap(),
                events_applied: wm.events_applied + 1,
                ..wm
            };
            let comment = ForgeEvent {
                aggregate: AggregateId::Issue(IssueNumber::try_new(3).unwrap()),
                version: AggregateVersion::try_new(2).unwrap(),
                payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                    actor: PrincipalId::from_bytes([1; 16]),
                    action: IssueAction::Comment {
                        body: "follow up".into(),
                    },
                }),
            };
            assert!(matches!(
                store
                    .apply_incremental_events(&cx, head, &next, std::slice::from_ref(&comment))
                    .await,
                Err(ForgeReadModelError::CorruptStore(_))
            ));
            assert_eq!(store.load_watermark(&cx).await.unwrap(), Some(wm));
            let page = store
                .read_pull_requests_page(&cx, head, 0, 1, &[], &|src, _| {
                    src.as_bytes() != b"refs/heads/pr-1"
                })
                .await
                .unwrap();
            assert_eq!(page.pull_requests[0].number.get(), 2);
            assert_eq!(page.next_after, Some(2));

            store.rebuild_from_state(&cx, &wm, &state).await.unwrap();
            let pr = &state.pull_requests[&PullRequestNumber::FIRST];
            flatten(
                store
                    .conn
                    .execute(
                        &cx,
                        "UPDATE fgit_forge_rm_pull_requests SET payload = ?1 WHERE number = 2",
                        &[Value::Bytes(encode_pr_row(pr).unwrap())],
                    )
                    .await,
                "plant_pr_key_mismatch",
            )
            .unwrap();
            assert!(matches!(
                store
                    .read_pull_requests_page(&cx, head, 1, 1, &[], &|_, _| false)
                    .await,
                Err(ForgeReadModelError::CorruptStore(_))
            ));
            assert!(matches!(
                store.canonical_state_bytes(&cx).await,
                Err(ForgeReadModelError::CorruptStore(_))
            ));
            store.rebuild_from_state(&cx, &wm, &state).await.unwrap();
            assert_eq!(
                store.canonical_state_bytes(&cx).await.unwrap(),
                state.canonical_bytes(&wm).unwrap()
            );
            store
                .apply_incremental_events(&cx, head, &next, &[comment])
                .await
                .unwrap();
            let repaired = store
                .read_issues_page(&cx, next.authority_head, 2, 1)
                .await
                .unwrap();
            assert_eq!(repaired.issues[0].comments, 1);
            store.close(&cx).await.unwrap();
        });
    }

    #[test]
    fn page_refusals_finalize_snapshot_and_allow_retry() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = test_cx();
            let (wm, state) = page_fixture();
            let mut store = ForgeReadModelStore::open_in_memory(&cx).await.unwrap();
            store.rebuild_from_state(&cx, &wm, &state).await.unwrap();
            let head = wm.authority_head;
            assert!(matches!(
                store.read_issues_page(&cx, head_id(2), 0, 1).await,
                Err(ForgeReadModelError::WatermarkMismatch)
            ));
            store.pin_reads_to(ForgeReadModelWatermark {
                outbox_root: digest(3),
                ..wm
            });
            assert!(matches!(
                store.read_issues_page(&cx, head, 0, 1).await,
                Err(ForgeReadModelError::WatermarkMismatch)
            ));
            assert!(matches!(
                store.reconciliation_sha256_hex(&cx).await,
                Err(ForgeReadModelError::WatermarkMismatch)
            ));
            store.pin_reads_to(wm);
            for limit in [0, 101] {
                assert!(matches!(
                    store
                        .read_pull_requests_page(&cx, head, 0, limit, &[], &|_, _| true)
                        .await,
                    Err(ForgeReadModelError::ForgeRefusal(
                        RefusalCode::ResourceBudgetExceeded
                    ))
                ));
            }
            let cancelled = test_cx();
            assert!(matches!(
                store
                    .read_pull_requests_page(&cancelled, head, 2, 1, &[], &|_, _| {
                        cancelled.set_cancel_requested(true);
                        true
                    })
                    .await,
                Err(ForgeReadModelError::Cancelled)
            ));
            let last = store.read_issues_page(&cx, head, 2, 1).await.unwrap();
            assert_eq!(last.issues[0].number.get(), 3);
            assert_eq!(last.next_after, None);
            store.close(&cx).await.unwrap();
        });
    }

    /// Deterministic PRNG (xorshift64*) for randomized differential testing.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn range(&mut self, bound: usize) -> usize {
            usize::try_from(self.next() % (bound as u64)).unwrap_or(0)
        }
    }

    #[test]
    fn incremental_maintenance_is_byte_identical_to_cold_rebuild_over_randomized_sequences() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync current_thread");
        runtime.block_on(async {
            let cx = test_cx();
            let repo = RepositoryId::from_bytes([0xab; 16]);
            let actors: Vec<PrincipalId> = (1..=6_u8)
                .map(|b| PrincipalId::from_bytes([b; 16]))
                .collect();
            let label_pool = ["alpha", "beta", "bug", "docs", "perf", "security"];

            let mut rng = Rng(0x2026_1219_dead_beef);
            let mut issue_versions: BTreeMap<u64, (u64, bool, bool)> = BTreeMap::new(); // (ver, closed, locked)
            let mut pr_versions: BTreeMap<u64, (u64, bool, bool, GitOid, GitOid)> = BTreeMap::new(); // (ver, closed, merged, src, tgt)
            let mut pr_label_versions: BTreeMap<u64, u64> = BTreeMap::new();
            let mut next_issue = 1_u64;
            let mut next_pr = 1_u64;

            // Generate 450 randomized valid canonical events grouped into 45 delta batches.
            let mut batches: Vec<Vec<ForgeEvent>> = Vec::new();
            let mut all_events: Vec<ForgeEvent> = Vec::new();
            for batch_idx in 0..45_u64 {
                let mut batch = Vec::new();
                for _ in 0..10 {
                    let actor = actors[rng.range(actors.len())];
                    let roll = rng.range(100);
                    if roll < 18 || issue_versions.is_empty() {
                        let num = IssueNumber::try_new(next_issue).unwrap();
                        next_issue += 1;
                        let mut labels = vec![label_pool[rng.range(label_pool.len())].to_owned()];
                        labels.sort();
                        labels.dedup();
                        let ev = ForgeEvent {
                            aggregate: AggregateId::Issue(num),
                            version: AggregateVersion::FIRST,
                            payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                                actor,
                                action: IssueAction::Open {
                                    title: format!("Issue #{} batch {batch_idx}", num.get()),
                                    body: format!("Body for issue {}", num.get()),
                                    labels,
                                },
                            }),
                        };
                        issue_versions.insert(num.get(), (1, false, false));
                        batch.push(ev);
                    } else if roll < 52 {
                        let keys: Vec<u64> = issue_versions.keys().copied().collect();
                        let key = keys[rng.range(keys.len())];
                        let (ver, closed, locked) = *issue_versions.get(&key).unwrap();
                        let next_ver = AggregateVersion::try_new(ver + 1).unwrap();
                        let num = IssueNumber::try_new(key).unwrap();
                        let sub = rng.range(7);
                        let (action, next_closed, next_locked) = match sub {
                            0 if !locked => (
                                IssueAction::Comment {
                                    body: format!("Comment v{} on #{key}", ver + 1),
                                },
                                closed,
                                locked,
                            ),
                            1 => {
                                let mut labels = vec![
                                    label_pool[rng.range(label_pool.len())].to_owned(),
                                    label_pool[rng.range(label_pool.len())].to_owned(),
                                ];
                                labels.sort();
                                labels.dedup();
                                (
                                    IssueAction::Edit(IssueEdit {
                                        title: Some(format!("Edited #{key} v{}", ver + 1)),
                                        body: None,
                                        labels: Some(labels),
                                    }),
                                    closed,
                                    locked,
                                )
                            }
                            2 if !closed => (IssueAction::Close, true, locked),
                            2 => (IssueAction::Reopen, false, locked),
                            3 if !locked => (IssueAction::Lock, closed, true),
                            3 => (IssueAction::Unlock, closed, false),
                            4 => (
                                IssueAction::Assign {
                                    assignees: vec![actors[rng.range(actors.len())]],
                                },
                                closed,
                                locked,
                            ),
                            5 => (
                                IssueAction::SetMilestone {
                                    milestone: MilestoneNumber::try_new(
                                        (rng.range(4) as u64) + 1,
                                    )
                                    .unwrap(),
                                    expected_milestone_version: AggregateVersion::FIRST,
                                },
                                closed,
                                locked,
                            ),
                            _ => (
                                IssueAction::AddLabels {
                                    labels: vec![label_pool[rng.range(label_pool.len())].to_owned()],
                                },
                                closed,
                                locked,
                            ),
                        };
                        issue_versions.insert(key, (ver + 1, next_closed, next_locked));
                        batch.push(ForgeEvent {
                            aggregate: AggregateId::Issue(num),
                            version: next_ver,
                            payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                                actor,
                                action,
                            }),
                        });
                    } else if roll < 70 || pr_versions.is_empty() {
                        let num = PullRequestNumber::try_new(next_pr).unwrap();
                        next_pr += 1;
                        let src = oid((num.get() % 200) as u8 + 1);
                        let tgt = oid(((num.get() + 7) % 200) as u8 + 1);
                        let ev = ForgeEvent {
                            aggregate: AggregateId::PullRequest(num),
                            version: AggregateVersion::FIRST,
                            payload: ForgeEventPayload::PullRequestChangedNative(
                                NativePullRequestEvent {
                                    actor,
                                    action: PullRequestAction::Open,
                                    data: PullRequestData {
                                        source_ref: RefName::try_new(
                                            format!("refs/heads/feat-{}", num.get()).as_bytes(),
                                        )
                                        .unwrap(),
                                        target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                                        source_tip: src,
                                        target_tip: tgt,
                                        title: format!("PR #{}", num.get()),
                                        body: format!("PR body {}", num.get()),
                                    },
                                },
                            ),
                        };
                        pr_versions.insert(num.get(), (1, false, false, src, tgt));
                        batch.push(ev);
                    } else if roll < 88 {
                        let keys: Vec<u64> = pr_versions.keys().copied().collect();
                        let key = keys[rng.range(keys.len())];
                        let (ver, closed, merged, src, tgt) = *pr_versions.get(&key).unwrap();
                        if merged {
                            continue;
                        }
                        let num = PullRequestNumber::try_new(key).unwrap();
                        let next_ver = AggregateVersion::try_new(ver + 1).unwrap();
                        if !closed && rng.range(5) == 0 {
                            let merge_commit = oid(((key + ver) % 200) as u8 + 1);
                            pr_versions.insert(key, (ver + 1, false, true, src, tgt));
                            batch.push(ForgeEvent {
                                aggregate: AggregateId::PullRequest(num),
                                version: next_ver,
                                payload: ForgeEventPayload::MergeCommittedNative(NativeMerge {
                                        source_ref: RefName::try_new(
                                            format!("refs/heads/feat-{key}").as_bytes(),
                                        )
                                        .unwrap(),
                                        target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                                        source_tip: src,
                                        target_tip_before: tgt,
                                        base_tip: tgt,
                                        merge_commit,
                                    },
                                ),
                            });
                        } else {
                            let (action, next_closed) = if closed {
                                (PullRequestAction::Reopen, false)
                            } else if rng.range(4) == 0 {
                                (PullRequestAction::Close, true)
                            } else {
                                (PullRequestAction::Update, false)
                            };
                            let next_src = oid(((key + ver + 3) % 200) as u8 + 1);
                            pr_versions.insert(key, (ver + 1, next_closed, false, next_src, tgt));
                            batch.push(ForgeEvent {
                                aggregate: AggregateId::PullRequest(num),
                                version: next_ver,
                                payload: ForgeEventPayload::PullRequestChangedNative(
                                    NativePullRequestEvent {
                                        actor,
                                        action,
                                        data: PullRequestData {
                                            source_ref: RefName::try_new(
                                                format!("refs/heads/feat-{key}").as_bytes(),
                                            )
                                            .unwrap(),
                                            target_ref: RefName::try_new(b"refs/heads/main")
                                                .unwrap(),
                                            source_tip: next_src,
                                            target_tip: tgt,
                                            title: format!("PR #{key} v{}", ver + 1),
                                            body: format!("Updated body {}", ver + 1),
                                        },
                                    },
                                ),
                            });
                        }
                    } else {
                        let keys: Vec<u64> = pr_versions.keys().copied().collect();
                        let key = keys[rng.range(keys.len())];
                        let num = PullRequestNumber::try_new(key).unwrap();
                        let lver = pr_label_versions.get(&key).copied().unwrap_or(0) + 1;
                        pr_label_versions.insert(key, lver);
                        let mut labels = vec![
                            label_pool[rng.range(label_pool.len())].to_owned(),
                            label_pool[rng.range(label_pool.len())].to_owned(),
                        ];
                        labels.sort();
                        labels.dedup();
                        batch.push(ForgeEvent {
                            aggregate: AggregateId::PullRequestLabels(num),
                            version: AggregateVersion::try_new(lver).unwrap(),
                            payload: ForgeEventPayload::PullRequestLabelsChangedNative(
                                NativePullRequestLabelsEvent { actor, labels },
                            ),
                        });
                    }
                }
                all_events.extend(batch.iter().cloned());
                batches.push(batch);
            }

            // 1. Incremental maintenance: bootstrap genesis, then apply all 45 delta batches.
            let inc_store = ForgeReadModelStore::open_in_memory(&cx).await.unwrap();
            let genesis_wm = ForgeReadModelWatermark {
                repository_id: repo,
                authority_head: head_id(0),
                authority_generation: HeadGeneration::FIRST,
                forge_position_root: digest(0),
                outbox_root: digest(0),
                schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
                events_applied: 0,
            };
            inc_store
                .rebuild_from_state(&cx, &genesis_wm, &ForgeReadModelState::new())
                .await
                .unwrap();
            let mut prev_head = genesis_wm.authority_head;
            let mut applied = 0_u64;
            let mut final_wm = genesis_wm;
            for (idx, batch) in batches.iter().enumerate() {
                applied += batch.len() as u64;
                let step = (idx as u64) + 2;
                let next_wm = ForgeReadModelWatermark {
                    repository_id: repo,
                    authority_head: head_id(step as u8),
                    authority_generation: HeadGeneration::try_new(step).unwrap(),
                    forge_position_root: digest(step as u8),
                    outbox_root: digest(step.wrapping_add(100) as u8),
                    schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
                    events_applied: applied,
                };
                inc_store
                    .apply_incremental_events(&cx, prev_head, &next_wm, batch)
                    .await
                    .unwrap();
                prev_head = next_wm.authority_head;
                final_wm = next_wm;
            }

            // 2. Cold rebuild from the full event stream into a fresh store.
            let mut rebuilt_mem = ForgeReadModelState::new();
            for event in &all_events {
                rebuilt_mem.apply_event(event).unwrap();
            }
            let rebuild_store = ForgeReadModelStore::open_in_memory(&cx).await.unwrap();
            rebuild_store
                .rebuild_from_state(&cx, &final_wm, &rebuilt_mem)
                .await
                .unwrap();

            // 3. Prove BYTE-IDENTICAL canonical state and exact SHA-256 parity!
            let inc_bytes = inc_store.canonical_state_bytes(&cx).await.unwrap();
            let rebuild_bytes = rebuild_store.canonical_state_bytes(&cx).await.unwrap();
            assert_eq!(
                inc_bytes, rebuild_bytes,
                "incremental read model must be byte-identical to cold rebuild (tie-break: {FORGE_READ_MODEL_TIE_BREAK_POLICY})"
            );
            assert_eq!(
                inc_store.reconciliation_sha256_hex(&cx).await.unwrap(),
                rebuild_store.reconciliation_sha256_hex(&cx).await.unwrap()
            );

            // 4. Verify pagination + pre-disclosure visibility filtering parity!
            let hide_even = |src: &RefName, _tgt: &RefName| {
                !src.as_bytes().ends_with(b"2") && !src.as_bytes().ends_with(b"4")
            };
            let inc_issues = inc_store
                .read_issues_page(&cx, final_wm.authority_head, 0, 15)
                .await
                .unwrap();
            let reb_issues = rebuild_store
                .read_issues_page(&cx, final_wm.authority_head, 0, 15)
                .await
                .unwrap();
            assert_eq!(inc_issues, reb_issues);

            let inc_prs = inc_store
                .read_pull_requests_page(&cx, final_wm.authority_head, 0, 10, &[], &hide_even)
                .await
                .unwrap();
            let reb_prs = rebuild_store
                .read_pull_requests_page(&cx, final_wm.authority_head, 0, 10, &[], &hide_even)
                .await
                .unwrap();
            assert_eq!(inc_prs, reb_prs);
            assert!(
                inc_prs.pull_requests.iter().all(|pr| {
                    let (src, tgt) = pr.visibility_refs().unwrap();
                    hide_even(src, tgt)
                }),
                "authorization/visibility filter must run before disclosure"
            );

            inc_store.close(&cx).await.unwrap();
            rebuild_store.close(&cx).await.unwrap();
        });
    }
}
