//! Native release and attachment records on `OneNode` (`frankengit-epic-zy8q.32`).
//!
//! Combines canonical forge event admission (`fgit_admission::merge::native::{releases,attachments}`),
//! content-addressed immutable payload custody (`LocalArtifactStore`), exact
//! per-repository stored-byte accounting, hidden-ref-aware reads, JSON sidecar
//! export/import, and authenticated GC root enumeration.

pub mod custody;
pub mod sidecar;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use fgit_admission::merge::native::{attachments, pull_request, releases};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{
    OutcomeLookup, TerminalOutcome, read_hidden_ref_policy_async,
    read_repository_incarnation_configuration_async,
};
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::attachment::{
    AttachmentAction, AttachmentCommand, AttachmentSnapshot, AttachmentTarget,
};
use fgit_forge::event::release::{
    ReleaseAction, ReleaseAssetMeta, ReleaseCommand, ReleaseSnapshot,
};
use fgit_forge::{AttachmentNumber, ExpectedVersion, PullRequestNumber, ReleaseNumber};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, RefName, RefusalCode, TxId};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};

#[cfg(unix)]
pub use custody::ForgeCustodyStore;
pub use custody::{
    ATTACHMENT_TRUST_DOMAIN, CustodyDomain, DEFAULT_MAX_CUSTODY_BYTES, FORGE_CUSTODY_SUBDIR,
    HARD_MAX_CUSTODY_BYTES, MAX_BUFFERED_CUSTODY_BYTES, RELEASE_ASSET_TRUST_DOMAIN,
    custody_artifact_id, custody_identity,
};
pub use sidecar::{
    MAX_SIDECAR_JSON_BYTES, ParsedSidecar, RECORDS_SIDECAR_SCHEMA, SidecarAttachmentRecord,
    SidecarExportReceipt, SidecarImportReceipt, SidecarReleaseRecord,
};

/// Exact per-repository stored-byte totals for live release assets and attachments.
///
/// Capacity accounting reads `total_bytes`, which equals the exact sum of stored
/// asset and attachment byte lengths across all live canonical records.
/// `unique_custody_bytes` reports the deduplicated physical payload sum when
/// multiple live records share the same `(domain, sha256, byte_length)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CustodyByteTotals {
    pub live_releases: u64,
    pub live_release_assets: u64,
    pub release_asset_bytes: u64,
    pub live_attachments: u64,
    pub attachment_bytes: u64,
    pub total_bytes: u64,
    pub unique_custody_bytes: u64,
}

/// Compute exact per-repository byte totals from authenticated snapshots.
#[must_use]
pub fn compute_custody_totals(
    releases: &[ReleaseSnapshot],
    attachments: &[AttachmentSnapshot],
) -> CustodyByteTotals {
    let mut totals = CustodyByteTotals::default();
    let mut unique_release: BTreeSet<([u8; 32], u64)> = BTreeSet::new();
    let mut unique_attachment: BTreeSet<([u8; 32], u64)> = BTreeSet::new();
    for rel in releases {
        if !rel.is_live() {
            continue;
        }
        totals.live_releases = totals.live_releases.saturating_add(1);
        for asset in &rel.assets {
            totals.live_release_assets = totals.live_release_assets.saturating_add(1);
            totals.release_asset_bytes =
                totals.release_asset_bytes.saturating_add(asset.byte_length);
            if unique_release.insert((asset.sha256, asset.byte_length)) {
                totals.unique_custody_bytes = totals
                    .unique_custody_bytes
                    .saturating_add(asset.byte_length);
            }
        }
    }
    for att in attachments {
        if !att.is_live() {
            continue;
        }
        totals.live_attachments = totals.live_attachments.saturating_add(1);
        totals.attachment_bytes = totals.attachment_bytes.saturating_add(att.byte_length);
        if unique_attachment.insert((att.sha256, att.byte_length)) {
            totals.unique_custody_bytes =
                totals.unique_custody_bytes.saturating_add(att.byte_length);
        }
    }
    totals.total_bytes = totals
        .release_asset_bytes
        .saturating_add(totals.attachment_bytes);
    totals
}

/// Typed refusal for native release and attachment operations.
#[derive(Debug)]
pub enum ReleaseAttachmentRefusal {
    Unauthenticated,
    Cell(CellRefusal),
    InvalidRequest(String),
    RecordNotFound,
    AssetNotFound,
    PayloadCeilingExceeded {
        observed: u64,
        ceiling: u64,
    },
    LengthMismatch {
        declared: u64,
        observed: u64,
    },
    DigestMismatch {
        declared: [u8; 32],
        observed: [u8; 32],
    },
    AdmissionRefused(RefusalCode),
    CustodyIntegrityMismatch,
    UnsafeCustodyPath(&'static str),
    CustodyUnavailable(&'static str),
    CustodyIo {
        operation: &'static str,
        detail: String,
    },
    Cancelled,
    DeadlineExceeded,
    CapacityCapExceeded(Box<crate::capacity_quota::CapacityCapRefusal>),
    Authority(String),
}

impl ReleaseAttachmentRefusal {
    /// Machine-readable refusal cause code for HTTP responses and NDJSON audit logs.
    #[must_use]
    pub const fn cause_code(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Cell(_) => "cell_read_refused",
            Self::InvalidRequest(_) => "invalid_request",
            Self::RecordNotFound => "record_not_found",
            Self::AssetNotFound => "asset_not_found",
            Self::PayloadCeilingExceeded { .. } => "payload_ceiling_exceeded",
            Self::LengthMismatch { .. } => "length_mismatch",
            Self::DigestMismatch { .. } => "digest_mismatch",
            Self::AdmissionRefused(_) => "admission_refused",
            Self::CustodyIntegrityMismatch => "custody_integrity_mismatch",
            Self::UnsafeCustodyPath(_) => "unsafe_custody_path",
            Self::CustodyUnavailable(_) => "custody_unavailable",
            Self::CustodyIo { .. } => "custody_io_error",
            Self::Cancelled => "cancelled",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::CapacityCapExceeded(refusal) => refusal.refusal_cause(),
            Self::Authority(_) => "authority_unavailable",
        }
    }

    /// HTTP status code matching this refusal.
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::RecordNotFound | Self::AssetNotFound => 404,
            Self::PayloadCeilingExceeded { .. } => 413,
            Self::InvalidRequest(_) | Self::LengthMismatch { .. } | Self::DigestMismatch { .. } => {
                400
            }
            Self::AdmissionRefused(_) => 409,
            Self::DeadlineExceeded => 408,
            Self::CapacityCapExceeded(refusal) => match refusal.cap_kind {
                crate::capacity_quota::CapacityCapKind::WriteCeiling => 429,
                crate::capacity_quota::CapacityCapKind::AccountStoredBytes
                | crate::capacity_quota::CapacityCapKind::RepositorySize => 413,
                crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => 403,
            },
            Self::Cell(_)
            | Self::CustodyIntegrityMismatch
            | Self::UnsafeCustodyPath(_)
            | Self::CustodyUnavailable(_)
            | Self::CustodyIo { .. }
            | Self::Cancelled
            | Self::Authority(_) => 503,
        }
    }

    pub(crate) fn from_transport(err: NodeReceiveTransportRefusal) -> Self {
        match err {
            NodeReceiveTransportRefusal::Unauthenticated => Self::Unauthenticated,
            NodeReceiveTransportRefusal::CellState(cell) => Self::Cell(cell),
            NodeReceiveTransportRefusal::CapacityCapExceeded(refusal) => {
                Self::CapacityCapExceeded(refusal)
            }
            NodeReceiveTransportRefusal::Admission(ad) => match *ad {
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress) => {
                    Self::Cancelled
                }
                AdmissionError::AsyncProjectionUnavailable(code) => Self::AdmissionRefused(code),
                other => Self::Authority(other.to_string()),
            },
            other => Self::Authority(other.to_string()),
        }
    }
}

impl fmt::Display for ReleaseAttachmentRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("authentication required"),
            Self::Cell(cell) => write!(f, "cell state refused operation: {cell:?}"),
            Self::InvalidRequest(msg) => write!(f, "invalid release/attachment request: {msg}"),
            Self::RecordNotFound => f.write_str("release or attachment record not found"),
            Self::AssetNotFound => f.write_str("custody asset payload not found"),
            Self::PayloadCeilingExceeded { observed, ceiling } => write!(
                f,
                "payload size {observed} bytes exceeds active custody ceiling of {ceiling} bytes"
            ),
            Self::LengthMismatch { declared, observed } => write!(
                f,
                "upload byte length {observed} does not match declared byte_length {declared}"
            ),
            Self::DigestMismatch { declared, observed } => write!(
                f,
                "upload SHA-256 {} does not match declared SHA-256 {}",
                sidecar::hex_32(observed),
                sidecar::hex_32(declared)
            ),
            Self::AdmissionRefused(code) => {
                write!(f, "canonical admission refused record transition: {code:?}")
            }
            Self::CustodyIntegrityMismatch => {
                f.write_str("stored custody payload failed integrity verification")
            }
            Self::UnsafeCustodyPath(msg) => write!(f, "unsafe custody path: {msg}"),
            Self::CustodyUnavailable(msg) => write!(f, "custody unavailable: {msg}"),
            Self::CustodyIo { operation, detail } => {
                write!(f, "custody I/O failure during {operation}: {detail}")
            }
            Self::Cancelled => f.write_str("release/attachment operation cancelled"),
            Self::DeadlineExceeded => f.write_str("release/attachment operation timed out"),
            Self::CapacityCapExceeded(refusal) => write!(f, "{refusal}"),
            Self::Authority(detail) => write!(f, "authority operation unavailable: {detail}"),
        }
    }
}

impl std::error::Error for ReleaseAttachmentRefusal {}

/// Parameters for creating a canonical release record bound to an existing tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateReleaseInput {
    pub number: ReleaseNumber,
    pub tag_name: RefName,
    pub name: String,
    pub body: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// Parameters for attaching an immutable asset to an existing live release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachReleaseAssetInput {
    pub number: ReleaseNumber,
    pub expected_version: ExpectedVersion,
    pub asset: ReleaseAssetMeta,
}

/// Parameters for creating a canonical attachment record on an existing issue/PR/comment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAttachmentInput {
    pub number: AttachmentNumber,
    pub target: AttachmentTarget,
    pub filename: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

enum PreparedCustodyAdmission {
    Decided(TxId, TerminalOutcome),
    Reserved {
        tx: TxId,
        context: AdmissionContext,
        exact_forge_bytes: u64,
        before_custody: u64,
        capacity_guard: Option<crate::capacity_quota::CapacityReservationGuard>,
    },
}

impl OneNode {
    async fn prepare_release_admission_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &ReleaseCommand,
    ) -> Result<PreparedCustodyAdmission, NodeReceiveTransportRefusal> {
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
        let (proposed_event, attempt) = releases::proposal(&context, command).map_err(error)?;
        let tx = attempt
            .derive()
            .map_err(|_| {
                error(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|source| error(source.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|source| error(source.into()))?;
            return Ok(PreparedCustodyAdmission::Decided(tx, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(proposed_event);
        let estimated_custody_delta = match &command.action {
            ReleaseAction::AttachAsset { asset } => asset.byte_length,
            _ => 0,
        };
        let before_custody = if self.service_config.capacity_quota().is_some() {
            self.custody_byte_totals_in(request)
                .await
                .map_or(0, |totals| totals.total_bytes)
        } else {
            0
        };
        let capacity_guard = self
            .reserve_exact_capacity_write_in(
                request,
                authenticated,
                exact_forge_bytes.saturating_add(estimated_custody_delta),
            )
            .await?;
        Ok(PreparedCustodyAdmission::Reserved {
            tx,
            context,
            exact_forge_bytes,
            before_custody,
            capacity_guard,
        })
    }

    async fn finish_release_admission_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &ReleaseCommand,
        limits: AdmissionLimits,
        prepared: PreparedCustodyAdmission,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let PreparedCustodyAdmission::Reserved {
            tx,
            context,
            exact_forge_bytes,
            before_custody,
            mut capacity_guard,
        } = prepared
        else {
            let PreparedCustodyAdmission::Decided(tx, terminal) = prepared else {
                unreachable!()
            };
            return Ok((tx, terminal));
        };
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let error = |source| NodeReceiveTransportRefusal::Admission(Box::new(source));
        let projection =
            NodeNativeMergeProjection::metadata(self, &context, authenticated).map_err(error)?;
        let terminal = Box::pin(releases::admit_release_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(error)?;
        if let DecisionOutcome::Committed {
            repository_commit_id,
        } = terminal.outcome
        {
            if let Some(guard) = capacity_guard.take() {
                let storage_account = guard.account();
                let committed_forge_bytes = Box::pin(
                    self.committed_forge_event_batch_bytes_in(request, repository_commit_id),
                )
                .await
                .unwrap_or(exact_forge_bytes);
                let after_custody = self
                    .custody_byte_totals_in(request)
                    .await
                    .map_or(before_custody, |totals| totals.total_bytes);
                if after_custody >= before_custody {
                    let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                        forge_records_bytes: committed_forge_bytes,
                        release_attachments_bytes: after_custody - before_custody,
                        ..Default::default()
                    });
                } else {
                    let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                        forge_records_bytes: committed_forge_bytes,
                        ..Default::default()
                    });
                    if let Ok(Some(store)) = self.open_capacity_quota_store() {
                        let _ = store.set_repository_release_attachments_bytes(
                            storage_account,
                            self.repository_id,
                            after_custody,
                        );
                    }
                }
            }
        } else if let Some(guard) = capacity_guard.take() {
            guard.release();
        }
        Ok((tx, terminal))
    }

    async fn prepare_attachment_admission_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &AttachmentCommand,
    ) -> Result<PreparedCustodyAdmission, NodeReceiveTransportRefusal> {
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
        let (proposed_event, attempt) = attachments::proposal(&context, command).map_err(error)?;
        let tx = attempt
            .derive()
            .map_err(|_| {
                error(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|source| error(source.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|source| error(source.into()))?;
            return Ok(PreparedCustodyAdmission::Decided(tx, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(proposed_event);
        let estimated_custody_delta = match &command.action {
            AttachmentAction::Create { byte_length, .. } => *byte_length,
            AttachmentAction::Delete => 0,
        };
        let before_custody = if self.service_config.capacity_quota().is_some() {
            self.custody_byte_totals_in(request)
                .await
                .map_or(0, |totals| totals.total_bytes)
        } else {
            0
        };
        let capacity_guard = self
            .reserve_exact_capacity_write_in(
                request,
                authenticated,
                exact_forge_bytes.saturating_add(estimated_custody_delta),
            )
            .await?;
        Ok(PreparedCustodyAdmission::Reserved {
            tx,
            context,
            exact_forge_bytes,
            before_custody,
            capacity_guard,
        })
    }

    async fn finish_attachment_admission_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &AttachmentCommand,
        limits: AdmissionLimits,
        prepared: PreparedCustodyAdmission,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let PreparedCustodyAdmission::Reserved {
            tx,
            context,
            exact_forge_bytes,
            before_custody,
            mut capacity_guard,
        } = prepared
        else {
            let PreparedCustodyAdmission::Decided(tx, terminal) = prepared else {
                unreachable!()
            };
            return Ok((tx, terminal));
        };
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let error = |source| NodeReceiveTransportRefusal::Admission(Box::new(source));
        let projection =
            NodeNativeMergeProjection::metadata(self, &context, authenticated).map_err(error)?;
        let terminal = Box::pin(attachments::admit_attachment_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(error)?;
        if let DecisionOutcome::Committed {
            repository_commit_id,
        } = terminal.outcome
        {
            if let Some(guard) = capacity_guard.take() {
                let storage_account = guard.account();
                let committed_forge_bytes = Box::pin(
                    self.committed_forge_event_batch_bytes_in(request, repository_commit_id),
                )
                .await
                .unwrap_or(exact_forge_bytes);
                let after_custody = self
                    .custody_byte_totals_in(request)
                    .await
                    .map_or(before_custody, |totals| totals.total_bytes);
                if after_custody >= before_custody {
                    let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                        forge_records_bytes: committed_forge_bytes,
                        release_attachments_bytes: after_custody - before_custody,
                        ..Default::default()
                    });
                } else {
                    let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                        forge_records_bytes: committed_forge_bytes,
                        ..Default::default()
                    });
                    if let Ok(Some(store)) = self.open_capacity_quota_store() {
                        let _ = store.set_repository_release_attachments_bytes(
                            storage_account,
                            self.repository_id,
                            after_custody,
                        );
                    }
                }
            }
        } else if let Some(guard) = capacity_guard.take() {
            guard.release();
        }
        Ok((tx, terminal))
    }

    /// Admit one canonical release command through conditional replacement of
    /// `RepositoryAuthorityHead`, matching `admit_milestone_durable_in`.
    pub async fn admit_release_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &ReleaseCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let prepared = self
            .prepare_release_admission_in(request, session, command)
            .await?;
        self.finish_release_admission_in(request, session, command, limits, prepared)
            .await
    }

    /// Admit one canonical attachment command through conditional replacement of
    /// `RepositoryAuthorityHead`.
    pub async fn admit_attachment_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &AttachmentCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let prepared = self
            .prepare_attachment_admission_in(request, session, command)
            .await?;
        self.finish_attachment_admission_in(request, session, command, limits, prepared)
            .await
    }

    /// Create a canonical release bound to an existing canonical Git tag (`refs/tags/*`).
    pub async fn create_release_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: CreateReleaseInput,
        limits: AdmissionLimits,
    ) -> Result<(TxId, ReleaseSnapshot), ReleaseAttachmentRefusal> {
        let number = input.number;
        let cmd = ReleaseCommand {
            number,
            expected_version: ExpectedVersion::NewStream,
            action: ReleaseAction::Create {
                tag_name: input.tag_name,
                name: input.name,
                body: input.body,
                draft: input.draft,
                prerelease: input.prerelease,
                assets: Vec::new(),
            },
        };
        cmd.action
            .validate()
            .map_err(|e| ReleaseAttachmentRefusal::InvalidRequest(format!("{e:?}")))?;
        let (tx, terminal) = self
            .admit_release_durable_in(request, session, &cmd, limits)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_release_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Verify asset upload bytes against ceiling, length, and SHA-256, stage them
    /// into immutable custody, and publish a canonical `ReleaseAction::AttachAsset`
    /// record on the existing live release.
    pub async fn attach_release_asset_bytes_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: AttachReleaseAssetInput,
        payload: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, ReleaseSnapshot), ReleaseAttachmentRefusal> {
        let AttachReleaseAssetInput {
            number,
            expected_version,
            asset,
        } = input;
        asset
            .validate()
            .map_err(|e| ReleaseAttachmentRefusal::InvalidRequest(format!("{e:?}")))?;
        let ceiling = self.service_config.forge_custody_max_bytes();
        if asset.byte_length > ceiling {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: asset.byte_length,
                ceiling,
            });
        }
        let asset_sha256 = asset.sha256;
        let asset_byte_length = asset.byte_length;
        let cmd = ReleaseCommand {
            number,
            expected_version,
            action: ReleaseAction::AttachAsset { asset },
        };
        let prepared = self
            .prepare_release_admission_in(request, session, &cmd)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        let _custody_fence = if matches!(prepared, PreparedCustodyAdmission::Reserved { .. }) {
            let fence = self.try_object_publication_custody().map_err(|_| {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "acquire_publication_custody",
                    detail: "concurrent GC holds exclusive fence; retry upload".to_owned(),
                }
            })?;
            #[cfg(unix)]
            {
                let store = ForgeCustodyStore::open_or_create(
                    self.storage_root(),
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    CustodyDomain::ReleaseAsset,
                    ceiling,
                )?;
                let live_check = || request.is_live();
                store.put_verified_bytes(
                    asset_sha256,
                    asset_byte_length,
                    payload,
                    Duration::from_secs(300),
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = (asset_sha256, asset_byte_length, payload);
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "release asset custody requires Unix",
                ));
            }
            Some(fence)
        } else {
            None
        };
        let (tx, terminal) = self
            .finish_release_admission_in(request, session, &cmd, limits, prepared)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_release_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Streaming counterpart to [`Self::attach_release_asset_bytes_in`] supporting
    /// verified payloads up to the configured ceiling (up to 512 MiB).
    pub async fn attach_release_asset_reader_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: AttachReleaseAssetInput,
        reader: &mut impl Read,
        limits: AdmissionLimits,
    ) -> Result<(TxId, ReleaseSnapshot), ReleaseAttachmentRefusal> {
        let AttachReleaseAssetInput {
            number,
            expected_version,
            asset,
        } = input;
        asset
            .validate()
            .map_err(|e| ReleaseAttachmentRefusal::InvalidRequest(format!("{e:?}")))?;
        let ceiling = self.service_config.forge_custody_max_bytes();
        if asset.byte_length > ceiling {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: asset.byte_length,
                ceiling,
            });
        }
        let asset_sha256 = asset.sha256;
        let asset_byte_length = asset.byte_length;
        let cmd = ReleaseCommand {
            number,
            expected_version,
            action: ReleaseAction::AttachAsset { asset },
        };
        let prepared = self
            .prepare_release_admission_in(request, session, &cmd)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        let _custody_fence = if matches!(prepared, PreparedCustodyAdmission::Reserved { .. }) {
            let fence = self.try_object_publication_custody().map_err(|_| {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "acquire_publication_custody",
                    detail: "concurrent GC holds exclusive fence; retry upload".to_owned(),
                }
            })?;
            #[cfg(unix)]
            {
                let store = ForgeCustodyStore::open_or_create(
                    self.storage_root(),
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    CustodyDomain::ReleaseAsset,
                    ceiling,
                )?;
                let live_check = || request.is_live();
                store.put_verified_reader(
                    asset_sha256,
                    asset_byte_length,
                    reader,
                    Duration::from_secs(300),
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = (asset_sha256, asset_byte_length, reader);
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "release asset custody requires Unix",
                ));
            }
            Some(fence)
        } else {
            None
        };
        let (tx, terminal) = self
            .finish_release_admission_in(request, session, &cmd, limits, prepared)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_release_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Publish a canonical `ReleaseAction::Delete` event. Physical custody bytes
    /// become unreachable and are reclaimed only through authenticated `fg gc`.
    pub async fn delete_release_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        number: ReleaseNumber,
        expected_version: ExpectedVersion,
        limits: AdmissionLimits,
    ) -> Result<(TxId, ReleaseSnapshot), ReleaseAttachmentRefusal> {
        let cmd = ReleaseCommand {
            number,
            expected_version,
            action: ReleaseAction::Delete,
        };
        let (tx, terminal) = self
            .admit_release_durable_in(request, session, &cmd, limits)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_release_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Verify attachment payload bytes against ceiling, length, and SHA-256,
    /// stage into immutable custody, and publish a canonical `AttachmentAction::Create`.
    pub async fn create_attachment_bytes_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: CreateAttachmentInput,
        payload: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, AttachmentSnapshot), ReleaseAttachmentRefusal> {
        let CreateAttachmentInput {
            number,
            target,
            filename,
            media_type,
            byte_length,
            sha256,
        } = input;
        let action = AttachmentAction::Create {
            target,
            filename,
            media_type,
            byte_length,
            sha256,
        };
        action
            .validate()
            .map_err(|e| ReleaseAttachmentRefusal::InvalidRequest(format!("{e:?}")))?;
        let ceiling = self.service_config.forge_custody_max_bytes();
        if byte_length > ceiling {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: byte_length,
                ceiling,
            });
        }
        let cmd = AttachmentCommand {
            number,
            expected_version: ExpectedVersion::NewStream,
            action,
        };
        let prepared = self
            .prepare_attachment_admission_in(request, session, &cmd)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        let _custody_fence = if matches!(prepared, PreparedCustodyAdmission::Reserved { .. }) {
            let fence = self.try_object_publication_custody().map_err(|_| {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "acquire_publication_custody",
                    detail: "concurrent GC holds exclusive fence; retry upload".to_owned(),
                }
            })?;
            #[cfg(unix)]
            {
                let store = ForgeCustodyStore::open_or_create(
                    self.storage_root(),
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    CustodyDomain::Attachment,
                    ceiling,
                )?;
                let live_check = || request.is_live();
                store.put_verified_bytes(
                    sha256,
                    byte_length,
                    payload,
                    Duration::from_secs(300),
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = payload;
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "attachment custody requires Unix",
                ));
            }
            Some(fence)
        } else {
            None
        };
        let (tx, terminal) = self
            .finish_attachment_admission_in(request, session, &cmd, limits, prepared)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_attachment_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Streaming counterpart to [`Self::create_attachment_bytes_in`].
    pub async fn create_attachment_reader_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: CreateAttachmentInput,
        reader: &mut impl Read,
        limits: AdmissionLimits,
    ) -> Result<(TxId, AttachmentSnapshot), ReleaseAttachmentRefusal> {
        let CreateAttachmentInput {
            number,
            target,
            filename,
            media_type,
            byte_length,
            sha256,
        } = input;
        let action = AttachmentAction::Create {
            target,
            filename,
            media_type,
            byte_length,
            sha256,
        };
        action
            .validate()
            .map_err(|e| ReleaseAttachmentRefusal::InvalidRequest(format!("{e:?}")))?;
        let ceiling = self.service_config.forge_custody_max_bytes();
        if byte_length > ceiling {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: byte_length,
                ceiling,
            });
        }
        let cmd = AttachmentCommand {
            number,
            expected_version: ExpectedVersion::NewStream,
            action,
        };
        let prepared = self
            .prepare_attachment_admission_in(request, session, &cmd)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        let _custody_fence = if matches!(prepared, PreparedCustodyAdmission::Reserved { .. }) {
            let fence = self.try_object_publication_custody().map_err(|_| {
                ReleaseAttachmentRefusal::CustodyIo {
                    operation: "acquire_publication_custody",
                    detail: "concurrent GC holds exclusive fence; retry upload".to_owned(),
                }
            })?;
            #[cfg(unix)]
            {
                let store = ForgeCustodyStore::open_or_create(
                    self.storage_root(),
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    CustodyDomain::Attachment,
                    ceiling,
                )?;
                let live_check = || request.is_live();
                store.put_verified_reader(
                    sha256,
                    byte_length,
                    reader,
                    Duration::from_secs(300),
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = reader;
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "attachment custody requires Unix",
                ));
            }
            Some(fence)
        } else {
            None
        };
        let (tx, terminal) = self
            .finish_attachment_admission_in(request, session, &cmd, limits, prepared)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_attachment_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Publish a canonical `AttachmentAction::Delete` event. Physical custody
    /// bytes become unreachable and are reclaimed only through authenticated `fg gc`.
    pub async fn delete_attachment_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        number: AttachmentNumber,
        expected_version: ExpectedVersion,
        limits: AdmissionLimits,
    ) -> Result<(TxId, AttachmentSnapshot), ReleaseAttachmentRefusal> {
        let cmd = AttachmentCommand {
            number,
            expected_version,
            action: AttachmentAction::Delete,
        };
        let (tx, terminal) = self
            .admit_attachment_durable_in(request, session, &cmd, limits)
            .await
            .map_err(ReleaseAttachmentRefusal::from_transport)?;
        match terminal.outcome {
            DecisionOutcome::Committed { .. } => {
                let snap = self
                    .read_attachment_unfiltered_in(request, number)
                    .await?
                    .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
                Ok((tx, snap))
            }
            DecisionOutcome::Refused { code, .. } => {
                Err(ReleaseAttachmentRefusal::AdmissionRefused(code))
            }
        }
    }

    /// Read one release respecting cell state and the repository's hidden-ref read policy.
    pub async fn read_release_in(
        &self,
        request: &NodeRequestContext,
        number: ReleaseNumber,
    ) -> Result<Option<ReleaseSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let (basis, hidden_refs) = self.release_read_basis_in(request).await?;
        let snap = releases::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            number,
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        Ok(snap.filter(|r| !hidden_refs.hides(r.tag_name.as_bytes())))
    }

    /// List releases respecting cell state and the repository's hidden-ref read policy.
    pub async fn list_releases_in(
        &self,
        request: &NodeRequestContext,
        include_deleted: bool,
    ) -> Result<Vec<ReleaseSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let (basis, hidden_refs) = self.release_read_basis_in(request).await?;
        let all = releases::read_all_at(&self.authority, request.authority(), &basis, &|| {
            !request.is_live()
        })
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        Ok(all
            .into_iter()
            .filter(|r| {
                (include_deleted || r.is_live()) && !hidden_refs.hides(r.tag_name.as_bytes())
            })
            .collect())
    }

    async fn release_read_basis_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<(PublicationBasis, RefVisibility), ReleaseAttachmentRefusal> {
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let basis = selected.basis().clone();
        let configuration = read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &basis.body().configuration_root,
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let mut hidden_refs = RefVisibility::new();
        if let Some(root) = configuration.policy_root {
            let policy = read_hidden_ref_policy_async(&self.authority, request.authority(), &root)
                .await
                .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
            let identity = fgit_authority::canonical_body_id(
                fgit_crypto::IdentityDomain::HiddenRefPolicy,
                CANONICAL_CODEC_VERSION,
                &policy,
            )
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
            if identity.algorithm() != root.algorithm() || identity.digest() != root.bytes() {
                return Err(ReleaseAttachmentRefusal::Authority(
                    "hidden ref policy root mismatch".to_owned(),
                ));
            }
            for rule in &policy.rules {
                hidden_refs
                    .push_rule(rule, &WireLimits::default())
                    .map_err(|_| {
                        ReleaseAttachmentRefusal::Authority(
                            "invalid hidden ref policy rule".to_owned(),
                        )
                    })?;
            }
        }
        Ok((basis, hidden_refs))
    }

    /// Read verified bytes of a live release asset by `(release_number, asset_name)`.
    pub async fn read_release_asset_bytes_in(
        &self,
        request: &NodeRequestContext,
        number: ReleaseNumber,
        asset_name: &str,
    ) -> Result<(ReleaseAssetMeta, Vec<u8>), ReleaseAttachmentRefusal> {
        let rel = self
            .read_release_in(request, number)
            .await?
            .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
        if !rel.is_live() {
            return Err(ReleaseAttachmentRefusal::RecordNotFound);
        }
        let asset = rel
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .cloned()
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
        #[cfg(unix)]
        {
            let store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::ReleaseAsset,
                custody::HARD_MAX_CUSTODY_BYTES,
            )?
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
            let live_check = || request.is_live();
            let bytes = store.read_verified_bytes(
                asset.sha256,
                asset.byte_length,
                Duration::from_secs(300),
                &live_check,
            )?;
            Ok((asset, bytes))
        }
        #[cfg(not(unix))]
        {
            let _ = asset;
            Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                "release asset custody requires Unix",
            ))
        }
    }

    /// Stream verified bytes of a live release asset (up to 512 MiB) directly to a
    /// newly created regular file (`0600`) at `destination`, refusing to overwrite or
    /// follow symlinks.
    pub async fn export_release_asset_to_file_in(
        &self,
        request: &NodeRequestContext,
        number: ReleaseNumber,
        asset_name: &str,
        destination: &Path,
    ) -> Result<ReleaseAssetMeta, ReleaseAttachmentRefusal> {
        let rel = self
            .read_release_in(request, number)
            .await?
            .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
        if !rel.is_live() {
            return Err(ReleaseAttachmentRefusal::RecordNotFound);
        }
        let asset = rel
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .cloned()
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
        #[cfg(unix)]
        {
            let store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::ReleaseAsset,
                custody::HARD_MAX_CUSTODY_BYTES,
            )?
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
            let live_check = || request.is_live();
            store.export_verified_to_file(
                asset.sha256,
                asset.byte_length,
                destination,
                false,
                Duration::from_secs(300),
                &live_check,
            )?;
            Ok(asset)
        }
        #[cfg(not(unix))]
        {
            let _ = (asset, destination);
            Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                "release asset custody requires Unix",
            ))
        }
    }

    /// Whether `attachment` may be disclosed at `basis` under canonical `hidden_refs`.
    ///
    /// Attachments bound to a pull request or pull request comment are disclosed
    /// only when that pull request is visible at `basis` (neither its source ref
    /// nor its target ref is hidden). Issue attachments remain visible because Git
    /// hidden-ref policies do not act as an issue ACL.
    pub(crate) async fn is_attachment_visible_at_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        hidden_refs: &RefVisibility,
        attachment: &AttachmentSnapshot,
        pr_visibility_cache: &mut BTreeMap<PullRequestNumber, bool>,
    ) -> Result<bool, ReleaseAttachmentRefusal> {
        if *hidden_refs == RefVisibility::new() {
            return Ok(true);
        }
        let pr_number = match attachment.target {
            AttachmentTarget::Issue(_) | AttachmentTarget::IssueComment { .. } => {
                return Ok(true);
            }
            AttachmentTarget::PullRequest(number)
            | AttachmentTarget::PullRequestComment {
                pull_request: number,
                ..
            } => number,
        };
        if let Some(&visible) = pr_visibility_cache.get(&pr_number) {
            return Ok(visible);
        }
        let visible_refs = |source: &RefName, target: &RefName| {
            !hidden_refs.hides(source.as_bytes()) && !hidden_refs.hides(target.as_bytes())
        };
        let cancelled = || !request.is_live();
        let page = pull_request::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            pr_number.get().saturating_sub(1),
            1,
            &visible_refs,
            &cancelled,
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let visible = page
            .pull_requests
            .first()
            .is_some_and(|view| view.number == pr_number);
        pr_visibility_cache.insert(pr_number, visible);
        Ok(visible)
    }

    /// Read one canonical attachment snapshot respecting cell state and the
    /// repository's canonical hidden-ref read policy.
    pub async fn read_attachment_in(
        &self,
        request: &NodeRequestContext,
        number: AttachmentNumber,
    ) -> Result<Option<AttachmentSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let (basis, hidden_refs) = self.release_read_basis_in(request).await?;
        let Some(snap) = attachments::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            number,
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?
        else {
            return Ok(None);
        };
        let mut pr_visibility_cache = BTreeMap::new();
        if !self
            .is_attachment_visible_at_in(
                request,
                &basis,
                &hidden_refs,
                &snap,
                &mut pr_visibility_cache,
            )
            .await?
        {
            return Ok(None);
        }
        Ok(Some(snap))
    }

    /// List canonical attachment snapshots (ordered by `AttachmentNumber`)
    /// respecting cell state and the repository's canonical hidden-ref read policy.
    pub async fn list_attachments_in(
        &self,
        request: &NodeRequestContext,
        include_deleted: bool,
    ) -> Result<Vec<AttachmentSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let (basis, hidden_refs) = self.release_read_basis_in(request).await?;
        let all = attachments::read_all_at(&self.authority, request.authority(), &basis, &|| {
            !request.is_live()
        })
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let mut pr_visibility_cache = BTreeMap::new();
        let mut visible = Vec::with_capacity(all.len());
        for att in all {
            if !include_deleted && !att.is_live() {
                continue;
            }
            if self
                .is_attachment_visible_at_in(
                    request,
                    &basis,
                    &hidden_refs,
                    &att,
                    &mut pr_visibility_cache,
                )
                .await?
            {
                visible.push(att);
            }
        }
        Ok(visible)
    }

    /// Read verified payload bytes for one live attachment record.
    pub async fn read_attachment_bytes_in(
        &self,
        request: &NodeRequestContext,
        number: AttachmentNumber,
    ) -> Result<(AttachmentSnapshot, Vec<u8>), ReleaseAttachmentRefusal> {
        let att = self
            .read_attachment_in(request, number)
            .await?
            .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
        if !att.is_live() {
            return Err(ReleaseAttachmentRefusal::RecordNotFound);
        }
        #[cfg(unix)]
        {
            let store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::Attachment,
                custody::HARD_MAX_CUSTODY_BYTES,
            )?
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
            let live_check = || request.is_live();
            let bytes = store.read_verified_bytes(
                att.sha256,
                att.byte_length,
                Duration::from_secs(300),
                &live_check,
            )?;
            Ok((att, bytes))
        }
        #[cfg(not(unix))]
        {
            let _ = att;
            Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                "attachment custody requires Unix",
            ))
        }
    }

    /// Stream verified bytes of a live attachment (up to 512 MiB) directly to a
    /// newly created regular file (`0600`) at `destination`, refusing to overwrite or
    /// follow symlinks.
    pub async fn export_attachment_to_file_in(
        &self,
        request: &NodeRequestContext,
        number: AttachmentNumber,
        destination: &Path,
    ) -> Result<AttachmentSnapshot, ReleaseAttachmentRefusal> {
        let att = self
            .read_attachment_in(request, number)
            .await?
            .ok_or(ReleaseAttachmentRefusal::RecordNotFound)?;
        if !att.is_live() {
            return Err(ReleaseAttachmentRefusal::RecordNotFound);
        }
        #[cfg(unix)]
        {
            let store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::Attachment,
                custody::HARD_MAX_CUSTODY_BYTES,
            )?
            .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
            let live_check = || request.is_live();
            store.export_verified_to_file(
                att.sha256,
                att.byte_length,
                destination,
                false,
                Duration::from_secs(300),
                &live_check,
            )?;
            Ok(att)
        }
        #[cfg(not(unix))]
        {
            let _ = (att, destination);
            Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                "attachment custody requires Unix",
            ))
        }
    }

    /// Compute exact per-repository stored-byte totals from authenticated live
    /// releases and attachments (including hidden-tag releases and hidden-ref PR
    /// attachments so capacity caps account for every live stored byte).
    pub async fn custody_byte_totals_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<CustodyByteTotals, ReleaseAttachmentRefusal> {
        let releases = self.list_releases_all_authenticated_in(request).await?;
        let attachments = self.list_attachments_all_authenticated_in(request).await?;
        Ok(compute_custody_totals(&releases, &attachments))
    }

    /// Enumerate exact authenticated live custody artifact IDs for both trust domains.
    /// Used exclusively by `fg gc` (`AGENTS.md` §5.5).
    pub(crate) async fn live_custody_artifact_ids_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<(BTreeSet<Digest>, BTreeSet<Digest>), ReleaseAttachmentRefusal> {
        let releases = self.list_releases_all_authenticated_in(request).await?;
        let attachments = self.list_attachments_all_authenticated_in(request).await?;
        let mut live_release_ids = BTreeSet::new();
        for rel in releases.iter().filter(|r| r.is_live()) {
            for asset in &rel.assets {
                live_release_ids.insert(custody_artifact_id(asset.sha256, asset.byte_length));
            }
        }
        let mut live_attachment_ids = BTreeSet::new();
        for att in attachments.iter().filter(|a| a.is_live()) {
            live_attachment_ids.insert(custody_artifact_id(att.sha256, att.byte_length));
        }
        Ok((live_release_ids, live_attachment_ids))
    }

    pub(crate) async fn read_release_unfiltered_in(
        &self,
        request: &NodeRequestContext,
        number: ReleaseNumber,
    ) -> Result<Option<ReleaseSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        releases::read_snapshot_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            number,
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))
    }

    pub(crate) async fn list_releases_all_authenticated_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<ReleaseSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        releases::read_all_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))
    }

    pub(crate) async fn read_attachment_unfiltered_in(
        &self,
        request: &NodeRequestContext,
        number: AttachmentNumber,
    ) -> Result<Option<AttachmentSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        attachments::read_snapshot_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            number,
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))
    }

    pub(crate) async fn list_attachments_all_authenticated_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<AttachmentSnapshot>, ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        attachments::read_all_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))
    }
}
