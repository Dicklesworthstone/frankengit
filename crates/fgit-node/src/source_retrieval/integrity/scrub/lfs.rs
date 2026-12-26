#![forbid(unsafe_code)]
//! Bounded damage inventories for authority-selected Git LFS pointers.
//!
//! Unlike stop-first portability verification, this reader retains independent
//! native-object, pointer and custody findings. An unreadable native object
//! makes pointer coverage incomplete even when the remaining payloads verify.
//! The existing Unix custody store is read-only here; no namespace is created,
//! no payload is repaired, and no retention or publication authority is granted.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

use fgit_object_fabric::artifact::storage::lfs::{
    LfsObject, LfsOid, LfsStore, MAX_OBJECT_BYTES, is_pointer_candidate,
};
use fgit_object_fabric::artifact::storage::{ArtifactOperation, ArtifactStorageError};
use fgit_object_fabric::{ObjectKind, StoreRefusal};
use fgit_types::{
    Digest, GitOid, HeadGeneration, RepositoryAuthorityHeadId, RepositoryId,
    RepositoryIncarnationId,
};

use super::super::{
    AuditCheckpoints, GraphAuditRefusal, ObjectOverLimit, checkpoint, read_audit_blob,
    revalidate_head,
};
use super::{ScrubQuery, ScrubRefusal};
use crate::{NodeRequestContext, OneNode};

const MAX_OBJECTS: usize = 1_000_000;
const MAX_BYTES: u64 = super::super::MAX_AUDIT_BYTES;
const DEFAULT_LFS_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_FINDINGS: usize = 1_000;
const POINTER_BYTES: usize = 1024;
const CHUNK_BYTES: usize = 64 * 1024;

/// Independent finite work bounds and optional exact source fences.
#[derive(Clone, Copy, Debug)]
pub struct LfsAuditQuery {
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub expected_generation: Option<HeadGeneration>,
    pub max_selected_objects: usize,
    pub max_lfs_objects: usize,
    /// Reserved native payload bytes, including a failed bounded read. The
    /// node's independent per-object ceiling still applies before each read.
    pub max_native_payload_bytes: u64,
    pub max_lfs_object_bytes: u64,
    /// Declared bytes of unique supported pointers, including missing custody.
    pub max_lfs_payload_bytes: u64,
    /// Bounds the findings and the native objects left unchecked together.
    pub max_findings: usize,
    /// One whole-operation deadline, including selection and head revalidation.
    pub timeout: Duration,
}

impl Default for LfsAuditQuery {
    fn default() -> Self {
        Self {
            expected_head: None,
            expected_generation: None,
            max_selected_objects: MAX_OBJECTS,
            max_lfs_objects: 4096,
            max_native_payload_bytes: 4 * 1024 * 1024 * 1024,
            max_lfs_object_bytes: MAX_OBJECT_BYTES,
            max_lfs_payload_bytes: DEFAULT_LFS_PAYLOAD_BYTES,
            max_findings: 100,
            timeout: Duration::from_secs(300),
        }
    }
}

impl LfsAuditQuery {
    fn validate(self) -> Result<(), LfsAuditRefusal> {
        for (name, value, maximum) in [
            (
                "max-selected-objects",
                self.max_selected_objects as u64,
                MAX_OBJECTS as u64,
            ),
            (
                "max-lfs-objects",
                self.max_lfs_objects as u64,
                MAX_OBJECTS as u64,
            ),
            (
                "max-native-payload-bytes",
                self.max_native_payload_bytes,
                MAX_BYTES,
            ),
            (
                "max-lfs-object-bytes",
                self.max_lfs_object_bytes,
                MAX_OBJECT_BYTES,
            ),
            (
                "max-lfs-payload-bytes",
                self.max_lfs_payload_bytes,
                MAX_BYTES,
            ),
            (
                "max-findings",
                self.max_findings as u64,
                MAX_FINDINGS as u64,
            ),
        ] {
            if value == 0 || value > maximum {
                return Err(LfsAuditRefusal::InvalidLimit(name));
            }
        }
        if self.timeout.is_zero() || self.timeout > super::super::MAX_HISTORY_COMMAND_TIME {
            return Err(LfsAuditRefusal::InvalidLimit("timeout"));
        }
        Ok(())
    }
}

/// Systemic failures never produce a successful or partial integrity receipt.
#[derive(Debug)]
pub enum LfsAuditRefusal {
    InvalidLimit(&'static str),
    Limit {
        field: &'static str,
        observed: u64,
        maximum: u64,
    },
    Selection(ScrubRefusal),
    Store(ArtifactStorageError),
    Audit(GraphAuditRefusal),
    Allocation,
}

impl fmt::Display for LfsAuditRefusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit(field) => write!(out, "invalid_lfs_audit_limit: {field}"),
            Self::Limit {
                field,
                observed,
                maximum,
            } => {
                write!(
                    out,
                    "lfs_audit_limit: {field}: {observed} exceeds {maximum}"
                )
            }
            Self::Selection(cause) => fmt::Display::fmt(cause, out),
            Self::Store(cause) => write!(out, "lfs_custody_root_unavailable: {cause}"),
            Self::Audit(cause) => fmt::Display::fmt(cause, out),
            Self::Allocation => out.write_str("lfs_audit_allocation_failed"),
        }
    }
}
impl std::error::Error for LfsAuditRefusal {}
impl From<GraphAuditRefusal> for LfsAuditRefusal {
    fn from(cause: GraphAuditRefusal) -> Self {
        Self::Audit(cause)
    }
}
impl From<ScrubRefusal> for LfsAuditRefusal {
    fn from(cause: ScrubRefusal) -> Self {
        Self::Selection(cause)
    }
}

/// Unverifiable is not synonymous with corrupt. In particular, filesystem
/// permissions can prevent pointer discovery. A native object above the node's
/// object ceiling is no finding; see [`SelectedLfsAudit::not_checked`].
#[derive(Debug)]
pub enum LfsAuditFindingCause {
    NativeObject(StoreRefusal),
    NativeFramingChanged,
    UnsupportedPointer(&'static str),
    ConflictingSize { first: u64, observed: u64 },
    PayloadMissing,
    Payload(ArtifactStorageError),
}

impl LfsAuditFindingCause {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NativeObject(_) => "native_object_unverifiable",
            Self::NativeFramingChanged => "native_object_framing_changed",
            Self::UnsupportedPointer(_) => "lfs_pointer_unsupported",
            Self::ConflictingSize { .. } => "lfs_pointer_conflicting_size",
            Self::PayloadMissing => "lfs_payload_missing",
            Self::Payload(_) => "lfs_payload_unverifiable",
        }
    }
}

impl fmt::Display for LfsAuditFindingCause {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeObject(cause) => fmt::Display::fmt(cause, out),
            Self::NativeFramingChanged => {
                out.write_str("native object kind or length changed during audit")
            }
            Self::UnsupportedPointer(cause) => out.write_str(cause),
            Self::ConflictingSize { first, observed } => write!(
                out,
                "one LFS OID has conflicting pointer lengths: {first} and {observed}"
            ),
            Self::PayloadMissing => {
                out.write_str("the selected LFS payload is absent from this custody scope")
            }
            Self::Payload(cause) => fmt::Display::fmt(cause, out),
        }
    }
}

#[derive(Debug)]
pub struct LfsAuditFinding {
    /// Original native pointer identity, or the native object that could not be
    /// inspected. Paths and mutable directory listings are not selection input.
    pub pointer: GitOid,
    pub object: Option<LfsObject>,
    pub cause: LfsAuditFindingCause,
}

/// An observation over one authenticated source, not a corruption lock, graph
/// connectivity proof, retention root, repair result or inventory of orphans.
#[derive(Debug)]
pub struct SelectedLfsAudit {
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    head: RepositoryAuthorityHeadId,
    generation: HeadGeneration,
    closure_root: Digest,
    selected_objects: usize,
    checked_native_objects: usize,
    verified_native_objects: usize,
    native_payload_bytes: u64,
    pointer_blobs: usize,
    selected_lfs_objects: usize,
    checked_lfs_objects: usize,
    verified_lfs_objects: usize,
    lfs_payload_bytes: u64,
    findings: Vec<LfsAuditFinding>,
    not_checked: Vec<ObjectOverLimit>,
    pointer_inventory_complete: bool,
    complete: bool,
}

impl SelectedLfsAudit {
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        self.repository
    }
    #[must_use]
    pub const fn repository_incarnation_id(&self) -> RepositoryIncarnationId {
        self.incarnation
    }
    #[must_use]
    pub const fn head(&self) -> RepositoryAuthorityHeadId {
        self.head
    }
    #[must_use]
    pub const fn generation(&self) -> HeadGeneration {
        self.generation
    }
    #[must_use]
    pub const fn closure_root(&self) -> Digest {
        self.closure_root
    }
    #[must_use]
    pub const fn selected_objects(&self) -> usize {
        self.selected_objects
    }
    #[must_use]
    pub const fn checked_native_objects(&self) -> usize {
        self.checked_native_objects
    }
    #[must_use]
    pub const fn verified_native_objects(&self) -> usize {
        self.verified_native_objects
    }
    /// Accounted bytes reserved before native reads, including failed reads.
    #[must_use]
    pub const fn native_payload_bytes(&self) -> u64 {
        self.native_payload_bytes
    }
    /// Candidate native blobs, including unsupported pointer syntax.
    #[must_use]
    pub const fn pointer_blobs(&self) -> usize {
        self.pointer_blobs
    }
    #[must_use]
    pub const fn selected_lfs_objects(&self) -> usize {
        self.selected_lfs_objects
    }
    #[must_use]
    pub const fn checked_lfs_objects(&self) -> usize {
        self.checked_lfs_objects
    }
    #[must_use]
    pub const fn verified_lfs_objects(&self) -> usize {
        self.verified_lfs_objects
    }
    /// Accounted declared bytes of the unique payloads whose custody was checked.
    #[must_use]
    pub const fn lfs_payload_bytes(&self) -> u64 {
        self.lfs_payload_bytes
    }
    #[must_use]
    pub fn findings(&self) -> &[LfsAuditFinding] {
        &self.findings
    }
    /// Native objects above the node's object ceiling. Their bytes have not
    /// been read, so the pointer inventory is not complete without them.
    #[must_use]
    pub fn not_checked(&self) -> &[ObjectOverLimit] {
        &self.not_checked
    }
    /// Every selected native object was verified and every candidate pointer
    /// decoded without conflicting declarations. Payload findings are separate.
    #[must_use]
    pub const fn pointer_inventory_complete(&self) -> bool {
        self.pointer_inventory_complete
    }
    /// The finding ceiling did not truncate either source or payload traversal.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }
    #[must_use]
    pub const fn healthy(&self) -> bool {
        self.complete && self.pointer_inventory_complete && self.findings.is_empty()
    }

    fn finding(&mut self, finding: LfsAuditFinding) -> Result<(), LfsAuditRefusal> {
        self.findings
            .try_reserve(1)
            .map_err(|_| LfsAuditRefusal::Allocation)?;
        self.findings.push(finding);
        Ok(())
    }

    const fn listed(&self) -> usize {
        self.findings.len() + self.not_checked.len()
    }
}

#[derive(Clone, Copy)]
struct Pointer {
    native: GitOid,
    object: LfsObject,
}

impl OneNode {
    /// Inspect all selected native source objects and every unique supported LFS
    /// pointer under one inherited request budget. Individual integrity failures
    /// become bounded findings; cancellation, authority movement and work limits
    /// return no receipt. The caller authorizes whole-repository trusted-local
    /// inspection, including hidden and admitted historical objects.
    pub async fn audit_selected_lfs_local_in(
        &self,
        request: &NodeRequestContext,
        lfs_root: &Path,
        query: LfsAuditQuery,
    ) -> Result<SelectedLfsAudit, LfsAuditRefusal> {
        self.audit_selected_lfs_with_hook(request, lfs_root, query, || {})
            .await
    }

    async fn audit_selected_lfs_with_hook(
        &self,
        request: &NodeRequestContext,
        lfs_root: &Path,
        query: LfsAuditQuery,
        before_revalidation: impl FnOnce(),
    ) -> Result<SelectedLfsAudit, LfsAuditRefusal> {
        let started = Instant::now();
        query.validate()?;
        let checks = AuditCheckpoints::new(request, started, query.timeout);
        checks.check()?;
        let page_objects = query.max_selected_objects.min(1000);
        let source_query = ScrubQuery {
            expected_head: query.expected_head,
            expected_generation: query.expected_generation,
            max_selected_objects: query.max_selected_objects,
            max_page_objects: page_objects,
            max_findings: page_objects.min(query.max_findings),
            timeout: query.timeout,
            ..Default::default()
        };
        let selected = self
            .prepare_scrub_selection_in(request, &source_query, started)
            .await?;
        checks.check()?;
        // Opening selects an existing private root and does not create its
        // namespace. Missing/unsafe custody configuration is a systemic refusal.
        let opened = LfsStore::open(
            lfs_root,
            self.tenant_id(),
            self.repository_id(),
            self.repository_incarnation_id(),
        );
        checks.check()?;
        let store = opened.map_err(LfsAuditRefusal::Store)?;
        let objects = selected.selected_closure().closure().objects();
        let mut report = SelectedLfsAudit {
            repository: self.repository_id(),
            incarnation: self.repository_incarnation_id(),
            head: selected.basis().id(),
            generation: selected.basis().generation(),
            closure_root: selected.selected_closure().root(),
            selected_objects: objects.len(),
            checked_native_objects: 0,
            verified_native_objects: 0,
            native_payload_bytes: 0,
            pointer_blobs: 0,
            selected_lfs_objects: 0,
            checked_lfs_objects: 0,
            verified_lfs_objects: 0,
            lfs_payload_bytes: 0,
            findings: Vec::new(),
            not_checked: Vec::new(),
            pointer_inventory_complete: true,
            complete: true,
        };
        let mut pointers = BTreeMap::<LfsOid, Pointer>::new();
        let mut selected_lfs_bytes = 0_u64;
        for &oid in objects {
            checks.check()?;
            if oid.algorithm() != self.object_format || oid.is_zero() {
                return Err(ScrubRefusal::ObjectFormat(oid).into());
            }
            if report.listed() == query.max_findings {
                report.complete = false;
                report.pointer_inventory_complete = false;
                break;
            }
            let inspected = self.audit_lfs_source_object(oid, &checks, &query, &mut report)?;
            if let Err(LfsAuditFindingCause::NativeObject(StoreRefusal::StreamingBudgetExceeded {
                offered,
                maximum,
            })) = &inspected
                && *maximum == self.max_object_bytes
                && *offered > *maximum
            {
                // The size of a healthy object is no damage. Its bytes stay
                // unread, so nothing here is certified complete either.
                report
                    .not_checked
                    .try_reserve(1)
                    .map_err(|_| LfsAuditRefusal::Allocation)?;
                report.not_checked.push(ObjectOverLimit {
                    oid,
                    payload_bytes: *offered,
                    maximum: *maximum,
                });
                report.pointer_inventory_complete = false;
                continue;
            }
            report.checked_native_objects += 1;
            match inspected {
                Ok(None) => report.verified_native_objects += 1,
                Ok(Some((prefix, length))) => {
                    report.verified_native_objects += 1;
                    if !is_pointer_candidate(&prefix) {
                        continue;
                    }
                    report.pointer_blobs += 1;
                    match classify_pointer(&prefix, length) {
                        Ok(object) => observe_pointer(
                            oid,
                            object,
                            &query,
                            &mut pointers,
                            &mut selected_lfs_bytes,
                            &mut report,
                        )?,
                        Err(cause) => {
                            report.pointer_inventory_complete = false;
                            report.finding(LfsAuditFinding {
                                pointer: oid,
                                object: None,
                                cause: LfsAuditFindingCause::UnsupportedPointer(cause),
                            })?;
                        }
                    }
                }
                Err(cause) => {
                    report.pointer_inventory_complete = false;
                    report.finding(LfsAuditFinding {
                        pointer: oid,
                        object: None,
                        cause,
                    })?;
                }
            }
        }
        report.selected_lfs_objects = pointers.len();
        checks.check()?;
        {
            let live = || checks.live();
            // The callback retains the original start and request: constructing this
            // storage operation cannot grant another whole-operation allowance.
            let operation =
                ArtifactOperation::new(query.max_lfs_object_bytes, query.timeout, &live)
                    .map_err(LfsAuditRefusal::Store)?;
            for pointer in pointers.into_values() {
                checks.check()?;
                if report.listed() == query.max_findings {
                    report.complete = false;
                    break;
                }
                report.checked_lfs_objects += 1;
                report.lfs_payload_bytes += pointer.object.size;
                let verified = store.contains(pointer.object, &operation);
                checks.check()?;
                let cause = match verified {
                    Ok(true) => {
                        report.verified_lfs_objects += 1;
                        continue;
                    }
                    Ok(false) => LfsAuditFindingCause::PayloadMissing,
                    Err(ArtifactStorageError::Cancelled | ArtifactStorageError::Deadline) => {
                        return Err(GraphAuditRefusal::Deadline.into());
                    }
                    Err(cause) => LfsAuditFindingCause::Payload(cause),
                };
                report.finding(LfsAuditFinding {
                    pointer: pointer.native,
                    object: Some(pointer.object),
                    cause,
                })?;
            }
        }
        checks.check()?;
        before_revalidation();
        checks.check()?;
        drop(checks);
        let current = self.authenticate_authority_head_in(request).await;
        checkpoint(request, started, query.timeout)?;
        let current = current.map_err(|cause| GraphAuditRefusal::Authority(Box::new(cause)))?;
        revalidate_head(selected.authenticated(), &current)?;
        Ok(report)
    }

    fn audit_lfs_source_object(
        &self,
        oid: GitOid,
        checks: &AuditCheckpoints<'_>,
        query: &LfsAuditQuery,
        report: &mut SelectedLfsAudit,
    ) -> Result<SourceInspection, LfsAuditRefusal> {
        checks.check()?;
        let header = self.fabric.read_header_bounded(oid, self.max_object_bytes);
        checks.check()?;
        let header = match header {
            Ok(header) => header,
            Err(cause) => return Ok(Err(LfsAuditFindingCause::NativeObject(cause))),
        };
        let charged = report
            .native_payload_bytes
            .saturating_add(header.payload_length);
        limit(
            "native payload bytes",
            charged,
            query.max_native_payload_bytes,
        )?;
        report.native_payload_bytes = charged;
        if header.kind != ObjectKind::Blob {
            let verified = self.fabric.verify_object_integrity_bounded(
                oid,
                header.payload_length,
                &mut || checks.live(),
            );
            checks.check()?;
            return Ok(match verified {
                Ok(object)
                    if object.object_kind() == header.kind
                        && object.payload_length() == header.payload_length =>
                {
                    Ok(None)
                }
                Ok(_) => Err(LfsAuditFindingCause::NativeFramingChanged),
                Err(cause) => Err(LfsAuditFindingCause::NativeObject(cause)),
            });
        }
        let opened = self
            .fabric
            .open_blob_stream_bounded(oid, header.payload_length);
        checks.check()?;
        let mut stream = match opened {
            Ok(stream) => stream,
            Err(cause) => return Ok(Err(LfsAuditFindingCause::NativeObject(cause))),
        };
        if stream.declared_length() != header.payload_length {
            return Ok(Err(LfsAuditFindingCause::NativeFramingChanged));
        }
        let mut prefix = Vec::new();
        prefix
            .try_reserve_exact(POINTER_BYTES)
            .map_err(|_| LfsAuditRefusal::Allocation)?;
        let mut buffer = vec![0_u8; CHUNK_BYTES];
        loop {
            let read = read_audit_blob(&mut stream, &mut buffer, checks);
            checks.check()?;
            match read {
                Ok(0) => break,
                Ok(count) => {
                    let copied = count.min(POINTER_BYTES - prefix.len());
                    prefix.extend_from_slice(&buffer[..copied]);
                }
                Err(cause) => return Ok(Err(LfsAuditFindingCause::NativeObject(cause))),
            }
        }
        Ok(Ok(Some((prefix, header.payload_length))))
    }
}

type SourceInspection = Result<Option<(Vec<u8>, u64)>, LfsAuditFindingCause>;

fn classify_pointer(prefix: &[u8], length: u64) -> Result<LfsObject, &'static str> {
    if length > POINTER_BYTES as u64 || prefix.len() as u64 != length {
        return Err("lfs_pointer_limit");
    }
    LfsObject::parse_pointer(prefix)
}

fn observe_pointer(
    native: GitOid,
    object: LfsObject,
    query: &LfsAuditQuery,
    pointers: &mut BTreeMap<LfsOid, Pointer>,
    payload_bytes: &mut u64,
    report: &mut SelectedLfsAudit,
) -> Result<(), LfsAuditRefusal> {
    // Every declaration respects the per-object envelope, even when another
    // native pointer already named this OID with a conflicting size.
    limit("LFS object bytes", object.size, query.max_lfs_object_bytes)?;
    if let Some(previous) = pointers.get(&object.oid) {
        if previous.object.size != object.size {
            report.pointer_inventory_complete = false;
            report.finding(LfsAuditFinding {
                pointer: native,
                object: Some(object),
                cause: LfsAuditFindingCause::ConflictingSize {
                    first: previous.object.size,
                    observed: object.size,
                },
            })?;
        }
        return Ok(());
    }
    limit(
        "LFS objects",
        pointers.len() as u64 + 1,
        query.max_lfs_objects as u64,
    )?;
    let total = payload_bytes.saturating_add(object.size);
    limit("LFS payload bytes", total, query.max_lfs_payload_bytes)?;
    *payload_bytes = total;
    pointers.insert(object.oid, Pointer { native, object });
    Ok(())
}

const fn limit(field: &'static str, observed: u64, maximum: u64) -> Result<(), LfsAuditRefusal> {
    if observed > maximum {
        Err(LfsAuditRefusal::Limit {
            field,
            observed,
            maximum,
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
