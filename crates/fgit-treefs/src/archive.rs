//! Bounded, deterministic USTAR and stored-ZIP materialization from a `TreeFS` base.
//!
//! This is a derived-output adapter, never an authority surface.  It reads only
//! objects selected by a [`TreeCapability`], rechecks every payload identity
//! through [`BaseView`], and returns a byte stream plus the exact base it came
//! from.  Nothing here writes a host path, changes a ref, or publishes a
//! repository decision.
//!
//! USTAR retains its portable bounded subset; stored ZIP requires exact UTF-8
//! names and represents symlink bodies as data. Neither silently introduces
//! compression, PAX or ZIP64. The shared ZIP byte builder grants no source
//! authority: verified renderers and paged native callers own that boundary.

use crate::base::{BaseError, BaseView, ObjectSource, ObjectSourceError};
use crate::capability::{CapabilityRefusal, TreeCapability};
use crate::path::TreePath;
use core::fmt::{self, Display, Formatter};
use fgit_crypto::{GitHashAlgorithm, GitObjectKind, GitOid, sha256_digest};
use fgit_types::{RepositoryCommitId, RepositoryId};
use std::collections::{BTreeMap, BTreeSet};

const TAR_BLOCK_BYTES: usize = 512;
const TAR_END_BYTES: usize = TAR_BLOCK_BYTES * 2;
const USTAR_NAME_BYTES: usize = 100;
const USTAR_LINK_BYTES: usize = 100;
const USTAR_PREFIX_BYTES: usize = 155;

/// Bounds applied before the renderer appends an archive record.
///
/// `BaseView` separately bounds each object according to its parse profile.
/// These limits bound this materializer's own retained metadata and output
/// stream, so a permissive object source cannot make archive output unbounded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TarLimits {
    /// Most headers (including directory headers) this archive may contain.
    pub max_entries: usize,
    /// Most bytes accepted for one regular-file payload.
    pub max_entry_bytes: usize,
    /// Most bytes in the complete USTAR stream, including headers and trailer.
    pub max_output_bytes: usize,
}

/// Bounds for the stored-ZIP archive profile.
///
/// ZIP and USTAR retain the same bounded member set and complete output stream,
/// so they deliberately share the same limit shape.  The format-specific
/// representability checks remain separate typed refusals.
pub type ZipLimits = TarLimits;

impl Default for TarLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_entry_bytes: 128 * 1024 * 1024,
            max_output_bytes: 512 * 1024 * 1024,
        }
    }
}

/// The deterministic archive profile used for a materialization receipt.
///
/// `UstarV1` fixes USTAR headers, zero uid/gid/mtime, no owner names, and no
/// PAX/GNU extension records.  Those choices make the same verified tree and
/// capability-visible paths render to the same bytes on every host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveProfile {
    /// Portable USTAR with fixed metadata and explicit typed refusals for
    /// unrepresentable entries.
    UstarV1,
    /// ZIP without compression, ZIP64, timestamps, or non-UTF-8 name
    /// recoding.  Symlinks are Unix-mode members whose body is link-text data.
    ZipStoreV1,
}

/// The member-selection rule represented by an archive receipt.
///
/// Materialization never widens a `TreeFS` capability. This explicit class
/// distinguishes a capability-scoped archive from a hypothetical complete
/// repository export of the same source tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveCompleteness {
    /// Every and only the entries visible through the supplied `TreeCapability`
    /// at render time, in canonical path order.
    CapabilityVisibleTreeV1,
}

/// The verification boundary crossed while rendering an archive.
///
/// This records a checked fact about the stream's inputs, not a new authority
/// decision: [`BaseView`] rechecks each read object's Git identity before the
/// renderer accepts its bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveVerification {
    /// Every tree and payload read for the selected member set passed
    /// `BaseView`'s source-object identity check.
    SourceObjectIdentitiesVerifiedV1,
}

/// The format and deterministic metadata of a rendered archive.
///
/// The receipt deliberately names the immutable base RCR and tree identity
/// rather than a local output directory.  The output remains disposable: a
/// caller can discard it and render the same archive again from verified base
/// objects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveReceipt<A: GitHashAlgorithm> {
    repository_id: RepositoryId,
    source_rcr_id: RepositoryCommitId,
    source_commit_oid: GitOid<A>,
    source_tree_oid: GitOid<A>,
    profile: ArchiveProfile,
    completeness: ArchiveCompleteness,
    verification: ArchiveVerification,
    entry_paths: Vec<TreePath>,
    entry_count: usize,
    regular_file_bytes: usize,
    stream_bytes: usize,
    stream_sha256: [u8; 32],
}

impl<A: GitHashAlgorithm> ArchiveReceipt<A> {
    /// The repository whose authenticated base supplied this materialization.
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        self.repository_id
    }

    /// The canonical RCR to which the source base is pinned.
    #[must_use]
    pub const fn source_rcr_id(&self) -> RepositoryCommitId {
        self.source_rcr_id
    }

    /// The immutable commit selected by the source RCR.
    ///
    /// The tree identity alone is not a source-head identity: distinct commits
    /// may intentionally name the same root tree.  Retaining both makes the
    /// receipt precise about its authority-selected source without elevating
    /// either derived archive bytes or the receipt itself to authority.
    #[must_use]
    pub const fn source_commit_oid(&self) -> &GitOid<A> {
        &self.source_commit_oid
    }

    /// The immutable root tree from which the stream was rendered.
    #[must_use]
    pub const fn source_tree_oid(&self) -> &GitOid<A> {
        &self.source_tree_oid
    }

    /// The renderer profile that fixes the observable stream format.
    #[must_use]
    pub const fn profile(&self) -> ArchiveProfile {
        self.profile
    }

    /// The exact capability-scoped member-selection rule used for this output.
    #[must_use]
    pub const fn completeness(&self) -> ArchiveCompleteness {
        self.completeness
    }

    /// The object-identity verification boundary crossed for this output.
    #[must_use]
    pub const fn verification(&self) -> ArchiveVerification {
        self.verification
    }

    /// The complete capability-visible member set, in canonical path order.
    ///
    /// The path set binds this receipt to one materialized subset of the base;
    /// source tree plus profile alone would not distinguish a narrow archive
    /// from a broader archive of the same repository.
    #[must_use]
    pub fn entry_paths(&self) -> &[TreePath] {
        &self.entry_paths
    }

    /// The number of rendered USTAR headers, including directories.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Total source bytes represented as regular-file payloads.
    #[must_use]
    pub const fn regular_file_bytes(&self) -> usize {
        self.regular_file_bytes
    }

    /// Complete stream size including USTAR headers, padding, and trailer.
    #[must_use]
    pub const fn stream_bytes(&self) -> usize {
        self.stream_bytes
    }

    /// SHA-256 of the complete emitted stream, including all format trailers.
    ///
    /// This digest identifies derived bytes only.  It neither publishes nor
    /// replaces the source RCR named by this receipt.
    #[must_use]
    pub const fn stream_sha256(&self) -> &[u8; 32] {
        &self.stream_sha256
    }

    /// Whether `stream` is exactly the derived byte sequence this receipt
    /// names.
    ///
    /// This checks only disposable materialization bytes.  It does not make a
    /// matching stream current, durable, or authorized; callers still need to
    /// read and validate the authority-selected source RCR before serving it.
    #[must_use]
    pub fn matches_stream(&self, stream: &[u8]) -> bool {
        stream.len() == self.stream_bytes && sha256_digest(stream) == self.stream_sha256
    }
}

/// A complete USTAR materialization and its provenance receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UstarArchive<A: GitHashAlgorithm> {
    bytes: Vec<u8>,
    receipt: ArchiveReceipt<A>,
}

impl<A: GitHashAlgorithm> UstarArchive<A> {
    /// Renders the capability-visible portion of `base` as a USTAR stream.
    ///
    /// Directory discovery is completed before blob rendering, making output
    /// order independent of source scheduling and refusing entry-count excess
    /// before any archive record is retained.  Every blob is read through the
    /// identity-verifying `BaseView` boundary and charged to `capability`.
    pub fn render<S: ObjectSource<A>>(
        base: &BaseView<A>,
        source: &S,
        capability: &mut TreeCapability,
        now: u64,
        limits: TarLimits,
    ) -> Result<Self, ArchiveRefusal> {
        let mut entries = BTreeMap::new();
        discover_directory(base, source, capability, None, now, limits, &mut entries)?;
        preflight_ustar_paths(entries.keys())?;

        let entry_paths = receipt_paths(&entries)?;
        let entry_count = entry_paths.len();
        let mut bytes = Vec::new();
        let mut regular_file_bytes = 0_usize;
        for (path, entry) in entries {
            match entry {
                PlannedEntry::Directory => append_record(
                    &mut bytes,
                    &path,
                    TarEntryKind::Directory,
                    0o755,
                    &[],
                    limits.max_output_bytes,
                )?,
                PlannedEntry::File { oid, mode } => {
                    let body = read_blob(base, source, capability, &path, &oid, now)?;
                    if body.len() > limits.max_entry_bytes {
                        return Err(ArchiveRefusal::EntryBytesExceeded {
                            path,
                            observed: body.len(),
                            limit: limits.max_entry_bytes,
                        });
                    }
                    regular_file_bytes = regular_file_bytes
                        .checked_add(body.len())
                        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
                    append_record(
                        &mut bytes,
                        &path,
                        TarEntryKind::File,
                        file_mode(&path, &mode)?,
                        &body,
                        limits.max_output_bytes,
                    )?;
                }
                PlannedEntry::Symlink { oid } => {
                    let target = read_blob(base, source, capability, &path, &oid, now)?;
                    if target.contains(&0) {
                        return Err(ArchiveRefusal::SymlinkTargetContainsNul { path });
                    }
                    if target.len() > USTAR_LINK_BYTES {
                        return Err(ArchiveRefusal::SymlinkTargetTooLong {
                            path,
                            observed: target.len(),
                            limit: USTAR_LINK_BYTES,
                        });
                    }
                    append_record_with_link(
                        &mut bytes,
                        &path,
                        0o777,
                        &target,
                        limits.max_output_bytes,
                    )?;
                }
            }
        }

        reserve_append_capacity(&mut bytes, TAR_END_BYTES, limits.max_output_bytes)?;
        bytes.resize(bytes.len() + TAR_END_BYTES, 0);

        let receipt = ArchiveReceipt {
            repository_id: base.repository_id(),
            source_rcr_id: base.base_rcr_id(),
            source_commit_oid: *base.base_commit_oid(),
            source_tree_oid: *base.base_tree_oid(),
            profile: ArchiveProfile::UstarV1,
            completeness: ArchiveCompleteness::CapabilityVisibleTreeV1,
            verification: ArchiveVerification::SourceObjectIdentitiesVerifiedV1,
            entry_paths,
            entry_count,
            regular_file_bytes,
            stream_bytes: bytes.len(),
            stream_sha256: sha256_digest(&bytes),
        };
        Ok(Self { bytes, receipt })
    }

    /// The exact USTAR stream.  It has no host-path side effect.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The immutable source and output metadata for this stream.
    #[must_use]
    pub const fn receipt(&self) -> &ArchiveReceipt<A> {
        &self.receipt
    }
}

const ZIP_LOCAL_HEADER_BYTES: usize = 30;
const ZIP_CENTRAL_HEADER_BYTES: usize = 46;
const ZIP_END_BYTES: usize = 22;
const ZIP_VERSION: u16 = 20;
const ZIP_VERSION_MADE_BY_UNIX: u16 = (3 << 8) | ZIP_VERSION;
const ZIP_UTF8_FLAG: u16 = 1 << 11;
const ZIP_DOS_EPOCH_DATE: u16 = 1 << 5 | 1;

/// A complete deterministic stored-ZIP materialization and its provenance.
///
/// This profile intentionally does no DEFLATE: all compressed and
/// uncompressed sizes are equal, which keeps the first ZIP adapter auditable
/// while the shared limits still bound retained output.  A compression profile
/// can arrive later without changing source verification or receipt shape.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZipArchive<A: GitHashAlgorithm> {
    bytes: Vec<u8>,
    receipt: ArchiveReceipt<A>,
}

impl<A: GitHashAlgorithm> ZipArchive<A> {
    /// Renders the capability-visible base as a deterministic stored ZIP.
    ///
    /// ZIP names are explicitly UTF-8 in this profile.  Git names are byte
    /// strings, so a non-UTF-8 path is refused rather than silently encoded as
    /// CP437, lossily normalized, or declared UTF-8 under a false flag.
    pub fn render<S: ObjectSource<A>>(
        base: &BaseView<A>,
        source: &S,
        capability: &mut TreeCapability,
        now: u64,
        limits: ZipLimits,
    ) -> Result<Self, ArchiveRefusal> {
        let mut entries = BTreeMap::new();
        discover_directory(base, source, capability, None, now, limits, &mut entries)?;

        let entry_paths = receipt_paths(&entries)?;
        let entry_count = entry_paths.len();
        let _ = zip_u16(entry_count, "archive entry count")?;
        for (path, entry) in &entries {
            validate_zip_member_name(path, zip_entry_kind(entry))?;
        }
        let mut output = StoredZipBuilder::new(limits);
        let mut regular_file_bytes = 0_usize;
        for (path, entry) in entries {
            let (kind, mode, body) = match entry {
                PlannedEntry::Directory => (ZipEntryKind::Directory, 0o755, Vec::new()),
                PlannedEntry::File { oid, mode } => {
                    let body = read_blob(base, source, capability, &path, &oid, now)?;
                    ensure_zip_entry_bytes(&path, body.len(), limits.max_entry_bytes)?;
                    regular_file_bytes = regular_file_bytes
                        .checked_add(body.len())
                        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
                    (ZipEntryKind::File, file_mode(&path, &mode)?, body)
                }
                PlannedEntry::Symlink { oid } => {
                    let body = read_blob(base, source, capability, &path, &oid, now)?;
                    ensure_zip_entry_bytes(&path, body.len(), limits.max_entry_bytes)?;
                    (ZipEntryKind::Symlink, 0o777, body)
                }
            };
            output.append(&path, kind, mode, &body)?;
        }
        let bytes = output.finish()?;

        let receipt = ArchiveReceipt {
            repository_id: base.repository_id(),
            source_rcr_id: base.base_rcr_id(),
            source_commit_oid: *base.base_commit_oid(),
            source_tree_oid: *base.base_tree_oid(),
            profile: ArchiveProfile::ZipStoreV1,
            completeness: ArchiveCompleteness::CapabilityVisibleTreeV1,
            verification: ArchiveVerification::SourceObjectIdentitiesVerifiedV1,
            entry_paths,
            entry_count,
            regular_file_bytes,
            stream_bytes: bytes.len(),
            stream_sha256: sha256_digest(&bytes),
        };
        Ok(Self { bytes, receipt })
    }

    /// The exact stored-ZIP stream.  It has no host-path side effect.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The immutable source and output metadata for this stream.
    #[must_use]
    pub const fn receipt(&self) -> &ArchiveReceipt<A> {
        &self.receipt
    }
}

/// The Unix type represented by a stored-ZIP member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZipEntryKind {
    /// Regular file; executable bits are supplied separately as its mode.
    File,
    /// Directory; its archive name ends in a slash and its body must be empty.
    Directory,
    /// Symlink; the body is link-text data and is never followed by the encoder.
    Symlink,
}

/// Bounded encoding of already-selected members in the `ZipStoreV1` profile.
///
/// This is the shared byte encoder used by [`ZipArchive`] and by paged native
/// source exports. It authenticates no source and grants no capability: callers
/// retain their own verified source selection and receipt. Member order is the
/// caller's order; paths retain exact UTF-8 bytes and duplicates refuse. Symlink
/// targets remain data; a host-facing caller must apply its extraction policy.
///
/// Every append reserves room for the complete central directory and trailer
/// before retaining its payload. A refused member leaves the previously accepted
/// stream intact. Nothing is exposed until the consuming `finish` succeeds.
#[derive(Debug)]
pub struct StoredZipBuilder {
    limits: ZipLimits,
    bytes: Vec<u8>,
    central: Vec<ZipCentralEntry>,
    paths: BTreeSet<TreePath>,
    central_bytes: usize,
}

impl StoredZipBuilder {
    /// Starts an empty derived archive under explicit byte and member bounds.
    #[must_use]
    pub const fn new(limits: ZipLimits) -> Self {
        Self {
            limits,
            bytes: Vec::new(),
            central: Vec::new(),
            paths: BTreeSet::new(),
            central_bytes: 0,
        }
    }

    /// Largest next payload after accounting for both name copies, all retained
    /// central records, the next header, and the final end record.
    ///
    /// Paged callers can reject an oversized declared body before assembling it.
    /// This does not reserve a member; `append` repeats every bound.
    pub fn remaining_payload(
        &self,
        path: &TreePath,
        kind: ZipEntryKind,
    ) -> Result<usize, ArchiveRefusal> {
        validate_zip_member_name(path, kind)?;
        if self.paths.contains(path) {
            return Err(ArchiveRefusal::DuplicatePath { path: path.clone() });
        }
        let count = self
            .central
            .len()
            .checked_add(1)
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        if count > self.limits.max_entries {
            return Err(ArchiveRefusal::EntryLimitExceeded {
                observed: count,
                limit: self.limits.max_entries,
            });
        }
        let _ = zip_u16(count, "archive entry count")?;
        let name_bytes = path
            .as_bytes()
            .len()
            .checked_add(usize::from(kind == ZipEntryKind::Directory))
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        let required = self
            .bytes
            .len()
            .checked_add(self.central_bytes)
            .and_then(|size| size.checked_add(ZIP_LOCAL_HEADER_BYTES))
            .and_then(|size| size.checked_add(ZIP_CENTRAL_HEADER_BYTES))
            .and_then(|size| size.checked_add(name_bytes.checked_mul(2)?))
            .and_then(|size| size.checked_add(ZIP_END_BYTES))
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        let remaining = self.limits.max_output_bytes.checked_sub(required).ok_or(
            ArchiveRefusal::OutputBytesExceeded {
                observed: required,
                limit: self.limits.max_output_bytes,
            },
        )?;
        Ok(remaining.min(self.limits.max_entry_bytes))
    }

    /// Appends exact member bytes with fixed metadata and a Unix permission mode.
    /// Directory bodies and modes wider than the permission bits refuse.
    pub fn append(
        &mut self,
        path: &TreePath,
        kind: ZipEntryKind,
        mode: u64,
        body: &[u8],
    ) -> Result<(), ArchiveRefusal> {
        let remaining = self.remaining_payload(path, kind)?;
        if mode > 0o7777 {
            return Err(ArchiveRefusal::ZipFieldOverflow {
                field: "Unix permission mode",
                observed: mode,
                limit: 0o7777,
            });
        }
        if kind == ZipEntryKind::Directory && !body.is_empty() {
            return Err(ArchiveRefusal::ZipDirectoryPayload { path: path.clone() });
        }
        ensure_zip_entry_bytes(path, body.len(), self.limits.max_entry_bytes)?;
        if body.len() > remaining {
            return Err(ArchiveRefusal::OutputBytesExceeded {
                observed: self
                    .limits
                    .max_output_bytes
                    .checked_add(body.len() - remaining)
                    .ok_or(ArchiveRefusal::OutputSizeOverflow)?,
                limit: self.limits.max_output_bytes,
            });
        }
        self.central
            .try_reserve(1)
            .map_err(|_| ArchiveRefusal::AllocationFailed { requested: 1 })?;
        let name = zip_member_name(path, kind)?;
        let central_bytes = self
            .central_bytes
            .checked_add(ZIP_CENTRAL_HEADER_BYTES)
            .and_then(|size| size.checked_add(name.len()))
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        let entry = append_zip_local(
            &mut self.bytes,
            name,
            kind,
            mode,
            body,
            self.limits.max_output_bytes,
        )?;
        self.central.push(entry);
        self.paths.insert(path.clone());
        self.central_bytes = central_bytes;
        Ok(())
    }

    /// Completes the central directory and returns only the complete ZIP stream.
    pub fn finish(mut self) -> Result<Vec<u8>, ArchiveRefusal> {
        let additional = self
            .central_bytes
            .checked_add(ZIP_END_BYTES)
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        reserve_append_capacity(&mut self.bytes, additional, self.limits.max_output_bytes)?;
        append_zip_central_directory(&mut self.bytes, &self.central, self.limits.max_output_bytes)?;
        Ok(self.bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ZipCentralEntry {
    name: Vec<u8>,
    kind: ZipEntryKind,
    mode: u64,
    crc32: u32,
    size: u32,
    local_offset: u32,
}

fn ensure_zip_entry_bytes(
    path: &TreePath,
    observed: usize,
    limit: usize,
) -> Result<(), ArchiveRefusal> {
    if observed > limit {
        return Err(ArchiveRefusal::EntryBytesExceeded {
            path: path.clone(),
            observed,
            limit,
        });
    }
    Ok(())
}

fn zip_member_name(path: &TreePath, kind: ZipEntryKind) -> Result<Vec<u8>, ArchiveRefusal> {
    validate_zip_member_name(path, kind)?;
    let mut name = path.as_bytes().to_vec();
    if kind == ZipEntryKind::Directory {
        name.push(b'/');
    }
    Ok(name)
}

fn validate_zip_member_name(path: &TreePath, kind: ZipEntryKind) -> Result<(), ArchiveRefusal> {
    if std::str::from_utf8(path.as_bytes()).is_err() {
        return Err(ArchiveRefusal::ZipPathNotUtf8 { path: path.clone() });
    }
    let directory_suffix = usize::from(kind == ZipEntryKind::Directory);
    let length = path
        .as_bytes()
        .len()
        .checked_add(directory_suffix)
        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
    let _ = zip_u16(length, "member name length")?;
    Ok(())
}

const fn zip_entry_kind<A: GitHashAlgorithm>(entry: &PlannedEntry<A>) -> ZipEntryKind {
    match entry {
        PlannedEntry::Directory => ZipEntryKind::Directory,
        PlannedEntry::File { .. } => ZipEntryKind::File,
        PlannedEntry::Symlink { .. } => ZipEntryKind::Symlink,
    }
}

fn append_zip_local(
    bytes: &mut Vec<u8>,
    name: Vec<u8>,
    kind: ZipEntryKind,
    mode: u64,
    body: &[u8],
    max_output_bytes: usize,
) -> Result<ZipCentralEntry, ArchiveRefusal> {
    let local_offset = zip_u32(bytes.len(), "local header offset")?;
    let name_len = zip_u16(name.len(), "member name length")?;
    let size = zip_u32(body.len(), "member payload size")?;
    let record_bytes = ZIP_LOCAL_HEADER_BYTES
        .checked_add(name.len())
        .and_then(|value| value.checked_add(body.len()))
        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
    reserve_append_capacity(bytes, record_bytes, max_output_bytes)?;

    push_u32_le(bytes, 0x0403_4b50);
    push_u16_le(bytes, ZIP_VERSION);
    push_u16_le(bytes, ZIP_UTF8_FLAG);
    push_u16_le(bytes, 0);
    push_u16_le(bytes, 0);
    push_u16_le(bytes, ZIP_DOS_EPOCH_DATE);
    let crc32 = zip_crc32(body);
    push_u32_le(bytes, crc32);
    push_u32_le(bytes, size);
    push_u32_le(bytes, size);
    push_u16_le(bytes, name_len);
    push_u16_le(bytes, 0);
    bytes.extend_from_slice(&name);
    bytes.extend_from_slice(body);

    Ok(ZipCentralEntry {
        name,
        kind,
        mode,
        crc32,
        size,
        local_offset,
    })
}

fn append_zip_central_directory(
    bytes: &mut Vec<u8>,
    entries: &[ZipCentralEntry],
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    let entry_count = zip_u16(entries.len(), "archive entry count")?;
    let central_offset = zip_u32(bytes.len(), "central directory offset")?;
    let central_start = bytes.len();
    for entry in entries {
        let name_len = zip_u16(entry.name.len(), "central member name length")?;
        let record_bytes = ZIP_CENTRAL_HEADER_BYTES
            .checked_add(entry.name.len())
            .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
        reserve_append_capacity(bytes, record_bytes, max_output_bytes)?;

        push_u32_le(bytes, 0x0201_4b50);
        push_u16_le(bytes, ZIP_VERSION_MADE_BY_UNIX);
        push_u16_le(bytes, ZIP_VERSION);
        push_u16_le(bytes, ZIP_UTF8_FLAG);
        push_u16_le(bytes, 0);
        push_u16_le(bytes, 0);
        push_u16_le(bytes, ZIP_DOS_EPOCH_DATE);
        push_u32_le(bytes, entry.crc32);
        push_u32_le(bytes, entry.size);
        push_u32_le(bytes, entry.size);
        push_u16_le(bytes, name_len);
        push_u16_le(bytes, 0);
        push_u16_le(bytes, 0);
        push_u16_le(bytes, 0);
        push_u16_le(bytes, 0);
        push_u32_le(bytes, zip_external_attributes(entry.kind, entry.mode));
        push_u32_le(bytes, entry.local_offset);
        bytes.extend_from_slice(&entry.name);
    }
    let central_size = bytes
        .len()
        .checked_sub(central_start)
        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
    let central_size = zip_u32(central_size, "central directory size")?;
    reserve_append_capacity(bytes, ZIP_END_BYTES, max_output_bytes)?;
    push_u32_le(bytes, 0x0605_4b50);
    push_u16_le(bytes, 0);
    push_u16_le(bytes, 0);
    push_u16_le(bytes, entry_count);
    push_u16_le(bytes, entry_count);
    push_u32_le(bytes, central_size);
    push_u32_le(bytes, central_offset);
    push_u16_le(bytes, 0);
    Ok(())
}

fn zip_u16(value: usize, field: &'static str) -> Result<u16, ArchiveRefusal> {
    u16::try_from(value).map_err(|_| ArchiveRefusal::ZipFieldOverflow {
        field,
        observed: u64::try_from(value).unwrap_or(u64::MAX),
        limit: u64::from(u16::MAX),
    })
}

fn zip_u32(value: usize, field: &'static str) -> Result<u32, ArchiveRefusal> {
    u32::try_from(value).map_err(|_| ArchiveRefusal::ZipFieldOverflow {
        field,
        observed: u64::try_from(value).unwrap_or(u64::MAX),
        limit: u64::from(u32::MAX),
    })
}

fn push_u16_le(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_u32_le(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn zip_crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    !crc
}

fn zip_external_attributes(kind: ZipEntryKind, mode: u64) -> u32 {
    let unix_mode = match kind {
        ZipEntryKind::File => 0o100_000 | mode,
        ZipEntryKind::Directory => 0o040_000 | mode,
        ZipEntryKind::Symlink => 0o120_000 | mode,
    };
    let dos_attributes = u32::from(kind == ZipEntryKind::Directory) << 4;
    let unix_mode = unix_mode.to_be_bytes();
    let unix_mode = u32::from_be_bytes([unix_mode[4], unix_mode[5], unix_mode[6], unix_mode[7]]);
    (unix_mode << 16) | dos_attributes
}

/// Why an archive materialization was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArchiveRefusal {
    /// Discovering the authenticated tree failed.
    Base(BaseError),
    /// Reading a verified blob failed.
    Source(ObjectSourceError),
    /// The read capability refused a payload fetch or budget charge.
    Capability(CapabilityRefusal),
    /// A tree supplied the same archive name twice.
    DuplicatePath {
        /// The duplicate archive path.
        path: TreePath,
    },
    /// The archive would exceed its header-count bound.
    EntryLimitExceeded {
        /// Headers that would have been emitted.
        observed: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// An archive payload exceeds its per-entry body bound.
    EntryBytesExceeded {
        /// The member path.
        path: TreePath,
        /// Bytes returned by the verified object read.
        observed: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// A Git submodule cannot be represented as a portable USTAR member here.
    SubmoduleUnsupported {
        /// The submodule path.
        path: TreePath,
    },
    /// The path cannot fit in USTAR's name and prefix fields.
    PathTooLong {
        /// The entry path.
        path: TreePath,
        /// Bytes in the path.
        observed: usize,
        /// Largest USTAR path this renderer can encode.
        limit: usize,
    },
    /// A symlink body contains a byte USTAR uses as an in-field terminator.
    SymlinkTargetContainsNul {
        /// The symlink path.
        path: TreePath,
    },
    /// A symlink target cannot fit in USTAR's link-name field.
    SymlinkTargetTooLong {
        /// The symlink path.
        path: TreePath,
        /// Bytes in the link target.
        observed: usize,
        /// USTAR's link-name ceiling.
        limit: usize,
    },
    /// A Git byte path cannot be truthfully labeled UTF-8 in the stored-ZIP
    /// profile.
    ZipPathNotUtf8 {
        /// The path whose raw bytes are not UTF-8.
        path: TreePath,
    },
    /// A directory member cannot truthfully carry regular-file payload bytes.
    ZipDirectoryPayload {
        /// The directory path whose body was nonempty.
        path: TreePath,
    },
    /// A value would need ZIP64 or another unsupported ZIP extension.
    ZipFieldOverflow {
        /// The ZIP field that could not represent the value.
        field: &'static str,
        /// The value that did not fit.
        observed: u64,
        /// The largest value the selected non-ZIP64 profile represents.
        limit: u64,
    },
    /// A Git file mode was not canonical octal bytes.
    InvalidFileMode {
        /// The file path.
        path: TreePath,
        /// The observed raw Git mode bytes.
        mode: Vec<u8>,
    },
    /// A numeric value cannot be represented in its fixed USTAR field.
    HeaderFieldOverflow {
        /// The entry path.
        path: TreePath,
        /// The USTAR header field.
        field: &'static str,
        /// The value that did not fit.
        value: u64,
    },
    /// A size calculation overflowed the platform's address space.
    OutputSizeOverflow,
    /// The bounded output or receipt metadata could not reserve memory.
    AllocationFailed {
        /// Additional elements or bytes requested from the allocator.
        requested: usize,
    },
    /// The complete output would exceed the configured byte ceiling.
    OutputBytesExceeded {
        /// Bytes that would have been retained.
        observed: usize,
        /// Configured maximum.
        limit: usize,
    },
}

impl Display for ArchiveRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base(inner) => write!(formatter, "base traversal failed: {inner}"),
            Self::Source(inner) => write!(formatter, "verified object read failed: {inner}"),
            Self::Capability(inner) => write!(formatter, "archive capability refused: {inner}"),
            Self::DuplicatePath { path } => write!(formatter, "duplicate archive path {path}"),
            Self::EntryLimitExceeded { observed, limit } => {
                write!(
                    formatter,
                    "{observed} archive entries exceeds the limit of {limit}"
                )
            }
            Self::EntryBytesExceeded {
                path,
                observed,
                limit,
            } => write!(
                formatter,
                "archive entry {path} is {observed} bytes, limit is {limit}"
            ),
            Self::SubmoduleUnsupported { path } => {
                write!(
                    formatter,
                    "submodule {path} is unsupported in the USTAR profile"
                )
            }
            Self::PathTooLong {
                path,
                observed,
                limit,
            } => write!(
                formatter,
                "archive path {path} is {observed} bytes, USTAR limit is {limit}"
            ),
            Self::SymlinkTargetContainsNul { path } => {
                write!(formatter, "symlink {path} has a NUL-containing target")
            }
            Self::SymlinkTargetTooLong {
                path,
                observed,
                limit,
            } => write!(
                formatter,
                "symlink target at {path} is {observed} bytes, USTAR limit is {limit}"
            ),
            Self::ZipPathNotUtf8 { path } => write!(
                formatter,
                "path {path} is not UTF-8 and cannot enter the stored-ZIP profile"
            ),
            Self::ZipDirectoryPayload { path } => {
                write!(
                    formatter,
                    "ZIP directory {path} cannot contain payload bytes"
                )
            }
            Self::ZipFieldOverflow {
                field,
                observed,
                limit,
            } => write!(
                formatter,
                "ZIP {field} value {observed} exceeds the non-ZIP64 limit of {limit}"
            ),
            Self::InvalidFileMode { path, mode } => write!(
                formatter,
                "file {path} has non-octal Git mode {:?}",
                String::from_utf8_lossy(mode)
            ),
            Self::HeaderFieldOverflow { path, field, value } => write!(
                formatter,
                "USTAR {field} field for {path} cannot encode {value}"
            ),
            Self::OutputSizeOverflow => formatter.write_str("archive output size overflowed"),
            Self::AllocationFailed { requested } => {
                write!(
                    formatter,
                    "archive could not reserve {requested} bytes or entries"
                )
            }
            Self::OutputBytesExceeded { observed, limit } => write!(
                formatter,
                "archive would retain {observed} bytes, limit is {limit}"
            ),
        }
    }
}

impl core::error::Error for ArchiveRefusal {}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PlannedEntry<A: GitHashAlgorithm> {
    Directory,
    File { oid: GitOid<A>, mode: Vec<u8> },
    Symlink { oid: GitOid<A> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TarEntryKind {
    File,
    Directory,
}

impl TarEntryKind {
    const fn typeflag(self) -> u8 {
        match self {
            Self::File => b'0',
            Self::Directory => b'5',
        }
    }
}

fn discover_directory<A: GitHashAlgorithm, S: ObjectSource<A>>(
    base: &BaseView<A>,
    source: &S,
    capability: &mut TreeCapability,
    directory: Option<&TreePath>,
    now: u64,
    limits: TarLimits,
    entries: &mut BTreeMap<TreePath, PlannedEntry<A>>,
) -> Result<(), ArchiveRefusal> {
    let children = base
        .list(source, capability, directory, now)
        .map_err(ArchiveRefusal::Base)?;
    for (name, entry) in children {
        let path = match directory {
            Some(parent) => parent
                .join(&name, base.path_policy())
                .map_err(|error| ArchiveRefusal::Base(BaseError::Path(error)))?,
            None => TreePath::parse(&name, base.path_policy())
                .map_err(|error| ArchiveRefusal::Base(BaseError::Path(error)))?,
        };
        if entries.len() >= limits.max_entries {
            return Err(ArchiveRefusal::EntryLimitExceeded {
                observed: entries.len().saturating_add(1),
                limit: limits.max_entries,
            });
        }

        let planned = match entry {
            crate::base::BaseEntry::Directory { .. } => PlannedEntry::Directory,
            crate::base::BaseEntry::File { oid, mode } => PlannedEntry::File { oid, mode },
            crate::base::BaseEntry::Symlink { oid } => {
                // Listing exposes a symlink as data so callers can choose a
                // policy.  This renderer is one such caller: it never follows
                // the target, but a `Refuse` capability still means no symlink
                // representation may cross this adapter boundary.
                capability
                    .check_symlink(&path)
                    .map_err(ArchiveRefusal::Capability)?;
                PlannedEntry::Symlink { oid }
            }
            crate::base::BaseEntry::Submodule { .. } => {
                return Err(ArchiveRefusal::SubmoduleUnsupported { path });
            }
        };
        if entries.insert(path.clone(), planned).is_some() {
            return Err(ArchiveRefusal::DuplicatePath { path });
        }
        if matches!(entries.get(&path), Some(PlannedEntry::Directory)) {
            discover_directory(base, source, capability, Some(&path), now, limits, entries)?;
        }
    }
    Ok(())
}

fn read_blob<A: GitHashAlgorithm, S: ObjectSource<A>>(
    base: &BaseView<A>,
    source: &S,
    capability: &mut TreeCapability,
    path: &TreePath,
    oid: &GitOid<A>,
    now: u64,
) -> Result<Vec<u8>, ArchiveRefusal> {
    let grant = capability
        .authorize_read(path, now)
        .map_err(ArchiveRefusal::Capability)?;
    let body = base
        .read_object(source, oid, GitObjectKind::Blob, &grant)
        .map_err(ArchiveRefusal::Source)?;
    capability
        .charge_fetch(u64::try_from(body.len()).map_err(|_| ArchiveRefusal::OutputSizeOverflow)?)
        .map_err(ArchiveRefusal::Capability)?;
    Ok(body)
}

fn file_mode(path: &TreePath, mode: &[u8]) -> Result<u64, ArchiveRefusal> {
    let mut value = 0_u64;
    for byte in mode {
        if !(b'0'..=b'7').contains(byte) {
            return Err(ArchiveRefusal::InvalidFileMode {
                path: path.clone(),
                mode: mode.to_vec(),
            });
        }
        value = value
            .checked_mul(8)
            .and_then(|value| value.checked_add(u64::from(byte - b'0')))
            .ok_or_else(|| ArchiveRefusal::InvalidFileMode {
                path: path.clone(),
                mode: mode.to_vec(),
            })?;
    }
    Ok(value & 0o7777)
}

fn append_record(
    bytes: &mut Vec<u8>,
    path: &TreePath,
    kind: TarEntryKind,
    mode: u64,
    body: &[u8],
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    let mut header = header_for(path, kind.typeflag(), mode, body.len())?;
    finalize_checksum(&mut header);
    append_header_and_body(bytes, &header, body, max_output_bytes)
}

fn append_record_with_link(
    bytes: &mut Vec<u8>,
    path: &TreePath,
    mode: u64,
    target: &[u8],
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    let mut header = header_for(path, b'2', mode, 0)?;
    header[157..157 + target.len()].copy_from_slice(target);
    finalize_checksum(&mut header);
    append_header_and_body(bytes, &header, &[], max_output_bytes)
}

fn preflight_ustar_paths<'a>(
    paths: impl Iterator<Item = &'a TreePath>,
) -> Result<(), ArchiveRefusal> {
    for path in paths {
        let mut header = [0_u8; TAR_BLOCK_BYTES];
        write_ustar_path(&mut header, path)?;
    }
    Ok(())
}

fn header_for(
    path: &TreePath,
    typeflag: u8,
    mode: u64,
    body_len: usize,
) -> Result<[u8; TAR_BLOCK_BYTES], ArchiveRefusal> {
    let mut header = [0_u8; TAR_BLOCK_BYTES];
    write_ustar_path(&mut header, path)?;
    write_octal_field(&mut header[100..108], mode).ok_or_else(|| {
        ArchiveRefusal::HeaderFieldOverflow {
            path: path.clone(),
            field: "mode",
            value: mode,
        }
    })?;
    if write_octal_field(&mut header[108..116], 0).is_none() {
        return Err(ArchiveRefusal::HeaderFieldOverflow {
            path: path.clone(),
            field: "uid",
            value: 0,
        });
    }
    if write_octal_field(&mut header[116..124], 0).is_none() {
        return Err(ArchiveRefusal::HeaderFieldOverflow {
            path: path.clone(),
            field: "gid",
            value: 0,
        });
    }
    let body_len = u64::try_from(body_len).map_err(|_| ArchiveRefusal::OutputSizeOverflow)?;
    write_octal_field(&mut header[124..136], body_len).ok_or_else(|| {
        ArchiveRefusal::HeaderFieldOverflow {
            path: path.clone(),
            field: "size",
            value: body_len,
        }
    })?;
    if write_octal_field(&mut header[136..148], 0).is_none() {
        return Err(ArchiveRefusal::HeaderFieldOverflow {
            path: path.clone(),
            field: "mtime",
            value: 0,
        });
    }
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    Ok(header)
}

fn write_ustar_path(
    header: &mut [u8; TAR_BLOCK_BYTES],
    path: &TreePath,
) -> Result<(), ArchiveRefusal> {
    let bytes = path.as_bytes();
    if bytes.len() <= USTAR_NAME_BYTES {
        header[..bytes.len()].copy_from_slice(bytes);
        return Ok(());
    }

    let split = bytes.iter().enumerate().rev().find_map(|(index, byte)| {
        if *byte != b'/' {
            return None;
        }
        let prefix_len = index;
        let name_len = bytes.len().saturating_sub(index + 1);
        (prefix_len <= USTAR_PREFIX_BYTES && name_len <= USTAR_NAME_BYTES).then_some(index)
    });
    let Some(split) = split else {
        return Err(ArchiveRefusal::PathTooLong {
            path: path.clone(),
            observed: bytes.len(),
            limit: USTAR_NAME_BYTES + 1 + USTAR_PREFIX_BYTES,
        });
    };
    let prefix = &bytes[..split];
    let name = &bytes[split + 1..];
    header[..name.len()].copy_from_slice(name);
    header[345..345 + prefix.len()].copy_from_slice(prefix);
    Ok(())
}

fn append_header_and_body(
    bytes: &mut Vec<u8>,
    header: &[u8; TAR_BLOCK_BYTES],
    body: &[u8],
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    let padding = (TAR_BLOCK_BYTES - (body.len() % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES;
    let record_bytes = TAR_BLOCK_BYTES
        .checked_add(body.len())
        .and_then(|value| value.checked_add(padding))
        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
    reserve_append_capacity(bytes, record_bytes, max_output_bytes)?;
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(body);
    bytes.resize(bytes.len() + padding, 0);
    Ok(())
}

fn ensure_append_capacity(
    bytes: &[u8],
    additional: usize,
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    let observed = bytes
        .len()
        .checked_add(additional)
        .ok_or(ArchiveRefusal::OutputSizeOverflow)?;
    if observed > max_output_bytes {
        return Err(ArchiveRefusal::OutputBytesExceeded {
            observed,
            limit: max_output_bytes,
        });
    }
    Ok(())
}

fn reserve_append_capacity(
    bytes: &mut Vec<u8>,
    additional: usize,
    max_output_bytes: usize,
) -> Result<(), ArchiveRefusal> {
    ensure_append_capacity(bytes, additional, max_output_bytes)?;
    bytes
        .try_reserve(additional)
        .map_err(|_| ArchiveRefusal::AllocationFailed {
            requested: additional,
        })
}

fn receipt_paths<A: GitHashAlgorithm>(
    entries: &BTreeMap<TreePath, PlannedEntry<A>>,
) -> Result<Vec<TreePath>, ArchiveRefusal> {
    let mut paths = Vec::new();
    paths
        .try_reserve_exact(entries.len())
        .map_err(|_| ArchiveRefusal::AllocationFailed {
            requested: entries.len(),
        })?;
    paths.extend(entries.keys().cloned());
    Ok(paths)
}

fn write_octal_field(field: &mut [u8], mut value: u64) -> Option<()> {
    let digits = field.len().checked_sub(1)?;
    field.fill(0);
    for index in (0..digits).rev() {
        field[index] = b'0' + u8::try_from(value & 7).ok()?;
        value >>= 3;
    }
    (value == 0).then_some(())
}

fn finalize_checksum(header: &mut [u8; TAR_BLOCK_BYTES]) {
    let checksum = header.iter().map(|byte| u64::from(*byte)).sum::<u64>();
    let field = &mut header[148..156];
    field.fill(b' ');
    for index in (0..6).rev() {
        field[index] = b'0' + ((checksum >> ((5 - index) * 3)) & 7) as u8;
    }
    field[6] = 0;
    field[7] = b' ';
}
