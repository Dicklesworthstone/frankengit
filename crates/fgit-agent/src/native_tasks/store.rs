use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use super::codec::{self, Entry, EntryKind, Header, Input, Row};
use super::{
    Clock, JOURNAL_NAME, MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, MAX_RECORD_BYTES,
    NativeTaskDefinition, NativeTaskPosition, NativeTaskRefusal, NativeTaskView, adapter_identity,
    digest,
};
use crate::{
    AgentChangePlanId, AuthorityReadReceipt, CrossHeadTaskTransferEnvelope,
    CrossHeadTaskTransferPersistedState, CrossHeadTaskTransferStore, LogicalTime, RunId, TaskPhase,
    TaskProjectionAssignment, TaskProjectionMutationEnvelope, TaskProjectionPersistedState,
    TaskProjectionStore, TaskProjectionStoreFlushOutcome, TaskProjectionStoreFlushRefusal,
    TaskProjectionStoreKey, TaskProjectionStoreReadRefusal, TaskProjectionStoreWriteOutcome,
    TaskProjectionStoreWriteRefusal, WorkTaskId,
};
use fgit_types::{Digest, PrincipalId, RepositoryId};

/// Read-only bounded summary of one persisted `NativeTaskStore` for `GRAPH-007`
/// agent-coordination projection (`frankengit-harden-agent-ecc-verifier-graph007-ig0k`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTaskCoordinationSummary {
    pub task_id: WorkTaskId,
    pub task_name: String,
    pub sponsor: PrincipalId,
    pub phase: TaskPhase,
    pub lease_assignee: Option<RunId>,
    pub lease_plan_id: Option<AgentChangePlanId>,
    pub lease_expires_at: Option<LogicalTime>,
    pub history_entries: u64,
}

/// Kind of one durable transition recorded in `task.journal`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTaskHistoryKind {
    Claim,
    Release,
    CrossHeadTransfer,
}

/// One verified historical transition from the hash-chained native task journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTaskHistoryEntry {
    pub entry_index: u64,
    pub kind: NativeTaskHistoryKind,
    pub before_generation: [u8; 32],
    pub after_generation: [u8; 32],
    pub before_phase: TaskPhase,
    pub after_phase: TaskPhase,
    pub before_assignment: TaskProjectionAssignment,
    pub after_assignment: TaskProjectionAssignment,
    pub has_lease_after: bool,
    pub envelope_id: [u8; 32],
    pub transition_or_acceptance_id: [u8; 32],
    pub inner_or_ancestry_id: [u8; 32],
    pub evidence_root: Digest,
    pub observed_at: LogicalTime,
    pub position: NativeTaskPosition,
}

// A forked child may briefly inherit the same open-file description before
// close-on-exec runs. Explicitly releasing this guard's lock avoids extending
// local writer custody until every unrelated inherited descriptor disappears.
struct LockedFile(File);

impl LockedFile {
    fn acquire(file: File) -> Result<Self, NativeTaskRefusal> {
        file.try_lock().map_err(|_| NativeTaskRefusal::Busy)?;
        Ok(Self(file))
    }
}
impl std::ops::Deref for LockedFile {
    type Target = File;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for LockedFile {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for LockedFile {
    fn drop(&mut self) {
        // Failure still closes this descriptor. No append is asynchronous, so
        // reaching Drop cannot leave a native write running behind the lock.
        let _ = self.0.unlock();
    }
}

/// Exclusive native scheduler custody. The lock belongs to the open descriptor
/// and is released by the OS on process death; no stale lock-file override exists.
/// A store never repairs/truncates an incomplete tail or retries an uncertain write.
pub struct NativeTaskStore<'a> {
    file: LockedFile,
    directory: PathBuf,
    directory_handle: File,
    pub(super) header: Header,
    pub(super) authority: AuthorityReadReceipt,
    pub(super) origin: [u8; 32],
    pub(super) position: NativeTaskPosition,
    pub(super) entries: Vec<Entry>,
    pub(super) clock: Clock<'a>,
    pub(super) failed: bool,
    pub(super) last_error: Option<NativeTaskRefusal>,
}

impl<'a> NativeTaskStore<'a> {
    pub fn create(
        directory: &Path,
        authority: &AuthorityReadReceipt,
        sponsor: PrincipalId,
        definition: NativeTaskDefinition,
        clock: Clock<'a>,
    ) -> Result<Self, NativeTaskRefusal> {
        let created_at = clock()?;
        if created_at < authority.verified_at_logical_time() {
            return Err(NativeTaskRefusal::Binding);
        }
        let directory = checked_directory(directory)?;
        let dir = File::open(&directory).map_err(|_| NativeTaskRefusal::Path)?;
        dir.sync_all()
            .map_err(|_| NativeTaskRefusal::OutcomeUnknown)?;
        let header = Header {
            repository: authority.repository_id(),
            sponsor,
            definition,
            created_at,
        };
        let bytes = header.encode()?;
        clock()?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(directory.join(JOURNAL_NAME)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                NativeTaskRefusal::Exists
            } else {
                NativeTaskRefusal::OutcomeUnknown
            }
        })?;
        let mut file = LockedFile::acquire(file)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| dir.sync_all())
            .map_err(|_| NativeTaskRefusal::OutcomeUnknown)?;
        clock().map_err(|_| NativeTaskRefusal::OutcomeUnknown)?;
        let (_, position) = Header::decode(&mut Input(&bytes))?;
        let store = Self {
            file,
            directory,
            directory_handle: dir,
            header,
            authority: authority.clone(),
            origin: position.digest,
            position,
            entries: Vec::new(),
            clock,
            failed: false,
            last_error: None,
        };
        store
            .verify_directory_binding(&store.directory)
            .map_err(|_| NativeTaskRefusal::OutcomeUnknown)?;
        Ok(store)
    }

    pub fn open(
        directory: &Path,
        authority: &AuthorityReadReceipt,
        sponsor: PrincipalId,
        expected_anchor: Option<NativeTaskPosition>,
        clock: Clock<'a>,
    ) -> Result<Self, NativeTaskRefusal> {
        clock()?;
        let directory = checked_directory(directory)?;
        let directory_handle = File::open(&directory).map_err(|_| NativeTaskRefusal::Path)?;
        let path = directory.join(JOURNAL_NAME);
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| NativeTaskRefusal::Read)?;
        private_file(&metadata)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|_| NativeTaskRefusal::Read)?;
        let mut file = LockedFile::acquire(file)?;
        let opened = file.metadata().map_err(|_| NativeTaskRefusal::Read)?;
        private_file(&opened)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current = std::fs::symlink_metadata(&path).map_err(|_| NativeTaskRefusal::Read)?;
            private_file(&current)?;
            if (metadata.dev(), metadata.ino()) != (opened.dev(), opened.ino())
                || (current.dev(), current.ino()) != (opened.dev(), opened.ino())
            {
                return Err(NativeTaskRefusal::Path);
            }
        }
        let (header, origin, position, entries) = load(&mut file, expected_anchor, clock)?;
        if header.repository != authority.repository_id() || header.sponsor != sponsor {
            return Err(NativeTaskRefusal::Binding);
        }
        // A prior writer may have lost its fsync response. Acquiring its lock
        // proves quiescence; a successful new barrier makes complete visible
        // bytes durable before this instance can confirm them.
        file.sync_all()
            .and_then(|()| directory_handle.sync_all())
            .map_err(|_| NativeTaskRefusal::OutcomeUnknown)?;
        clock()?;
        let store = Self {
            file,
            directory,
            directory_handle,
            header,
            authority: authority.clone(),
            origin,
            position,
            entries,
            clock,
            failed: false,
            last_error: None,
        };
        store.verify_directory_binding(&store.directory)?;
        Ok(store)
    }

    /// Pure read-only bounded inspection of a persisted `task.journal` for
    /// `GRAPH-007` projection. Enforces private permissions, repository binding,
    /// and optional pre-disclosure `authorized_sponsor` filtering BEFORE
    /// returning any task or lease data; never mutates or acquires a write lock.
    pub fn inspect_readonly(
        directory: &Path,
        expected_repository: RepositoryId,
        authorized_sponsor: Option<PrincipalId>,
        clock: Clock<'_>,
    ) -> Result<NativeTaskCoordinationSummary, NativeTaskRefusal> {
        clock()?;
        let directory = checked_directory(directory)?;
        let path = directory.join(JOURNAL_NAME);
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| NativeTaskRefusal::Read)?;
        private_file(&metadata)?;
        if metadata.len() > MAX_JOURNAL_BYTES as u64 {
            return Err(NativeTaskRefusal::Limit);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .open(&path)
            .map_err(|_| NativeTaskRefusal::Read)?;
        let (header, origin, position, entries) = load(&mut file, None, clock)?;
        if header.repository != expected_repository {
            return Err(NativeTaskRefusal::Binding);
        }
        if let Some(caller) = authorized_sponsor
            && header.sponsor != caller
        {
            return Err(NativeTaskRefusal::Binding);
        }
        let row = entries
            .last()
            .map_or_else(|| Header::initial(origin), |entry| entry.after.clone());
        let (lease_assignee, lease_plan_id, lease_expires_at) = match row.lease {
            Some(lease) => (
                Some(lease.assignee()),
                Some(lease.plan_id()),
                Some(lease.expires_at()),
            ),
            None => (None, None, None),
        };
        Ok(NativeTaskCoordinationSummary {
            task_id: header.task_id(),
            task_name: header.definition.name().to_owned(),
            sponsor: header.sponsor,
            phase: row.phase,
            lease_assignee,
            lease_plan_id,
            lease_expires_at,
            history_entries: position.entries,
        })
    }

    pub fn view(&mut self) -> Result<NativeTaskView, NativeTaskRefusal> {
        let observation = self.observation()?;
        let snapshot = observation.snapshot().clone();
        Ok(NativeTaskView {
            definition: self.header.definition.clone(),
            repository: self.header.repository,
            sponsor: self.header.sponsor,
            snapshot,
            position: self.position,
            origin: self.origin,
        })
    }
    /// Durable read-only lease, release, and transfer history lookup over the
    /// complete locked hash-chained task journal. Never mutates or activates.
    pub fn history(&mut self) -> Result<Vec<NativeTaskHistoryEntry>, NativeTaskRefusal> {
        self.reload()?;
        let header = self.header.encode()?;
        let mut position = NativeTaskPosition {
            entries: 0,
            bytes: header.len() as u64,
            digest: self.origin,
        };
        let mut rows = Vec::with_capacity(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            (self.clock)()?;
            let encoded = entry.encode()?;
            position = codec::frame(position, &encoded)?.1;
            let kind = match (
                entry.kind,
                entry.before.lease.is_some(),
                entry.after.lease.is_some(),
            ) {
                (EntryKind::CrossHeadTransfer, _, _) => NativeTaskHistoryKind::CrossHeadTransfer,
                (EntryKind::Standard, false, true) => NativeTaskHistoryKind::Claim,
                (EntryKind::Standard, true, false) => NativeTaskHistoryKind::Release,
                _ => return Err(NativeTaskRefusal::Corrupt),
            };
            rows.push(NativeTaskHistoryEntry {
                entry_index: u64::try_from(idx + 1).map_err(|_| NativeTaskRefusal::Limit)?,
                kind,
                before_generation: entry.before.generation,
                after_generation: entry.after.generation,
                before_phase: entry.before.phase,
                after_phase: entry.after.phase,
                before_assignment: entry.before.assignment,
                after_assignment: entry.after.assignment,
                has_lease_after: entry.after.lease.is_some(),
                envelope_id: entry.envelope,
                transition_or_acceptance_id: entry.transition,
                inner_or_ancestry_id: entry.inner_transition,
                evidence_root: entry.evidence,
                observed_at: entry.at,
                position,
            });
        }
        Ok(rows)
    }

    #[must_use]
    pub const fn position(&self) -> NativeTaskPosition {
        self.position
    }

    /// Verify that the selected directory still names the exclusively locked
    /// journal. A renamed/replaced directory or copied journal cannot make a
    /// host mistake the held lease lock for custody of another path.
    pub fn verify_directory_binding(&self, directory: &Path) -> Result<(), NativeTaskRefusal> {
        let selected = checked_directory(directory)?;
        if selected != self.directory {
            return Err(NativeTaskRefusal::Binding);
        }
        let named_directory =
            std::fs::symlink_metadata(&selected).map_err(|_| NativeTaskRefusal::Path)?;
        let opened_directory = self
            .directory_handle
            .metadata()
            .map_err(|_| NativeTaskRefusal::Path)?;
        let named = std::fs::symlink_metadata(selected.join(JOURNAL_NAME))
            .map_err(|_| NativeTaskRefusal::Path)?;
        let opened = self.file.metadata().map_err(|_| NativeTaskRefusal::Path)?;
        private_file(&named)?;
        private_file(&opened)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (named_directory.dev(), named_directory.ino())
                != (opened_directory.dev(), opened_directory.ino())
                || (named.dev(), named.ino()) != (opened.dev(), opened.ino())
                || opened_directory.mode() & 0o077 != 0
            {
                return Err(NativeTaskRefusal::Path);
            }
        }
        #[cfg(not(unix))]
        let _ = (named_directory, opened_directory);
        Ok(())
    }
    #[must_use]
    pub const fn last_error(&self) -> Option<&NativeTaskRefusal> {
        self.last_error.as_ref()
    }

    #[cfg(all(test, unix))]
    pub(super) fn duplicate_descriptor_for_test(&self) -> File {
        self.file
            .try_clone()
            .expect("duplicate owned test descriptor")
    }

    pub(super) fn row(&self) -> Row {
        self.entries
            .last()
            .map_or_else(|| Header::initial(self.origin), |entry| entry.after.clone())
    }
    pub(super) fn reload(&mut self) -> Result<(), NativeTaskRefusal> {
        if self.failed {
            return Err(self
                .last_error
                .clone()
                .unwrap_or(NativeTaskRefusal::OutcomeUnknown));
        }
        self.verify_directory_binding(&self.directory)?;
        let (header, origin, position, entries) =
            load(&mut self.file, Some(self.position), self.clock)?;
        self.verify_directory_binding(&self.directory)?;
        if origin != self.origin || header.encode()? != self.header.encode()? {
            return Err(NativeTaskRefusal::Binding);
        }
        self.position = position;
        self.entries = entries;
        Ok(())
    }
    pub(super) fn observation(
        &mut self,
    ) -> Result<TaskProjectionPersistedState, NativeTaskRefusal> {
        self.reload()?;
        let at = (self.clock)()?;
        if at < self.header.created_at || at < self.authority.verified_at_logical_time() {
            return Err(NativeTaskRefusal::Binding);
        }
        match self.entries.last() {
            Some(entry) => entry.observation(&self.authority, self.header.task_id(), at),
            None => Ok(TaskProjectionPersistedState::new(
                self.row()
                    .snapshot(&self.authority, self.header.task_id(), at)?,
                None,
                None,
                None,
            )),
        }
    }
    pub(super) fn cross_head_observation(
        &mut self,
    ) -> Result<CrossHeadTaskTransferPersistedState, NativeTaskRefusal> {
        self.reload()?;
        let at = (self.clock)()?;
        if at < self.header.created_at || at < self.authority.verified_at_logical_time() {
            return Err(NativeTaskRefusal::Binding);
        }
        match self.entries.last() {
            Some(entry) => entry.cross_head_observation(&self.authority, self.header.task_id(), at),
            None => Ok(CrossHeadTaskTransferPersistedState::new(
                self.row()
                    .snapshot(&self.authority, self.header.task_id(), at)?,
                None,
                None,
                None,
                None,
            )),
        }
    }
    fn append(&mut self, entry: Entry) -> Result<(), NativeTaskRefusal> {
        self.reload()?;
        if entry.before != self.row() {
            return Err(NativeTaskRefusal::Generation);
        }
        let at = (self.clock)()?;
        if entry.at > at || self.entries.last().is_some_and(|last| last.at > entry.at) {
            return Err(NativeTaskRefusal::Binding);
        }
        let (bytes, position) = codec::frame(self.position, &entry.encode()?)?;
        if position.entries > MAX_JOURNAL_ENTRIES || position.bytes > MAX_JOURNAL_BYTES as u64 {
            return Err(NativeTaskRefusal::Limit);
        }
        if self
            .file
            .seek(SeekFrom::End(0))
            .map_err(|_| NativeTaskRefusal::Read)?
            != self.position.bytes
        {
            return Err(NativeTaskRefusal::Corrupt);
        }
        let before_write = (self.clock)()?;
        if entry
            .after
            .lease
            .as_ref()
            .is_some_and(|lease| before_write >= lease.expires_at())
        {
            return Err(NativeTaskRefusal::Expired);
        }
        // From the first write onward, every error is an uncertain outcome.
        if self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_all())
            .is_err()
        {
            self.failed = true;
            self.last_error = Some(NativeTaskRefusal::OutcomeUnknown);
            return Err(NativeTaskRefusal::OutcomeUnknown);
        }
        self.position = position;
        self.entries.push(entry);
        if (self.clock)().is_err() || self.verify_directory_binding(&self.directory).is_err() {
            self.failed = true;
            self.last_error = Some(NativeTaskRefusal::OutcomeUnknown);
            return Err(NativeTaskRefusal::OutcomeUnknown);
        }
        Ok(())
    }
}

impl TaskProjectionStore for NativeTaskStore<'_> {
    fn adapter_identity(&self) -> [u8; 32] {
        adapter_identity()
    }
    fn read(
        &mut self,
        key: TaskProjectionStoreKey,
    ) -> Result<Option<TaskProjectionPersistedState>, TaskProjectionStoreReadRefusal> {
        if key.repository_id() != self.header.repository || key.task_id() != self.header.task_id() {
            return Err(TaskProjectionStoreReadRefusal::Policy);
        }
        self.observation().map(Some).map_err(|error| {
            let refusal = if matches!(
                error,
                NativeTaskRefusal::Corrupt | NativeTaskRefusal::Anchor
            ) {
                TaskProjectionStoreReadRefusal::Corrupt
            } else {
                TaskProjectionStoreReadRefusal::Unavailable
            };
            self.last_error = Some(error);
            refusal
        })
    }
    fn compare_and_replace(
        &mut self,
        envelope: &TaskProjectionMutationEnvelope,
    ) -> Result<TaskProjectionStoreWriteOutcome, TaskProjectionStoreWriteRefusal> {
        let attempt = || -> Result<Entry, NativeTaskRefusal> {
            if envelope.adapter_identity() != adapter_identity()
                || envelope.repository_id() != self.header.repository
                || envelope.task_id() != self.header.task_id()
                || envelope.before_snapshot().authority_read_receipt() != &self.authority
            {
                return Err(NativeTaskRefusal::Binding);
            }
            Entry::from_envelope(envelope)
        };
        let entry = attempt().map_err(|error| {
            self.last_error = Some(error);
            TaskProjectionStoreWriteRefusal::Policy
        })?;
        self.reload().map_err(|error| {
            self.last_error = Some(error);
            TaskProjectionStoreWriteRefusal::Unavailable
        })?;
        if self.entries.last().is_some_and(|last| {
            last.kind == EntryKind::Standard
                && last.envelope == entry.envelope
                && last.after == entry.after
        }) {
            return Ok(TaskProjectionStoreWriteOutcome::IdenticalRetry);
        }
        if self.row() != entry.before {
            return Ok(TaskProjectionStoreWriteOutcome::PreconditionFailed);
        }
        match self.append(entry) {
            Ok(()) => Ok(TaskProjectionStoreWriteOutcome::Applied),
            Err(error) => {
                self.last_error = Some(error.clone());
                if error == NativeTaskRefusal::OutcomeUnknown {
                    Ok(TaskProjectionStoreWriteOutcome::Ambiguous {
                        probe_root: digest(envelope.envelope_id().as_bytes()),
                    })
                } else {
                    Err(TaskProjectionStoreWriteRefusal::Unavailable)
                }
            }
        }
    }
    fn flush(
        &mut self,
        _: &TaskProjectionMutationEnvelope,
    ) -> Result<TaskProjectionStoreFlushOutcome, TaskProjectionStoreFlushRefusal> {
        if self.failed {
            Err(TaskProjectionStoreFlushRefusal::Unavailable)
        } else {
            Ok(TaskProjectionStoreFlushOutcome::NotRequired)
        }
    }
}

impl CrossHeadTaskTransferStore for NativeTaskStore<'_> {
    fn adapter_identity(&self) -> [u8; 32] {
        adapter_identity()
    }
    fn read(
        &mut self,
        key: TaskProjectionStoreKey,
    ) -> Result<Option<CrossHeadTaskTransferPersistedState>, TaskProjectionStoreReadRefusal> {
        if key.repository_id() != self.header.repository || key.task_id() != self.header.task_id() {
            return Err(TaskProjectionStoreReadRefusal::Policy);
        }
        self.cross_head_observation().map(Some).map_err(|error| {
            let refusal = if matches!(
                error,
                NativeTaskRefusal::Corrupt | NativeTaskRefusal::Anchor
            ) {
                TaskProjectionStoreReadRefusal::Corrupt
            } else {
                TaskProjectionStoreReadRefusal::Unavailable
            };
            self.last_error = Some(error);
            refusal
        })
    }
    fn compare_and_replace(
        &mut self,
        envelope: &CrossHeadTaskTransferEnvelope,
    ) -> Result<TaskProjectionStoreWriteOutcome, TaskProjectionStoreWriteRefusal> {
        let attempt = || -> Result<Entry, NativeTaskRefusal> {
            if envelope.adapter_identity() != adapter_identity()
                || envelope.repository_id() != self.header.repository
                || envelope.task_id() != self.header.task_id()
                || envelope.receiver_predecessor().authority_read_receipt() != &self.authority
            {
                return Err(NativeTaskRefusal::Binding);
            }
            Entry::from_cross_head_transfer(envelope)
        };
        let entry = attempt().map_err(|error| {
            self.last_error = Some(error);
            TaskProjectionStoreWriteRefusal::Policy
        })?;
        self.reload().map_err(|error| {
            self.last_error = Some(error);
            TaskProjectionStoreWriteRefusal::Unavailable
        })?;
        if self.entries.last().is_some_and(|last| {
            last.kind == EntryKind::CrossHeadTransfer
                && last.envelope == entry.envelope
                && last.after == entry.after
        }) {
            return Ok(TaskProjectionStoreWriteOutcome::IdenticalRetry);
        }
        if self.row() != entry.before {
            return Ok(TaskProjectionStoreWriteOutcome::PreconditionFailed);
        }
        match self.append(entry) {
            Ok(()) => Ok(TaskProjectionStoreWriteOutcome::Applied),
            Err(error) => {
                self.last_error = Some(error.clone());
                if error == NativeTaskRefusal::OutcomeUnknown {
                    Ok(TaskProjectionStoreWriteOutcome::Ambiguous {
                        probe_root: digest(envelope.envelope_id().as_bytes()),
                    })
                } else {
                    Err(TaskProjectionStoreWriteRefusal::Unavailable)
                }
            }
        }
    }
    fn flush(
        &mut self,
        _: &CrossHeadTaskTransferEnvelope,
    ) -> Result<TaskProjectionStoreFlushOutcome, TaskProjectionStoreFlushRefusal> {
        if self.failed {
            Err(TaskProjectionStoreFlushRefusal::Unavailable)
        } else {
            Ok(TaskProjectionStoreFlushOutcome::NotRequired)
        }
    }
}

fn checked_directory(path: &Path) -> Result<std::path::PathBuf, NativeTaskRefusal> {
    if !path.is_absolute() {
        return Err(NativeTaskRefusal::Path);
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| NativeTaskRefusal::Path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(NativeTaskRefusal::Path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(NativeTaskRefusal::Path);
        }
    }
    path.canonicalize().map_err(|_| NativeTaskRefusal::Path)
}
fn private_file(metadata: &std::fs::Metadata) -> Result<(), NativeTaskRefusal> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(NativeTaskRefusal::Path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err(NativeTaskRefusal::Path);
        }
    }
    Ok(())
}

fn load(
    file: &mut File,
    anchor: Option<NativeTaskPosition>,
    clock: Clock<'_>,
) -> Result<(Header, [u8; 32], NativeTaskPosition, Vec<Entry>), NativeTaskRefusal> {
    clock()?;
    let metadata = file.metadata().map_err(|_| NativeTaskRefusal::Read)?;
    private_file(&metadata)?;
    let length = metadata.len();
    if length > MAX_JOURNAL_BYTES as u64 {
        return Err(NativeTaskRefusal::Limit);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| NativeTaskRefusal::Read)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length as usize)
        .map_err(|_| NativeTaskRefusal::Limit)?;
    let mut buffer = [0; 8192];
    loop {
        clock()?;
        let n = file
            .read(&mut buffer)
            .map_err(|_| NativeTaskRefusal::Read)?;
        if n == 0 {
            break;
        }
        if bytes
            .len()
            .checked_add(n)
            .is_none_or(|n| n > MAX_JOURNAL_BYTES)
        {
            return Err(NativeTaskRefusal::Limit);
        }
        bytes.extend_from_slice(&buffer[..n]);
    }
    if bytes.len() as u64 != length
        || file.metadata().map_err(|_| NativeTaskRefusal::Read)?.len() != length
    {
        return Err(NativeTaskRefusal::Corrupt);
    }
    let mut input = Input(&bytes);
    let (header, mut position) = Header::decode(&mut input)?;
    let origin = position.digest;
    let mut matched = anchor.is_none_or(|expected| expected == position);
    let mut row = Header::initial(origin);
    let mut last_at = header.created_at;
    let mut entries = Vec::new();
    while !input.0.is_empty() {
        clock()?;
        if position.entries >= MAX_JOURNAL_ENTRIES {
            return Err(NativeTaskRefusal::Limit);
        }
        let payload = input.bytes(MAX_RECORD_BYTES)?;
        let previous = input.array::<32>()?;
        let digest = input.array::<32>()?;
        let (_, next) = codec::frame(position, payload)?;
        if previous != position.digest || digest != next.digest {
            return Err(NativeTaskRefusal::Corrupt);
        }
        let entry = Entry::decode(payload)?;
        if entry.before != row || entry.at < last_at {
            return Err(NativeTaskRefusal::Corrupt);
        }
        row = entry.after.clone();
        last_at = entry.at;
        entries.push(entry);
        position = next;
        matched |= anchor == Some(position);
    }
    if !matched {
        return Err(NativeTaskRefusal::Anchor);
    }
    if position.bytes != length {
        return Err(NativeTaskRefusal::Corrupt);
    }
    clock()?;
    Ok((header, origin, position, entries))
}
