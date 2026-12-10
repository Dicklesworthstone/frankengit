//! Exclusive, cleanup-only custody of an existing responsibility journal.
//! The general reader remains strict. This owner privately validates an old
//! anchored prefix and retains any suffix until a typed cleanup preparation
//! proves the one exact ACK or pre-start Abort that may complete it. It never
//! truncates a file or accepts caller-selected lifecycle bytes.

#[cfg(unix)]
use std::fs::Metadata;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use fgit_agent::{
    IntentRun, IntentRunCommitment,
    effect_journal::{
        EffectJournalPersistenceRefusal, EffectJournalPosition, MAX_EFFECT_JOURNAL_BYTES,
        MAX_EFFECT_JOURNAL_FRAME_BYTES, RecoveredEffectJournal,
    },
    ref_publication::{
        PreparedRefTransactionAbort, PreparedRefTransactionAcknowledgement,
        RefTransactionAbortSink, RefTransactionAcknowledgementSink,
    },
    workspace_effect::{PreparedWorkspaceAcknowledgement, WorkspaceAcknowledgementSink},
};

use super::file::{AgentJournalHostRefusal, LockedFile, checked_directory, journal_path};

type Checkpoint = Box<dyn Fn() -> Result<(), EffectJournalPersistenceRefusal>>;

pub struct FileRefTransactionSettlement {
    file: LockedFile,
    path: PathBuf,
    #[cfg(unix)]
    identity: Metadata,
    run: IntentRunCommitment,
    before: EffectJournalPosition,
    bytes: Vec<u8>,
    checkpoint: Checkpoint,
    failed: bool,
}

impl FileRefTransactionSettlement {
    /// The returned prefix is private input to cleanup, not a complete inventory
    /// of the file. The owner must keep this lock through observation and `persist`
    /// and may expose an inventory only after that operation succeeds.
    pub fn open(
        directory: &Path,
        run: &IntentRun,
        expected_tail: EffectJournalPosition,
        checkpoint: Checkpoint,
    ) -> Result<(Self, RecoveredEffectJournal), AgentJournalHostRefusal> {
        checkpoint().map_err(host_refusal)?;
        if expected_tail.bytes > MAX_EFFECT_JOURNAL_BYTES as u64 {
            return Err(AgentJournalHostRefusal::Limit);
        }
        let directory = checked_directory(directory)?;
        let path = journal_path(&directory, run);
        let named = std::fs::symlink_metadata(&path).map_err(|_| AgentJournalHostRefusal::Read)?;
        if !named.is_file() || named.file_type().is_symlink() {
            return Err(AgentJournalHostRefusal::Path);
        }
        // No create/truncate permission: recovery cannot replace an uncertain
        // journal or reset the original issuing broker's resource ledger.
        let file = open_existing(&path)?;
        let mut file = LockedFile::try_lock_exclusive(file)?;
        let metadata = file.metadata().map_err(|_| AgentJournalHostRefusal::Read)?;
        if !metadata.is_file() {
            return Err(AgentJournalHostRefusal::Path);
        }
        #[cfg(unix)]
        if !same_file(&metadata, &named) {
            return Err(AgentJournalHostRefusal::Path);
        }
        let length = metadata.len();
        if length < expected_tail.bytes {
            return Err(AgentJournalHostRefusal::Binding);
        }
        if length > MAX_EFFECT_JOURNAL_BYTES as u64
            || length - expected_tail.bytes > (MAX_EFFECT_JOURNAL_FRAME_BYTES + 4) as u64
        {
            return Err(AgentJournalHostRefusal::Limit);
        }
        let bytes = read_exact_snapshot(&mut file, length, &*checkpoint).map_err(host_refusal)?;
        let prefix = RecoveredEffectJournal::decode(
            run,
            &bytes[..expected_tail.bytes as usize],
            Some(expected_tail),
        )
        .map_err(AgentJournalHostRefusal::Codec)?;
        let run = run
            .commitment()
            .map_err(|_| AgentJournalHostRefusal::Binding)?;
        checkpoint().map_err(host_refusal)?;
        let owner = Self {
            file,
            path,
            #[cfg(unix)]
            identity: metadata,
            run,
            before: expected_tail,
            bytes,
            checkpoint,
            failed: false,
        };
        owner.verify_file_binding().map_err(host_refusal)?;
        Ok((owner, prefix))
    }

    // Only the sealed cleanup-specific sink implementations below can call
    // this private byte routine. Sharing the filesystem mechanics does not let
    // an ACK prove an Abort, or expose an arbitrary lifecycle append API.
    fn persist_exact_frame(
        &mut self,
        run: IntentRunCommitment,
        before: EffectJournalPosition,
        after: EffectJournalPosition,
        frame: &[u8],
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        if self.failed {
            return Err(EffectJournalPersistenceRefusal::Unavailable);
        }
        let result = self.append_exact_frame(run, before, after, frame);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn append_exact_frame(
        &mut self,
        run: IntentRunCommitment,
        before: EffectJournalPosition,
        after: EffectJournalPosition,
        frame: &[u8],
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        (self.checkpoint)()?;
        self.verify_file_binding()?;
        if run != self.run
            || before != self.before
            || self.before.bytes.checked_add(frame.len() as u64) != Some(after.bytes)
            || self
                .before
                .entries
                .checked_add(u64::from(!frame.is_empty()))
                != Some(after.entries)
            || (frame.is_empty() && after != self.before)
        {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        if after.bytes > MAX_EFFECT_JOURNAL_BYTES as u64
            || frame.len() > MAX_EFFECT_JOURNAL_FRAME_BYTES + 4
        {
            return Err(EffectJournalPersistenceRefusal::Limit);
        }
        let suffix = &self.bytes[self.before.bytes as usize..];
        if !frame.starts_with(suffix) {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        // The lock spans the authority await. Recheck exact bytes too, so a
        // changed file cannot be blessed merely because its length is stable.
        let current =
            read_exact_snapshot(&mut self.file, self.bytes.len() as u64, &*self.checkpoint)?;
        if current != self.bytes {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        (self.checkpoint)()?;
        self.verify_file_binding()?;
        self.file
            .write_all(&frame[suffix.len()..])
            .and_then(|()| self.file.sync_all())
            .map_err(|_| EffectJournalPersistenceRefusal::OutcomeUnknown)?;
        // Even a complete pre-existing frame or an already-settled input takes
        // this sync and checkpoint. Cancellation retains debt, never success.
        (self.checkpoint)()?;
        self.verify_file_binding()?;
        if self
            .file
            .metadata()
            .map_err(|_| EffectJournalPersistenceRefusal::OutcomeUnknown)?
            .len()
            != after.bytes
        {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        Ok(after)
    }

    fn verify_file_binding(&self) -> Result<(), EffectJournalPersistenceRefusal> {
        let opened = self
            .file
            .metadata()
            .map_err(|_| EffectJournalPersistenceRefusal::Binding)?;
        let named = std::fs::symlink_metadata(&self.path)
            .map_err(|_| EffectJournalPersistenceRefusal::Binding)?;
        if !opened.is_file() || !named.is_file() || named.file_type().is_symlink() {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        #[cfg(unix)]
        if !same_file(&self.identity, &opened) || !same_file(&self.identity, &named) {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        Ok(())
    }
}

fn open_existing(path: &Path) -> Result<File, AgentJournalHostRefusal> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        // NOFOLLOW rejects a raced symlink; NONBLOCK also keeps a replaced FIFO
        // from blocking before its metadata can be refused. Never create/truncate.
        rustix::fs::open(
            path,
            OFlags::RDWR | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|_| AgentJournalHostRefusal::Path)
    }
    #[cfg(not(unix))]
    {
        // Preserve the existing ref-cleanup host behavior. The new workspace
        // entry point separately requires Unix custody before reaching here.
        std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
            .map_err(|_| AgentJournalHostRefusal::Read)
    }
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

impl RefTransactionAcknowledgementSink for FileRefTransactionSettlement {
    fn persist_acknowledgement(
        &mut self,
        prepared: &PreparedRefTransactionAcknowledgement,
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        self.persist_exact_frame(
            prepared.run_commitment(),
            prepared.before_position(),
            prepared.after_position(),
            prepared.frame(),
        )
    }
}

impl RefTransactionAbortSink for FileRefTransactionSettlement {
    fn persist_abort(
        &mut self,
        prepared: &PreparedRefTransactionAbort,
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        self.persist_exact_frame(
            prepared.run_commitment(),
            prepared.before_position(),
            prepared.after_position(),
            prepared.frame(),
        )
    }
}

impl WorkspaceAcknowledgementSink for FileRefTransactionSettlement {
    fn persist_workspace_acknowledgement(
        &mut self,
        prepared: &PreparedWorkspaceAcknowledgement,
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        self.persist_exact_frame(
            prepared.run_commitment(),
            prepared.before_position(),
            prepared.after_position(),
            prepared.frame(),
        )
    }
}

fn read_exact_snapshot(
    file: &mut File,
    length: u64,
    checkpoint: &dyn Fn() -> Result<(), EffectJournalPersistenceRefusal>,
) -> Result<Vec<u8>, EffectJournalPersistenceRefusal> {
    if length > MAX_EFFECT_JOURNAL_BYTES as u64 {
        return Err(EffectJournalPersistenceRefusal::Limit);
    }
    checkpoint()?;
    if file
        .metadata()
        .map_err(|_| EffectJournalPersistenceRefusal::Unavailable)?
        .len()
        != length
    {
        return Err(EffectJournalPersistenceRefusal::Binding);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| EffectJournalPersistenceRefusal::Unavailable)?;
    let mut bytes = Vec::with_capacity(length as usize);
    let mut bounded = (&mut *file).take(length + 1);
    let mut scratch = [0; 16 * 1024];
    loop {
        checkpoint()?;
        let count = bounded
            .read(&mut scratch)
            .map_err(|_| EffectJournalPersistenceRefusal::Unavailable)?;
        if count == 0 {
            break;
        }
        if bytes.len() + count > length as usize {
            return Err(EffectJournalPersistenceRefusal::Binding);
        }
        bytes.extend_from_slice(&scratch[..count]);
    }
    if bytes.len() as u64 != length
        || file
            .metadata()
            .map_err(|_| EffectJournalPersistenceRefusal::Unavailable)?
            .len()
            != length
    {
        return Err(EffectJournalPersistenceRefusal::Binding);
    }
    checkpoint()?;
    Ok(bytes)
}

const fn host_refusal(reason: EffectJournalPersistenceRefusal) -> AgentJournalHostRefusal {
    match reason {
        EffectJournalPersistenceRefusal::Cancelled => AgentJournalHostRefusal::Cancelled,
        EffectJournalPersistenceRefusal::Limit => AgentJournalHostRefusal::Limit,
        EffectJournalPersistenceRefusal::Binding => AgentJournalHostRefusal::Binding,
        EffectJournalPersistenceRefusal::Unavailable => AgentJournalHostRefusal::Read,
        EffectJournalPersistenceRefusal::OutcomeUnknown => AgentJournalHostRefusal::OutcomeUnknown,
    }
}
