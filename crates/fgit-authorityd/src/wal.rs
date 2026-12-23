#![forbid(unsafe_code)]
//! Durable, SHA-256-checksummed write-ahead log (`log.fgad`) and atomic
//! consensus metadata (`meta.fgad`) with `fsync` before acknowledgement.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fgit_authority::HeadKey;
use fgit_crypto::sha256_digest;
use fgit_types::HeadGeneration;

use crate::protocol::{
    BufReader, BufWriter, MAX_FRAME_BYTES, WireError, decode_log_entry, encode_log_entry,
};
use crate::state_machine::ReplicatedCommand;

const META_MAGIC: [u8; 7] = *b"FGADM1\0";
const META_FILENAME: &str = "meta.fgad";
const LOG_FILENAME: &str = "log.fgad";

#[cfg(test)]
static TEST_FAIL_DIR_SYNC_REMAINING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
static TEST_WAL_DIR_SYNC_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct ScopedWalDirSyncFailure {
    _guard: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl ScopedWalDirSyncFailure {
    pub(crate) fn fail_next(count: usize) -> Self {
        let guard = TEST_WAL_DIR_SYNC_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TEST_FAIL_DIR_SYNC_REMAINING.store(count, std::sync::atomic::Ordering::SeqCst);
        Self { _guard: guard }
    }
}

#[cfg(test)]
impl Drop for ScopedWalDirSyncFailure {
    fn drop(&mut self) {
        TEST_FAIL_DIR_SYNC_REMAINING.store(0, std::sync::atomic::Ordering::SeqCst);
    }
}

fn rename_and_sync_dir(
    tmp: &Path,
    target: &Path,
    dir: &Path,
    data_class: &'static str,
) -> io::Result<()> {
    fs::rename(tmp, target)?;
    #[cfg(test)]
    {
        let mut current = TEST_FAIL_DIR_SYNC_REMAINING.load(std::sync::atomic::Ordering::SeqCst);
        while current > 0 {
            match TEST_FAIL_DIR_SYNC_REMAINING.compare_exchange_weak(
                current,
                current - 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => {
                    let err = io::Error::other("injected directory sync failure");
                    eprintln!(
                        "durability_error: op=rename_and_sync_dir class={data_class} error={err} retry_safe=true"
                    );
                    return Err(err);
                }
                Err(next) => current = next,
            }
        }
    }
    let dir_file = File::open(dir).inspect_err(|err| {
        eprintln!(
            "durability_error: op=open_parent_dir class={data_class} error={err} retry_safe=true"
        );
    })?;
    dir_file.sync_all().inspect_err(|err| {
        eprintln!(
            "durability_error: op=sync_parent_dir class={data_class} error={err} retry_safe=true"
        );
    })?;
    Ok(())
}

/// One replicated consensus log record (1-indexed; index 0 is genesis sentinel).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEntry {
    pub index: u64,
    pub term: u64,
    pub command: ReplicatedCommand,
}

/// Persisted consensus metadata survived across crashes and restarts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WalMetadata {
    pub current_term: u64,
    pub voted_for: Option<u64>,
    /// Monotonic highest acknowledged head generation per repository head key
    /// (enforces `AGENTS.md §5.5` anti-rollback invariant).
    pub highest_acked_generations: BTreeMap<HeadKey, HeadGeneration>,
}

/// Errors opening or persisting the consensus WAL.
#[derive(Debug)]
pub enum WalError {
    Io(io::Error),
    CorruptMetadata(&'static str),
    CorruptLog(&'static str),
    Wire(WireError),
}

impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "WAL I/O error: {e}"),
            Self::CorruptMetadata(m) => write!(f, "corrupt WAL metadata: {m}"),
            Self::CorruptLog(m) => write!(f, "corrupt WAL log: {m}"),
            Self::Wire(e) => write!(f, "WAL codec error: {e}"),
        }
    }
}
impl std::error::Error for WalError {}
impl From<io::Error> for WalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<WireError> for WalError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

/// Durable per-replica WAL + metadata directory.
#[derive(Debug)]
pub struct WriteAheadLog {
    dir: PathBuf,
    metadata: WalMetadata,
    entries: Vec<LogEntry>,
}

impl WriteAheadLog {
    /// Opens an existing WAL directory or initializes a fresh empty one.
    pub fn open(dir: PathBuf) -> Result<Self, WalError> {
        fs::create_dir_all(&dir)?;
        let metadata = load_metadata(&dir.join(META_FILENAME))?;
        let entries = load_log(&dir.join(LOG_FILENAME))?;
        Ok(Self {
            dir,
            metadata,
            entries,
        })
    }

    #[must_use]
    pub const fn metadata(&self) -> &WalMetadata {
        &self.metadata
    }

    #[must_use]
    pub fn entries(&self) -> &[LogEntry] {
        &self.entries
    }

    #[must_use]
    pub fn last_index(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.index)
    }

    #[must_use]
    pub fn last_term(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.term)
    }

    #[must_use]
    pub fn term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        let pos = usize::try_from(index.checked_sub(1)?).ok()?;
        self.entries.get(pos).map(|e| e.term)
    }

    #[must_use]
    pub fn entry_at(&self, index: u64) -> Option<&LogEntry> {
        let pos = usize::try_from(index.checked_sub(1)?).ok()?;
        self.entries.get(pos)
    }

    /// Atomically updates and `fsync`s consensus metadata (`current_term`, `voted_for`).
    pub fn set_term_and_vote(
        &mut self,
        current_term: u64,
        voted_for: Option<u64>,
    ) -> Result<(), WalError> {
        let mut next = self.metadata.clone();
        next.current_term = current_term;
        next.voted_for = voted_for;
        persist_metadata(&self.dir, &next)?;
        self.metadata = next;
        Ok(())
    }

    /// Durably records a higher acknowledged head generation (never regresses).
    pub fn record_acknowledged_generation(
        &mut self,
        key: HeadKey,
        generation: HeadGeneration,
    ) -> Result<(), WalError> {
        let updated = match self.metadata.highest_acked_generations.get(&key) {
            Some(prev) if *prev >= generation => false,
            _ => true,
        };
        if updated {
            let mut next = self.metadata.clone();
            next.highest_acked_generations.insert(key, generation);
            persist_metadata(&self.dir, &next)?;
            self.metadata = next;
        }
        Ok(())
    }

    /// Appends one or more contiguous entries and `fsync`s `log.fgad`.
    pub fn append_entries(&mut self, new_entries: &[LogEntry]) -> Result<(), WalError> {
        if new_entries.is_empty() {
            return Ok(());
        }
        let log_path = self.dir.join(LOG_FILENAME);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        let mut expected_index = self.last_index().saturating_add(1);
        for entry in new_entries {
            if entry.index != expected_index {
                return Err(WalError::CorruptLog("non-contiguous log entry append"));
            }
            let frame = encode_record(entry)?;
            file.write_all(&frame)?;
            expected_index = expected_index.saturating_add(1);
        }
        file.sync_all()?;
        self.entries.extend(new_entries.iter().cloned());
        Ok(())
    }

    /// Truncates uncommitted suffix starting from `from_index` (1-indexed) and
    /// atomically rewrites + `fsync`s `log.fgad`.
    pub fn truncate_from(&mut self, from_index: u64) -> Result<(), WalError> {
        if from_index == 0 {
            return Err(WalError::CorruptLog("cannot truncate index 0"));
        }
        let keep_len = usize::try_from(from_index.saturating_sub(1)).unwrap_or(self.entries.len());
        if keep_len >= self.entries.len() {
            return Ok(());
        }
        self.entries.truncate(keep_len);
        rewrite_log_atomic(&self.dir, &self.entries)
    }
}

fn encode_record(entry: &LogEntry) -> Result<Vec<u8>, WalError> {
    let mut w = BufWriter::new();
    encode_log_entry(&mut w, entry)?;
    let payload = w.into_bytes();
    let len = u32::try_from(payload.len())
        .map_err(|_| WalError::Wire(WireError::FrameTooLarge(payload.len())))?;
    let digest = sha256_digest(&payload);
    let mut out = Vec::with_capacity(4 + payload.len() + 32);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn load_log(path: &Path) -> Result<Vec<LogEntry>, WalError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read(path)?;
    let mut entries = Vec::new();
    let mut pos = 0_usize;
    let mut expected_index = 1_u64;
    while pos < raw.len() {
        if pos + 4 > raw.len() {
            return Err(WalError::CorruptLog("truncated record length"));
        }
        let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if len > MAX_FRAME_BYTES || pos + len + 32 > raw.len() {
            return Err(WalError::CorruptLog("truncated or oversized log record"));
        }
        let payload = &raw[pos..pos + len];
        pos += len;
        let expected_digest = &raw[pos..pos + 32];
        pos += 32;
        if sha256_digest(payload) != expected_digest {
            return Err(WalError::CorruptLog("log record SHA-256 checksum mismatch"));
        }
        let mut r = BufReader::new(payload);
        let entry = decode_log_entry(&mut r)?;
        r.finish()?;
        if entry.index != expected_index {
            return Err(WalError::CorruptLog("log index gap on replay"));
        }
        entries.push(entry);
        expected_index = expected_index.saturating_add(1);
    }
    Ok(entries)
}

fn rewrite_log_atomic(dir: &Path, entries: &[LogEntry]) -> Result<(), WalError> {
    let tmp = dir.join(format!(".{LOG_FILENAME}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    for entry in entries {
        let rec = encode_record(entry)?;
        file.write_all(&rec)?;
    }
    file.sync_all()?;
    drop(file);
    rename_and_sync_dir(&tmp, &dir.join(LOG_FILENAME), dir, "authorityd_wal_log")?;
    Ok(())
}

fn persist_metadata(dir: &Path, meta: &WalMetadata) -> Result<(), WalError> {
    let mut w = BufWriter::new();
    for b in META_MAGIC {
        w.u8(b);
    }
    w.u64(meta.current_term);
    w.opt_u64(meta.voted_for);
    let n = u32::try_from(meta.highest_acked_generations.len())
        .map_err(|_| WalError::CorruptMetadata("too many head keys"))?;
    w.u32(n);
    for (k, g) in &meta.highest_acked_generations {
        w.bytes(k.as_bytes())?;
        w.u64(g.get());
    }
    let payload = w.into_bytes();
    let digest = sha256_digest(&payload);
    let mut full = Vec::with_capacity(payload.len() + 32);
    full.extend_from_slice(&payload);
    full.extend_from_slice(&digest);

    let tmp = dir.join(format!(".{META_FILENAME}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    file.write_all(&full)?;
    file.sync_all()?;
    drop(file);
    rename_and_sync_dir(
        &tmp,
        &dir.join(META_FILENAME),
        dir,
        "authorityd_wal_metadata",
    )?;
    Ok(())
}

fn load_metadata(path: &Path) -> Result<WalMetadata, WalError> {
    if !path.exists() {
        return Ok(WalMetadata::default());
    }
    let raw = fs::read(path)?;
    if raw.len() < META_MAGIC.len() + 32 {
        return Err(WalError::CorruptMetadata("truncated metadata file"));
    }
    let split = raw.len() - 32;
    let payload = &raw[..split];
    let digest = &raw[split..];
    if sha256_digest(payload) != digest {
        return Err(WalError::CorruptMetadata("metadata SHA-256 mismatch"));
    }
    if &payload[..META_MAGIC.len()] != META_MAGIC {
        return Err(WalError::CorruptMetadata("bad metadata magic"));
    }
    let mut r = BufReader::new(&payload[META_MAGIC.len()..]);
    let current_term = r.u64()?;
    let voted_for = r.opt_u64()?;
    let count = r.u32()? as usize;
    let mut highest_acked_generations = BTreeMap::new();
    for _ in 0..count {
        let k = r.head_key()?;
        let g = r.generation()?;
        highest_acked_generations.insert(k, g);
    }
    r.finish()?;
    Ok(WalMetadata {
        current_term,
        voted_for,
        highest_acked_generations,
    })
}

#[cfg(test)]
mod durability_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn wal_dir_sync_failure_refuses_metadata_and_recovers_cleanly_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-authorityd-wal-sync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut wal = WriteAheadLog::open(dir.clone()).unwrap();
        let key = HeadKey::new(b"repo/head".to_vec()).unwrap();
        let g1 = HeadGeneration::try_new(1).unwrap();

        // Injected directory sync failure must fail closed and leave in-memory metadata unadvanced.
        {
            let _fail = ScopedWalDirSyncFailure::fail_next(1);
            assert!(wal.record_acknowledged_generation(key.clone(), g1).is_err());
        }
        assert!(
            !wal.metadata().highest_acked_generations.contains_key(&key),
            "failed persist must not advance in-memory watermark"
        );

        // Permitted twin / retry succeeds once directory sync works.
        wal.record_acknowledged_generation(key.clone(), g1).unwrap();
        assert_eq!(
            wal.metadata().highest_acked_generations.get(&key),
            Some(&g1)
        );

        // Reopen proves durable persistence.
        let reopened = WriteAheadLog::open(dir.clone()).unwrap();
        assert_eq!(
            reopened.metadata().highest_acked_generations.get(&key),
            Some(&g1)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
