//! Lock-guarded first-opener `-shm` rebuild and read-only stale-`-shm` detection
//! (`frankengit-stale-wal-index-owayu`).
//!
//! # Why this exists
//!
//! SQLite's `-shm` file is a volatile shared-memory index over `-wal` that is
//! never `fsync`ed. After a power cut, POSIX allows `-wal` to contain valid
//! committed frames while `-shm` retains an older well-formed header whose
//! `mx_frame` stops before those frames. `fsqlite 0.4.13` trusts a well-formed
//! `-shm` header on open, silently hiding acknowledged commits behind the stale
//! index until a write hits `classify_unpublished_native_tail`.
//!
//! # Invariant
//!
//! Every writable or portable-source `FsqliteAuthorityStore` open acquires a
//! BSD per-open-file-description lock (`std::fs::File::try_lock` /
//! `lock_shared`) on `<db_path>-shm-guard.lock` **before** calling
//! `AsyncConnection::open` and holds that shared lock until **after**
//! `AsyncConnection::close` finishes:
//!
//! 1. If `try_lock()` (exclusive, non-blocking) succeeds, no handle in this
//!    process or any other process currently holds an open `AsyncConnection`.
//!    We unlink `<db_path>-shm` and `<db_path>.fsqlite-shm` (without syncing
//!    anything) and immediately downgrade to `lock_shared()` **before**
//!    calling `AsyncConnection::open`. `fsqlite` then rebuilds `-shm` from the
//!    complete `-wal`.
//! 2. If `try_lock()` returns `WouldBlock`, another opener either holds the
//!    exclusive lock (unlinking stale `-shm`) or holds a shared lock (a live
//!    store with a current `-shm`). Waiting for `lock_shared()` ensures
//!    simultaneous post-crash openers both wait until the stale `-shm` is gone
//!    while concurrent readers beside a live server never unlink or disturb
//!    its active `-shm`.
//!
//! Strictly read-only opens (`open_read_only`) never create, write, truncate,
//! or unlink any file; they inspect the WAL and `-shm` headers read-only and
//! return `ReadOnlyRecoveryRequired` when a valid committed WAL tail sits
//! behind a stale `-shm` header.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use fsqlite_types::cx::{Cx, cap};

use crate::engine::{EngineError, runtime_timer};
use crate::retry::TransientClass;

/// Suffix appended to the authority database path for the opener flock file.
pub(crate) const SHM_GUARD_LOCK_SUFFIX: &str = "-shm-guard.lock";

const WAL_HEADER_BYTES: usize = 32;
const WAL_FRAME_HEADER_BYTES: usize = 24;
const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
const WAL_INDEX_HDR_BYTES: usize = 48;
const WAL_INDEX_DUAL_HDR_BYTES: usize = WAL_INDEX_HDR_BYTES * 2;
const WAL_INDEX_VERSION: u32 = 3_007_000;

/// Maximum attempts to wait for a peer first-opener's exclusive lock via
/// `try_lock_shared()` before falling back to a blocking `lock_shared()`.
const SHARED_WAIT_POLL_ATTEMPTS: usize = 200;

/// Guard keeping the shared opener lock alive for the full lifetime of an
/// `AsyncConnection`. Declared **after** `connection` on `FsqliteAuthorityStore`
/// so Rust's drop order closes the connection before releasing the lock.
#[derive(Debug, Default)]
pub(crate) struct ShmOpenGuard {
    lock: Option<File>,
}

impl ShmOpenGuard {
    /// A no-op guard for in-memory or non-file paths.
    #[must_use]
    pub(crate) const fn noop() -> Self {
        Self { lock: None }
    }

    /// Release the shared lock explicitly after `AsyncConnection::close`.
    pub(crate) fn release(&mut self) {
        self.lock = None;
    }

    /// Acquire the opener lock for a writable or portable-source open.
    ///
    /// When `require_existing_db` is true, returns a no-op guard if `path`
    /// does not exist so missing-file opens do not create a stray lock file.
    pub(crate) async fn acquire_writable<Caps>(
        cx: &Cx<Caps>,
        path: &str,
        require_existing_db: bool,
    ) -> Result<Self, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if cx.is_cancel_requested() || cx.checkpoint().is_err() {
            return Err(EngineError::Engine(TransientClass::Cancelled));
        }
        if !is_guarded_file_path(path) {
            return Ok(Self::noop());
        }
        let db_path = Path::new(path);
        if require_existing_db {
            if !db_path.is_file() {
                return Ok(Self::noop());
            }
        } else if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            return Ok(Self::noop());
        }

        let lock_path = format!("{path}{SHM_GUARD_LOCK_SUFFIX}");
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| EngineError::Engine(TransientClass::Permanent))?;

        match lock_file.try_lock() {
            Ok(()) => {
                // Sole opener: remove stale or torn -shm sidecars before any
                // AsyncConnection opens. Never fsync -shm or the lock file.
                for suffix in ["-shm", ".fsqlite-shm"] {
                    let shm_path = format!("{path}{suffix}");
                    match fs::remove_file(&shm_path) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => {
                            return Err(EngineError::Engine(TransientClass::Permanent));
                        }
                    }
                }
                // Downgrade to LOCK_SH before returning so AsyncConnection::open
                // never runs without LOCK_SH held.
                lock_file
                    .lock_shared()
                    .map_err(|_| EngineError::Engine(TransientClass::Permanent))?;
            }
            Err(TryLockError::WouldBlock) => {
                acquire_shared_cancellable(cx, &lock_file).await?;
            }
            Err(TryLockError::Error(_)) => {
                return Err(EngineError::Engine(TransientClass::Permanent));
            }
        }

        if cx.is_cancel_requested() || cx.checkpoint().is_err() {
            return Err(EngineError::Engine(TransientClass::Cancelled));
        }
        Ok(Self {
            lock: Some(lock_file),
        })
    }
}

async fn acquire_shared_cancellable<Caps>(
    cx: &Cx<Caps>,
    lock_file: &File,
) -> Result<(), EngineError>
where
    Caps: cap::SubsetOf<cap::All>,
    cap::None: cap::SubsetOf<Caps>,
{
    for _ in 0..SHARED_WAIT_POLL_ATTEMPTS {
        if cx.is_cancel_requested() || cx.checkpoint().is_err() {
            return Err(EngineError::Engine(TransientClass::Cancelled));
        }
        match lock_file.try_lock_shared() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if let Some(timer) = runtime_timer() {
                    asupersync::time::sleep(timer.now(), Duration::from_millis(1)).await;
                } else {
                    std::thread::yield_now();
                }
            }
            Err(TryLockError::Error(_)) => {
                return Err(EngineError::Engine(TransientClass::Permanent));
            }
        }
    }
    if cx.is_cancel_requested() || cx.checkpoint().is_err() {
        return Err(EngineError::Engine(TransientClass::Cancelled));
    }
    lock_file
        .lock_shared()
        .map_err(|_| EngineError::Engine(TransientClass::Permanent))
}

pub(crate) fn is_guarded_file_path(path: &str) -> bool {
    !path.is_empty() && path != ":memory:" && !path.starts_with("file:")
}

/// Strictly read-only check: returns `Ok(true)` when `<path>-shm` carries a
/// valid initialized WAL-index header whose `mx_frame` stops before at least
/// one valid committed frame in `<path>-wal` (matching salts and cumulative
/// SQLite WAL checksums).
///
/// Never creates, writes, truncates, or unlinks any file.
pub(crate) fn read_only_has_stale_shm(path: &str) -> io::Result<bool> {
    if !is_guarded_file_path(path) {
        return Ok(false);
    }
    let wal_path = format!("{path}-wal");
    let shm_path = format!("{path}-shm");

    let mut wal = match File::open(&wal_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let wal_len = wal.metadata()?.len();
    if wal_len <= WAL_HEADER_BYTES as u64 {
        // Header-only or empty WAL has no frames to hide.
        return Ok(false);
    }

    let mut shm = match File::open(&shm_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let shm_len = shm.metadata()?.len();
    if shm_len < WAL_INDEX_DUAL_HDR_BYTES as u64 {
        return Ok(false);
    }

    let mut wal_hdr = [0_u8; WAL_HEADER_BYTES];
    wal.read_exact(&mut wal_hdr)?;
    let magic = read_be_u32(&wal_hdr, 0);
    let big_end = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok(false),
    };
    let page_size_u32 = read_be_u32(&wal_hdr, 8);
    if !(512..=65_536).contains(&page_size_u32) || !page_size_u32.is_power_of_two() {
        return Ok(false);
    }
    let page_size = usize::try_from(page_size_u32)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WAL page size overflows usize"))?;
    let wal_salt1 = read_be_u32(&wal_hdr, 16);
    let wal_salt2 = read_be_u32(&wal_hdr, 20);
    let hdr_s1 = read_be_u32(&wal_hdr, 24);
    let hdr_s2 = read_be_u32(&wal_hdr, 28);
    if sqlite_wal_checksum(&wal_hdr[..24], (0, 0), big_end) != (hdr_s1, hdr_s2) {
        return Ok(false);
    }

    let mut shm_hdrs = [0_u8; WAL_INDEX_DUAL_HDR_BYTES];
    shm.read_exact(&mut shm_hdrs)?;
    let copy1 = &shm_hdrs[..WAL_INDEX_HDR_BYTES];
    let copy2 = &shm_hdrs[WAL_INDEX_HDR_BYTES..];
    if copy1 != copy2 {
        // Torn SHM header; not a well-formed stale index.
        return Ok(false);
    }
    let i_version = read_ne_u32(copy1, 0);
    let is_init = copy1[12];
    let shm_big_end = copy1[13];
    let sz_page_raw = u16::from_ne_bytes([copy1[14], copy1[15]]);
    let mx_frame = read_ne_u32(copy1, 16);
    let shm_salt1 = read_be_u32(copy1, 32);
    let shm_salt2 = read_be_u32(copy1, 36);
    let shm_cksum = (read_ne_u32(copy1, 40), read_ne_u32(copy1, 44));

    if i_version != WAL_INDEX_VERSION || is_init != 1 || shm_big_end > 1 {
        return Ok(false);
    }
    let computed_shm_cksum = sqlite_wal_checksum(&copy1[..40], (0, 0), cfg!(target_endian = "big"));
    if shm_cksum != computed_shm_cksum {
        return Ok(false);
    }

    let is_unindexed_empty = mx_frame == 0 && sz_page_raw == 0;
    let shm_page_size = if sz_page_raw == 1 {
        65_536_u32
    } else {
        u32::from(sz_page_raw)
    };
    let same_generation = !is_unindexed_empty
        && shm_big_end == u8::from(big_end)
        && shm_page_size == page_size_u32
        && shm_salt1 == wal_salt1
        && shm_salt2 == wal_salt2;
    let effective_mx_frame = if same_generation { mx_frame } else { 0 };

    let frame_size = WAL_FRAME_HEADER_BYTES + page_size;
    let max_frames = usize::try_from((wal_len - WAL_HEADER_BYTES as u64) / frame_size as u64)
        .unwrap_or(usize::MAX);
    if max_frames as u64 <= u64::from(effective_mx_frame) {
        return Ok(false);
    }

    let mut frame_buf = vec![0_u8; frame_size];
    let mut cksum = (hdr_s1, hdr_s2);
    for idx in 0..max_frames {
        let frame_no = match u32::try_from(idx + 1) {
            Ok(n) => n,
            Err(_) => break,
        };
        if wal.read_exact(&mut frame_buf).is_err() {
            break;
        }
        let pgno = read_be_u32(&frame_buf, 0);
        let db_size = read_be_u32(&frame_buf, 4);
        let f_salt1 = read_be_u32(&frame_buf, 8);
        let f_salt2 = read_be_u32(&frame_buf, 12);
        let f_s1 = read_be_u32(&frame_buf, 16);
        let f_s2 = read_be_u32(&frame_buf, 20);
        if pgno == 0 || f_salt1 != wal_salt1 || f_salt2 != wal_salt2 {
            // Leftover frames from an older checkpoint generation stop here.
            break;
        }
        cksum = sqlite_wal_checksum(&frame_buf[..8], cksum, big_end);
        cksum = sqlite_wal_checksum(&frame_buf[WAL_FRAME_HEADER_BYTES..], cksum, big_end);
        if cksum != (f_s1, f_s2) {
            break;
        }
        if db_size != 0 && frame_no > effective_mx_frame {
            return Ok(true);
        }
    }

    Ok(false)
}

fn read_be_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_ne_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn sqlite_wal_checksum(data: &[u8], mut acc: (u32, u32), big_endian_words: bool) -> (u32, u32) {
    for chunk in data.chunks_exact(8) {
        let (x0, x1) = if big_endian_words {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        acc.0 = acc.0.wrapping_add(x0).wrapping_add(acc.1);
        acc.1 = acc.1.wrapping_add(x1).wrapping_add(acc.0);
    }
    acc
}
