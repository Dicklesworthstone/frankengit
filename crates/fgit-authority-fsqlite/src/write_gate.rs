//! One writing process at a time (`frankengit-fmpze`).
//!
//! # Why this exists
//!
//! `fsqlite 0.4.13` damages a database that two processes write at the same
//! time. When one process splits a leaf page, its claim on the page it capped
//! is recorded only in its own memory. A second process that began before that
//! commit still appends to its old image of the leaf, both commits succeed, and
//! one rowid ends up on two leaves (`bd-73pfl` upstream, fixed in `fsqlite
//! 0.5.1`). A server that takes pushes beside an ordinary `fg` command that
//! writes is enough.
//!
//! # Invariant
//!
//! Every write transaction holds an exclusive advisory lock on
//! `<db_path>-write-gate.lock` from **before** its `BEGIN` until its `COMMIT`
//! or `ROLLBACK` has been answered. It therefore starts from the state the
//! previous writer left, and no process ever commits a page image another
//! process has overtaken. This enforces the shape
//! [`crate::ConcurrencyEnvelope`] admits: several processes, one writer.
//!
//! * Readers never take the lock, and a handle that never writes never creates
//!   the file.
//! * The lock belongs to the open file, so two handles of one process exclude
//!   each other too, and the operating system releases it when a process dies.
//! * Waiting is bounded and cancellable. Reaching the limit answers
//!   [`TransientClass::Busy`]: `BEGIN` was never sent, so nothing was written.
//!
//! # Turns
//!
//! An advisory lock has no waiting list. A process that writes without a break
//! takes it again before any sleeping process has looked, and with slow commits
//! one of four such processes waited longer than [`MAX_WAIT`]. So a writer
//! first takes `<db_path>-write-queue.lock`, which makes it the next one, and
//! gives it back once it holds the writers' lock. The writer that has just
//! finished has to queue again. Those still queueing look more often the longer
//! they have waited, so the oldest is the likeliest to follow. This second lock
//! only spreads the turns. The invariant rests on the first one alone.
//!
//! An `fg` older than this module does not know the lock and must not write
//! beside a newer one.

use std::fs::{File, OpenOptions, TryLockError};
use std::time::Duration;

use fsqlite_types::cx::{Cx, cap};

use crate::engine::{EngineError, runtime_timer};
use crate::retry::TransientClass;
use crate::shm_guard::is_guarded_file_path;

/// Suffix appended to the authority database path for the writers' lock file.
pub(crate) const WRITE_GATE_LOCK_SUFFIX: &str = "-write-gate.lock";
/// Suffix of the lock file that the next writer holds while it waits.
pub(crate) const WRITE_QUEUE_LOCK_SUFFIX: &str = "-write-queue.lock";

/// How long a writer waits for the previous one, as the sum of its pauses.
///
/// Counting pauses instead of reading a clock keeps the limit the same under a
/// runtime with virtual time.
const MAX_WAIT: Duration = Duration::from_secs(10);
/// How often the next writer looks whether the current one has finished.
const NEXT_PAUSE: Duration = Duration::from_millis(1);
/// How often a writer that has just begun to queue looks for its turn.
const LONGEST_QUEUE_PAUSE: Duration = Duration::from_millis(8);
const SHORTEST_QUEUE_PAUSE: Duration = Duration::from_micros(500);
/// After waiting this long, a queueing writer looks twice as often.
const QUEUE_PAUSE_HALVES_AFTER: Duration = Duration::from_millis(50);

/// The pause of a queueing writer that has already waited for `waited`.
fn queue_pause(waited: Duration) -> Duration {
    let steps = 1 + waited.as_micros() / QUEUE_PAUSE_HALVES_AFTER.as_micros();
    let steps = u32::try_from(steps).unwrap_or(u32::MAX);
    (LONGEST_QUEUE_PAUSE / steps).max(SHORTEST_QUEUE_PAUSE)
}

/// The writers' lock of one store handle.
#[derive(Debug)]
pub(crate) struct WriteGate {
    /// The database, or `None` if no other process can open it.
    database: Option<String>,
    file: Option<File>,
    held: bool,
    max_wait: Duration,
}

impl WriteGate {
    /// The gate of a handle that cannot write.
    pub(crate) const fn none() -> Self {
        Self {
            database: None,
            file: None,
            held: false,
            max_wait: MAX_WAIT,
        }
    }

    /// The gate of the database at `database`. Creates nothing yet.
    pub(crate) fn beside(database: &str) -> Self {
        Self {
            database: is_guarded_file_path(database).then(|| database.to_owned()),
            ..Self::none()
        }
    }

    /// Wait until no other handle writes, then keep others out.
    pub(crate) async fn acquire<Caps>(&mut self, cx: &Cx<Caps>) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if self.held {
            return Ok(());
        }
        let Some(database) = &self.database else {
            return Ok(());
        };
        let mut waited = Duration::ZERO;
        // Closing the file gives the place back, also when this future is
        // dropped or refuses.
        let queue = lock_file(database, WRITE_QUEUE_LOCK_SUFFIX)?;
        wait_for_lock(cx, &queue, &mut waited, self.max_wait, queue_pause).await?;
        let file = match self.file.take() {
            Some(file) => file,
            None => lock_file(database, WRITE_GATE_LOCK_SUFFIX)?,
        };
        let file = self.file.insert(file);
        wait_for_lock(cx, file, &mut waited, self.max_wait, |_| NEXT_PAUSE).await?;
        self.held = true;
        Ok(())
    }

    /// Let the next writer in. Without effect when the lock is not held.
    pub(crate) fn release(&mut self) {
        if std::mem::take(&mut self.held)
            && let Some(file) = &self.file
            && file.unlock().is_err()
        {
            // Closing the file releases its lock as well.
            self.file = None;
        }
    }
}

fn lock_file(database: &str, suffix: &str) -> Result<File, EngineError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(format!("{database}{suffix}"))
        .map_err(|_| EngineError::Engine(TransientClass::Permanent))
}

/// Lock `file`, pausing as `pause_after` says for the time waited so far.
async fn wait_for_lock<Caps>(
    cx: &Cx<Caps>,
    file: &File,
    waited: &mut Duration,
    max_wait: Duration,
    pause_after: impl Fn(Duration) -> Duration,
) -> Result<(), EngineError>
where
    Caps: cap::SubsetOf<cap::All>,
    cap::None: cap::SubsetOf<Caps>,
{
    loop {
        if cx.is_cancel_requested() || cx.checkpoint().is_err() {
            return Err(EngineError::Engine(TransientClass::Cancelled));
        }
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(_)) => {
                return Err(EngineError::Engine(TransientClass::Permanent));
            }
        }
        if *waited >= max_wait {
            return Err(EngineError::Engine(TransientClass::Busy));
        }
        let pause = pause_after(*waited);
        if let Some(timer) = runtime_timer() {
            asupersync::time::sleep(timer.now(), pause).await;
        } else {
            // A caller without the time capability: let the holder's task run,
            // then give other threads and processes the pause.
            asupersync::runtime::yield_now().await;
            std::thread::sleep(pause);
        }
        *waited += pause;
    }
}

#[cfg(test)]
mod tests;
