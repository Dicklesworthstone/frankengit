//! Upload-pack keepalives while a selected pack is prepared (frankengit-bqhn).
//!
//! An upload session prepares the whole selected pack before it writes the
//! final ACK/NAK or the `packfile` section, so that a resource refusal can
//! still be an ERR packet or an HTTP status. For a large selection that leaves
//! the connection silent for minutes, and a proxy with an idle read timeout
//! (Cloudflare answers 524 after 100 s; nginx's `proxy_read_timeout` defaults
//! to 60 s) cuts it. Upstream avoids this with `uploadpack.keepAlive`: while
//! pack-objects is quiet, upload-pack writes an empty band-1 packet every
//! interval (default 5 s).
//!
//! [`prepare_with_keepalive`] runs the preparation on the calling thread. If
//! it is still running after one interval, a scoped thread calls the session's
//! `beat` once per interval until it returns: the first beat writes the
//! deferred prefix, later ones a keepalive packet. A preparation that finishes
//! within the interval writes nothing here, so its response is byte-identical
//! to one without keepalives. A failed write abandons the session deadline,
//! which the preparation's liveness checks already observe, so a client that
//! went away stops the work through the existing request/drain/finalize path.
//! The session deadline still bounds the whole preparation; the thread never
//! outlives it, because the scope joins it as soon as the preparation returns,
//! panics included.

use std::io::{self, Write};
use std::net::TcpStream;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

/// How often an upload session writes a keepalive while its pack is still
/// being prepared. Disabled by default in the library; `fg serve-http` and
/// `fg serve` enable it with `--upload-keepalive-secs` (default 5, as
/// upstream's `uploadpack.keepAlive`; 0 disables).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UploadKeepalive(Option<Duration>);

impl UploadKeepalive {
    /// No keepalives: nothing is written until the pack is prepared.
    pub const DISABLED: Self = Self(None);
    /// The operator default, upstream's `uploadpack.keepAlive` default.
    pub const DEFAULT_SECS: u64 = 5;
    /// The largest interval `--upload-keepalive-secs` accepts.
    pub const MAX_SECS: u64 = 300;

    /// An interval in whole seconds as the operator states it; zero disables.
    #[must_use]
    pub const fn from_secs(seconds: u64) -> Self {
        Self::from_interval(Duration::from_secs(seconds))
    }

    /// An exact interval; zero disables. Sub-second intervals exist for tests.
    #[must_use]
    pub const fn from_interval(interval: Duration) -> Self {
        if interval.is_zero() {
            Self::DISABLED
        } else {
            Self(Some(interval))
        }
    }

    /// The interval, or `None` when keepalives are disabled.
    #[must_use]
    pub const fn interval(self) -> Option<Duration> {
        self.0
    }
}

/// The response half of an upload-pack session that may write keepalives
/// before its pack is ready.
///
/// Those early writes belong to the preparation's work clock. A host whose
/// response writes run under a separate finite output phase must neither start
/// nor spend that phase on them, or a long preparation would leave too little
/// of it for the pack. The session therefore states both boundaries.
pub trait UploadResponseWriter: Write + Send {
    /// Let timing tests distinguish pack preparation from the earlier
    /// admission and negotiation budget, even with keepalives disabled.
    #[cfg(test)]
    fn observe_pack_preparation(&mut self) {}

    /// Called before each write of the prefix or a keepalive while the pack is
    /// still being prepared. Such a write must finish by `until`, the end of
    /// the preparation's current work allowance. The default does nothing.
    fn bound_preparation_write(&mut self, until: Instant) {
        let _ = until;
    }

    /// Called once when the response leaves preparation after early output
    /// was written: the pack, or a terminal band-3 refusal, follows. A host
    /// with a finite output phase starts it here, so the remaining response
    /// gets the same allowance it would have had without keepalives. The
    /// default does nothing.
    fn begin_output_phase(&mut self) {}
}

impl UploadResponseWriter for Vec<u8> {}

impl UploadResponseWriter for TcpStream {}

impl<W: UploadResponseWriter + ?Sized> UploadResponseWriter for &mut W {
    #[cfg(test)]
    fn observe_pack_preparation(&mut self) {
        (**self).observe_pack_preparation();
    }

    fn bound_preparation_write(&mut self, until: Instant) {
        (**self).bound_preparation_write(until);
    }

    fn begin_output_phase(&mut self) {
        (**self).begin_output_phase();
    }
}

/// Run `prepare` on this thread while a scoped thread calls `beat(sink)` once
/// per `interval` until `prepare` returns.
///
/// With `interval` `None` no thread exists and `beat` is never called. The
/// sink is touched only by the keepalive thread while `prepare` runs, and only
/// by the caller afterwards; the caller reads its final state after the join.
/// A failed beat ends the beats and its error is returned beside the
/// preparation's result; the beat itself makes that failure visible to
/// `prepare` (each session abandons its deadline) before returning it. `Err`
/// means the keepalive thread could not be started and `prepare` did not run.
pub(crate) fn prepare_with_keepalive<S, E, T>(
    interval: Option<Duration>,
    sink: &mut S,
    mut beat: impl FnMut(&mut S) -> Result<(), E> + Send,
    prepare: impl FnOnce() -> T,
) -> io::Result<(T, Option<E>)>
where
    S: Send,
    E: Send,
{
    let Some(interval) = interval else {
        return Ok((prepare(), None));
    };
    std::thread::scope(|scope| {
        let (done, wake) = mpsc::channel::<()>();
        let keepalive = std::thread::Builder::new()
            .name("fg-upload-keepalive".into())
            .spawn_scoped(scope, move || {
                loop {
                    match wake.recv_timeout(interval) {
                        Err(RecvTimeoutError::Timeout) => {}
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => return None,
                    }
                    if let Err(error) = beat(sink) {
                        return Some(error);
                    }
                }
            })?;
        let prepared = prepare();
        drop(done);
        let failure = keepalive
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        Ok((prepared, failure))
    })
}

#[cfg(test)]
mod tests;
