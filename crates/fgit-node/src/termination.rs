//! SIGTERM and SIGINT as a drain request for a process that owns its
//! serving lifetime.
//!
//! Service managers stop a service with SIGTERM, and an operator's Ctrl-C is
//! SIGINT. Either used to end `fg serve-http --continuous` immediately, so
//! in-flight connections were cut rather than drained
//! (frankengit-root-doctrine-x2mv.4.8). Handlers are installed through the
//! runtime's own signal support (Asupersync), not a separate native shim.
//!
//! Installing the handlers changes what the process does on those signals:
//! from then on they no longer end it, and the owner must poll
//! [`TerminationSignals::requested`] and drain. A library entry point never
//! installs them; the `fg` process decides to.

mod request;

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::task::{Context, Poll, Waker};

use asupersync::signal::{Signal, sigint, sigterm};

/// Process-wide SIGHUP handler on Unix, polled as edge-triggered reload requests.
///
/// Unlike [`TerminationSignals`], reload requests do not latch forever: draining
/// pending deliveries lets a long-lived listener process multiple catalog reloads
/// across its lifetime. A library entry point never installs this handler; the
/// executable chooses whether to arm it before readiness.
pub struct ReloadSignals {
    #[cfg(unix)]
    hangup: RefCell<Signal>,
}

impl std::fmt::Debug for ReloadSignals {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReloadSignals")
            .finish_non_exhaustive()
    }
}

impl ReloadSignals {
    /// Installs the SIGHUP reload handler on Unix.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the platform does not support SIGHUP or signal
    /// registration fails.
    pub fn install() -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                hangup: RefCell::new(asupersync::signal::sighup()?),
            })
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SIGHUP reload signal is only supported on Unix",
            ))
        }
    }

    /// Returns `true` if one or more SIGHUP deliveries arrived since the last
    /// poll, coalescing queued signals into one reload trigger. Never blocks.
    pub fn take_requested(&self) -> bool {
        #[cfg(unix)]
        {
            let mut seen = false;
            for _ in 0..64 {
                if delivered(&self.hangup) {
                    seen = true;
                } else {
                    break;
                }
            }
            seen
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// Process-wide SIGTERM and SIGINT handlers, tracking both the initial
/// graceful-drain request and a second signal for immediate shutdown.
pub struct TerminationSignals {
    terminate: RefCell<Signal>,
    interrupt: RefCell<Signal>,
    signal_count: Cell<u32>,
}

impl std::fmt::Debug for TerminationSignals {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TerminationSignals")
            .field("requested", &(self.signal_count.get() >= 1))
            .field("force_requested", &(self.signal_count.get() >= 2))
            .finish_non_exhaustive()
    }
}

impl TerminationSignals {
    /// Installs the handlers. Only signals delivered after this call count.
    ///
    /// # Errors
    ///
    /// The platform cannot deliver these signals to the runtime; nothing is
    /// then installed, and the default disposition still ends the process.
    pub fn install() -> io::Result<Self> {
        Ok(Self {
            terminate: RefCell::new(sigterm()?),
            interrupt: RefCell::new(sigint()?),
            signal_count: Cell::new(0),
        })
    }

    fn poll_signal(&self) {
        let mut newly_seen = 0_u32;
        for _ in 0..8 {
            let mut hit = false;
            if delivered(&self.terminate) {
                newly_seen = newly_seen.saturating_add(1);
                hit = true;
            }
            if delivered(&self.interrupt) {
                newly_seen = newly_seen.saturating_add(1);
                hit = true;
            }
            if !hit {
                break;
            }
        }
        if newly_seen > 0 {
            self.signal_count
                .set(self.signal_count.get().saturating_add(newly_seen));
        }
    }

    /// Whether at least one SIGTERM or SIGINT has arrived since installation.
    /// Never blocks, and once true it stays true.
    pub fn requested(&self) -> bool {
        self.poll_signal();
        self.signal_count.get() >= 1
    }

    /// Whether a second SIGTERM or SIGINT has arrived since installation,
    /// requesting immediate cancellation of in-flight work instead of waiting
    /// for graceful drain (`frankengit-one-command-start-m19d3`). Never blocks.
    pub fn force_requested(&self) -> bool {
        self.poll_signal();
        self.signal_count.get() >= 2
    }

    /// Number of SIGTERM/SIGINT deliveries observed since installation.
    pub fn signal_count(&self) -> u32 {
        self.poll_signal();
        self.signal_count.get()
    }
}

/// One non-blocking look at a signal stream. `Signal::recv` is cancel-safe and
/// is ready at once when a delivery is pending, so dropping it unpolled again
/// loses nothing.
fn delivered(signal: &RefCell<Signal>) -> bool {
    let Ok(mut signal) = signal.try_borrow_mut() else {
        return false;
    };
    let mut next = std::pin::pin!(signal.recv());
    matches!(
        next.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Some(()))
    )
}
