//! OS resource limits (`prlimit64`), `/proc` RSS measurement, and safe child
//! signalling under `#![forbid(unsafe_code)]` (`DEP-118`, `rustix::process`).

use std::io;

use super::placement::OsResourceLimits;

/// Applied OS resource limit snapshot read back from the kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AppliedOsLimits {
    pub memory_bytes: Option<u64>,
    pub max_open_files: Option<u64>,
    pub max_processes: Option<u64>,
}

/// Apply configured OS resource limits to child process `pid` using Linux `prlimit64`.
#[cfg(target_os = "linux")]
pub fn apply_child_rlimits(pid: u32, limits: OsResourceLimits) -> io::Result<AppliedOsLimits> {
    use rustix::process::{Pid, Resource, Rlimit, prlimit};

    let raw_pid = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child PID exceeds i32 range"))?;
    let target = Pid::from_raw(raw_pid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "child PID must be positive"))?;

    let mut applied = AppliedOsLimits::default();
    if let Some(mem) = limits.memory_bytes {
        let new = Rlimit {
            current: Some(mem),
            maximum: Some(mem),
        };
        prlimit(Some(target), Resource::As, new)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        applied.memory_bytes = Some(mem);
    }
    if let Some(nofile) = limits.max_open_files {
        let new = Rlimit {
            current: Some(nofile),
            maximum: Some(nofile),
        };
        prlimit(Some(target), Resource::Nofile, new)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        applied.max_open_files = Some(nofile);
    }
    if let Some(nproc) = limits.max_processes {
        let new = Rlimit {
            current: Some(nproc),
            maximum: Some(nproc),
        };
        prlimit(Some(target), Resource::Nproc, new)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        applied.max_processes = Some(nproc);
    }
    Ok(applied)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_child_rlimits(_pid: u32, _limits: OsResourceLimits) -> io::Result<AppliedOsLimits> {
    Ok(AppliedOsLimits::default())
}

/// Send `SIGHUP` to a running listener child to trigger immediate catalog reload.
#[cfg(target_os = "linux")]
pub fn send_sighup(pid: u32) -> io::Result<()> {
    send_signal(pid, rustix::process::Signal::HUP)
}

#[cfg(not(target_os = "linux"))]
pub fn send_sighup(_pid: u32) -> io::Result<()> {
    Ok(())
}

/// Send `SIGTERM` to a child listener when drain grace expires.
#[cfg(target_os = "linux")]
pub fn send_sigterm(pid: u32) -> io::Result<()> {
    send_signal(pid, rustix::process::Signal::TERM)
}

#[cfg(not(target_os = "linux"))]
pub fn send_sigterm(_pid: u32) -> io::Result<()> {
    Ok(())
}

/// Send `SIGKILL` as final containment backstop if a child ignores `SIGTERM`.
#[cfg(target_os = "linux")]
pub fn send_sigkill(pid: u32) -> io::Result<()> {
    send_signal(pid, rustix::process::Signal::KILL)
}

#[cfg(not(target_os = "linux"))]
pub fn send_sigkill(_pid: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_signal(pid: u32, signal: rustix::process::Signal) -> io::Result<()> {
    use rustix::process::{Pid, kill_process};
    let raw_pid = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID out of i32 range"))?;
    let Some(target) = Pid::from_raw(raw_pid) else {
        return Ok(());
    };
    match kill_process(target, signal) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::SRCH) => Ok(()),
        Err(err) => Err(io::Error::from_raw_os_error(err.raw_os_error())),
    }
}

/// Return `true` if `pid` still exists in the OS process table (`kill(pid, 0) != ESRCH`).
#[cfg(target_os = "linux")]
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    use rustix::process::{Pid, test_kill_process};
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    let Some(target) = Pid::from_raw(raw_pid) else {
        return false;
    };
    test_kill_process(target).is_ok()
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn is_process_alive(_pid: u32) -> bool {
    false
}

/// Read resident set size (RSS) in bytes from `/proc/<pid>/status` (`VmRSS`, page-size-independent)
/// on Linux, or `0` if unavailable.
#[cfg(target_os = "linux")]
#[must_use]
pub fn read_process_rss_bytes(pid: u32) -> u64 {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:")
            && let Some(kib) = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
        {
            return kib.saturating_mul(1024);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn read_process_rss_bytes(_pid: u32) -> u64 {
    0
}
