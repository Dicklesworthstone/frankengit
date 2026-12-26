//! Own one freshly spawned process group until all signalling is finished.
//! The unreaped direct child pins its numeric PID/PGID. Never signal a group
//! after reaping that child: its numeric identity may then name somebody else.
//! This is trusted-host cleanup, not a sandbox for processes that escape groups.
use super::super::StepProcessUsage;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, test_kill_process, waitid,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

const DRAIN: Duration = Duration::from_secs(3);
const GROUP_RSS_FAST_WINDOW: Duration = Duration::from_millis(250);
const GROUP_RSS_STEADY_INTERVAL: Duration = Duration::from_millis(50);
const MAX_ANCESTRY_DEPTH: usize = 64;
const MAX_PROC_ENTRIES: usize = 16_384;
const MAX_STAT_BYTES: usize = 4096;
const MAX_STATUS_BYTES: usize = 16 * 1024;
const MAX_AUXV_BYTES: usize = 8192;
const AT_NULL: usize = 0;
const AT_CLKTCK: usize = 17;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CompletionStop {
    Cancelled,
    TimedOut,
}

pub(super) struct Completion {
    pub status: ExitStatus,
    pub leftover: bool,
    pub stopped: Option<CompletionStop>,
}

pub(super) struct ProcessGroup {
    child: Child,
    pid: Pid,
    finalized: bool,
    ownership_lost: bool,
    started: Instant,
    last_group_scan: Option<Instant>,
    cpu_micros: Option<u64>,
    peak_rss_bytes: Option<u64>,
}
impl ProcessGroup {
    // Caller must spawn with process_group(0), and must never independently
    // reap this child or install a competing SIGCHLD reaper.
    pub(super) fn new(child: Child) -> Self {
        let pid = Pid::from_child(&child);
        Self {
            child,
            pid,
            finalized: false,
            ownership_lost: false,
            started: Instant::now(),
            last_group_scan: None,
            cpu_micros: None,
            peak_rss_bytes: None,
        }
    }

    /// Samples `/proc/<pid>/status` (`VmHWM`) across the live process group and
    /// any live descendants anchored under the direct child (including children
    /// that started a new session via `setsid`), recording the largest single
    /// process `VmHWM` observed during polling.
    ///
    /// On Linux, a zombie releases its `mm` before reap, so sampling while the
    /// step is running captures real peak resident memory without fabricating
    /// values when no process had a readable `VmHWM` during polling. Processes
    /// that exit between polls or escape both the process group and ancestry
    /// tree cannot be observed by polling.
    pub(super) fn sample_resources(&mut self) {
        if self.finalized || self.ownership_lost {
            return;
        }
        let now = Instant::now();
        let scan_group = self.last_group_scan.is_none_or(|prev| {
            let interval = if now.saturating_duration_since(self.started) < GROUP_RSS_FAST_WINDOW {
                Duration::ZERO
            } else {
                GROUP_RSS_STEADY_INTERVAL
            };
            now.saturating_duration_since(prev) >= interval
        });
        if scan_group {
            self.last_group_scan = Some(now);
            self.sample_resources_full();
            return;
        }
        let pid = self.pid.as_raw_pid() as u32;
        if let Some(bytes) = read_vm_hwm_bytes(Path::new("/proc"), pid) {
            self.peak_rss_bytes = Some(self.peak_rss_bytes.map_or(bytes, |prev| prev.max(bytes)));
        }
    }

    fn sample_resources_full(&mut self) {
        if self.finalized || self.ownership_lost {
            return;
        }
        let leader = self.pid.as_raw_pid() as u32;
        if let Some(bytes) = sample_step_peak_rss_bytes(Path::new("/proc"), leader) {
            self.peak_rss_bytes = Some(self.peak_rss_bytes.map_or(bytes, |prev| prev.max(bytes)));
        }
    }

    /// Returns platform-measured child CPU time and peak resident memory.
    /// Any quantity that could not be observed stays `None` (not measured).
    pub(super) const fn process_usage(&self) -> StepProcessUsage {
        StepProcessUsage {
            cpu_micros: self.cpu_micros,
            peak_rss_bytes: self.peak_rss_bytes,
        }
    }

    pub(super) fn exited(&mut self) -> io::Result<bool> {
        if self.finalized || self.ownership_lost || self.pid.as_raw_pid() <= 1 {
            return Err(io::Error::other("process-group ownership unavailable"));
        }
        // WNOWAIT observes termination without releasing the PID anchor.
        for _ in 0..8 {
            match waitid(
                WaitId::Pid(self.pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            ) {
                Ok(status) => return Ok(status.is_some()),
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => {
                    if error == rustix::io::Errno::CHILD {
                        self.ownership_lost = true;
                    }
                    return Err(error.into());
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "child observation repeatedly interrupted",
        ))
    }

    /// Observe normal completion within the caller's existing execution budget.
    /// A slow host does not acquire a second, shorter completion deadline, and
    /// partial scans are never discarded and restarted. Cancellation or expiry
    /// transfers to the independent bounded drain and remains a non-pass.
    /// Even successful cleanup cannot turn an orphan-producing script into a pass.
    pub(super) fn complete(
        &mut self,
        end: Instant,
        live: &dyn Fn() -> bool,
    ) -> io::Result<Completion> {
        if !self.exited()? {
            return Err(io::Error::other("process group is not ready to complete"));
        }
        match inspect(Path::new("/proc"), self.pid.as_raw_pid() as u32, &|| {
            completion_checkpoint(end, live, &Instant::now)
        }) {
            Ok(snapshot) if !snapshot.other => Ok(Completion {
                status: self.reap()?,
                leftover: false,
                stopped: None,
            }),
            Ok(_) => Ok(Completion {
                status: self.terminate()?,
                leftover: true,
                stopped: None,
            }),
            Err(ScanError::Stopped(reason)) => Ok(Completion {
                status: self.terminate()?,
                leftover: false,
                stopped: Some(reason),
            }),
            Err(ScanError::Failed(error)) => {
                let _cleanup = self.terminate();
                Err(error)
            }
        }
    }

    /// Non-cancellable bounded cleanup. Signal before reaping, and keep the
    /// leader waitable while checking that remaining group members stopped.
    /// Zombies count as stopped, NOT as descendants reaped by this owner.
    pub(super) fn terminate(&mut self) -> io::Result<ExitStatus> {
        self.sample_resources_full();
        let end = Instant::now() + DRAIN;
        let result = self.drain(end);
        self.finalized = true;
        result
    }
    fn drain(&mut self, end: Instant) -> io::Result<ExitStatus> {
        loop {
            self.exited()?;
            match kill_process_group(self.pid, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => {
                    // We still own the direct child even if group signalling
                    // failed. Reap it if possible, but preserve the group error.
                    let _direct = kill_process(self.pid, Signal::KILL);
                    let _reap = self.reap_until(end);
                    return Err(error.into());
                }
            }
            // A trusted executable may have moved the leader out of its group.
            // Kill the still-owned direct child too; never broaden to other PIDs.
            let _direct = kill_process(self.pid, Signal::KILL);
            let exited = self.exited()?;
            let snapshot = inspect_until(Path::new("/proc"), self.pid.as_raw_pid() as u32, end);
            match snapshot {
                Ok(snapshot) if exited && !snapshot.live_other => return self.reap(),
                Ok(_) => {}
                Err(error) => {
                    let _reap = self.reap_until(end);
                    return Err(error);
                }
            }
            if Instant::now() >= end {
                let _reap = self.reap_until(end);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "process-group cleanup did not settle",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn reap_until(&mut self, end: Instant) -> io::Result<ExitStatus> {
        loop {
            if self.exited()? {
                return self.reap();
            }
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct child did not reap",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn reap(&mut self) -> io::Result<ExitStatus> {
        // Only called after WNOWAIT reported a terminal direct child. Capture
        // final kernel CPU accounting (and last-chance VmHWM) while the zombie
        // still anchors its PID, before try_wait releases it.
        let pid = self.pid.as_raw_pid() as u32;
        self.sample_resources_full();
        if let Some(cpu_micros) = read_cpu_micros(Path::new("/proc"), pid) {
            self.cpu_micros = Some(cpu_micros);
        }
        self.finalized = true;
        self.child
            .try_wait()?
            .ok_or_else(|| io::Error::other("waitable child lost its terminal status"))
    }
}
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if !self.finalized && !self.ownership_lost {
            // Covers unwinding of the caller's liveness callback. The outer
            // coordinator still records unresolved containment after unwind.
            let _cleanup = self.terminate();
        }
    }
}

#[derive(Debug, Default)]
struct Snapshot {
    other: bool,
    live_other: bool,
}

/// Interruption never establishes quiescence. The process owner must drain
/// before returning a cancelled or timed-out observation.
#[derive(Debug)]
enum ScanError {
    Stopped(CompletionStop),
    Failed(io::Error),
}
impl From<io::Error> for ScanError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

fn completion_checkpoint(
    end: Instant,
    live: &dyn Fn() -> bool,
    now: &dyn Fn() -> Instant,
) -> Result<(), ScanError> {
    if !live() {
        Err(ScanError::Stopped(CompletionStop::Cancelled))
    } else if now() >= end {
        Err(ScanError::Stopped(CompletionStop::TimedOut))
    } else {
        Ok(())
    }
}

/// Forced cleanup has one non-cancellable drain deadline. One complete scan
/// must fit in its remaining budget; it never retries with a fresh budget.
fn inspect_until(root: &Path, leader: u32, end: Instant) -> io::Result<Snapshot> {
    match inspect(root, leader, &|| {
        completion_checkpoint(end, &|| true, &Instant::now)
    }) {
        Ok(snapshot) => Ok(snapshot),
        Err(ScanError::Stopped(_)) => {
            Err(io::Error::other("process-group observation limit exceeded"))
        }
        Err(ScanError::Failed(error)) => Err(error),
    }
}

fn inspect(
    root: &Path,
    leader: u32,
    checkpoint: &dyn Fn() -> Result<(), ScanError>,
) -> Result<Snapshot, ScanError> {
    inspect_with_group_lookup(root, leader, checkpoint, &|pid| proc_group(root, pid))
}

fn inspect_with_group_lookup(
    root: &Path,
    leader: u32,
    checkpoint: &dyn Fn() -> Result<(), ScanError>,
    group_of: &dyn Fn(u32) -> io::Result<u32>,
) -> Result<Snapshot, ScanError> {
    checkpoint()?;
    let mut snapshot = Snapshot::default();
    let mut saw_leader = false;
    for (count, entry) in fs::read_dir(root)?.enumerate() {
        if count >= MAX_PROC_ENTRIES {
            return Err(io::Error::other("process-group observation limit exceeded").into());
        }
        checkpoint()?;
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let observed = read_stat(&entry.path().join("stat"), pid);
        checkpoint()?;
        let (group, state) = match observed {
            Ok(record) => record,
            Err(error) => {
                // Procfs includes unrelated host processes. A failed record
                // does not invalidate this group's observation when the kernel
                // independently proves that PID absent or in another group.
                // Never waive a pinned leader's failure, a member's failure or
                // an unknown membership. Keep the original diagnostic in those
                // cases; this lookup cannot prove a member stopped or reap it.
                if pid == leader {
                    return Err(error.into());
                }
                let group = group_of(pid);
                checkpoint()?;
                if outside_group(group, leader) {
                    continue;
                }
                return Err(error.into());
            }
        };
        if pid == leader {
            saw_leader = true;
            if group != leader {
                return Err(io::Error::other("direct child left its owned process group").into());
            }
        } else if group == leader {
            snapshot.other = true;
            snapshot.live_other |= !matches!(state, b'Z' | b'X');
        }
    }
    if !saw_leader {
        return Err(io::Error::other("incomplete process-group observation").into());
    }
    checkpoint()?;
    Ok(snapshot)
}

fn outside_group(membership: io::Result<u32>, leader: u32) -> bool {
    match membership {
        Ok(group) => group != leader,
        Err(error) => error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()),
    }
}

fn proc_group(root: &Path, pid: u32) -> io::Result<u32> {
    let process = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(rustix::io::Errno::INVAL)?;
    // Kernel entries can have group zero. Procfs can represent that value;
    // rustix's getpgid API returns a strictly positive Pid.
    let mut bytes = vec![0; MAX_STATUS_BYTES + 1];
    let path = root.join(pid.to_string()).join("status");
    let group = read_proc_file(&path, &mut bytes, "process status limit exceeded")
        .and_then(|len| status_group(&bytes[..len], pid));
    match group {
        Err(_) if test_kill_process(process) == Err(rustix::io::Errno::SRCH) => {
            Err(rustix::io::Errno::SRCH.into())
        }
        _ => group,
    }
}

fn status_group(bytes: &[u8], expected: u32) -> io::Result<u32> {
    let bad = || io::Error::other("invalid process status group identity");
    let number = |field: &[u8]| {
        let first = field
            .split(|b| b.is_ascii_whitespace())
            .find(|s| !s.is_empty())?;
        std::str::from_utf8(first).ok()?.parse::<u32>().ok()
    };
    let mut pid = None;
    let mut group = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        let (field, slot) = if let Some(field) = line.strip_prefix(b"Pid:") {
            (field, &mut pid)
        } else if let Some(field) = line.strip_prefix(b"NSpgid:") {
            // The first value is relative to the procfs mount, just like stat.
            (field, &mut group)
        } else {
            continue;
        };
        if slot.replace(number(field).ok_or_else(bad)?).is_some() {
            return Err(bad());
        }
    }
    if pid != Some(expected) {
        return Err(bad());
    }
    group.ok_or_else(bad)
}

fn read_stat(path: &Path, pid: u32) -> io::Result<(u32, u8)> {
    read_stat_ppid_group(path, pid).map(|(_, group, state)| (group, state))
}

fn read_stat_ppid_group(path: &Path, pid: u32) -> io::Result<(u32, u32, u8)> {
    let mut bytes = [0; MAX_STAT_BYTES + 1];
    let len = read_proc_file(path, &mut bytes, "process stat limit exceeded")?;
    stat_ppid_group(&bytes[..len], pid)
}

fn read_proc_file(path: &Path, bytes: &mut [u8], limit: &'static str) -> io::Result<usize> {
    let mut file = File::open(path)?;
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes[len..]) {
            Ok(0) => return Ok(len),
            Ok(count) => len += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(limit))
}

#[cfg(test)]
fn stat(bytes: &[u8], expected: u32) -> io::Result<(u32, u8)> {
    stat_ppid_group(bytes, expected).map(|(_, group, state)| (group, state))
}

fn stat_ppid_group(bytes: &[u8], expected: u32) -> io::Result<(u32, u32, u8)> {
    let bad = || io::Error::other("invalid process stat identity");
    let start = bytes.windows(2).position(|p| p == b" (").ok_or_else(bad)?;
    let pid = std::str::from_utf8(&bytes[..start])
        .map_err(|_| bad())?
        .parse::<u32>()
        .map_err(|_| bad())?;
    let close = bytes
        .iter()
        .rposition(|b| *b == b')')
        .filter(|close| *close > start)
        .ok_or_else(bad)?;
    if pid != expected {
        return Err(bad());
    }
    let mut fields = bytes[close + 1..]
        .split(|b| b.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    let state = fields.next().filter(|s| s.len() == 1).ok_or_else(bad)?[0];
    let ppid = std::str::from_utf8(fields.next().ok_or_else(bad)?)
        .map_err(|_| bad())?
        .parse::<u32>()
        .map_err(|_| bad())?;
    let group = std::str::from_utf8(fields.next().ok_or_else(bad)?)
        .map_err(|_| bad())?
        .parse::<u32>()
        .map_err(|_| bad())?;
    Ok((ppid, group, state))
}

fn sample_step_peak_rss_bytes(root: &Path, leader: u32) -> Option<u64> {
    let mut peak = read_vm_hwm_bytes(root, leader);
    let Ok(entries) = fs::read_dir(root) else {
        return peak;
    };
    let mut relations: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    for (count, entry) in entries.enumerate() {
        if count >= MAX_PROC_ENTRIES {
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        if let Ok((ppid, group, _state)) = read_stat_ppid_group(&entry.path().join("stat"), pid) {
            relations.insert(pid, (ppid, group));
        }
    }
    let mut members: BTreeSet<u32> = BTreeSet::new();
    members.insert(leader);
    for (&pid, &(_ppid, group)) in &relations {
        if pid == leader || group == leader || is_descendant_of(pid, leader, &relations) {
            members.insert(pid);
        }
    }
    for pid in members {
        if let Some(bytes) = read_vm_hwm_bytes(root, pid) {
            peak = Some(peak.map_or(bytes, |prev| prev.max(bytes)));
        }
    }
    peak
}

fn is_descendant_of(pid: u32, ancestor: u32, relations: &BTreeMap<u32, (u32, u32)>) -> bool {
    let mut current = pid;
    for _ in 0..MAX_ANCESTRY_DEPTH {
        let Some(&(ppid, _group)) = relations.get(&current) else {
            return false;
        };
        if ppid == 0 || ppid == current {
            return false;
        }
        if ppid == ancestor {
            return true;
        }
        current = ppid;
    }
    false
}

fn read_vm_hwm_bytes(root: &Path, pid: u32) -> Option<u64> {
    let mut bytes = vec![0; MAX_STATUS_BYTES + 1];
    let path = root.join(pid.to_string()).join("status");
    let len = read_proc_file(&path, &mut bytes, "process status limit exceeded").ok()?;
    parse_status_vm_hwm_bytes(&bytes[..len], pid)
}

fn parse_status_vm_hwm_bytes(bytes: &[u8], expected: u32) -> Option<u64> {
    let parse_first_u64 = |field: &[u8]| {
        let token = field
            .split(|b| b.is_ascii_whitespace())
            .find(|s| !s.is_empty())?;
        std::str::from_utf8(token).ok()?.parse::<u64>().ok()
    };
    let mut pid = None;
    let mut vm_hwm_kib = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        if let Some(field) = line.strip_prefix(b"Pid:") {
            pid = parse_first_u64(field).and_then(|v| u32::try_from(v).ok());
        } else if let Some(field) = line.strip_prefix(b"VmHWM:") {
            vm_hwm_kib = parse_first_u64(field);
        }
    }
    if pid != Some(expected) {
        return None;
    }
    vm_hwm_kib.map(|kib| kib.saturating_mul(1024))
}

fn read_cpu_micros(root: &Path, pid: u32) -> Option<u64> {
    let clk_tck = read_clock_ticks_per_second(root)?;
    let mut bytes = [0; MAX_STAT_BYTES + 1];
    let path = root.join(pid.to_string()).join("stat");
    let len = read_proc_file(&path, &mut bytes, "process stat limit exceeded").ok()?;
    let ticks = parse_stat_cpu_ticks(&bytes[..len], pid)?;
    let micros = u128::from(ticks)
        .saturating_mul(1_000_000)
        .checked_div(u128::from(clk_tck))?;
    Some(u64::try_from(micros).unwrap_or(u64::MAX))
}

fn read_clock_ticks_per_second(root: &Path) -> Option<u64> {
    let mut bytes = [0; MAX_AUXV_BYTES + 1];
    let path = root.join("self").join("auxv");
    let len = read_proc_file(&path, &mut bytes, "process auxv limit exceeded").ok()?;
    parse_auxv_clk_tck(&bytes[..len])
}

fn parse_auxv_clk_tck(bytes: &[u8]) -> Option<u64> {
    let word = std::mem::size_of::<usize>();
    let pair = word * 2;
    for entry in bytes.chunks_exact(pair) {
        let key = usize::from_ne_bytes(entry[..word].try_into().ok()?);
        let value = usize::from_ne_bytes(entry[word..].try_into().ok()?);
        if key == AT_NULL {
            break;
        }
        if key == AT_CLKTCK && value > 0 {
            return u64::try_from(value).ok();
        }
    }
    None
}

fn parse_stat_cpu_ticks(bytes: &[u8], expected: u32) -> Option<u64> {
    let start = bytes.windows(2).position(|p| p == b" (")?;
    let pid = std::str::from_utf8(&bytes[..start])
        .ok()?
        .parse::<u32>()
        .ok()?;
    if pid != expected {
        return None;
    }
    let close = bytes
        .iter()
        .rposition(|b| *b == b')')
        .filter(|close| *close > start)?;
    let fields: Vec<&[u8]> = bytes[close + 1..]
        .split(|b| b.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    // After ')': field 0 is state, 11=utime, 12=stime, 13=cutime, 14=cstime.
    let mut total = 0_u64;
    for index in 11..=14 {
        let token = std::str::from_utf8(*fields.get(index)?).ok()?;
        let value = token.parse::<u64>().ok()?;
        total = total.saturating_add(value);
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_names_are_opaque_and_group_identity_is_exact() {
        assert_eq!(
            stat(b"123 (spaces ) and\nnewlines) S 9 123 123 0", 123).unwrap(),
            (123, b'S')
        );
        assert_eq!(stat(b"44 (finished) Z 1 123 0", 44).unwrap(), (123, b'Z'));
        for bytes in [
            b"124 (wrong) S 1 123".as_slice(),
            b"123 no-name S 1 123",
            b"123 (bad) SS 1 123",
            b"123 (bad) S 1 nope",
        ] {
            assert!(stat(bytes, 123).is_err());
        }
    }

    #[test]
    fn proc_parsers_extract_cpu_ticks_vm_hwm_and_auxv_clk_tck() {
        let sample_stat = b"77 (sh ) cmd) Z 1 77 77 0 -1 4194304 10 20 0 0 12 8 3 2 20 0 1";
        assert_eq!(parse_stat_cpu_ticks(sample_stat, 77), Some(25));
        assert_eq!(parse_stat_cpu_ticks(sample_stat, 78), None);

        let sample_status = b"Name:\tsh\nPid:\t77\nVmPeak:\t4096 kB\nVmHWM:\t1536 kB\n";
        assert_eq!(
            parse_status_vm_hwm_bytes(sample_status, 77),
            Some(1536 * 1024)
        );
        assert_eq!(parse_status_vm_hwm_bytes(sample_status, 78), None);
        assert_eq!(
            parse_status_vm_hwm_bytes(b"Pid:\t77\nState:\tZ (zombie)\n", 77),
            None
        );

        let mut auxv = Vec::new();
        auxv.extend_from_slice(&(6_usize).to_ne_bytes());
        auxv.extend_from_slice(&(4096_usize).to_ne_bytes());
        auxv.extend_from_slice(&AT_CLKTCK.to_ne_bytes());
        auxv.extend_from_slice(&(100_usize).to_ne_bytes());
        auxv.extend_from_slice(&AT_NULL.to_ne_bytes());
        auxv.extend_from_slice(&(0_usize).to_ne_bytes());
        assert_eq!(parse_auxv_clk_tck(&auxv), Some(100));
        assert!(read_clock_ticks_per_second(Path::new("/proc")).is_some_and(|hz| hz > 0));
    }

    #[test]
    fn sample_step_peak_rss_observes_group_and_setsid_descendants_excluding_unrelated_processes() {
        let root = std::env::temp_dir().join(format!(
            "fg-group-rss-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&root).unwrap();
        let write_proc = |pid: u32, ppid: u32, pgrp: u32, state: char, hwm_kib: Option<u64>| {
            let dir = root.join(pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("stat"),
                format!("{pid} (proc{pid}) {state} {ppid} {pgrp} {pgrp} 0\n"),
            )
            .unwrap();
            let mut status = format!("Name:\tproc{pid}\nPid:\t{pid}\n");
            if let Some(kib) = hwm_kib {
                status.push_str(&format!("VmHWM:\t{kib} kB\n"));
            }
            fs::write(dir.join("status"), status).unwrap();
        };

        // Direct shell leader (2 MiB) + same-PGID child (400 MiB) + unrelated host proc (8 GiB).
        write_proc(100, 1, 100, 'S', Some(2_048));
        write_proc(101, 100, 100, 'R', Some(409_600));
        write_proc(999, 1, 999, 'S', Some(8 * 1024 * 1024));
        assert_eq!(
            sample_step_peak_rss_bytes(&root, 100),
            Some(409_600 * 1024),
            "must observe child VmHWM instead of only shell leader, and ignore unrelated host PIDs"
        );

        // Add a setsid grandchild (its own PGID 202, parent 101 -> 100) using 420 MiB.
        write_proc(202, 101, 202, 'R', Some(430_080));
        assert_eq!(
            sample_step_peak_rss_bytes(&root, 100),
            Some(430_080 * 1024),
            "must observe live setsid descendant anchored to the step leader"
        );

        // A zombie-only leader with no VmHWM reports None (not_measured), never 0.
        write_proc(300, 1, 300, 'Z', None);
        assert_eq!(sample_step_peak_rss_bytes(&root, 300), None);

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
#[path = "ownership_tests.rs"]
mod ownership_tests;
