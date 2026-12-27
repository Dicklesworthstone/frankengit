//! Joint foreground/repair/checkpoint/outbox budget coordination for [`OneNode`]
//! (Plan A4, O2, O5; `frankengit-6cyf`).
//!
//! Coordinates all four service classes across both intra-process tasks and
//! separate OS processes (`fg serve-http`, `fg repair`, `fg checkpoint`,
//! `fg webhook`, `fg doctor --joint-budget`) through ONE lock-coordinated
//! conserved ledger under `<storage_root>/maintenance/joint-budget.v1`, without
//! introducing any second executor, truth store, or independent retry budget.
//!
//! Waiters sleep cooperatively on `asupersync::time::sleep` while honoring
//! request cancellation, attached `fgit-runtime` budget deadlines, wall-clock
//! monotonic logical ticks (invariant to waiter count), and dead-PID lease
//! reclamation so crashed processes never strand conserved slots.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_resource::{
    ClassBudgetPolicy, ClassDiagnostics, DispatchReason, Grade, JointBudgetController,
    JointBudgetProfile, JointBudgetRefusal, JointBudgetSnapshot, LeakDisposition,
    RegionCloseOutcome, RegionId, ResourceError, ResourceVector, SERVICE_CLASS_COUNT, ServiceClass,
};
use fgit_statistics::composition_guard::{
    TimescaleCertificate, TimescaleSeparationGuard, canonical_six_tier_schedule,
};
use fgit_statistics::conformal::{
    DEFAULT_MAX_ECE_PPM, MondrianConformalConfig, MondrianConformalGuard,
};
use fgit_statistics::e_process::EProcessConfig;
use fgit_statistics::lyapunov::{LyapunovConfig, LyapunovGovernor, ProgressVerdict};
use fgit_statistics::regime::CusumConfig;

use crate::{NodeRequestContext, OneNode, PackContextCheckpoint, checkpoint_pack_context};

/// Wall-clock quantum for deterministic logical ticks (`5 ms` per logical tick).
const JOINT_WAIT_TICK_DURATION: Duration = Duration::from_millis(5);
const JOINT_TICK_MS: u64 = 5;

/// Shared ledger filename under `<storage_root>/maintenance/`.
const SHARED_LEDGER_FILE: &str = "joint-budget.v1";
const SHARED_LEDGER_LOCK_FILE: &str = "joint-budget.v1.lock";
const SHARED_LEDGER_MAGIC: &str = "frankengit-joint-budget-v1";
const MAX_SHARED_LEDGER_BYTES: u64 = 512 * 1024;

/// Safety TTL for active permits if a remote/non-Linux host cannot inspect `/proc/<pid>`.
/// On Linux, dead PIDs are additionally reclaimed immediately on the next lock acquisition.
const LEASE_TTL_MS: u64 = 300_000;

/// Rate-limit interval for automatic lease renewals inside long-running
/// maintenance loops (`30 s` vs `300 s` fallback TTL -> 10x safety margin,
/// zero extra disk writes on fast operations).
const LEASE_RENEW_INTERVAL_MS: u64 = 30_000;

/// Waiter heartbeat TTL so dead or vanished waiters are reclaimed promptly.
const WAITER_HEARTBEAT_TTL_MS: u64 = 10_000;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingSettlement {
    lease_id: u64,
    pid: u32,
    pid_start_ticks: u64,
    pid_ns_inode: u64,
    outcome: SharedSettlement,
    actual_consumed: ResourceVector,
}

fn pending_settlements_map() -> &'static Mutex<BTreeMap<PathBuf, Vec<PendingSettlement>>> {
    static MAP: OnceLock<Mutex<BTreeMap<PathBuf, Vec<PendingSettlement>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn canonical_maint_key(maintenance_root: &Path) -> PathBuf {
    fs::canonicalize(maintenance_root).unwrap_or_else(|_| maintenance_root.to_path_buf())
}

fn record_pending_settlement(maintenance_root: &Path, pending: PendingSettlement) {
    let key = canonical_maint_key(maintenance_root);
    let mut map = pending_settlements_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let list = map.entry(key).or_default();
    if !list.iter().any(|existing| {
        existing.lease_id == pending.lease_id
            && existing.pid == pending.pid
            && existing.pid_start_ticks == pending.pid_start_ticks
            && existing.pid_ns_inode == pending.pid_ns_inode
    }) {
        list.push(pending);
    }
}

fn snapshot_pending_settlements(maintenance_root: &Path) -> Vec<PendingSettlement> {
    let key = canonical_maint_key(maintenance_root);
    let map = pending_settlements_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.get(&key).cloned().unwrap_or_default()
}

fn clear_pending_settlements(maintenance_root: &Path, drained: &[PendingSettlement]) {
    if drained.is_empty() {
        return;
    }
    let key = canonical_maint_key(maintenance_root);
    let mut map = pending_settlements_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(list) = map.get_mut(&key) {
        list.retain(|entry| !drained.contains(entry));
        if list.is_empty() {
            map.remove(&key);
        }
    }
}

fn clear_all_pending_settlements(maintenance_root: &Path) {
    let key = canonical_maint_key(maintenance_root);
    let mut map = pending_settlements_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.remove(&key);
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessLiveness {
    /// Process was affirmatively observed alive in the same PID namespace with
    /// matching start ticks and non-zombie/non-dead state.
    Alive,
    /// Process was affirmatively observed absent, zombie/dead, or replaced by
    /// a recycled PID in the same PID namespace.
    Dead,
    /// Process liveness could not be observed (non-Linux host, unreadable or
    /// unmounted `/proc`, `hidepid`, or foreign container PID namespace).
    Unknown,
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_fields(text: &str) -> Option<(char, u64)> {
    let rparen = text.rfind(')')?;
    let tail = text.get(rparen + 2..)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // After `(comm) `, field 3 is `state` (index 0 here), so field 22 (`starttime`)
    // is at index 19 (19 skips after `state` -> 18 skipped, 19th returned).
    let start_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, start_ticks))
}

#[cfg(target_os = "linux")]
fn read_proc_stat_fields(pid: u32) -> io::Result<Option<(char, u64)>> {
    let path = format!("/proc/{pid}/stat");
    let text = fs::read_to_string(path)?;
    Ok(parse_proc_stat_fields(&text))
}

#[cfg(target_os = "linux")]
fn current_pid_start_ticks() -> u64 {
    read_proc_stat_fields(std::process::id())
        .ok()
        .flatten()
        .map_or(0, |(_, start)| start)
}

#[cfg(not(target_os = "linux"))]
fn current_pid_start_ticks() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn current_pid_ns_inode() -> u64 {
    let Ok(target) = fs::read_link("/proc/self/ns/pid") else {
        return 0;
    };
    let raw = target.to_string_lossy();
    raw.strip_prefix("pid:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|digits| digits.parse::<u64>().ok())
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn current_pid_ns_inode() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn probe_process_liveness(
    pid: u32,
    expected_start_ticks: u64,
    expected_pid_ns_inode: u64,
) -> ProcessLiveness {
    if expected_pid_ns_inode != 0 {
        let my_ns = current_pid_ns_inode();
        if my_ns == 0 || my_ns != expected_pid_ns_inode {
            // Different container / PID namespace (or unreadable namespace link):
            // never treat another namespace's live lease as dead.
            return ProcessLiveness::Unknown;
        }
    }
    match read_proc_stat_fields(pid) {
        Ok(Some((state, start_ticks))) => {
            if state == 'Z' || state == 'X' {
                return ProcessLiveness::Dead;
            }
            if expected_start_ticks != 0 && start_ticks != expected_start_ticks {
                return ProcessLiveness::Dead;
            }
            ProcessLiveness::Alive
        }
        Ok(None) => ProcessLiveness::Unknown,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Confirm `/proc/self/stat` is readable before classifying `NotFound`
            // as dead, so an unmounted `/proc` or restrictive container mount
            // degrades to `Unknown` rather than dropping live leases.
            if fs::metadata("/proc/self/stat").is_ok() {
                ProcessLiveness::Dead
            } else {
                ProcessLiveness::Unknown
            }
        }
        Err(_) => ProcessLiveness::Unknown,
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_process_liveness(
    _pid: u32,
    _expected_start_ticks: u64,
    _expected_pid_ns_inode: u64,
) -> ProcessLiveness {
    ProcessLiveness::Unknown
}

const fn lease_is_alive(liveness: ProcessLiveness, now_ms: u64, expires_unix_ms: u64) -> bool {
    match liveness {
        // An affirmatively live owning process retains its lease regardless of
        // wall-clock duration (so long repair/checkpoint walks are never
        // reclaimed mid-run on Linux).
        ProcessLiveness::Alive => true,
        ProcessLiveness::Dead => false,
        // TTL applies strictly as a fallback when process liveness cannot be
        // observed (non-Linux, unreadable `/proc`, or foreign PID namespace).
        ProcessLiveness::Unknown => now_ms <= expires_unix_ms,
    }
}

const fn waiter_is_alive(liveness: ProcessLiveness, now_ms: u64, heartbeat_unix_ms: u64) -> bool {
    match liveness {
        ProcessLiveness::Dead => false,
        ProcessLiveness::Alive | ProcessLiveness::Unknown => {
            now_ms.saturating_sub(heartbeat_unix_ms) <= WAITER_HEARTBEAT_TTL_MS
        }
    }
}

#[cfg(unix)]
fn set_private_dir_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_private_dir_mode(_path: &Path) {}

#[cfg(unix)]
fn open_private_rw_create(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_rw_create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

#[cfg(unix)]
fn create_private_new(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_new(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "joint budget path must not be a symlink",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

struct SharedLedgerLock {
    _file: File,
    state_path: PathBuf,
    maintenance_root: PathBuf,
}

impl SharedLedgerLock {
    fn acquire(maintenance_root: &Path, create_dir: bool) -> io::Result<Option<Self>> {
        if !maintenance_root.exists() {
            if !create_dir {
                return Ok(None);
            }
            fs::create_dir_all(maintenance_root)?;
            set_private_dir_mode(maintenance_root);
        }
        ensure_not_symlink(maintenance_root)?;
        let lock_path = maintenance_root.join(SHARED_LEDGER_LOCK_FILE);
        let state_path = maintenance_root.join(SHARED_LEDGER_FILE);
        ensure_not_symlink(&lock_path)?;
        ensure_not_symlink(&state_path)?;
        if !create_dir && !state_path.exists() {
            return Ok(None);
        }
        let file = open_private_rw_create(&lock_path)?;
        file.lock()?;
        Ok(Some(Self {
            _file: file,
            state_path,
            maintenance_root: maintenance_root.to_path_buf(),
        }))
    }

    fn read_state(&self) -> io::Result<Option<SharedLedgerState>> {
        ensure_not_symlink(&self.state_path)?;
        let file = match File::open(&self.state_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_SHARED_LEDGER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "joint budget ledger exceeds size bound or is not a regular file",
            ));
        }
        let mut text = String::new();
        file.take(MAX_SHARED_LEDGER_BYTES + 1)
            .read_to_string(&mut text)?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_SHARED_LEDGER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "joint budget ledger exceeded read ceiling",
            ));
        }
        SharedLedgerState::decode(&text).map(Some)
    }

    fn write_state(&self, state: &SharedLedgerState) -> io::Result<()> {
        let encoded = state.encode();
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{SHARED_LEDGER_FILE}.{}.{seq}.tmp", std::process::id());
        let tmp_path = self.maintenance_root.join(tmp_name);
        let mut tmp = create_private_new(&tmp_path)?;
        if let Err(err) = tmp
            .write_all(encoded.as_bytes())
            .and_then(|()| tmp.sync_all())
        {
            drop(tmp);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        drop(tmp);
        crate::durable_fs::rename_and_sync_dir(
            &tmp_path,
            &self.state_path,
            "write_joint_budget_state",
            "joint_budget_ledger",
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SharedClassCounters {
    total_admitted: u64,
    total_completed: u64,
    total_failed: u64,
    total_cancelled_waiters: u64,
    total_cancelled_in_flight: u64,
    total_refused: u64,
    total_escalations: u64,
    unsettled_drops: u64,
    max_observed_wait_ticks: u64,
    total_consumed: ResourceVector,
}

#[derive(Clone, Copy, Debug)]
struct ActiveLease {
    lease_id: u64,
    pid: u32,
    pid_start_ticks: u64,
    pid_ns_inode: u64,
    class: ServiceClass,
    requested: ResourceVector,
    enqueued_tick: u64,
    admitted_tick: u64,
    expires_unix_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct ActiveWaiter {
    waiter_id: u64,
    pid: u32,
    pid_start_ticks: u64,
    pid_ns_inode: u64,
    class: ServiceClass,
    requested: ResourceVector,
    enqueued_tick: u64,
    heartbeat_unix_ms: u64,
    granted_lease_id: Option<u64>,
}

#[derive(Clone, Debug)]
struct SharedLedgerState {
    epoch_unix_ms: u64,
    last_tick: u64,
    next_lease_id: u64,
    next_waiter_id: u64,
    bg_cursor: usize,
    custom_profile: bool,
    profile: JointBudgetProfile,
    counters: [SharedClassCounters; SERVICE_CLASS_COUNT],
    active_leases: Vec<ActiveLease>,
    waiters: Vec<ActiveWaiter>,
}

fn encode_vector(v: ResourceVector) -> String {
    let mut parts = Vec::with_capacity(Grade::ALL.len());
    for g in Grade::ALL {
        parts.push(v.get(g).to_string());
    }
    parts.join(",")
}

fn decode_vector(raw: &str) -> io::Result<ResourceVector> {
    let mut pairs = Vec::with_capacity(Grade::ALL.len());
    let mut iter = raw.split(',');
    for grade in Grade::ALL {
        let token = iter
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing grade"))?;
        let val = token
            .parse::<u64>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid grade integer"))?;
        if val > 0 {
            pairs.push((grade, val));
        }
    }
    if iter.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing grade entries",
        ));
    }
    Ok(ResourceVector::from_grades(&pairs))
}

const fn resource_error_grade(err: ResourceError) -> Grade {
    match err {
        ResourceError::Overflow { grade, .. } | ResourceError::Conservation { grade, .. } => grade,
    }
}

impl SharedLedgerState {
    fn new(profile: &JointBudgetProfile, custom_profile: bool, now_ms: u64) -> Self {
        Self {
            epoch_unix_ms: now_ms,
            last_tick: 1,
            next_lease_id: 1,
            next_waiter_id: 1,
            bg_cursor: 0,
            custom_profile,
            profile: *profile,
            counters: [SharedClassCounters::default(); SERVICE_CLASS_COUNT],
            active_leases: Vec::new(),
            waiters: Vec::new(),
        }
    }

    fn sync_profile(&mut self, requested: &JointBudgetProfile, is_custom: bool) {
        if is_custom
            && self.profile != *requested
            && self.active_leases.is_empty()
            && self.waiters.is_empty()
        {
            self.profile = *requested;
            self.custom_profile = true;
        }
    }

    const fn current_tick(&mut self, now_ms: u64) -> u64 {
        let elapsed_ticks = now_ms.saturating_sub(self.epoch_unix_ms) / JOINT_TICK_MS;
        let wall_tick = 1_u64.saturating_add(elapsed_ticks);
        if wall_tick > self.last_tick {
            self.last_tick = wall_tick;
        }
        self.last_tick
    }

    fn encode(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str(SHARED_LEDGER_MAGIC);
        out.push('\n');
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "meta {} {} {} {} {} {}\n",
                self.epoch_unix_ms,
                self.last_tick,
                self.next_lease_id,
                self.next_waiter_id,
                self.bg_cursor,
                u8::from(self.custom_profile),
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("cap {}\n", encode_vector(self.profile.total_capacity())),
        );
        for class in ServiceClass::ALL {
            let p = self.profile.policy(class);
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "policy {} {} {} {} {}\n",
                    class.as_str(),
                    p.max_wait_ticks,
                    p.max_queued,
                    encode_vector(p.service_floor),
                    encode_vector(p.max_request),
                ),
            );
        }
        for class in ServiceClass::ALL {
            let c = self.counters[class.index()];
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "counter {} {} {} {} {} {} {} {} {} {} {}\n",
                    class.as_str(),
                    c.total_admitted,
                    c.total_completed,
                    c.total_failed,
                    c.total_cancelled_in_flight,
                    c.total_cancelled_waiters,
                    c.total_refused,
                    c.total_escalations,
                    c.unsettled_drops,
                    c.max_observed_wait_ticks,
                    encode_vector(c.total_consumed),
                ),
            );
        }
        for lease in &self.active_leases {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "lease {} {} {} {} {} {} {} {} {}\n",
                    lease.lease_id,
                    lease.pid,
                    lease.pid_start_ticks,
                    lease.class.as_str(),
                    lease.enqueued_tick,
                    lease.admitted_tick,
                    lease.expires_unix_ms,
                    encode_vector(lease.requested),
                    lease.pid_ns_inode,
                ),
            );
        }
        for waiter in &self.waiters {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "waiter {} {} {} {} {} {} {} {} {}\n",
                    waiter.waiter_id,
                    waiter.pid,
                    waiter.pid_start_ticks,
                    waiter.class.as_str(),
                    waiter.enqueued_tick,
                    waiter.heartbeat_unix_ms,
                    waiter.granted_lease_id.unwrap_or(0),
                    encode_vector(waiter.requested),
                    waiter.pid_ns_inode,
                ),
            );
        }
        out
    }

    fn decode(text: &str) -> io::Result<Self> {
        let inv = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
        let mut lines = text.lines();
        let magic = lines.next().ok_or_else(|| inv("empty joint budget file"))?;
        if magic != SHARED_LEDGER_MAGIC {
            return Err(inv("invalid joint budget magic"));
        }
        let mut meta: Option<(u64, u64, u64, u64, usize, bool)> = None;
        let mut total_capacity: Option<ResourceVector> = None;
        let mut policies: [Option<ClassBudgetPolicy>; SERVICE_CLASS_COUNT] = [None; 4];
        let mut counters = [SharedClassCounters::default(); SERVICE_CLASS_COUNT];
        let mut active_leases = Vec::new();
        let mut waiters = Vec::new();

        for line in lines {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.first().copied() {
                Some("meta") if parts.len() == 7 => {
                    let epoch_unix_ms = parts[1].parse::<u64>().map_err(|_| inv("bad epoch"))?;
                    let last_tick = parts[2].parse::<u64>().map_err(|_| inv("bad last_tick"))?;
                    let next_lease_id =
                        parts[3].parse::<u64>().map_err(|_| inv("bad next_lease"))?;
                    let next_waiter_id = parts[4]
                        .parse::<u64>()
                        .map_err(|_| inv("bad next_waiter"))?;
                    let bg_cursor = parts[5]
                        .parse::<usize>()
                        .map_err(|_| inv("bad bg_cursor"))?;
                    let custom_profile = match parts[6] {
                        "0" => false,
                        "1" => true,
                        _ => return Err(inv("bad custom_profile flag")),
                    };
                    meta = Some((
                        epoch_unix_ms,
                        last_tick,
                        next_lease_id,
                        next_waiter_id,
                        bg_cursor % fgit_resource::BACKGROUND_CLASS_COUNT,
                        custom_profile,
                    ));
                }
                Some("cap") if parts.len() == 2 => {
                    total_capacity = Some(decode_vector(parts[1])?);
                }
                Some("policy") if parts.len() == 6 => {
                    let class = ServiceClass::from_str_name(parts[1])
                        .ok_or_else(|| inv("unknown policy class"))?;
                    let max_wait_ticks =
                        parts[2].parse::<u64>().map_err(|_| inv("bad max_wait"))?;
                    let max_queued = parts[3].parse::<u16>().map_err(|_| inv("bad max_queued"))?;
                    let service_floor = decode_vector(parts[4])?;
                    let max_request = decode_vector(parts[5])?;
                    policies[class.index()] = Some(ClassBudgetPolicy {
                        service_floor,
                        max_request,
                        max_wait_ticks,
                        max_queued,
                    });
                }
                Some("counter") if parts.len() == 12 => {
                    let class = ServiceClass::from_str_name(parts[1])
                        .ok_or_else(|| inv("unknown counter class"))?;
                    counters[class.index()] = SharedClassCounters {
                        total_admitted: parts[2].parse::<u64>().map_err(|_| inv("bad c2"))?,
                        total_completed: parts[3].parse::<u64>().map_err(|_| inv("bad c3"))?,
                        total_failed: parts[4].parse::<u64>().map_err(|_| inv("bad c4"))?,
                        total_cancelled_in_flight: parts[5]
                            .parse::<u64>()
                            .map_err(|_| inv("bad c5"))?,
                        total_cancelled_waiters: parts[6]
                            .parse::<u64>()
                            .map_err(|_| inv("bad c6"))?,
                        total_refused: parts[7].parse::<u64>().map_err(|_| inv("bad c7"))?,
                        total_escalations: parts[8].parse::<u64>().map_err(|_| inv("bad c8"))?,
                        unsettled_drops: parts[9].parse::<u64>().map_err(|_| inv("bad c9"))?,
                        max_observed_wait_ticks: parts[10]
                            .parse::<u64>()
                            .map_err(|_| inv("bad c10"))?,
                        total_consumed: decode_vector(parts[11])?,
                    };
                }
                Some("lease") if parts.len() == 9 || parts.len() == 10 => {
                    let class = ServiceClass::from_str_name(parts[4])
                        .ok_or_else(|| inv("unknown lease class"))?;
                    let pid_ns_inode = if parts.len() == 10 {
                        parts[9].parse::<u64>().map_err(|_| inv("bad pid_ns"))?
                    } else {
                        0
                    };
                    active_leases.push(ActiveLease {
                        lease_id: parts[1].parse::<u64>().map_err(|_| inv("bad lease_id"))?,
                        pid: parts[2].parse::<u32>().map_err(|_| inv("bad pid"))?,
                        pid_start_ticks: parts[3]
                            .parse::<u64>()
                            .map_err(|_| inv("bad pid_start"))?,
                        pid_ns_inode,
                        class,
                        enqueued_tick: parts[5].parse::<u64>().map_err(|_| inv("bad enq"))?,
                        admitted_tick: parts[6].parse::<u64>().map_err(|_| inv("bad adm"))?,
                        expires_unix_ms: parts[7].parse::<u64>().map_err(|_| inv("bad exp"))?,
                        requested: decode_vector(parts[8])?,
                    });
                }
                Some("waiter") if parts.len() == 9 || parts.len() == 10 => {
                    let class = ServiceClass::from_str_name(parts[4])
                        .ok_or_else(|| inv("unknown waiter class"))?;
                    let raw_lease = parts[7].parse::<u64>().map_err(|_| inv("bad grant_id"))?;
                    let pid_ns_inode = if parts.len() == 10 {
                        parts[9].parse::<u64>().map_err(|_| inv("bad wpid_ns"))?
                    } else {
                        0
                    };
                    waiters.push(ActiveWaiter {
                        waiter_id: parts[1].parse::<u64>().map_err(|_| inv("bad waiter_id"))?,
                        pid: parts[2].parse::<u32>().map_err(|_| inv("bad wpid"))?,
                        pid_start_ticks: parts[3].parse::<u64>().map_err(|_| inv("bad wstart"))?,
                        pid_ns_inode,
                        class,
                        enqueued_tick: parts[5].parse::<u64>().map_err(|_| inv("bad wenq"))?,
                        heartbeat_unix_ms: parts[6].parse::<u64>().map_err(|_| inv("bad whb"))?,
                        granted_lease_id: (raw_lease > 0).then_some(raw_lease),
                        requested: decode_vector(parts[8])?,
                    });
                }
                _ => return Err(inv("unrecognized joint budget record")),
            }
        }

        let (epoch_unix_ms, last_tick, next_lease_id, next_waiter_id, bg_cursor, custom_profile) =
            meta.ok_or_else(|| inv("missing meta line"))?;
        let cap = total_capacity.ok_or_else(|| inv("missing cap line"))?;
        let profile = JointBudgetProfile::new(
            cap,
            policies[0].ok_or_else(|| inv("missing foreground policy"))?,
            policies[1].ok_or_else(|| inv("missing repair policy"))?,
            policies[2].ok_or_else(|| inv("missing checkpoint policy"))?,
            policies[3].ok_or_else(|| inv("missing outbox policy"))?,
        )
        .map_err(|_| inv("invalid joint budget profile in shared ledger"))?;

        Ok(Self {
            epoch_unix_ms,
            last_tick,
            next_lease_id: next_lease_id.max(1),
            next_waiter_id: next_waiter_id.max(1),
            bg_cursor,
            custom_profile,
            profile,
            counters,
            active_leases,
            waiters,
        })
    }

    fn reclaim_dead_processes(&mut self, now_ms: u64) -> bool {
        let mut changed = false;
        let mut dead_waiter_leases = Vec::new();

        // 1. Reclaim dead or heartbeat-expired waiters first (including any unclaimed granted lease).
        let mut surviving_waiters = Vec::with_capacity(self.waiters.len());
        for w in self.waiters.drain(..) {
            let liveness = probe_process_liveness(w.pid, w.pid_start_ticks, w.pid_ns_inode);
            if waiter_is_alive(liveness, now_ms, w.heartbeat_unix_ms) {
                surviving_waiters.push(w);
            } else {
                changed = true;
                self.counters[w.class.index()].total_cancelled_waiters = self.counters
                    [w.class.index()]
                .total_cancelled_waiters
                .saturating_add(1);
                if let Some(lease_id) = w.granted_lease_id {
                    dead_waiter_leases.push(lease_id);
                }
            }
        }
        self.waiters = surviving_waiters;

        // 2. Reclaim dead or fallback-TTL-expired active leases (and any lease belonging to a dead waiter).
        let mut surviving_leases = Vec::with_capacity(self.active_leases.len());
        for lease in self.active_leases.drain(..) {
            if dead_waiter_leases.contains(&lease.lease_id) {
                changed = true;
                continue;
            }
            let liveness =
                probe_process_liveness(lease.pid, lease.pid_start_ticks, lease.pid_ns_inode);
            if lease_is_alive(liveness, now_ms, lease.expires_unix_ms) {
                surviving_leases.push(lease);
            } else {
                changed = true;
                self.counters[lease.class.index()].unsettled_drops = self.counters
                    [lease.class.index()]
                .unsettled_drops
                .saturating_add(1);
            }
        }
        self.active_leases = surviving_leases;

        if changed {
            let tick = self.current_tick(now_ms);
            let _ = self.dispatch_ready(tick, now_ms);
        }
        changed
    }

    fn class_in_flight(&self, class: ServiceClass) -> Result<ResourceVector, JointBudgetRefusal> {
        let mut acc = ResourceVector::ZERO;
        for lease in &self.active_leases {
            if lease.class == class {
                acc = acc.combine(&lease.requested).map_err(|err| {
                    JointBudgetRefusal::CapacityOverflow {
                        grade: resource_error_grade(err),
                    }
                })?;
            }
        }
        Ok(acc)
    }

    fn total_granted(&self) -> Result<ResourceVector, JointBudgetRefusal> {
        let mut acc = ResourceVector::ZERO;
        for lease in &self.active_leases {
            acc = acc.combine(&lease.requested).map_err(|err| {
                JointBudgetRefusal::CapacityOverflow {
                    grade: resource_error_grade(err),
                }
            })?;
        }
        Ok(acc)
    }

    fn available(&self) -> Result<ResourceVector, JointBudgetRefusal> {
        let granted = self.total_granted()?;
        let (_, avail) = self
            .profile
            .total_capacity()
            .split(&granted)
            .map_err(JointBudgetRefusal::Resource)?;
        Ok(avail)
    }

    fn sibling_unclaimed_floors(
        &self,
        class: ServiceClass,
    ) -> Result<ResourceVector, JointBudgetRefusal> {
        let mut pairs = Vec::with_capacity(Grade::ALL.len());
        let mut in_flight = [ResourceVector::ZERO; SERVICE_CLASS_COUNT];
        for c in ServiceClass::ALL {
            in_flight[c.index()] = self.class_in_flight(c)?;
        }
        for grade in Grade::ALL {
            let mut sum = 0_u64;
            for other in ServiceClass::ALL {
                if other == class {
                    continue;
                }
                let floor = self.profile.policy(other).service_floor.get(grade);
                let used = in_flight[other.index()].get(grade);
                let remaining = floor.saturating_sub(used);
                sum = sum
                    .checked_add(remaining)
                    .ok_or(JointBudgetRefusal::CapacityOverflow { grade })?;
            }
            if sum > 0 {
                pairs.push((grade, sum));
            }
        }
        Ok(ResourceVector::from_grades(&pairs))
    }

    fn check_admissible(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<(), JointBudgetRefusal> {
        let available = self.available()?;
        if let Some(ResourceError::Conservation {
            grade,
            available: avail,
            requested: ask,
        }) = available.first_deficit(&requested)
        {
            return Err(JointBudgetRefusal::CapacityExhausted {
                class,
                grade,
                available: avail,
                requested: ask,
            });
        }
        let sibling_floors = self.sibling_unclaimed_floors(class)?;
        let required_with_floors = requested.combine(&sibling_floors).map_err(|err| {
            JointBudgetRefusal::CapacityOverflow {
                grade: resource_error_grade(err),
            }
        })?;
        if let Some(ResourceError::Conservation {
            grade,
            available: avail,
            requested: required_with_other_floors,
        }) = available.first_deficit(&required_with_floors)
        {
            return Err(JointBudgetRefusal::FloorProtected {
                class,
                grade,
                available: avail,
                required_with_other_floors,
            });
        }
        Ok(())
    }

    /// Whether `requested` fits into what `class` has left of its service floor.
    fn within_service_floor(&self, class: ServiceClass, requested: ResourceVector) -> bool {
        let floor = self.profile.policy(class).service_floor;
        self.class_in_flight(class)
            .ok()
            .and_then(|used| used.combine(&requested).ok())
            .is_some_and(|claimed| floor.first_deficit(&claimed).is_none())
    }

    const fn rotation_rank(&self, class: ServiceClass) -> usize {
        match class.background_slot() {
            None => 0,
            Some(slot) => {
                (slot + fgit_resource::BACKGROUND_CLASS_COUNT - self.bg_cursor)
                    % fgit_resource::BACKGROUND_CLASS_COUNT
            }
        }
    }

    fn queued_count(&self, class: ServiceClass) -> usize {
        self.waiters
            .iter()
            .filter(|w| w.class == class && w.granted_lease_id.is_none())
            .count()
    }

    fn head_waiter_idx(&self, class: ServiceClass) -> Option<usize> {
        self.waiters
            .iter()
            .enumerate()
            .filter(|(_, w)| w.class == class && w.granted_lease_id.is_none())
            .min_by_key(|(_, w)| w.waiter_id)
            .map(|(idx, _)| idx)
    }

    fn pick_next_admissible(&self, now_tick: u64) -> Option<(usize, DispatchReason)> {
        let mut best_escalated: Option<(u64, bool, usize, u64, usize, u64, u64)> = None;
        for class in ServiceClass::ALL {
            let Some(idx) = self.head_waiter_idx(class) else {
                continue;
            };
            let head = self.waiters[idx];
            if self.check_admissible(class, head.requested).is_err() {
                continue;
            }
            let age = now_tick.saturating_sub(head.enqueued_tick);
            let bound = self.profile.policy(class).max_wait_ticks;
            if age >= bound {
                let overshoot = age.saturating_sub(bound);
                let is_fg = class == ServiceClass::Foreground;
                let rank = self.rotation_rank(class);
                let better = match best_escalated {
                    None => true,
                    Some((b_over, b_fg, b_rank, b_ticket, _, _, _)) => {
                        (
                            overshoot,
                            is_fg,
                            std::cmp::Reverse(rank),
                            std::cmp::Reverse(head.waiter_id),
                        ) > (
                            b_over,
                            b_fg,
                            std::cmp::Reverse(b_rank),
                            std::cmp::Reverse(b_ticket),
                        )
                    }
                };
                if better {
                    best_escalated =
                        Some((overshoot, is_fg, rank, head.waiter_id, idx, age, bound));
                }
            }
        }
        if let Some((_, _, _, _, idx, age_ticks, max_wait_ticks)) = best_escalated {
            return Some((
                idx,
                DispatchReason::StarvationEscalated {
                    age_ticks,
                    max_wait_ticks,
                },
            ));
        }

        if let Some(idx) = self.head_waiter_idx(ServiceClass::Foreground)
            && self
                .check_admissible(ServiceClass::Foreground, self.waiters[idx].requested)
                .is_ok()
        {
            return Some((idx, DispatchReason::ForegroundPriority));
        }

        for offset in 0..fgit_resource::BACKGROUND_CLASS_COUNT {
            let slot = (self.bg_cursor + offset) % fgit_resource::BACKGROUND_CLASS_COUNT;
            let class = ServiceClass::BACKGROUND[slot];
            let Some(idx) = self.head_waiter_idx(class) else {
                continue;
            };
            if self
                .check_admissible(class, self.waiters[idx].requested)
                .is_ok()
            {
                return Some((idx, DispatchReason::BackgroundRotation { slot }));
            }
        }
        None
    }

    fn dispatch_ready(&mut self, now_tick: u64, now_ms: u64) -> usize {
        let mut dispatched = 0_usize;
        while let Some((idx, reason)) = self.pick_next_admissible(now_tick) {
            let w = self.waiters[idx];
            let lease_id = self.next_lease_id;
            self.next_lease_id = self.next_lease_id.saturating_add(1);
            let wait_ticks = now_tick.saturating_sub(w.enqueued_tick);
            let c = &mut self.counters[w.class.index()];
            c.total_admitted = c.total_admitted.saturating_add(1);
            c.max_observed_wait_ticks = c.max_observed_wait_ticks.max(wait_ticks);
            if matches!(reason, DispatchReason::StarvationEscalated { .. }) {
                c.total_escalations = c.total_escalations.saturating_add(1);
            }
            if let Some(slot) = w.class.background_slot() {
                self.bg_cursor = (slot + 1) % fgit_resource::BACKGROUND_CLASS_COUNT;
            }
            self.active_leases.push(ActiveLease {
                lease_id,
                pid: w.pid,
                pid_start_ticks: w.pid_start_ticks,
                pid_ns_inode: w.pid_ns_inode,
                class: w.class,
                requested: w.requested,
                enqueued_tick: w.enqueued_tick,
                admitted_tick: now_tick,
                expires_unix_ms: now_ms.saturating_add(LEASE_TTL_MS),
            });
            self.waiters[idx].granted_lease_id = Some(lease_id);
            dispatched = dispatched.saturating_add(1);
        }
        dispatched
    }

    fn try_admit_immediate(
        &mut self,
        class: ServiceClass,
        requested: ResourceVector,
        now_tick: u64,
        now_ms: u64,
        pid: u32,
        pid_start_ticks: u64,
        pid_ns_inode: u64,
    ) -> Result<ActiveLease, JointBudgetRefusal> {
        if let Err(err) = self.profile.validate_request(class, requested) {
            self.counters[class.index()].total_refused =
                self.counters[class.index()].total_refused.saturating_add(1);
            return Err(err);
        }
        let _ = self.dispatch_ready(now_tick, now_ms);
        if self.queued_count(class) > 0 {
            let err = self
                .check_admissible(class, requested)
                .err()
                .unwrap_or(JointBudgetRefusal::BehindEarlierRequest { class });
            self.counters[class.index()].total_refused =
                self.counters[class.index()].total_refused.saturating_add(1);
            return Err(err);
        }
        if let Err(err) = self.check_admissible(class, requested) {
            self.counters[class.index()].total_refused =
                self.counters[class.index()].total_refused.saturating_add(1);
            return Err(err);
        }
        let lease_id = self.next_lease_id;
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let lease = ActiveLease {
            lease_id,
            pid,
            pid_start_ticks,
            pid_ns_inode,
            class,
            requested,
            enqueued_tick: now_tick,
            admitted_tick: now_tick,
            expires_unix_ms: now_ms.saturating_add(LEASE_TTL_MS),
        };
        self.counters[class.index()].total_admitted = self.counters[class.index()]
            .total_admitted
            .saturating_add(1);
        self.active_leases.push(lease);
        Ok(lease)
    }

    fn try_admit_or_enqueue(
        &mut self,
        class: ServiceClass,
        requested: ResourceVector,
        now_tick: u64,
        now_ms: u64,
        pid: u32,
        pid_start_ticks: u64,
        pid_ns_inode: u64,
    ) -> Result<Result<ActiveLease, u64>, JointBudgetRefusal> {
        if let Err(err) = self.profile.validate_request(class, requested) {
            self.counters[class.index()].total_refused =
                self.counters[class.index()].total_refused.saturating_add(1);
            return Err(err);
        }
        let _ = self.dispatch_ready(now_tick, now_ms);
        if self.queued_count(class) == 0 && self.check_admissible(class, requested).is_ok() {
            let lease_id = self.next_lease_id;
            self.next_lease_id = self.next_lease_id.saturating_add(1);
            let lease = ActiveLease {
                lease_id,
                pid,
                pid_start_ticks,
                pid_ns_inode,
                class,
                requested,
                enqueued_tick: now_tick,
                admitted_tick: now_tick,
                expires_unix_ms: now_ms.saturating_add(LEASE_TTL_MS),
            };
            self.counters[class.index()].total_admitted = self.counters[class.index()]
                .total_admitted
                .saturating_add(1);
            self.active_leases.push(lease);
            return Ok(Ok(lease));
        }

        let max_queued = self.profile.policy(class).max_queued;
        if self.queued_count(class) >= usize::from(max_queued) {
            self.counters[class.index()].total_refused =
                self.counters[class.index()].total_refused.saturating_add(1);
            return Err(JointBudgetRefusal::QueueFull {
                class,
                queued: max_queued,
                max_queued,
            });
        }

        let waiter_id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.saturating_add(1);
        self.waiters.push(ActiveWaiter {
            waiter_id,
            pid,
            pid_start_ticks,
            pid_ns_inode,
            class,
            requested,
            enqueued_tick: now_tick,
            heartbeat_unix_ms: now_ms,
            granted_lease_id: None,
        });
        Ok(Err(waiter_id))
    }

    fn poll_waiter(&mut self, waiter_id: u64, now_tick: u64, now_ms: u64) -> Option<ActiveLease> {
        if let Some(w) = self.waiters.iter_mut().find(|w| w.waiter_id == waiter_id) {
            w.heartbeat_unix_ms = now_ms;
        }
        let _ = self.dispatch_ready(now_tick, now_ms);
        let pos = self
            .waiters
            .iter()
            .position(|w| w.waiter_id == waiter_id && w.granted_lease_id.is_some())?;
        let w = self.waiters.remove(pos);
        let lease_id = w.granted_lease_id?;
        self.active_leases
            .iter()
            .find(|l| l.lease_id == lease_id)
            .copied()
    }

    fn cancel_waiter(&mut self, waiter_id: u64, now_tick: u64, now_ms: u64) {
        if let Some(pos) = self.waiters.iter().position(|w| w.waiter_id == waiter_id) {
            let w = self.waiters.remove(pos);
            self.counters[w.class.index()].total_cancelled_waiters = self.counters[w.class.index()]
                .total_cancelled_waiters
                .saturating_add(1);
            if let Some(lease_id) = w.granted_lease_id {
                self.active_leases.retain(|l| l.lease_id != lease_id);
            }
            let _ = self.dispatch_ready(now_tick, now_ms);
        }
    }

    fn timeout_waiter(
        &mut self,
        waiter_id: u64,
        now_tick: u64,
        now_ms: u64,
    ) -> Result<ActiveLease, JointBudgetRefusal> {
        let _ = self.dispatch_ready(now_tick, now_ms);
        if let Some(pos) = self.waiters.iter().position(|w| w.waiter_id == waiter_id) {
            let w = self.waiters.remove(pos);
            if let Some(lease_id) = w.granted_lease_id
                && let Some(lease) = self.active_leases.iter().find(|l| l.lease_id == lease_id)
            {
                return Ok(*lease);
            }
            // Every waiter that is first in its class and fits was just admitted. One that
            // fits and still waits is behind another.
            let refusal = self
                .check_admissible(w.class, w.requested)
                .err()
                .unwrap_or(JointBudgetRefusal::BehindEarlierRequest { class: w.class });
            self.counters[w.class.index()].total_refused = self.counters[w.class.index()]
                .total_refused
                .saturating_add(1);
            let _ = self.dispatch_ready(now_tick, now_ms);
            return Err(refusal);
        }
        Err(JointBudgetRefusal::Closed)
    }

    fn renew_lease_owned(
        &mut self,
        lease_id: u64,
        pid: u32,
        pid_start_ticks: u64,
        pid_ns_inode: u64,
        now_ms: u64,
    ) -> bool {
        if let Some(entry) = self.active_leases.iter_mut().find(|l| {
            l.lease_id == lease_id
                && l.pid == pid
                && l.pid_start_ticks == pid_start_ticks
                && l.pid_ns_inode == pid_ns_inode
        }) {
            entry.expires_unix_ms = now_ms.saturating_add(LEASE_TTL_MS);
            true
        } else {
            false
        }
    }

    fn settle_lease_owned(
        &mut self,
        lease_id: u64,
        pid: u32,
        pid_start_ticks: u64,
        pid_ns_inode: u64,
        outcome: SharedSettlement,
        actual_consumed: ResourceVector,
        now_tick: u64,
        now_ms: u64,
    ) -> bool {
        if let Some(pos) = self.active_leases.iter().position(|l| {
            l.lease_id == lease_id
                && l.pid == pid
                && l.pid_start_ticks == pid_start_ticks
                && l.pid_ns_inode == pid_ns_inode
        }) {
            let lease = self.active_leases.remove(pos);
            let c = &mut self.counters[lease.class.index()];
            match outcome {
                SharedSettlement::Completed => {
                    c.total_completed = c.total_completed.saturating_add(1);
                }
                SharedSettlement::Failed => {
                    c.total_failed = c.total_failed.saturating_add(1);
                }
                SharedSettlement::Cancelled => {
                    c.total_cancelled_in_flight = c.total_cancelled_in_flight.saturating_add(1);
                }
            }
            if let Ok(sum) = c.total_consumed.combine(&actual_consumed) {
                c.total_consumed = sum;
            }
            let _ = self.dispatch_ready(now_tick, now_ms);
            true
        } else {
            false
        }
    }

    fn apply_pending_settlements(&mut self, pending: &[PendingSettlement], now_ms: u64) -> bool {
        if pending.is_empty() {
            return false;
        }
        let tick = self.current_tick(now_ms);
        let mut changed = false;
        for ps in pending {
            if self.settle_lease_owned(
                ps.lease_id,
                ps.pid,
                ps.pid_start_ticks,
                ps.pid_ns_inode,
                ps.outcome,
                ps.actual_consumed,
                tick,
                now_ms,
            ) {
                changed = true;
            }
        }
        changed
    }

    fn snapshot(&mut self, now_ms: u64) -> JointBudgetSnapshot {
        let now_tick = self.current_tick(now_ms);
        let total_capacity = self.profile.total_capacity();
        let granted_res = self.total_granted();
        let (granted_capacity, available_capacity, pool_conserved) = match granted_res {
            Ok(granted) => match total_capacity.split(&granted) {
                Ok((_, avail)) => {
                    let conserved = avail
                        .combine(&granted)
                        .is_ok_and(|sum| sum == total_capacity);
                    (granted, avail, conserved)
                }
                Err(_) => (granted, ResourceVector::ZERO, false),
            },
            Err(_) => (ResourceVector::ZERO, ResourceVector::ZERO, false),
        };

        let mut classes = [ClassDiagnostics {
            class: ServiceClass::Foreground,
            service_floor: ResourceVector::ZERO,
            max_wait_ticks: 0,
            max_queued: 0,
            outstanding_grants: ResourceVector::ZERO,
            active_permits: 0,
            queued_waiters: 0,
            ready_unclaimed_permits: 0,
            oldest_waiter_age_ticks: 0,
            max_observed_wait_ticks: 0,
            total_admitted: 0,
            total_completed: 0,
            total_failed: 0,
            total_cancelled_waiters: 0,
            total_cancelled_in_flight: 0,
            total_refused: 0,
            total_escalations: 0,
            unsettled_drops: 0,
            total_consumed: ResourceVector::ZERO,
        }; SERVICE_CLASS_COUNT];

        let mut total_outstanding_permits = 0_u32;
        let mut total_queued_waiters = 0_u32;

        for class in ServiceClass::ALL {
            let policy = self.profile.policy(class);
            let c = self.counters[class.index()];
            let outstanding_grants = self.class_in_flight(class).unwrap_or(ResourceVector::ZERO);
            let ready_unclaimed_permits = u32::try_from(
                self.waiters
                    .iter()
                    .filter(|w| w.class == class && w.granted_lease_id.is_some())
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let all_leases = u32::try_from(
                self.active_leases
                    .iter()
                    .filter(|l| l.class == class)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let active_permits = all_leases.saturating_sub(ready_unclaimed_permits);
            let queued_waiters = u32::try_from(self.queued_count(class)).unwrap_or(u32::MAX);
            let oldest_waiter_age_ticks = self
                .waiters
                .iter()
                .filter(|w| w.class == class && w.granted_lease_id.is_none())
                .map(|w| now_tick.saturating_sub(w.enqueued_tick))
                .max()
                .unwrap_or(0);

            total_outstanding_permits = total_outstanding_permits.saturating_add(all_leases);
            total_queued_waiters = total_queued_waiters.saturating_add(queued_waiters);

            classes[class.index()] = ClassDiagnostics {
                class,
                service_floor: policy.service_floor,
                max_wait_ticks: policy.max_wait_ticks,
                max_queued: policy.max_queued,
                outstanding_grants,
                active_permits,
                queued_waiters,
                ready_unclaimed_permits,
                oldest_waiter_age_ticks,
                max_observed_wait_ticks: c.max_observed_wait_ticks.max(oldest_waiter_age_ticks),
                total_admitted: c.total_admitted,
                total_completed: c.total_completed,
                total_failed: c.total_failed,
                total_cancelled_waiters: c.total_cancelled_waiters,
                total_cancelled_in_flight: c.total_cancelled_in_flight,
                total_refused: c.total_refused,
                total_escalations: c.total_escalations,
                unsettled_drops: c.unsettled_drops,
                total_consumed: c.total_consumed,
            };
        }

        JointBudgetSnapshot {
            current_tick: now_tick,
            total_capacity,
            available_capacity,
            granted_capacity,
            pool_conserved,
            total_outstanding_permits,
            total_queued_waiters,
            closed: false,
            classes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SharedSettlement {
    Completed,
    Failed,
    Cancelled,
}

fn fail_closed_snapshot(profile: &JointBudgetProfile) -> JointBudgetSnapshot {
    let mut classes = [ClassDiagnostics {
        class: ServiceClass::Foreground,
        service_floor: ResourceVector::ZERO,
        max_wait_ticks: 0,
        max_queued: 0,
        outstanding_grants: ResourceVector::ZERO,
        active_permits: 0,
        queued_waiters: 0,
        ready_unclaimed_permits: 0,
        oldest_waiter_age_ticks: 0,
        max_observed_wait_ticks: 0,
        total_admitted: 0,
        total_completed: 0,
        total_failed: 0,
        total_cancelled_waiters: 0,
        total_cancelled_in_flight: 0,
        total_refused: 0,
        total_escalations: 0,
        unsettled_drops: 0,
        total_consumed: ResourceVector::ZERO,
    }; SERVICE_CLASS_COUNT];
    for class in ServiceClass::ALL {
        let p = profile.policy(class);
        classes[class.index()].class = class;
        classes[class.index()].service_floor = p.service_floor;
        classes[class.index()].max_wait_ticks = p.max_wait_ticks;
        classes[class.index()].max_queued = p.max_queued;
    }
    JointBudgetSnapshot {
        current_tick: 0,
        total_capacity: profile.total_capacity(),
        available_capacity: ResourceVector::ZERO,
        granted_capacity: ResourceVector::ZERO,
        pool_conserved: false,
        total_outstanding_permits: 0,
        total_queued_waiters: 0,
        closed: true,
        classes,
    }
}

/// Reads the live cross-process [`JointBudgetSnapshot`] for `storage_root`
/// without creating files if the shared ledger has not been initialized yet.
/// Used by `fg serve-http`'s `GET /metrics` endpoint and live inspection tools.
#[must_use]
pub fn read_shared_joint_budget_snapshot(storage_root: &Path) -> Option<JointBudgetSnapshot> {
    let maintenance_root = storage_root.join("maintenance");
    let lock = match SharedLedgerLock::acquire(&maintenance_root, false) {
        Ok(Some(lock)) => lock,
        Ok(None) => return None,
        Err(_) => {
            return Some(fail_closed_snapshot(
                &JointBudgetProfile::default_node_profile(),
            ));
        }
    };
    let now_ms = now_unix_ms();
    match lock.read_state() {
        Ok(Some(mut state)) => {
            let pending = snapshot_pending_settlements(&maintenance_root);
            let applied = state.apply_pending_settlements(&pending, now_ms);
            let reclaimed = state.reclaim_dead_processes(now_ms);
            let changed = applied || reclaimed;
            if (changed && lock.write_state(&state).is_ok()) || (!changed && !pending.is_empty()) {
                clear_pending_settlements(&maintenance_root, &pending);
            }
            Some(state.snapshot(now_ms))
        }
        Ok(None) => None,
        Err(_) => Some(fail_closed_snapshot(
            &JointBudgetProfile::default_node_profile(),
        )),
    }
}

/// Result of running explicit operator recovery on a repository's shared
/// cross-process joint-budget ledger (`<storage_root>/maintenance/joint-budget.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JointBudgetLedgerRecovery {
    /// Existing ledger decoded cleanly; no active leases or counters were dropped.
    Healthy { snapshot: JointBudgetSnapshot },
    /// No ledger file existed yet; initialized a fresh fsync'd ledger.
    Initialized { snapshot: JointBudgetSnapshot },
    /// Existing ledger was empty, truncated, or undecodable; quarantined to
    /// `quarantine_path` for forensic inspection and replaced with a fresh
    /// fsync'd ledger so live admission can resume safely.
    QuarantinedAndRebuilt {
        quarantine_path: PathBuf,
        snapshot: JointBudgetSnapshot,
    },
}

impl JointBudgetLedgerRecovery {
    /// Post-recovery conserved snapshot of the shared ledger.
    #[must_use]
    pub const fn snapshot(&self) -> &JointBudgetSnapshot {
        match self {
            Self::Healthy { snapshot }
            | Self::Initialized { snapshot }
            | Self::QuarantinedAndRebuilt { snapshot, .. } => snapshot,
        }
    }

    /// Returns `true` iff a corrupt/undecodable ledger was quarantined and rebuilt.
    #[must_use]
    pub const fn was_rebuilt(&self) -> bool {
        matches!(self, Self::QuarantinedAndRebuilt { .. })
    }
}

/// Selectable joint-budget controller policy with explicit rollback to static
/// foreground/background service floors (`frankengit-3a9ci`, `AGENTS.md` §7-8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BudgetControllerMode {
    /// Default adaptive governor: `fgit_statistics::lyapunov::LyapunovGovernor`
    /// coupled to integer Mondrian conformal recalibration and `>= 10x`
    /// timescale-separation guard. Under foreground pressure it defers
    /// background work beyond a class's service floor, never within it.
    #[default]
    Lyapunov,
    /// Explicit A/B rollback comparator: static conserved service floors only.
    Static,
}

impl BudgetControllerMode {
    /// Canonical lowercase label for CLI, telemetry, and receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lyapunov => "lyapunov",
            Self::Static => "static",
        }
    }

    /// Parses canonical CLI flag values (`lyapunov` or `static`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "lyapunov" => Ok(Self::Lyapunov),
            "static" => Ok(Self::Static),
            _ => Err("budget controller mode must be lyapunov or static"),
        }
    }
}

/// Deterministic point-in-time telemetry snapshot of the live `LyapunovGovernor`,
/// Mondrian conformal recalibrator, and `>= 10x` timescale-separation guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LyapunovBudgetSnapshot {
    /// Configured controller mode (`lyapunov` or `static`).
    pub configured_mode: BudgetControllerMode,
    /// Currently active mode (`"lyapunov"` or `"static_fallback"`).
    pub active_mode: String,
    /// Total governance steps observed.
    pub observations: u64,
    /// Most recent integer Lyapunov queue potential `V >= 0`.
    pub potential_v: i64,
    /// Peak observed integer Lyapunov queue potential `V`.
    pub peak_potential_v: i64,
    /// Most recent signed potential drift `V_t - V_{t-1}`.
    pub last_drift: i64,
    /// Most recent `LyapunovGovernor` verdict tag.
    pub last_verdict: String,
    /// Total Lyapunov drift/progress violations observed.
    pub lyapunov_violations: u64,
    /// Whether deterministic static fallback is currently active.
    pub fallback_active: bool,
    /// Deterministic fallback reason (`"none"`, `"rollback_static"`,
    /// `"lyapunov_drift_violation"`, `"ece_calibration_drift"`,
    /// `"e_process_alarm"`, `"changepoint_regime_shift"`).
    pub fallback_reason: String,
    /// Most recent Mondrian under-coverage calibration error in ppm.
    pub ece_ppm: u32,
    /// Configured ECE fallback ceiling in ppm (`50_000`).
    pub max_ece_ppm: u32,
    /// Current Mondrian post-changepoint regime epoch for foreground traffic.
    pub regime_epoch: u64,
    /// Whether the canonical 6-tier `>= 10x` timescale-separation guard certified.
    pub timescale_guard_ok: bool,
    /// Minimum observed adjacent tier timescale ratio in milli-x (`>= 10_000`).
    pub min_timescale_ratio_milli: u64,
    /// SHA-256 commitment of the certified timescale-separation schedule.
    pub timescale_certificate_sha256: String,
    /// Total background permits throttled/deferred to protect foreground SLO floor.
    pub background_throttled_count: u64,
    /// Total foreground admission checks protected under Lyapunov governance.
    pub foreground_protected_count: u64,
}

impl LyapunovBudgetSnapshot {
    /// Emits a deterministic single-line NDJSON telemetry record for `fg serve-http`.
    #[must_use]
    pub fn to_ndjson_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"schema\":\"frankengit.e2e.v1\",\"kind\":\"joint_budget_lyapunov\",\"configured_mode\":\"{}\",\"active_mode\":\"{}\",\"observations\":{},\"potential_v\":{},\"peak_potential_v\":{},\"last_drift\":{},\"last_verdict\":\"{}\",\"lyapunov_violations\":{},\"fallback_active\":{},\"fallback_reason\":\"{}\",\"ece_ppm\":{},\"max_ece_ppm\":{},\"regime_epoch\":{},\"timescale_guard_ok\":{},\"min_timescale_ratio_milli\":{},\"timescale_certificate_sha256\":\"{}\",\"background_throttled_count\":{},\"foreground_protected_count\":{}}}",
            self.configured_mode.as_str(),
            self.active_mode,
            self.observations,
            self.potential_v,
            self.peak_potential_v,
            self.last_drift,
            self.last_verdict,
            self.lyapunov_violations,
            self.fallback_active,
            self.fallback_reason,
            self.ece_ppm,
            self.max_ece_ppm,
            self.regime_epoch,
            self.timescale_guard_ok,
            self.min_timescale_ratio_milli,
            self.timescale_certificate_sha256,
            self.background_throttled_count,
            self.foreground_protected_count,
        );
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GovernanceStepDecision {
    throttle_background: bool,
}

/// What one request meets: the load of the shared ledger, and whether the
/// request would take its class beyond its service floor.
#[derive(Clone, Copy, Debug)]
struct GovernanceLoad {
    fg_waiters: usize,
    fg_inflight: usize,
    bg_inflight: usize,
    bg_waiters: usize,
    beyond_floor: bool,
}

#[derive(Debug)]
struct LyapunovBudgetGovernance {
    mode: BudgetControllerMode,
    governor: LyapunovGovernor,
    mondrian: MondrianConformalGuard,
    timescale_cert: TimescaleCertificate,
    observations: u64,
    potential_v: i64,
    peak_potential_v: i64,
    last_drift: i64,
    last_verdict: &'static str,
    lyapunov_violations: u64,
    fallback_active: bool,
    fallback_reason: &'static str,
    ece_ppm: u32,
    regime_epoch: u64,
    background_throttled_count: u64,
    foreground_protected_count: u64,
}

impl LyapunovBudgetGovernance {
    fn new(mode: BudgetControllerMode) -> Self {
        let governor = LyapunovGovernor::new(LyapunovConfig {
            drift_bound: 24,
            required_decrease: 1,
            congestion_threshold: 8,
        })
        .expect("static lyapunov governance config is valid");
        let mondrian = MondrianConformalGuard::new(MondrianConformalConfig {
            alpha_parts_per_million: 100_000,
            window_size: 32,
            min_post_shift_samples: 12,
            max_ece_ppm: DEFAULT_MAX_ECE_PPM,
            conservative_floor_bound: 100_000,
            cusum: CusumConfig {
                target: 5_000,
                slack: 2_500,
                threshold: 50_000,
                max_deviation: 10_000_000,
                max_observations: 100_000,
            },
            e_process: EProcessConfig {
                null_rate_parts_per_million: 100_000,
                bet_parts_per_million: 500_000,
                alarm_alpha_parts_per_million: 10_000,
            },
        })
        .expect("static mondrian conformal config is valid");
        let timescale_cert = TimescaleSeparationGuard::default()
            .validate(&canonical_six_tier_schedule())
            .expect("canonical 6-tier schedule satisfies >= 10x separation");
        let (fallback_active, fallback_reason) = match mode {
            BudgetControllerMode::Lyapunov => (false, "none"),
            BudgetControllerMode::Static => (true, "rollback_static"),
        };
        Self {
            mode,
            governor,
            mondrian,
            timescale_cert,
            observations: 0,
            potential_v: 0,
            peak_potential_v: 0,
            last_drift: 0,
            last_verdict: "initialized",
            lyapunov_violations: 0,
            fallback_active,
            fallback_reason,
            ece_ppm: 0,
            regime_epoch: 1,
            background_throttled_count: 0,
            foreground_protected_count: 0,
        }
    }

    fn compute_potential_v(load: GovernanceLoad) -> i64 {
        let fg_w = i64::try_from(load.fg_waiters).unwrap_or(i64::MAX / 32);
        let fg_i = i64::try_from(load.fg_inflight).unwrap_or(i64::MAX / 32);
        let bg_i = i64::try_from(load.bg_inflight).unwrap_or(i64::MAX / 32);
        let bg_w = i64::try_from(load.bg_waiters).unwrap_or(i64::MAX / 32);
        fg_w.saturating_mul(16)
            .saturating_add(fg_i.saturating_mul(4))
            .saturating_add(bg_i.saturating_mul(2))
            .saturating_add(bg_w)
            .max(0)
    }

    fn observe_step(
        &mut self,
        class: ServiceClass,
        load: GovernanceLoad,
        residual_us: i64,
    ) -> GovernanceStepDecision {
        let v = Self::compute_potential_v(load);
        self.observations = self.observations.saturating_add(1);
        self.potential_v = v;
        if v > self.peak_potential_v {
            self.peak_potential_v = v;
        }
        if class == ServiceClass::Foreground {
            self.foreground_protected_count = self.foreground_protected_count.saturating_add(1);
        }

        let stratum = u16::try_from(class.index()).unwrap_or(0);
        let (ece_drifted, ep_alarmed, shift_alarmed) =
            if let Ok(rec) = self.mondrian.observe(stratum, residual_us) {
                self.ece_ppm = rec.ece_ppm;
                self.regime_epoch = rec.regime_epoch;
                (
                    rec.ece_ppm > self.mondrian.config().max_ece_ppm,
                    rec.e_process_alarmed,
                    rec.changepoint_triggered,
                )
            } else {
                (false, false, false)
            };

        if self.mode == BudgetControllerMode::Static {
            self.fallback_active = true;
            self.fallback_reason = "rollback_static";
            self.last_verdict = "static_rollback";
            return GovernanceStepDecision {
                throttle_background: false,
            };
        }

        let mut lyapunov_violated = false;
        match self.governor.observe(v) {
            Ok(verdict) => {
                self.last_drift = verdict.drift().unwrap_or(0);
                self.last_verdict = match verdict {
                    ProgressVerdict::Initialized => "initialized",
                    ProgressVerdict::WithinBoundedRegion { .. } => "within_bounded_region",
                    ProgressVerdict::Progressing { .. } => "progressing",
                    ProgressVerdict::DriftBoundExceeded { .. } => "drift_bound_exceeded",
                    ProgressVerdict::InsufficientDecrease { .. } => "insufficient_decrease",
                };
                if verdict.is_violation() {
                    lyapunov_violated = true;
                    self.lyapunov_violations = self.lyapunov_violations.saturating_add(1);
                }
            }
            Err(_) => {
                lyapunov_violated = true;
                self.lyapunov_violations = self.lyapunov_violations.saturating_add(1);
                self.last_verdict = "potential_refusal";
            }
        }

        if lyapunov_violated {
            self.fallback_active = true;
            self.fallback_reason = "lyapunov_drift_violation";
        } else if ece_drifted {
            self.fallback_active = true;
            self.fallback_reason = "ece_calibration_drift";
        } else if ep_alarmed {
            self.fallback_active = true;
            self.fallback_reason = "e_process_alarm";
        } else if shift_alarmed {
            self.fallback_active = true;
            self.fallback_reason = "changepoint_regime_shift";
        } else if v <= self.governor.config().congestion_threshold {
            self.fallback_active = false;
            self.fallback_reason = "none";
        }

        let foreground_under_pressure = load.fg_waiters > 0
            || (load.fg_inflight > 0 && v > self.governor.config().congestion_threshold);
        // Capacity within a service floor is set aside for its class. Refusing
        // it would starve that class without giving foreground work anything.
        let throttle_background = class != ServiceClass::Foreground
            && load.beyond_floor
            && foreground_under_pressure
            && self.fallback_active;
        if throttle_background {
            self.background_throttled_count = self.background_throttled_count.saturating_add(1);
            self.foreground_protected_count = self.foreground_protected_count.saturating_add(1);
        }
        GovernanceStepDecision {
            throttle_background,
        }
    }

    fn snapshot(&self) -> LyapunovBudgetSnapshot {
        LyapunovBudgetSnapshot {
            configured_mode: self.mode,
            active_mode: if self.fallback_active {
                "static_fallback".to_owned()
            } else {
                "lyapunov".to_owned()
            },
            observations: self.observations,
            potential_v: self.potential_v,
            peak_potential_v: self.peak_potential_v,
            last_drift: self.last_drift,
            last_verdict: self.last_verdict.to_owned(),
            lyapunov_violations: self.lyapunov_violations,
            fallback_active: self.fallback_active,
            fallback_reason: self.fallback_reason.to_owned(),
            ece_ppm: self.ece_ppm,
            max_ece_ppm: self.mondrian.config().max_ece_ppm,
            regime_epoch: self.regime_epoch,
            timescale_guard_ok: self.timescale_cert.min_observed_ratio_milli >= 10_000,
            min_timescale_ratio_milli: self.timescale_cert.min_observed_ratio_milli,
            timescale_certificate_sha256: self.timescale_cert.certificate_sha256.clone(),
            background_throttled_count: self.background_throttled_count,
            foreground_protected_count: self.foreground_protected_count,
        }
    }
}

/// Shared, thread-safe Lyapunov + Mondrian conformal + timescale governance
/// owner cloned via `Arc` across a node and all of its service children
/// (identical to `SharedAdaptiveRetryController` and `object_decode_cache`).
#[derive(Debug)]
pub struct SharedLyapunovGovernance {
    inner: Mutex<LyapunovBudgetGovernance>,
}

impl SharedLyapunovGovernance {
    /// Creates a new shared governance instance in `mode`.
    #[must_use]
    pub fn new(mode: BudgetControllerMode) -> Self {
        Self {
            inner: Mutex::new(LyapunovBudgetGovernance::new(mode)),
        }
    }

    /// Returns a point-in-time snapshot of governance state.
    #[must_use]
    pub fn snapshot(&self) -> LyapunovBudgetSnapshot {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot()
    }

    fn observe_step(
        &self,
        class: ServiceClass,
        load: GovernanceLoad,
        residual_us: i64,
    ) -> GovernanceStepDecision {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .observe_step(class, load, residual_us)
    }
}

/// Shared node-scoped joint budget owner backed by the per-repository
/// cross-process ledger `<storage_root>/maintenance/joint-budget.v1`.
#[derive(Debug)]
pub struct NodeJointBudget {
    profile: JointBudgetProfile,
    local_quiescence: JointBudgetController,
    local_active_permits: Arc<Mutex<u64>>,
    lyapunov: Arc<SharedLyapunovGovernance>,
}

impl NodeJointBudget {
    pub(crate) fn with_shared_governance(
        profile: &JointBudgetProfile,
        lyapunov: Arc<SharedLyapunovGovernance>,
    ) -> Self {
        Self {
            profile: *profile,
            local_quiescence: JointBudgetController::new(
                RegionId::new(1),
                LeakDisposition::RecordAndContinue,
                *profile,
            ),
            local_active_permits: Arc::new(Mutex::new(0)),
            lyapunov,
        }
    }

    fn observe_shared_state(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
        state: &SharedLedgerState,
        residual_us: i64,
    ) -> GovernanceStepDecision {
        let fg_waiters = state
            .waiters
            .iter()
            .filter(|w| w.class == ServiceClass::Foreground && w.granted_lease_id.is_none())
            .count();
        let bg_waiters = state
            .waiters
            .iter()
            .filter(|w| w.class != ServiceClass::Foreground && w.granted_lease_id.is_none())
            .count();
        let fg_inflight = state
            .active_leases
            .iter()
            .filter(|l| l.class == ServiceClass::Foreground)
            .count();
        let bg_inflight = state
            .active_leases
            .iter()
            .filter(|l| l.class != ServiceClass::Foreground)
            .count();
        let load = GovernanceLoad {
            fg_waiters,
            fg_inflight,
            bg_inflight,
            bg_waiters,
            beyond_floor: !state.within_service_floor(class, requested),
        };
        self.lyapunov.observe_step(class, load, residual_us)
    }

    pub(crate) fn lyapunov_snapshot(&self) -> LyapunovBudgetSnapshot {
        self.lyapunov.snapshot()
    }

    fn record_local_acquire(&self) {
        if let Ok(mut guard) = self.local_active_permits.lock() {
            *guard = guard.saturating_add(1);
        }
    }

    fn record_local_release(&self) {
        if let Ok(mut guard) = self.local_active_permits.lock() {
            *guard = guard.saturating_sub(1);
        }
    }

    pub(crate) fn close(&self) -> Result<RegionCloseOutcome, JointBudgetRefusal> {
        let local_outstanding = self
            .local_active_permits
            .lock()
            .map_err(|_| JointBudgetRefusal::Closed)?;
        if *local_outstanding > 0 {
            return Err(JointBudgetRefusal::Closed);
        }
        self.local_quiescence.close(1)
    }
}

/// Async-cancellation-safe RAII wrapper over a cross-process conserved joint
/// budget lease.
///
/// Explicitly call [`Self::complete`] or [`Self::fail`] on normal return paths.
/// If the owning future is cancelled/dropped mid-await before settlement,
/// `Drop` settles the lease as `Cancelled` immediately across processes so
/// conserved capacity returns to queued waiters with zero stranded grants.
#[must_use = "settle the scoped joint budget permit via complete() or fail()"]
pub struct ScopedJointPermit<'a> {
    owner: &'a NodeJointBudget,
    maintenance_root: PathBuf,
    lease: Option<ActiveLease>,
    last_renew_unix_ms: AtomicU64,
}

impl std::fmt::Debug for ScopedJointPermit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedJointPermit")
            .field("lease", &self.lease)
            .finish_non_exhaustive()
    }
}

impl<'a> ScopedJointPermit<'a> {
    fn new(owner: &'a NodeJointBudget, maintenance_root: PathBuf, lease: ActiveLease) -> Self {
        owner.record_local_acquire();
        let canonical_root = canonical_maint_key(&maintenance_root);
        Self {
            owner,
            maintenance_root: canonical_root,
            lease: Some(lease),
            last_renew_unix_ms: AtomicU64::new(now_unix_ms()),
        }
    }

    /// Reserved conserved resource vector held by this permit.
    #[must_use]
    pub fn amount(&self) -> ResourceVector {
        self.lease.map_or(ResourceVector::ZERO, |l| l.requested)
    }

    /// Logical wait ticks spent before admission.
    #[must_use]
    pub fn wait_ticks(&self) -> u64 {
        self.lease
            .map_or(0, |l| l.admitted_tick.saturating_sub(l.enqueued_tick))
    }

    /// Extends the fallback safety TTL of this active lease in the shared ledger.
    /// Useful for long-running maintenance loops on hosts or containers where
    /// cross-process `/proc` liveness cannot be directly observed.
    pub fn renew(&self) {
        let now_ms = now_unix_ms();
        if self.renew_at(now_ms) {
            self.last_renew_unix_ms.store(now_ms, Ordering::Relaxed);
        }
    }

    /// Rate-limited lease renewal intended for hot loops in repair walks,
    /// repository checkpoints, and outbox drains. Avoids disk I/O unless at
    /// least [`LEASE_RENEW_INTERVAL_MS`] has elapsed since the previous renewal.
    pub fn maybe_renew(&self) {
        let now_ms = now_unix_ms();
        let last = self.last_renew_unix_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) >= LEASE_RENEW_INTERVAL_MS
            && self
                .last_renew_unix_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let _ = self.renew_at(now_ms);
        }
    }

    fn renew_at(&self, now_ms: u64) -> bool {
        let Some(lease) = self.lease else {
            return false;
        };
        if let Ok(Some(lock)) = SharedLedgerLock::acquire(&self.maintenance_root, false)
            && let Ok(Some(mut state)) = lock.read_state()
        {
            let pending = snapshot_pending_settlements(&self.maintenance_root);
            let drained_any = state.apply_pending_settlements(&pending, now_ms);
            let renewed = state.renew_lease_owned(
                lease.lease_id,
                lease.pid,
                lease.pid_start_ticks,
                lease.pid_ns_inode,
                now_ms,
            );
            if (renewed || drained_any) && lock.write_state(&state).is_ok() {
                clear_pending_settlements(&self.maintenance_root, &pending);
                return renewed;
            }
        }
        false
    }

    fn settle_inner(&mut self, outcome: SharedSettlement, actual_consumed: ResourceVector) {
        if let Some(lease) = self.lease.take() {
            let now_ms = now_unix_ms();
            let this_settlement = PendingSettlement {
                lease_id: lease.lease_id,
                pid: lease.pid,
                pid_start_ticks: lease.pid_start_ticks,
                pid_ns_inode: lease.pid_ns_inode,
                outcome,
                actual_consumed,
            };
            let mut persisted = false;
            if let Ok(Some(lock)) = SharedLedgerLock::acquire(&self.maintenance_root, false)
                && let Ok(Some(mut state)) = lock.read_state()
            {
                let pending = snapshot_pending_settlements(&self.maintenance_root);
                let _ = state.apply_pending_settlements(&pending, now_ms);
                let _ = state.reclaim_dead_processes(now_ms);
                let tick = state.current_tick(now_ms);
                let _ = state.settle_lease_owned(
                    lease.lease_id,
                    lease.pid,
                    lease.pid_start_ticks,
                    lease.pid_ns_inode,
                    outcome,
                    actual_consumed,
                    tick,
                    now_ms,
                );
                if lock.write_state(&state).is_ok() {
                    clear_pending_settlements(&self.maintenance_root, &pending);
                    persisted = true;
                }
            }
            if !persisted {
                record_pending_settlement(&self.maintenance_root, this_settlement);
            }
            self.owner.record_local_release();
        }
    }

    /// Settles the permit as completed once, returning concurrency capacity and
    /// waking queued waiters across processes immediately.
    pub fn complete(mut self, actual_consumed: ResourceVector) {
        self.settle_inner(SharedSettlement::Completed, actual_consumed);
    }

    /// Settles the permit as completed charging its full admitted vector.
    pub fn complete_full(self) {
        let amount = self.amount();
        self.complete(amount);
    }

    /// Settles the permit as failed once, returning concurrency capacity and
    /// waking queued waiters immediately.
    pub fn fail(mut self, actual_consumed: ResourceVector) {
        self.settle_inner(SharedSettlement::Failed, actual_consumed);
    }

    /// Settles the permit as cancelled once, returning concurrency capacity and
    /// waking queued waiters immediately.
    pub fn cancel(mut self, actual_consumed: ResourceVector) {
        self.settle_inner(SharedSettlement::Cancelled, actual_consumed);
    }
}

impl Drop for ScopedJointPermit<'_> {
    fn drop(&mut self) {
        self.settle_inner(SharedSettlement::Cancelled, ResourceVector::ZERO);
    }
}

/// Conservative cost vector for one foreground ref-admission decision batch.
#[must_use]
pub fn foreground_branch_cost(
    command_count: usize,
    profile: &JointBudgetProfile,
) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Foreground).service_floor;
    let count = u64::try_from(command_count.max(1)).unwrap_or(u64::MAX);
    let desired_bytes = count.saturating_mul(4 * 1024).min(16 * 1024 * 1024);
    let desired_cpu = count.saturating_mul(5_000).min(20_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        count.min(floor.get(Grade::Objects)).max(1)
    } else {
        count
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one bounded scrub/repair walk, bounded by the
/// class's declared service floor when non-zero so tight profiles remain
/// admissible without weakening slot or conservation limits.
#[must_use]
pub fn repair_walk_cost(max_targets: u16, profile: &JointBudgetProfile) -> ResourceVector {
    let repair_floor = profile.policy(ServiceClass::Repair).service_floor;
    let targets = u64::from(max_targets.max(1));
    let desired_bytes = targets.saturating_mul(64 * 1024).min(16 * 1024 * 1024);
    let desired_cpu = targets.saturating_mul(1_000_000).min(200_000_000);
    let bytes = if repair_floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(repair_floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if repair_floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(repair_floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if repair_floor.get(Grade::Objects) > 0 {
        targets.min(repair_floor.get(Grade::Objects)).max(1)
    } else {
        targets
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one outcome or full-closure repository checkpoint.
#[must_use]
pub fn checkpoint_cost(estimated_objects: usize, profile: &JointBudgetProfile) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Checkpoint).service_floor;
    let objs = u64::try_from(estimated_objects.max(1)).unwrap_or(1);
    let desired_bytes = objs
        .saturating_mul(8 * 1024)
        .clamp(64 * 1024, 8 * 1024 * 1024);
    let desired_cpu = objs.saturating_mul(10_000).clamp(500_000, 100_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        objs.min(floor.get(Grade::Objects)).max(1)
    } else {
        objs
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one durable forge outbox delivery/dispatch pass.
#[must_use]
pub fn outbox_drain_cost(work_units: usize, profile: &JointBudgetProfile) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Outbox).service_floor;
    let units = u64::try_from(work_units.max(1)).unwrap_or(1);
    let desired_bytes = units
        .saturating_mul(16 * 1024)
        .clamp(32 * 1024, 4 * 1024 * 1024);
    let desired_cpu = units.saturating_mul(250_000).clamp(250_000, 50_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        units.min(floor.get(Grade::Objects)).max(1)
    } else {
        units
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

impl OneNode {
    fn joint_budget_is_custom(&self) -> bool {
        self.service_config.joint_budget_profile != JointBudgetProfile::default_node_profile()
    }

    fn with_shared_joint_budget<T>(
        &self,
        create_if_missing: bool,
        f: impl FnOnce(&mut SharedLedgerState, u64) -> Result<(T, bool), JointBudgetRefusal>,
    ) -> Result<T, JointBudgetRefusal> {
        if self.joint_budget.local_active_permits.is_poisoned() {
            return Err(JointBudgetRefusal::Closed);
        }
        let maintenance_root = self.maintenance_root();
        let lock = SharedLedgerLock::acquire(&maintenance_root, create_if_missing)
            .map_err(|_| JointBudgetRefusal::Closed)?
            .ok_or(JointBudgetRefusal::Closed)?;
        let now_ms = now_unix_ms();
        let is_custom = self.joint_budget_is_custom();
        let pending = snapshot_pending_settlements(&maintenance_root);
        let mut drained_pending = false;
        let mut state = match lock.read_state() {
            Ok(Some(mut existing)) => {
                drained_pending = existing.apply_pending_settlements(&pending, now_ms);
                let _ = existing.reclaim_dead_processes(now_ms);
                existing.sync_profile(&self.service_config.joint_budget_profile, is_custom);
                existing
            }
            Ok(None) => {
                SharedLedgerState::new(&self.service_config.joint_budget_profile, is_custom, now_ms)
            }
            Err(_) => return Err(JointBudgetRefusal::Closed),
        };
        let (out, dirty) = f(&mut state, now_ms)?;
        if dirty || drained_pending || !lock.state_path.exists() {
            lock.write_state(&state)
                .map_err(|_| JointBudgetRefusal::Closed)?;
            clear_pending_settlements(&maintenance_root, &pending);
        } else if !pending.is_empty() {
            clear_pending_settlements(&maintenance_root, &pending);
        }
        Ok(out)
    }

    /// Explicitly persists this node's configured [`JointBudgetProfile`] into
    /// the shared cross-process ledger `<storage_root>/maintenance/joint-budget.v1`
    /// so separate CLI processes (`fg serve-http`, `fg repair`, `fg checkpoint`,
    /// `fg webhook`, `fg doctor --joint-budget`) inherit the exact conserved pool.
    pub fn persist_joint_budget_profile(&self) -> Result<(), JointBudgetRefusal> {
        let profile = self.service_config.joint_budget_profile;
        let is_custom = self.joint_budget_is_custom();
        self.with_shared_joint_budget(true, |state, _| {
            if state.active_leases.is_empty() && state.waiters.is_empty() {
                state.profile = profile;
                state.custom_profile = is_custom;
            }
            Ok(((), true))
        })
    }

    /// Point-in-time read-only O2 diagnostics snapshot of the shared joint
    /// budget ledger that NEVER creates lock files, mutates `joint-budget.v1`,
    /// or deletes pending settlement records (`frankengit-doctor-damaged-store-00ziy`).
    #[must_use]
    pub fn joint_budget_diagnostics_read_only(&self) -> JointBudgetSnapshot {
        if self.joint_budget.local_active_permits.is_poisoned() {
            return fail_closed_snapshot(&self.joint_budget.profile);
        }
        let maintenance_root = self.maintenance_root();
        let now_ms = now_unix_ms();
        if !maintenance_root.exists() {
            let mut fresh = SharedLedgerState::new(
                &self.service_config.joint_budget_profile,
                self.joint_budget_is_custom(),
                now_ms,
            );
            return fresh.snapshot(now_ms);
        }
        let state_path = maintenance_root.join(SHARED_LEDGER_FILE);
        if ensure_not_symlink(&maintenance_root).is_err()
            || ensure_not_symlink(&state_path).is_err()
        {
            return fail_closed_snapshot(&self.joint_budget.profile);
        }
        let file = match File::open(&state_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut fresh = SharedLedgerState::new(
                    &self.service_config.joint_budget_profile,
                    self.joint_budget_is_custom(),
                    now_ms,
                );
                return fresh.snapshot(now_ms);
            }
            Err(_) => return fail_closed_snapshot(&self.joint_budget.profile),
        };
        let Ok(meta) = file.metadata() else {
            return fail_closed_snapshot(&self.joint_budget.profile);
        };
        if !meta.is_file() || meta.len() > MAX_SHARED_LEDGER_BYTES {
            return fail_closed_snapshot(&self.joint_budget.profile);
        }
        let mut text = String::new();
        if file
            .take(MAX_SHARED_LEDGER_BYTES + 1)
            .read_to_string(&mut text)
            .is_err()
            || u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_SHARED_LEDGER_BYTES
        {
            return fail_closed_snapshot(&self.joint_budget.profile);
        }
        match SharedLedgerState::decode(&text) {
            Ok(mut state) => {
                let pending = snapshot_pending_settlements(&maintenance_root);
                let _ = state.apply_pending_settlements(&pending, now_ms);
                let _ = state.reclaim_dead_processes(now_ms);
                state.snapshot(now_ms)
            }
            Err(_) => fail_closed_snapshot(&self.joint_budget.profile),
        }
    }

    /// Returns a point-in-time O2 diagnostics snapshot of this repository's
    /// cross-process shared joint foreground/repair/checkpoint/outbox budget.
    #[must_use]
    pub fn joint_budget_diagnostics(&self) -> JointBudgetSnapshot {
        if self.joint_budget.local_active_permits.is_poisoned() {
            return fail_closed_snapshot(&self.joint_budget.profile);
        }
        let maintenance_root = self.maintenance_root();
        let now_ms = now_unix_ms();
        let Ok(lock_opt) = SharedLedgerLock::acquire(&maintenance_root, false) else {
            return fail_closed_snapshot(&self.joint_budget.profile);
        };
        let Some(lock) = lock_opt else {
            let mut fresh = SharedLedgerState::new(
                &self.service_config.joint_budget_profile,
                self.joint_budget_is_custom(),
                now_ms,
            );
            return fresh.snapshot(now_ms);
        };
        match lock.read_state() {
            Ok(Some(mut state)) => {
                let pending = snapshot_pending_settlements(&maintenance_root);
                let applied = state.apply_pending_settlements(&pending, now_ms);
                let reclaimed = state.reclaim_dead_processes(now_ms);
                let changed = applied || reclaimed;
                if (changed && lock.write_state(&state).is_ok())
                    || (!changed && !pending.is_empty())
                {
                    clear_pending_settlements(&maintenance_root, &pending);
                }
                state.snapshot(now_ms)
            }
            Ok(None) => {
                let mut fresh = SharedLedgerState::new(
                    &self.service_config.joint_budget_profile,
                    self.joint_budget_is_custom(),
                    now_ms,
                );
                fresh.snapshot(now_ms)
            }
            Err(_) => fail_closed_snapshot(&self.joint_budget.profile),
        }
    }

    /// Returns the effective validated [`JointBudgetProfile`] enforced across
    /// all processes sharing this repository's `<storage_root>`.
    #[must_use]
    pub fn joint_budget_profile(&self) -> JointBudgetProfile {
        if self.joint_budget_is_custom() {
            return self.service_config.joint_budget_profile;
        }
        let maintenance_root = self.maintenance_root();
        if let Ok(Some(lock)) = SharedLedgerLock::acquire(&maintenance_root, false)
            && let Ok(Some(state)) = lock.read_state()
        {
            return state.profile;
        }
        self.service_config.joint_budget_profile
    }

    /// Explicitly inspects and, ONLY if undecodable/truncated/corrupt,
    /// quarantines `<storage_root>/maintenance/joint-budget.v1` and rebuilds a
    /// fresh fsync'd ledger under the exclusive cross-process lock.
    ///
    /// - Never wipes or drops leases from a healthy, decodable ledger.
    /// - Refuses symlinks and non-regular files fail-closed.
    /// - Preserves corrupt bytes in `<storage_root>/maintenance/joint-budget.v1.corrupt.<ts>.<pid>.<seq>`
    ///   for operator forensics before writing the fresh ledger.
    pub fn repair_corrupt_joint_budget_ledger(
        &self,
    ) -> Result<JointBudgetLedgerRecovery, JointBudgetRefusal> {
        if self.joint_budget.local_active_permits.is_poisoned() {
            return Err(JointBudgetRefusal::Closed);
        }
        let maintenance_root = self.maintenance_root();
        let lock = SharedLedgerLock::acquire(&maintenance_root, true)
            .map_err(|_| JointBudgetRefusal::Closed)?
            .ok_or(JointBudgetRefusal::Closed)?;
        ensure_not_symlink(&lock.state_path).map_err(|_| JointBudgetRefusal::Closed)?;
        let now_ms = now_unix_ms();
        let is_custom = self.joint_budget_is_custom();
        match lock.read_state() {
            Ok(Some(mut state)) => {
                if state.reclaim_dead_processes(now_ms) {
                    let _ = lock.write_state(&state);
                }
                Ok(JointBudgetLedgerRecovery::Healthy {
                    snapshot: state.snapshot(now_ms),
                })
            }
            Ok(None) => {
                let mut fresh = SharedLedgerState::new(
                    &self.service_config.joint_budget_profile,
                    is_custom,
                    now_ms,
                );
                lock.write_state(&fresh)
                    .map_err(|_| JointBudgetRefusal::Closed)?;
                Ok(JointBudgetLedgerRecovery::Initialized {
                    snapshot: fresh.snapshot(now_ms),
                })
            }
            Err(_) => {
                let meta = fs::symlink_metadata(&lock.state_path)
                    .map_err(|_| JointBudgetRefusal::Closed)?;
                if !meta.file_type().is_file() {
                    return Err(JointBudgetRefusal::Closed);
                }
                let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                let quarantine_name = format!(
                    "{SHARED_LEDGER_FILE}.corrupt.{now_ms}.{}.{seq}",
                    std::process::id()
                );
                let quarantine_path = lock.maintenance_root.join(quarantine_name);
                ensure_not_symlink(&quarantine_path).map_err(|_| JointBudgetRefusal::Closed)?;
                fs::rename(&lock.state_path, &quarantine_path)
                    .map_err(|_| JointBudgetRefusal::Closed)?;
                let mut fresh = SharedLedgerState::new(
                    &self.service_config.joint_budget_profile,
                    is_custom,
                    now_ms,
                );
                // Seed monotonic IDs from wall-clock ms so any in-flight permit
                // held from a pre-rebuild ledger cannot collide with new IDs.
                let monotonic_seed = now_ms.saturating_mul(1_000).max(1);
                fresh.next_lease_id = monotonic_seed;
                fresh.next_waiter_id = monotonic_seed;
                lock.write_state(&fresh)
                    .map_err(|_| JointBudgetRefusal::Closed)?;
                clear_all_pending_settlements(&maintenance_root);
                Ok(JointBudgetLedgerRecovery::QuarantinedAndRebuilt {
                    quarantine_path,
                    snapshot: fresh.snapshot(now_ms),
                })
            }
        }
    }

    /// Returns a point-in-time snapshot of this node's live `LyapunovGovernor`,
    /// Mondrian conformal recalibrator, and `>= 10x` timescale-separation guard
    /// (`frankengit-3a9ci`).
    #[must_use]
    pub fn lyapunov_budget_snapshot(&self) -> LyapunovBudgetSnapshot {
        self.joint_budget.lyapunov_snapshot()
    }

    /// Feeds one direct governance observation (for calibration-drift and
    /// overload verification tests) and returns the updated snapshot. The
    /// observed request counts as one beyond its class's service floor.
    #[must_use]
    pub fn observe_lyapunov_governance_step(
        &self,
        class: ServiceClass,
        fg_waiters: usize,
        fg_inflight: usize,
        bg_inflight: usize,
        bg_waiters: usize,
        residual_us: i64,
    ) -> (bool, LyapunovBudgetSnapshot) {
        let load = GovernanceLoad {
            fg_waiters,
            fg_inflight,
            bg_inflight,
            bg_waiters,
            beyond_floor: true,
        };
        let decision = self
            .joint_budget
            .lyapunov
            .observe_step(class, load, residual_us);
        (
            decision.throttle_background,
            self.lyapunov_budget_snapshot(),
        )
    }

    /// Attempts immediate non-blocking cross-process joint-budget admission for
    /// `class`. Useful for overload tests and callers that require immediate
    /// refusal rather than bounded cooperative waiting.
    pub fn try_acquire_joint_permit(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<ScopedJointPermit<'_>, JointBudgetRefusal> {
        let pid = std::process::id();
        let start_ticks = current_pid_start_ticks();
        let pid_ns_inode = current_pid_ns_inode();
        let lease = self.with_shared_joint_budget(true, |state, now_ms| {
            let tick = state.current_tick(now_ms);
            let gov = self
                .joint_budget
                .observe_shared_state(class, requested, state, 5_000);
            if gov.throttle_background {
                state.counters[class.index()].total_refused = state.counters[class.index()]
                    .total_refused
                    .saturating_add(1);
                return Ok((Err(JointBudgetRefusal::BurstDeferred { class }), true));
            }
            Ok((
                state.try_admit_immediate(
                    class,
                    requested,
                    tick,
                    now_ms,
                    pid,
                    start_ticks,
                    pid_ns_inode,
                ),
                true,
            ))
        })??;
        Ok(ScopedJointPermit::new(
            &self.joint_budget,
            self.maintenance_root(),
            lease,
        ))
    }

    /// Cooperatively acquires a cross-process [`ScopedJointPermit`] under this
    /// repository's shared conserved budget using Asupersync timers
    /// (`asupersync::time::sleep`).
    ///
    /// - Refuses structurally impossible vectors and full queues immediately
    ///   before any work or sleep.
    /// - Honors `request.is_live()` and attached `fgit-runtime` budget deadlines
    ///   on every wake step, cancelling the waiter cleanly across processes with
    ///   zero stranded grants.
    /// - Bounds maximum wait by the class's declared `max_wait_ticks` (plus one
    ///   escalation grace window of `max_wait_ticks`) so sustained overload
    ///   always terminates with a typed [`JointBudgetRefusal`] rather than
    ///   hanging. The bound counts checks of the shared ledger, 5 ms apart.
    ///   Each check also writes the ledger to disk, so where that is slow the
    ///   wait takes longer than the same number of ticks.
    pub async fn acquire_joint_budget_permit_in(
        &self,
        request: &NodeRequestContext,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<ScopedJointPermit<'_>, JointBudgetRefusal> {
        if !request.is_live()
            || !matches!(
                checkpoint_pack_context(request.authority()),
                PackContextCheckpoint::Live
            )
        {
            return Err(JointBudgetRefusal::Cancelled { class });
        }
        let pid = std::process::id();
        let start_ticks = current_pid_start_ticks();
        let pid_ns_inode = current_pid_ns_inode();
        let maintenance_root = self.maintenance_root();

        let (initial, max_wait_ticks) = self.with_shared_joint_budget(true, |state, now_ms| {
            let tick = state.current_tick(now_ms);
            let max_wait = state.profile.policy(class).max_wait_ticks;
            let gov = self
                .joint_budget
                .observe_shared_state(class, requested, state, 5_000);
            if gov.throttle_background {
                state.counters[class.index()].total_refused = state.counters[class.index()]
                    .total_refused
                    .saturating_add(1);
                return Ok((
                    (Err(JointBudgetRefusal::BurstDeferred { class }), max_wait),
                    true,
                ));
            }
            let res = state.try_admit_or_enqueue(
                class,
                requested,
                tick,
                now_ms,
                pid,
                start_ticks,
                pid_ns_inode,
            );
            // Always persist refusal counts too!
            match res {
                Ok(inner) => Ok(((Ok(inner), max_wait), true)),
                Err(refusal) => Ok(((Err(refusal), max_wait), true)),
            }
        })?;

        let waiter_id = match initial? {
            Ok(lease) => {
                return Ok(ScopedJointPermit::new(
                    &self.joint_budget,
                    maintenance_root,
                    lease,
                ));
            }
            Err(waiter_id) => waiter_id,
        };

        // Bounded cooperative wait: allow up to 2x `max_wait_ticks` (at least 1)
        // so starvation escalation gets a full window to preempt peers under
        // feasible load, while sustained overload fails closed cleanly.
        let max_wait_steps = max_wait_ticks.saturating_mul(2).max(1);

        struct WaiterDropGuard {
            maintenance_root: PathBuf,
            waiter_id: Option<u64>,
        }
        impl Drop for WaiterDropGuard {
            fn drop(&mut self) {
                if let Some(waiter_id) = self.waiter_id.take() {
                    let now_ms = now_unix_ms();
                    if let Ok(Some(lock)) = SharedLedgerLock::acquire(&self.maintenance_root, false)
                        && let Ok(Some(mut state)) = lock.read_state()
                    {
                        let _ = state.reclaim_dead_processes(now_ms);
                        let tick = state.current_tick(now_ms);
                        state.cancel_waiter(waiter_id, tick, now_ms);
                        let _ = lock.write_state(&state);
                    }
                }
            }
        }
        let mut guard = WaiterDropGuard {
            maintenance_root: maintenance_root.clone(),
            waiter_id: Some(waiter_id),
        };

        for step in 0..=max_wait_steps {
            let granted = self.with_shared_joint_budget(true, |state, now_ms| {
                let tick = state.current_tick(now_ms);
                let maybe = state.poll_waiter(waiter_id, tick, now_ms);
                Ok((maybe, true))
            })?;
            if let Some(lease) = granted {
                guard.waiter_id = None;
                return Ok(ScopedJointPermit::new(
                    &self.joint_budget,
                    maintenance_root,
                    lease,
                ));
            }
            if !request.is_live()
                || !matches!(
                    checkpoint_pack_context(request.authority()),
                    PackContextCheckpoint::Live
                )
            {
                drop(guard);
                return Err(JointBudgetRefusal::Cancelled { class });
            }
            if step == max_wait_steps {
                break;
            }
            let now = self.runtime.now();
            let sleep_dur = if let Some(deadline) = request
                .authority()
                .attached_native_cx()
                .and_then(|native| native.budget().deadline)
            {
                if now >= deadline {
                    drop(guard);
                    return Err(JointBudgetRefusal::Cancelled { class });
                }
                let remaining = Duration::from_nanos(deadline.duration_since(now));
                JOINT_WAIT_TICK_DURATION.min(remaining)
            } else {
                JOINT_WAIT_TICK_DURATION
            };
            if sleep_dur.is_zero() {
                drop(guard);
                return Err(JointBudgetRefusal::Cancelled { class });
            }
            asupersync::time::sleep(now, sleep_dur).await;
        }

        // Timed out waiting under sustained overload: expire the waiter
        // atomically under the shared lock (recording a refusal, not a
        // cancellation) and surface the exact typed capacity/floor refusal!
        guard.waiter_id = None;
        let outcome = self.with_shared_joint_budget(true, |state, now_ms| {
            let tick = state.current_tick(now_ms);
            Ok((state.timeout_waiter(waiter_id, tick, now_ms), true))
        })?;
        match outcome {
            Ok(lease) => Ok(ScopedJointPermit::new(
                &self.joint_budget,
                maintenance_root,
                lease,
            )),
            Err(refusal) => Err(refusal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_liveness_distinguishes_alive_dead_and_unknown_fallback_ttl() {
        let now_ms = 1_000_000_u64;
        let past_ttl = now_ms - LEASE_TTL_MS - 1;
        let future_ttl = now_ms + LEASE_TTL_MS;

        // Item A: affirmatively live process NEVER expires past 300s TTL.
        assert!(lease_is_alive(ProcessLiveness::Alive, now_ms, past_ttl));
        assert!(lease_is_alive(ProcessLiveness::Alive, now_ms, future_ttl));

        // Dead process is reclaimed immediately even if TTL is in the future.
        assert!(!lease_is_alive(ProcessLiveness::Dead, now_ms, future_ttl));
        assert!(!lease_is_alive(ProcessLiveness::Dead, now_ms, past_ttl));

        // Item C: unobservable liveness (non-Linux / unreadable `/proc` / foreign PID ns)
        // stays alive within TTL and expires only once past TTL.
        assert!(lease_is_alive(ProcessLiveness::Unknown, now_ms, future_ttl));
        assert!(!lease_is_alive(ProcessLiveness::Unknown, now_ms, past_ttl));

        // Waiters respect heartbeat TTL unless affirmatively dead.
        assert!(!waiter_is_alive(ProcessLiveness::Dead, now_ms, now_ms));
        assert!(waiter_is_alive(
            ProcessLiveness::Unknown,
            now_ms,
            now_ms - 100
        ));
        assert!(!waiter_is_alive(
            ProcessLiveness::Unknown,
            now_ms,
            now_ms - WAITER_HEARTBEAT_TTL_MS - 1
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reclaim_keeps_live_lease_past_ttl_and_protects_foreign_pid_namespace() {
        let now_ms = 2_000_000_u64;
        let my_pid = std::process::id();
        let my_start = current_pid_start_ticks();
        let my_ns = current_pid_ns_inode();
        assert_ne!(
            my_start, 0,
            "Linux /proc/self/stat should yield start ticks"
        );
        assert_ne!(my_ns, 0, "Linux /proc/self/ns/pid should yield ns inode");

        assert_eq!(
            probe_process_liveness(my_pid, my_start, my_ns),
            ProcessLiveness::Alive
        );
        assert_eq!(
            probe_process_liveness(999_999_999, 12345, my_ns),
            ProcessLiveness::Dead
        );
        assert_eq!(
            probe_process_liveness(999_999_999, 12345, my_ns.saturating_add(1)),
            ProcessLiveness::Unknown,
            "foreign PID namespace lease must be Unknown, never Dead"
        );

        let profile = JointBudgetProfile::default_node_profile();
        let mut state = SharedLedgerState::new(&profile, false, now_ms - 600_000);
        let one_slot = ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 1)]);

        // 1. Live lease owned by THIS process whose TTL expired 10 minutes ago -> MUST SURVIVE!
        state.active_leases.push(ActiveLease {
            lease_id: 1,
            pid: my_pid,
            pid_start_ticks: my_start,
            pid_ns_inode: my_ns,
            class: ServiceClass::Repair,
            requested: one_slot,
            enqueued_tick: 1,
            admitted_tick: 1,
            expires_unix_ms: now_ms - 600_000,
        });
        // 2. Lease from a foreign PID namespace (nonexistent host PID) within TTL -> MUST SURVIVE!
        state.active_leases.push(ActiveLease {
            lease_id: 2,
            pid: 999_999_999,
            pid_start_ticks: 42,
            pid_ns_inode: my_ns.saturating_add(7),
            class: ServiceClass::Checkpoint,
            requested: one_slot,
            enqueued_tick: 1,
            admitted_tick: 1,
            expires_unix_ms: now_ms + 60_000,
        });
        // 3. Dead PID lease in THIS PID namespace with future TTL -> MUST BE RECLAIMED!
        state.active_leases.push(ActiveLease {
            lease_id: 3,
            pid: 999_999_999,
            pid_start_ticks: 42,
            pid_ns_inode: my_ns,
            class: ServiceClass::Outbox,
            requested: one_slot,
            enqueued_tick: 1,
            admitted_tick: 1,
            expires_unix_ms: now_ms + 60_000,
        });

        let encoded = state.encode();
        let mut decoded = SharedLedgerState::decode(&encoded).expect("decode 10-field ledger");
        assert!(decoded.reclaim_dead_processes(now_ms));

        let remaining_ids: Vec<u64> = decoded.active_leases.iter().map(|l| l.lease_id).collect();
        assert_eq!(
            remaining_ids,
            vec![1, 2],
            "live lease past 300s TTL (1) and foreign-ns lease within TTL (2) must survive; dead same-ns lease (3) must be reclaimed"
        );
        assert_eq!(
            decoded.counters[ServiceClass::Outbox.index()].unsettled_drops,
            1
        );

        // Once the foreign-namespace lease passes its TTL, it IS reclaimed while our live lease (1) STILL survives!
        assert!(decoded.reclaim_dead_processes(now_ms + 120_000));
        let remaining_after_ttl: Vec<u64> =
            decoded.active_leases.iter().map(|l| l.lease_id).collect();
        assert_eq!(remaining_after_ttl, vec![1]);
    }

    #[test]
    fn decode_accepts_legacy_9_field_lease_and_waiter_records() {
        let profile = JointBudgetProfile::default_node_profile();
        let state = SharedLedgerState::new(&profile, false, 1000);
        let mut encoded = state.encode();
        encoded.push_str(
            "lease 7 12345 67890 repair 1 1 500000 0,0,0,0,0,0,0,0,0,1\n\
             waiter 8 12345 67890 outbox 2 1000 0 0,0,0,0,0,0,0,0,0,1\n",
        );
        let decoded = SharedLedgerState::decode(&encoded).expect("decode 9-field legacy records");
        assert_eq!(decoded.active_leases.len(), 1);
        assert_eq!(decoded.active_leases[0].pid_ns_inode, 0);
        assert_eq!(decoded.waiters.len(), 1);
        assert_eq!(decoded.waiters[0].pid_ns_inode, 0);
    }

    #[test]
    fn foreign_namespace_lease_survives_past_ttl_while_renewed_and_blocks_double_grant() {
        let one_slot = ResourceVector::from_grades(&[
            (Grade::Bytes, 64 * 1024),
            (Grade::Objects, 4),
            (Grade::CpuMicros, 100_000),
            (Grade::FailureDomainSlots, 1),
        ]);
        let total = ResourceVector::from_grades(&[
            (Grade::Bytes, 256 * 1024),
            (Grade::Objects, 16),
            (Grade::CpuMicros, 400_000),
            (Grade::FailureDomainSlots, 4),
        ]);
        let policy = ClassBudgetPolicy {
            service_floor: one_slot,
            max_request: one_slot,
            max_wait_ticks: 10,
            max_queued: 4,
        };
        let profile = JointBudgetProfile::new(total, policy, policy, policy, policy).unwrap();

        let t0 = 10_000_000_u64;
        let foreign_pid = 999_999_999_u32;
        let foreign_ticks = 777_u64;
        let foreign_ns = current_pid_ns_inode().saturating_add(99);
        assert_eq!(
            probe_process_liveness(foreign_pid, foreign_ticks, foreign_ns),
            ProcessLiveness::Unknown
        );

        let mut state = SharedLedgerState::new(&profile, true, t0);
        let lease = state
            .try_admit_immediate(
                ServiceClass::Repair,
                one_slot,
                1,
                t0,
                foreign_pid,
                foreign_ticks,
                foreign_ns,
            )
            .expect("initial foreign-namespace repair lease admitted");
        assert_eq!(lease.expires_unix_ms, t0 + LEASE_TTL_MS);

        // At t0 + 200s (before 300s TTL), the long-running repair worker renews its lease.
        let t_renew = t0 + 200_000;
        assert!(state.renew_lease_owned(
            lease.lease_id,
            foreign_pid,
            foreign_ticks,
            foreign_ns,
            t_renew,
        ));
        assert_eq!(
            state.active_leases[0].expires_unix_ms,
            t_renew + LEASE_TTL_MS
        );

        // At t0 + 400s (>300s after acquisition, <300s after renewal):
        // lease MUST survive reclamation AND competing repair admission MUST be refused (no double-grant!).
        let t_past_initial_ttl = t0 + 400_000;
        assert!(!state.reclaim_dead_processes(t_past_initial_ttl));
        assert_eq!(state.active_leases.len(), 1);
        assert_eq!(
            state.counters[ServiceClass::Repair.index()].unsettled_drops,
            0
        );
        let tick_past = state.current_tick(t_past_initial_ttl);
        let competing = state.try_admit_immediate(
            ServiceClass::Repair,
            one_slot,
            tick_past,
            t_past_initial_ttl,
            std::process::id(),
            current_pid_start_ticks(),
            current_pid_ns_inode(),
        );
        assert!(
            matches!(
                competing,
                Err(JointBudgetRefusal::FloorProtected { .. }
                    | JointBudgetRefusal::CapacityExhausted { .. })
            ),
            "renewed foreign-ns lease past initial 300s TTL must prevent double-grant, got {competing:?}"
        );

        // Paired control: once renewals stop and time passes t_renew + LEASE_TTL_MS + 1,
        // the abandoned foreign-ns lease IS reclaimed and the competing admission succeeds.
        let t_abandoned = t_renew + LEASE_TTL_MS + 1;
        assert!(state.reclaim_dead_processes(t_abandoned));
        assert!(state.active_leases.is_empty());
        assert_eq!(
            state.counters[ServiceClass::Repair.index()].unsettled_drops,
            1
        );
        let tick_abandoned = state.current_tick(t_abandoned);
        let granted_after = state.try_admit_immediate(
            ServiceClass::Repair,
            one_slot,
            tick_abandoned,
            t_abandoned,
            std::process::id(),
            current_pid_start_ticks(),
            current_pid_ns_inode(),
        );
        assert!(granted_after.is_ok());

        // Also exercise real on-disk ScopedJointPermit::renew() against a shortened TTL.
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("fgit-jb-renew-unit-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let cfg = crate::NodeConfig::new(
            tmp.clone(),
            fgit_types::TenantId::from_bytes([0x61; 16]),
            fgit_types::RepositoryId::from_bytes([0x62; 16]),
        )
        .with_joint_budget_profile(profile);
        let (node, _) = OneNode::init(cfg).unwrap();
        let permit = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .unwrap();
        let maint = node.maintenance_root();
        let orig_expiry = {
            let lock = SharedLedgerLock::acquire(&maint, false).unwrap().unwrap();
            let mut st = lock.read_state().unwrap().unwrap();
            st.active_leases[0].expires_unix_ms = 1234;
            lock.write_state(&st).unwrap();
            1234_u64
        };
        permit.renew();
        let renewed_expiry = {
            let lock = SharedLedgerLock::acquire(&maint, false).unwrap().unwrap();
            let st = lock.read_state().unwrap().unwrap();
            st.active_leases[0].expires_unix_ms
        };
        assert!(
            renewed_expiry > orig_expiry + 60_000,
            "ScopedJointPermit::renew() must extend on-disk expires_unix_ms (got {renewed_expiry})"
        );
        permit.complete_full();
        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_request_that_fits_but_is_not_first_says_so_instead_of_naming_a_shortage() {
        let slots = |n| ResourceVector::single(Grade::FailureDomainSlots, n);
        let policy = ClassBudgetPolicy {
            service_floor: slots(1),
            max_request: slots(2),
            max_wait_ticks: 10,
            max_queued: 4,
        };
        let profile = JointBudgetProfile::new(slots(5), policy, policy, policy, policy).unwrap();
        let class = ServiceClass::Repair;
        let (pid, ticks, ns) = (
            std::process::id(),
            current_pid_start_ticks(),
            current_pid_ns_inode(),
        );
        let now_ms = 10_000_000_u64;
        let mut state = SharedLedgerState::new(&profile, true, now_ms);
        state
            .try_admit_immediate(class, slots(1), 1, now_ms, pid, ticks, ns)
            .expect("the guaranteed slot");
        // Two more slots would take the floor of another class, so this one waits.
        let wide = state
            .try_admit_or_enqueue(class, slots(2), 1, now_ms, pid, ticks, ns)
            .expect("room in the queue")
            .expect_err("two slots do not fit");
        assert!(state.check_admissible(class, slots(1)).is_ok());
        let expected = JointBudgetRefusal::BehindEarlierRequest { class };
        assert_eq!(
            state
                .try_admit_immediate(class, slots(1), 1, now_ms, pid, ticks, ns)
                .map(|lease| lease.lease_id),
            Err(expected)
        );
        let narrow = state
            .try_admit_or_enqueue(class, slots(1), 1, now_ms, pid, ticks, ns)
            .expect("room in the queue")
            .expect_err("the wide request goes first");
        assert_eq!(
            state
                .timeout_waiter(narrow, 2, now_ms)
                .map(|lease| lease.lease_id),
            Err(expected)
        );
        assert!(expected.is_retryable());
        assert!(expected.to_string().contains("goes first"), "{expected}");
        // A request that really does not fit still names the grade and the true numbers.
        assert_eq!(
            state
                .timeout_waiter(wide, 2, now_ms)
                .map(|lease| lease.lease_id),
            Err(JointBudgetRefusal::FloorProtected {
                class,
                grade: Grade::FailureDomainSlots,
                available: 4,
                required_with_other_floors: 5,
            })
        );
    }

    #[test]
    fn two_writers_on_one_slot_take_turns_however_long_each_holds_it() {
        let slot = ResourceVector::single(Grade::FailureDomainSlots, 1);
        let policy = ClassBudgetPolicy {
            service_floor: slot,
            max_request: slot,
            max_wait_ticks: 40,
            max_queued: 16,
        };
        let total = ResourceVector::single(Grade::FailureDomainSlots, 4);
        let profile = JointBudgetProfile::new(total, policy, policy, policy, policy).unwrap();
        let (pid, ticks, ns) = (
            std::process::id(),
            current_pid_start_ticks(),
            current_pid_ns_inode(),
        );
        let now_ms = 10_000_000_u64;
        let writer = ServiceClass::Foreground;
        // Shorter than the age bound, and far beyond it as on a slow disk.
        for held in [1_u64, 40, 300] {
            let mut state = SharedLedgerState::new(&profile, true, now_ms);
            let mut tick = 1;
            let mut holder = state
                .try_admit_immediate(writer, slot, tick, now_ms, pid, ticks, ns)
                .expect("the free slot");
            let mut waiting = state
                .try_admit_or_enqueue(writer, slot, tick, now_ms, pid, ticks, ns)
                .expect("room in the queue")
                .expect_err("the slot is taken");
            for turn in 0..6 {
                // The slots of the other classes are theirs, whatever the writers do.
                for class in ServiceClass::BACKGROUND {
                    let lease = state
                        .try_admit_immediate(class, slot, tick, now_ms, pid, ticks, ns)
                        .unwrap_or_else(|error| panic!("{class} in turn {turn}: {error}"));
                    assert!(state.settle_lease_owned(
                        lease.lease_id,
                        pid,
                        ticks,
                        ns,
                        SharedSettlement::Completed,
                        slot,
                        tick,
                        now_ms,
                    ));
                }
                tick += held;
                assert!(state.settle_lease_owned(
                    holder.lease_id,
                    pid,
                    ticks,
                    ns,
                    SharedSettlement::Completed,
                    slot,
                    tick,
                    now_ms,
                ));
                // The writer that just finished asks again at once and goes to the back.
                let again = state
                    .try_admit_or_enqueue(writer, slot, tick, now_ms, pid, ticks, ns)
                    .expect("room in the queue")
                    .expect_err("the other writer waited and is next");
                holder = state
                    .poll_waiter(waiting, tick, now_ms)
                    .expect("the writer that waited has the slot");
                waiting = again;
            }
            let waited =
                |class: ServiceClass| state.counters[class.index()].max_observed_wait_ticks;
            assert_eq!(waited(writer), held, "one turn of the other, never two");
            for class in ServiceClass::BACKGROUND {
                assert_eq!(waited(class), 0, "{class} never waited");
            }
        }
    }

    #[test]
    fn failed_settlement_while_ledger_unwritable_retries_on_next_access_root_proof() {
        let one_slot = ResourceVector::from_grades(&[
            (Grade::Bytes, 64 * 1024),
            (Grade::Objects, 4),
            (Grade::CpuMicros, 100_000),
            (Grade::FailureDomainSlots, 1),
        ]);
        let total = ResourceVector::from_grades(&[
            (Grade::Bytes, 256 * 1024),
            (Grade::Objects, 16),
            (Grade::CpuMicros, 400_000),
            (Grade::FailureDomainSlots, 4),
        ]);
        let policy = ClassBudgetPolicy {
            service_floor: one_slot,
            max_request: one_slot,
            max_wait_ticks: 10,
            max_queued: 4,
        };
        let profile = JointBudgetProfile::new(total, policy, policy, policy, policy).unwrap();

        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("fgit-jb-settle-retry-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let cfg = crate::NodeConfig::new(
            tmp.clone(),
            fgit_types::TenantId::from_bytes([0x63; 16]),
            fgit_types::RepositoryId::from_bytes([0x64; 16]),
        )
        .with_joint_budget_profile(profile);
        let (node, _) = OneNode::init(cfg).unwrap();
        let maint = node.maintenance_root();
        let lock_path = maint.join(SHARED_LEDGER_LOCK_FILE);

        // 1. Acquire full repair slot, then obstruct the lock path with a directory (EISDIR — root-proof).
        let p1 = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .unwrap();
        let _ = fs::remove_file(&lock_path);
        fs::create_dir(&lock_path).unwrap();

        // Settle while ledger lock fails -> queued as pending settlement.
        p1.complete(one_slot);

        // Restore writability.
        fs::remove_dir(&lock_path).unwrap();

        // Next acquisition goes STRAIGHT in without needing diagnostics first -> drains p1 and succeeds!
        let p2 = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .expect("pending settlement must drain so repair capacity is not leaked");

        // 2. Drop p2 while unwritable again, then recover via joint_budget_diagnostics().
        let _ = fs::remove_file(&lock_path);
        fs::create_dir(&lock_path).unwrap();
        drop(p2);
        fs::remove_dir(&lock_path).unwrap();

        let snap = node.joint_budget_diagnostics();
        assert!(snap.pool_conserved);
        assert_eq!(snap.total_outstanding_permits, 0);
        assert_eq!(snap.class(ServiceClass::Repair).total_completed, 1);
        assert_eq!(
            snap.class(ServiceClass::Repair).total_cancelled_in_flight,
            1
        );

        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stale_settlement_cannot_remove_different_owner_or_post_rebuild_lease() {
        let profile = JointBudgetProfile::default_node_profile();
        let one_slot = ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 1)]);
        let mut state = SharedLedgerState::new(&profile, false, 10_000);
        let lease = state
            .try_admit_immediate(ServiceClass::Repair, one_slot, 1, 10_000, 100, 555, 999)
            .unwrap();

        // Mismatched PID, start_ticks, or pid_ns_inode must NOT remove the lease.
        assert!(!state.settle_lease_owned(
            lease.lease_id,
            101,
            555,
            999,
            SharedSettlement::Completed,
            one_slot,
            2,
            10_010,
        ));
        assert!(!state.settle_lease_owned(
            lease.lease_id,
            100,
            556,
            999,
            SharedSettlement::Completed,
            one_slot,
            2,
            10_010,
        ));
        assert!(!state.settle_lease_owned(
            lease.lease_id,
            100,
            555,
            998,
            SharedSettlement::Completed,
            one_slot,
            2,
            10_010,
        ));
        assert_eq!(state.active_leases.len(), 1);

        // Exact matching tuple settles cleanly.
        assert!(state.settle_lease_owned(
            lease.lease_id,
            100,
            555,
            999,
            SharedSettlement::Completed,
            one_slot,
            2,
            10_010,
        ));
        assert!(state.active_leases.is_empty());

        // Rebuild seeds monotonic next_lease_id so pre-rebuild permit (lease_id=1)
        // cannot evict a post-rebuild lease issued by the same process.
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("fgit-jb-rebuild-id-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let cfg = crate::NodeConfig::new(
            tmp.clone(),
            fgit_types::TenantId::from_bytes([0x65; 16]),
            fgit_types::RepositoryId::from_bytes([0x66; 16]),
        );
        let (node, _) = OneNode::init(cfg).unwrap();
        let old_permit = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .unwrap();
        let ledger_path = node.maintenance_root().join(SHARED_LEDGER_FILE);
        fs::write(&ledger_path, b"corrupt").unwrap();
        let rec = node.repair_corrupt_joint_budget_ledger().unwrap();
        assert!(rec.was_rebuilt());

        let new_permit = node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .unwrap();
        // Settling old_permit (lease_id=1) MUST NOT evict new_permit!
        old_permit.complete(one_slot);
        let snap = node.joint_budget_diagnostics();
        assert_eq!(
            snap.total_outstanding_permits, 1,
            "settling pre-rebuild permit must never remove a newly issued post-rebuild lease"
        );
        new_permit.complete(one_slot);
        assert_eq!(node.joint_budget_diagnostics().total_outstanding_permits, 0);

        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn joint_budget_write_state_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-joint-budget-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let lock = SharedLedgerLock::acquire(&dir, true).unwrap().unwrap();
        let state =
            SharedLedgerState::new(&JointBudgetProfile::default_node_profile(), false, 1_000);
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(lock.write_state(&state).is_err());
        }
        lock.write_state(&state)
            .expect("permitted twin must succeed");
        assert!(lock.read_state().unwrap().is_some());
        drop(lock);
        let _ = fs::remove_dir_all(&dir);
    }
}
