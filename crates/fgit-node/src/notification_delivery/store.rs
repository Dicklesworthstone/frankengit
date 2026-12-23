//! Local operator-owned outbound notification route and dead-letter store.
//!
//! Uses regular-file checks, sidecar file locks, `0o600` permissions (because
//! SMTP auth secrets and push-digest HMAC keys are stored here), atomic temp
//! writes with `sync_all`, and directory fsync. Never acts as repository authority.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_crypto::lowercase_hex;
use fgit_forge::notification_delivery::{
    NotificationChannel, NotificationDeadLetterEntry, NotificationDeliveryMode,
    NotificationDeliveryRefusal, NotificationRouteId, NotificationRouteRegistration,
    PushDigestConfig, SmtpAuthCredentials, SmtpRelayConfig, SmtpRelayParams, ValidatedEmailAddress,
};
use fgit_forge::webhook::{SsrfPolicy, WebhookRetrySchedule, WebhookSecret};
use fgit_types::{AsciiSlug, Digest, DigestAlgorithmId, DigestBytes, PrincipalId};

const MAX_STORE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 4_096;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Local operator-owned store for outbound notification routes and dead letters.
#[derive(Clone, Debug)]
pub struct NotificationRouteStore {
    dir: PathBuf,
}

/// Diagnostic dead-letter queue for permanently rejected or exhausted outbound
/// notification deliveries.
#[derive(Clone, Debug)]
pub struct NotificationDeadLetterQueue {
    dir: PathBuf,
}

impl NotificationRouteStore {
    /// Opens (creating if needed) `<dir>` for notification route persistence.
    pub fn open(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    #[must_use]
    pub fn dead_letters(&self) -> NotificationDeadLetterQueue {
        NotificationDeadLetterQueue {
            dir: self.dir.clone(),
        }
    }

    /// Registers or replaces a validated outbound notification route.
    /// If a saved SMTP relay fails current address policy, only replacement
    /// of a blocked SMTP route for its original recipient is permitted.
    pub fn register(&self, reg: NotificationRouteRegistration) -> Result<(), String> {
        reg.validate().map_err(|e| e.to_string())?;
        ensure_private_dir(&self.dir)?;
        let _lock = acquire_sidecar_lock(&self.dir.join(".routes.v1.lock"))?;
        let path = self.dir.join("routes.v1");
        let mut records = read_route_file(&path)?;
        if let Some(blocked) = records.values().find_map(|row| row.as_ref().err()) {
            let repairing = matches!(
                records.get(&reg.id),
                Some(Err(old)) if old.recipient == reg.recipient
                    && matches!(&reg.channel, NotificationChannel::SmtpEmail(_))
            );
            if !repairing {
                return Err(blocked.refusal());
            }
        }
        if records.len() >= MAX_RECORDS && !records.contains_key(&reg.id) {
            return Err(format!(
                "notification route store exceeds {MAX_RECORDS} routes"
            ));
        }
        records.insert(reg.id, Ok(reg));
        let mut out = String::new();
        for item in records.values() {
            match item {
                Ok(route) => out.push_str(&encode_route_line(route)),
                // Permit one repair at a time without losing a second blocked
                // route or ever constructing a delivery config for it.
                Err(blocked) => out.push_str(&blocked.line),
            }
            out.push('\n');
        }
        if out.len() > MAX_STORE_BYTES {
            return Err("notification route store exceeds 16 MiB limit".into());
        }
        atomic_write_private(&self.dir, &path, out.as_bytes())
    }

    /// Lists all configured notification routes sorted by route ID.
    pub fn list(&self) -> Result<Vec<NotificationRouteRegistration>, String> {
        read_route_file(&self.dir.join("routes.v1"))?
            .into_values()
            .map(|row| row.map_err(|blocked| blocked.refusal()))
            .collect()
    }

    /// Looks up one configured notification route by ID.
    pub fn get(
        &self,
        id: NotificationRouteId,
    ) -> Result<Option<NotificationRouteRegistration>, String> {
        Ok(self.list()?.into_iter().find(|r| r.id == id))
    }
}

impl NotificationDeadLetterQueue {
    /// Appends one secret-free dead-letter record atomically.
    pub fn try_push(&self, entry: NotificationDeadLetterEntry) -> Result<(), String> {
        ensure_private_dir(&self.dir)?;
        let _lock = acquire_sidecar_lock(&self.dir.join(".dead_letters.v1.lock"))?;
        let path = self.dir.join("dead_letters.v1");
        let mut records = read_dead_letter_file(&path)?;
        if records.len() >= MAX_RECORDS {
            let drain = records.len() + 1 - MAX_RECORDS;
            records.drain(0..drain);
        }
        records.push(entry);
        let mut out = String::new();
        for item in &records {
            out.push_str(&encode_dead_letter_line(item));
            out.push('\n');
        }
        if out.len() > MAX_STORE_BYTES {
            return Err("notification dead-letter store exceeds 16 MiB limit".into());
        }
        atomic_write_private(&self.dir, &path, out.as_bytes())
    }

    /// Lists all retained dead-letter records in insertion order.
    pub fn list(&self) -> Result<Vec<NotificationDeadLetterEntry>, String> {
        read_dead_letter_file(&self.dir.join("dead_letters.v1"))
    }
}

struct LockGuard(File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if !meta.file_type().is_dir() {
            return Err(format!(
                "notification store path {} is not a directory",
                dir.display()
            ));
        }
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| {
        format!(
            "cannot create notification store dir {}: {e}",
            dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn acquire_sidecar_lock(path: &Path) -> Result<LockGuard, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err("notification lock slot must be a regular file".into());
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc_o_nofollow_cloexec());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open notification lock {}: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("cannot acquire notification lock {}: {e}", path.display()))?;
    Ok(LockGuard(file))
}

#[cfg(unix)]
const fn libc_o_nofollow_cloexec() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0x20000 | 0x80000 // O_NOFOLLOW | O_CLOEXEC
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn read_regular_bounded(path: &Path) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if !meta.file_type().is_file() {
        return Err(format!(
            "notification store file {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_STORE_BYTES as u64 {
        return Err("notification store file exceeds 16 MiB limit".into());
    }
    let mut file = crate::bounded_file::open_readonly(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_STORE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        return Err("notification store file exceeds 16 MiB limit".into());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "notification store file contains invalid UTF-8".into())
}

fn atomic_write_private(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("store"),
        std::process::id()
    );
    let tmp_path = dir.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("cannot stage {}: {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot flush {}: {err}", tmp_path.display()));
    }
    drop(file);
    crate::durable_fs::rename_and_sync_dir(
        &tmp_path,
        target,
        "replace_notification_store",
        "notification_delivery_store",
    )
    .map_err(|err| format!("cannot replace {}: {err}", target.display()))?;
    Ok(())
}

fn encode_route_line(reg: &NotificationRouteRegistration) -> String {
    let (initial_ms, max_ms) = reg.retry_delays_millis();
    let active = if reg.active { "1" } else { "0" };
    match &reg.channel {
        NotificationChannel::SmtpEmail(cfg) => {
            format!(
                "v1\tsmtp\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                reg.id.0,
                lowercase_hex(reg.recipient.as_bytes()),
                reg.mode.as_str(),
                active,
                reg.retry_schedule.max_attempts,
                initial_ms,
                max_ms,
                lowercase_hex(cfg.raw_url().as_bytes()),
                lowercase_hex(cfg.ehlo_domain().as_bytes()),
                lowercase_hex(cfg.from_address().as_str().as_bytes()),
                lowercase_hex(cfg.recipient_address().as_str().as_bytes()),
                lowercase_hex(cfg.auth().username().as_bytes()),
                lowercase_hex(cfg.auth().secret_bytes()),
            )
        }
        NotificationChannel::PushDigestHttp(cfg) => {
            format!(
                "v1\tpush\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                reg.id.0,
                lowercase_hex(reg.recipient.as_bytes()),
                reg.mode.as_str(),
                active,
                reg.retry_schedule.max_attempts,
                initial_ms,
                max_ms,
                lowercase_hex(cfg.url().raw().as_bytes()),
                lowercase_hex(cfg.signing_secret().as_bytes()),
            )
        }
    }
}

// A v1 file may contain a relay accepted by an older host parser. Keep it
// opaque under the writer lock. Never return partial results to a reader.
struct BlockedSmtp {
    id: NotificationRouteId,
    recipient: PrincipalId,
    reason: &'static str,
    line: String,
}

impl BlockedSmtp {
    fn refusal(&self) -> String {
        format!(
            "SSRF blocked for SMTP route {} ({}). Re-register this ID for the same recipient with a permitted relay.",
            self.id, self.reason
        )
    }
}

type StoredRoute = Result<NotificationRouteRegistration, BlockedSmtp>;

fn read_route_file(path: &Path) -> Result<BTreeMap<NotificationRouteId, StoredRoute>, String> {
    let mut out = BTreeMap::new();
    let Some(text) = read_regular_bounded(path)? else {
        return Ok(out);
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if out.len() >= MAX_RECORDS {
            return Err("notification route store exceeds record ceiling".into());
        }
        let route = decode_route_line(line)?;
        let id = match &route {
            Ok(reg) => reg.id,
            Err(blocked) => blocked.id,
        };
        if out.insert(id, route).is_some() {
            return Err(format!("duplicate notification route ID {id}"));
        }
    }
    Ok(out)
}

fn decode_route_line(line: &str) -> Result<StoredRoute, String> {
    let cols: Vec<&str> = line.split('\t').take(16).collect();
    if cols.first().copied() != Some("v1") || cols.len() < 11 {
        return Err("corrupt notification route line".into());
    }
    let kind = cols[1];
    let id = NotificationRouteId(cols[2].parse::<u64>().map_err(|_| "bad route id")?);
    let recipient = PrincipalId::from_hex(cols[3]).map_err(|_| "bad recipient principal")?;
    let mode = NotificationDeliveryMode::parse(cols[4]).map_err(|e| e.to_string())?;
    let active = match cols[5] {
        "1" => true,
        "0" => false,
        _ => return Err("bad active flag".into()),
    };
    let max_attempts = cols[6].parse::<u32>().map_err(|_| "bad max_attempts")?;
    let initial_ms = cols[7].parse::<u64>().map_err(|_| "bad initial_ms")?;
    let max_ms = cols[8].parse::<u64>().map_err(|_| "bad max_ms")?;
    let retry_schedule = WebhookRetrySchedule {
        max_attempts,
        initial_delay: Duration::from_millis(initial_ms),
        max_delay: Duration::from_millis(max_ms),
    };
    let channel = match kind {
        "smtp" => {
            if cols.len() != 15 {
                return Err("corrupt smtp route line".into());
            }
            let relay_url = decode_hex_utf8(cols[9])?;
            let ehlo_domain = decode_hex_utf8(cols[10])?;
            let from_addr = ValidatedEmailAddress::parse(&decode_hex_utf8(cols[11])?)
                .map_err(|e| e.to_string())?;
            let to_addr = ValidatedEmailAddress::parse(&decode_hex_utf8(cols[12])?)
                .map_err(|e| e.to_string())?;
            let user = decode_hex_utf8(cols[13])?;
            let secret = decode_hex(cols[14])?;
            let auth = SmtpAuthCredentials::new(user, secret).map_err(|e| e.to_string())?;
            // Persisted routes are re-validated under the caller's live SsrfPolicy
            // before any socket/DNS call; here we preserve loopback test routes too.
            match SmtpRelayConfig::new(SmtpRelayParams {
                relay_url: &relay_url,
                ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
                ehlo_domain,
                from_address: from_addr,
                recipient_address: to_addr,
                auth,
                require_starttls: false,
            }) {
                Ok(cfg) => NotificationChannel::SmtpEmail(cfg),
                Err(NotificationDeliveryRefusal::SsrfBlocked { reason, .. }) => {
                    return Ok(Err(BlockedSmtp {
                        id,
                        recipient,
                        reason,
                        line: line.to_owned(),
                    }));
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        "push" => {
            if cols.len() != 11 {
                return Err("corrupt push route line".into());
            }
            let raw_url = decode_hex_utf8(cols[9])?;
            let secret_bytes = decode_hex(cols[10])?;
            let secret = WebhookSecret::new(secret_bytes).map_err(|e| e.to_string())?;
            let cfg = PushDigestConfig::new(&raw_url, SsrfPolicy::PERMISSIVE_FOR_TESTS, secret)
                .map_err(|e| e.to_string())?;
            NotificationChannel::PushDigestHttp(cfg)
        }
        _ => return Err("unknown notification channel kind".into()),
    };
    let reg = NotificationRouteRegistration {
        id,
        recipient,
        channel,
        mode,
        active,
        retry_schedule,
    };
    reg.validate().map_err(|e| e.to_string())?;
    Ok(Ok(reg))
}

fn encode_dead_letter_line(entry: &NotificationDeadLetterEntry) -> String {
    format!(
        "v1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        lowercase_hex(entry.delivery_id.as_bytes()),
        entry.route_id.0,
        lowercase_hex(entry.recipient.as_bytes()),
        lowercase_hex(entry.channel_kind.as_bytes()),
        lowercase_hex(entry.target_redacted.as_bytes()),
        entry.payload_root.algorithm().code_point(),
        lowercase_hex(entry.payload_root.bytes().as_bytes()),
        entry.attempts,
        lowercase_hex(entry.terminal_reason.as_bytes()),
        entry.failed_at_unix_secs,
    )
}

fn read_dead_letter_file(path: &Path) -> Result<Vec<NotificationDeadLetterEntry>, String> {
    let Some(text) = read_regular_bounded(path)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 11 || cols[0] != "v1" {
            return Err("corrupt notification dead-letter line".into());
        }
        let delivery_bytes = decode_hex(cols[1])?;
        let delivery_id = AsciiSlug::try_new("delivery_id", &delivery_bytes)
            .map_err(|_| "bad dead-letter delivery_id")?;
        let route_id = NotificationRouteId(cols[2].parse::<u64>().map_err(|_| "bad route_id")?);
        let recipient = PrincipalId::from_hex(cols[3]).map_err(|_| "bad recipient")?;
        let channel_kind = decode_hex_utf8(cols[4])?;
        let target_redacted = decode_hex_utf8(cols[5])?;
        let alg = DigestAlgorithmId::try_new(cols[6].parse::<u16>().map_err(|_| "bad alg")?)
            .map_err(|_| "invalid digest alg")?;
        let digest_raw = decode_hex(cols[7])?;
        let payload_root = Digest::new(
            alg,
            DigestBytes::try_new(&digest_raw).map_err(|_| "bad digest bytes")?,
        );
        let attempts = cols[8].parse::<u32>().map_err(|_| "bad attempts")?;
        let terminal_reason = decode_hex_utf8(cols[9])?;
        let failed_at_unix_secs = cols[10].parse::<u64>().map_err(|_| "bad timestamp")?;
        out.push(NotificationDeadLetterEntry {
            delivery_id,
            route_id,
            recipient,
            channel_kind,
            target_redacted,
            payload_root,
            attempts,
            terminal_reason,
            failed_at_unix_secs,
        });
    }
    Ok(out)
}

fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    if !raw.len().is_multiple_of(2) {
        return Err("odd hex length in notification store".into());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex")?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| "invalid hex byte")?;
        out.push(byte);
    }
    Ok(out)
}

fn decode_hex_utf8(raw: &str) -> Result<String, String> {
    String::from_utf8(decode_hex(raw)?).map_err(|_| "invalid UTF-8 in notification store".into())
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn notification_store_write_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-notif-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("routes.v1");
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(atomic_write_private(&dir, &dest, b"route\n").is_err());
        }
        atomic_write_private(&dir, &dest, b"route\n").expect("permitted twin must succeed");
        assert_eq!(std::fs::read(&dest).unwrap(), b"route\n");
        assert_eq!(
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
