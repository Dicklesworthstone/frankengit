//! Durable node-custody `TransferEffectBroker` and authentic original-receipt
//! store for ATP-Git (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Persists effect reservations, commitments, acknowledgements, aborts, and
//! authentic original import receipts under `<storage-root>/atp_broker/` with
//! `0o600` permissions, `O_NOFOLLOW`, sidecar file locking, and atomic temp +
//! `sync_all` + rename + directory fsync. Never acts as repository authority:
//! canonical commit truth remains exclusively in `RepositoryAuthorityHead`.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_atp_git::{
    AtpRefusal, TransferAbortReason, TransferCapability, TransferEffectBroker,
    TransferEffectIntent, TransferEffectKey, TransferEffectKind, TransferEffectReceipt,
    TransferInputRoot,
};
use fgit_crypto::lowercase_hex;
use fgit_statistics::FallbackTrigger;
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, InternalObjectId,
    RepositoryAuthorityHeadId, TxId,
};

const MAX_STORE_BYTES: usize = 32 * 1024 * 1024;
const MAX_EFFECT_RECORDS: usize = 16_384;
const MAX_RECEIPT_RECORDS: usize = 4_096;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Durable lifecycle state of one brokered transfer effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PersistedEffectState {
    Reserved,
    Committed([u8; 32]),
    Acknowledged([u8; 32]),
    Aborted(TransferAbortReason),
}

/// One persisted ATP-Git transfer effect record in `<storage-root>/atp_broker/effects.v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedEffectRecord {
    pub key: TransferEffectKey,
    pub kind: TransferEffectKind,
    pub reserved_bytes: u64,
    pub state: PersistedEffectState,
}

/// Authentic persisted import receipt keyed by canonical `TxId`.
///
/// Returned verbatim on idempotent retry after crash/restart once canonical
/// repository authority confirms `OutcomeLookup::Decided(terminal)`, eliminating
/// synthetic `dummy_race` / `NoopLookup` receipt fabrication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedAtpImportReceipt {
    pub tx_id: TxId,
    pub object_format: GitHashAlgorithm,
    pub source_head: RepositoryAuthorityHeadId,
    pub manifest_digest: [u8; 32],
    pub reference_count: usize,
    pub staged_oids: Vec<GitOid>,
    pub reused_oids: Vec<GitOid>,
    pub closure_oids: Vec<GitOid>,
    pub plan_kind: String,
    pub started_paths: Vec<u32>,
    pub policy_rejected_paths: Vec<u32>,
    pub winning_path: Option<u32>,
    pub drained_loser_paths: Vec<u32>,
    pub winning_rtt_micros: u64,
    pub loser_drain_micros: u64,
    pub actor_settled_effects: usize,
    pub controller_fallback: Option<FallbackTrigger>,
    pub cache_hits: usize,
    pub cache_writes: usize,
    pub wire_bytes_len: usize,
    pub telemetry_evidence_digest: Option<[u8; 32]>,
}

/// Crash-safe, node-custody `TransferEffectBroker` backed by `<storage-root>/atp_broker/`.
#[derive(Clone, Debug)]
pub struct PersistentTransferEffectBroker {
    dir: PathBuf,
    effects: BTreeMap<TransferEffectKey, PersistedEffectRecord>,
}

impl PersistentTransferEffectBroker {
    /// Opens `<storage-root>/atp_broker/`, loading any prior persisted effect journal.
    pub fn open(dir: PathBuf) -> Result<Self, String> {
        ensure_private_dir(&dir)?;
        let effects = read_effects_file(&dir.join("effects.v1"))?;
        Ok(Self { dir, effects })
    }

    /// Returns all currently persisted effect records keyed by `TransferEffectKey`.
    #[must_use]
    pub fn effects(&self) -> &BTreeMap<TransferEffectKey, PersistedEffectRecord> {
        &self.effects
    }

    /// Recovers any abandoned uncommitted `Reserved` effects left on disk by an
    /// earlier crashed process, marking them `Aborted(Cancelled)` atomically.
    pub fn recover_abandoned_reservations(&mut self) -> Result<usize, String> {
        ensure_private_dir(&self.dir)?;
        let _lock = acquire_sidecar_lock(&self.dir.join(".effects.v1.lock"))?;
        let mut records = read_effects_file(&self.dir.join("effects.v1"))?;
        let mut recovered = 0usize;
        for record in records.values_mut() {
            if matches!(record.state, PersistedEffectState::Reserved) {
                record.state = PersistedEffectState::Aborted(TransferAbortReason::Cancelled);
                recovered = recovered.saturating_add(1);
            }
        }
        if recovered > 0 {
            write_effects_locked(&self.dir, &records)?;
        }
        self.effects = records;
        Ok(recovered)
    }

    /// Persists an authentic original import receipt keyed by canonical `TxId`.
    pub fn record_import_receipt(&self, receipt: &PersistedAtpImportReceipt) -> Result<(), String> {
        ensure_private_dir(&self.dir)?;
        let _lock = acquire_sidecar_lock(&self.dir.join(".receipts.v1.lock"))?;
        let path = self.dir.join("receipts.v1");
        let mut records = read_receipts_file(&path)?;
        let tx_hex = tx_id_hex(&receipt.tx_id);
        records.insert(tx_hex, receipt.clone());
        while records.len() > MAX_RECEIPT_RECORDS {
            if let Some(first_key) = records.keys().next().cloned() {
                records.remove(&first_key);
            } else {
                break;
            }
        }
        let mut out = String::new();
        for item in records.values() {
            out.push_str(&encode_receipt_line(item));
            out.push('\n');
        }
        if out.len() > MAX_STORE_BYTES {
            return Err("ATP receipt store exceeds 32 MiB ceiling".into());
        }
        atomic_write_private(&self.dir, &path, out.as_bytes())
    }

    /// Loads the authentic persisted original import receipt for canonical `tx_id`, if present.
    pub fn load_import_receipt(
        &self,
        tx_id: &TxId,
    ) -> Result<Option<PersistedAtpImportReceipt>, String> {
        let records = read_receipts_file(&self.dir.join("receipts.v1"))?;
        Ok(records.get(&tx_id_hex(tx_id)).cloned())
    }

    fn mutate_effect(
        &mut self,
        f: impl FnOnce(&mut BTreeMap<TransferEffectKey, PersistedEffectRecord>),
    ) -> Result<(), AtpRefusal> {
        ensure_private_dir(&self.dir).map_err(|_| AtpRefusal::InvalidLimits)?;
        let _lock = acquire_sidecar_lock(&self.dir.join(".effects.v1.lock"))
            .map_err(|_| AtpRefusal::InvalidLimits)?;
        let mut records = read_effects_file(&self.dir.join("effects.v1"))
            .map_err(|_| AtpRefusal::InvalidLimits)?;
        f(&mut records);
        while records.len() > MAX_EFFECT_RECORDS {
            if let Some(first_key) = records.keys().next().copied() {
                records.remove(&first_key);
            } else {
                break;
            }
        }
        write_effects_locked(&self.dir, &records).map_err(|_| AtpRefusal::InvalidLimits)?;
        self.effects = records;
        Ok(())
    }
}

impl TransferEffectBroker for PersistentTransferEffectBroker {
    fn reserve(&mut self, intent: &TransferEffectIntent) -> Result<(), AtpRefusal> {
        let key = intent.key();
        let kind = intent.kind();
        let reserved_bytes = intent.reserved_bytes();
        let _cap: TransferCapability = intent.capability();
        let _root: TransferInputRoot = intent.input_root();
        self.mutate_effect(|records| {
            records.insert(
                key,
                PersistedEffectRecord {
                    key,
                    kind,
                    reserved_bytes,
                    state: PersistedEffectState::Reserved,
                },
            );
        })
    }

    fn commit(
        &mut self,
        key: TransferEffectKey,
        receipt: TransferEffectReceipt,
    ) -> Result<(), AtpRefusal> {
        let receipt_bytes = receipt_to_bytes(receipt);
        self.mutate_effect(|records| {
            let entry = records.entry(key).or_insert(PersistedEffectRecord {
                key,
                kind: TransferEffectKind::ManifestCompletion,
                reserved_bytes: 0,
                state: PersistedEffectState::Reserved,
            });
            entry.state = PersistedEffectState::Committed(receipt_bytes);
        })
    }

    fn abort(
        &mut self,
        key: TransferEffectKey,
        reason: TransferAbortReason,
    ) -> Result<(), AtpRefusal> {
        self.mutate_effect(|records| {
            let entry = records.entry(key).or_insert(PersistedEffectRecord {
                key,
                kind: TransferEffectKind::PathAttempt,
                reserved_bytes: 0,
                state: PersistedEffectState::Reserved,
            });
            entry.state = PersistedEffectState::Aborted(reason);
        })
    }

    fn acknowledge(
        &mut self,
        key: TransferEffectKey,
        receipt: TransferEffectReceipt,
    ) -> Result<(), AtpRefusal> {
        let receipt_bytes = receipt_to_bytes(receipt);
        self.mutate_effect(|records| {
            let entry = records.entry(key).or_insert(PersistedEffectRecord {
                key,
                kind: TransferEffectKind::ManifestCompletion,
                reserved_bytes: 0,
                state: PersistedEffectState::Reserved,
            });
            entry.state = PersistedEffectState::Acknowledged(receipt_bytes);
        })
    }
}

fn receipt_to_bytes(receipt: TransferEffectReceipt) -> [u8; 32] {
    // TransferEffectReceipt wraps [u8; 32] without exposing as_bytes; hash its Debug
    // representation deterministically so persisted receipts remain exact across restarts.
    fgit_crypto::sha256_digest(format!("{receipt:?}").as_bytes())
}

fn write_effects_locked(
    dir: &Path,
    records: &BTreeMap<TransferEffectKey, PersistedEffectRecord>,
) -> Result<(), String> {
    let mut out = String::new();
    for rec in records.values() {
        out.push_str(&encode_effect_line(rec));
        out.push('\n');
    }
    if out.len() > MAX_STORE_BYTES {
        return Err("ATP effect journal exceeds 32 MiB ceiling".into());
    }
    atomic_write_private(dir, &dir.join("effects.v1"), out.as_bytes())
}

fn encode_effect_line(rec: &PersistedEffectRecord) -> String {
    let kind_str = match rec.kind {
        TransferEffectKind::PathAttempt => "path_attempt",
        TransferEffectKind::PieceRequest => "piece_request",
        TransferEffectKind::DecodeBudget => "decode_budget",
        TransferEffectKind::CacheWrite => "cache_write",
        TransferEffectKind::EgressCharge => "egress_charge",
        TransferEffectKind::RelayCredential => "relay_credential",
        TransferEffectKind::ManifestCompletion => "manifest_completion",
    };
    let (state_tag, detail) = match rec.state {
        PersistedEffectState::Reserved => ("reserved", String::new()),
        PersistedEffectState::Committed(b) => ("committed", lowercase_hex(&b)),
        PersistedEffectState::Acknowledged(b) => ("acknowledged", lowercase_hex(&b)),
        PersistedEffectState::Aborted(reason) => (
            "aborted",
            match reason {
                TransferAbortReason::Cancelled => "cancelled",
                TransferAbortReason::RaceLoser => "race_loser",
                TransferAbortReason::Superseded => "superseded",
                TransferAbortReason::AdapterRefused => "adapter_refused",
            }
            .to_owned(),
        ),
    };
    format!(
        "v1\t{}\t{}\t{}\t{}\t{}",
        lowercase_hex(rec.key.as_bytes()),
        kind_str,
        rec.reserved_bytes,
        state_tag,
        detail
    )
}

fn read_effects_file(
    path: &Path,
) -> Result<BTreeMap<TransferEffectKey, PersistedEffectRecord>, String> {
    let Some(text) = read_regular_bounded(path)? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 6 || cols[0] != "v1" {
            return Err("corrupt ATP effect journal line".into());
        }
        let key_bytes: [u8; 32] = decode_hex(cols[1])?
            .try_into()
            .map_err(|_| "bad ATP effect key length")?;
        let key = TransferEffectKey::from_bytes(key_bytes);
        let kind = match cols[2] {
            "path_attempt" => TransferEffectKind::PathAttempt,
            "piece_request" => TransferEffectKind::PieceRequest,
            "decode_budget" => TransferEffectKind::DecodeBudget,
            "cache_write" => TransferEffectKind::CacheWrite,
            "egress_charge" => TransferEffectKind::EgressCharge,
            "relay_credential" => TransferEffectKind::RelayCredential,
            "manifest_completion" => TransferEffectKind::ManifestCompletion,
            _ => return Err("unknown ATP effect kind".into()),
        };
        let reserved_bytes: u64 = cols[3].parse().map_err(|_| "bad reserved_bytes")?;
        let state = match cols[4] {
            "reserved" => PersistedEffectState::Reserved,
            "committed" => PersistedEffectState::Committed(
                decode_hex(cols[5])?
                    .try_into()
                    .map_err(|_| "bad committed digest")?,
            ),
            "acknowledged" => PersistedEffectState::Acknowledged(
                decode_hex(cols[5])?
                    .try_into()
                    .map_err(|_| "bad acknowledged digest")?,
            ),
            "aborted" => PersistedEffectState::Aborted(match cols[5] {
                "cancelled" => TransferAbortReason::Cancelled,
                "race_loser" => TransferAbortReason::RaceLoser,
                "superseded" => TransferAbortReason::Superseded,
                "adapter_refused" => TransferAbortReason::AdapterRefused,
                _ => return Err("unknown abort reason".into()),
            }),
            _ => return Err("unknown ATP effect state".into()),
        };
        out.insert(
            key,
            PersistedEffectRecord {
                key,
                kind,
                reserved_bytes,
                state,
            },
        );
    }
    Ok(out)
}

fn encode_receipt_line(r: &PersistedAtpImportReceipt) -> String {
    let tx_id_raw = r.tx_id.as_internal_object_id();
    let head_raw = r.source_head.as_internal_object_id();
    let fmt_str = match r.object_format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let join_oids = |list: &[GitOid]| -> String {
        list.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let join_u32 = |list: &[u32]| -> String {
        list.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let winner_str = r
        .winning_path
        .map_or_else(|| "none".to_owned(), |p| p.to_string());
    let fb_str = match r.controller_fallback {
        None => "none",
        Some(FallbackTrigger::EvidenceGap) => "evidence_gap",
        Some(FallbackTrigger::SupportFailure) => "support_failure",
        Some(FallbackTrigger::RegimeAlarm) => "regime_alarm",
        Some(FallbackTrigger::NumericBoundViolation) => "numeric_bound",
        Some(FallbackTrigger::StaleWindow) => "stale_window",
    };
    let tel_hex = r
        .telemetry_evidence_digest
        .map_or_else(|| "none".to_owned(), |d| lowercase_hex(&d));
    format!(
        "v1\t{}:{}\t{}\t{}:{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        tx_id_raw.algorithm().code_point(),
        lowercase_hex(tx_id_raw.digest().as_bytes()),
        fmt_str,
        head_raw.algorithm().code_point(),
        lowercase_hex(head_raw.digest().as_bytes()),
        lowercase_hex(&r.manifest_digest),
        r.reference_count,
        join_oids(&r.staged_oids),
        join_oids(&r.reused_oids),
        join_oids(&r.closure_oids),
        r.plan_kind,
        join_u32(&r.started_paths),
        join_u32(&r.policy_rejected_paths),
        winner_str,
        join_u32(&r.drained_loser_paths),
        r.winning_rtt_micros,
        r.loser_drain_micros,
        r.actor_settled_effects,
        fb_str,
        r.cache_hits,
        r.cache_writes,
        r.wire_bytes_len,
        tel_hex,
    )
}

fn read_receipts_file(path: &Path) -> Result<BTreeMap<String, PersistedAtpImportReceipt>, String> {
    let Some(text) = read_regular_bounded(path)? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 22 || cols[0] != "v1" {
            return Err("corrupt ATP receipt store line".into());
        }
        let tx_id = parse_tx_id(cols[1])?;
        let object_format = match cols[2] {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            _ => return Err("bad object_format".into()),
        };
        let source_head = parse_head_id(cols[3])?;
        let manifest_digest: [u8; 32] = decode_hex(cols[4])?
            .try_into()
            .map_err(|_| "bad manifest_digest")?;
        let reference_count: usize = cols[5].parse().map_err(|_| "bad reference_count")?;
        let staged_oids = parse_oid_list(object_format, cols[6])?;
        let reused_oids = parse_oid_list(object_format, cols[7])?;
        let closure_oids = parse_oid_list(object_format, cols[8])?;
        let plan_kind = cols[9].to_owned();
        let started_paths = parse_u32_list(cols[10])?;
        let policy_rejected_paths = parse_u32_list(cols[11])?;
        let winning_path = if cols[12] == "none" {
            None
        } else {
            Some(cols[12].parse::<u32>().map_err(|_| "bad winning_path")?)
        };
        let drained_loser_paths = parse_u32_list(cols[13])?;
        let winning_rtt_micros: u64 = cols[14].parse().map_err(|_| "bad winning_rtt_micros")?;
        let loser_drain_micros: u64 = cols[15].parse().map_err(|_| "bad loser_drain_micros")?;
        let actor_settled_effects: usize =
            cols[16].parse().map_err(|_| "bad actor_settled_effects")?;
        let controller_fallback = match cols[17] {
            "none" => None,
            "evidence_gap" => Some(FallbackTrigger::EvidenceGap),
            "support_failure" => Some(FallbackTrigger::SupportFailure),
            "regime_alarm" => Some(FallbackTrigger::RegimeAlarm),
            "numeric_bound" => Some(FallbackTrigger::NumericBoundViolation),
            "stale_window" => Some(FallbackTrigger::StaleWindow),
            _ => return Err("bad controller_fallback".into()),
        };
        let cache_hits: usize = cols[18].parse().map_err(|_| "bad cache_hits")?;
        let cache_writes: usize = cols[19].parse().map_err(|_| "bad cache_writes")?;
        let wire_bytes_len: usize = cols[20].parse().map_err(|_| "bad wire_bytes_len")?;
        let telemetry_evidence_digest = if cols[21] == "none" {
            None
        } else {
            Some(
                decode_hex(cols[21])?
                    .try_into()
                    .map_err(|_| "bad telemetry digest")?,
            )
        };
        let key = tx_id_hex(&tx_id);
        out.insert(
            key,
            PersistedAtpImportReceipt {
                tx_id,
                object_format,
                source_head,
                manifest_digest,
                reference_count,
                staged_oids,
                reused_oids,
                closure_oids,
                plan_kind,
                started_paths,
                policy_rejected_paths,
                winning_path,
                drained_loser_paths,
                winning_rtt_micros,
                loser_drain_micros,
                actor_settled_effects,
                controller_fallback,
                cache_hits,
                cache_writes,
                wire_bytes_len,
                telemetry_evidence_digest,
            },
        );
    }
    Ok(out)
}

fn tx_id_hex(tx_id: &TxId) -> String {
    let raw = tx_id.as_internal_object_id();
    format!(
        "{}:{}",
        raw.algorithm().code_point(),
        lowercase_hex(raw.digest().as_bytes())
    )
}

fn parse_tx_id(raw: &str) -> Result<TxId, String> {
    let (alg_s, hex_s) = raw.split_once(':').ok_or("bad tx_id")?;
    let alg = DigestAlgorithmId::try_new(alg_s.parse::<u16>().map_err(|_| "bad tx alg")?)
        .map_err(|_| "invalid tx alg")?;
    let bytes = decode_hex(hex_s)?;
    let digest = DigestBytes::try_new(&bytes).map_err(|_| "bad tx digest")?;
    Ok(TxId::from_digest(alg, CANONICAL_CODEC_VERSION, digest))
}

fn parse_head_id(raw: &str) -> Result<RepositoryAuthorityHeadId, String> {
    let (alg_s, hex_s) = raw.split_once(':').ok_or("bad head_id")?;
    let alg = DigestAlgorithmId::try_new(alg_s.parse::<u16>().map_err(|_| "bad head alg")?)
        .map_err(|_| "invalid head alg")?;
    let bytes = decode_hex(hex_s)?;
    let digest = DigestBytes::try_new(&bytes).map_err(|_| "bad head digest")?;
    let id = InternalObjectId::new(
        alg,
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(id).map_err(|_| "bad head id".into())
}

fn parse_oid_list(format: GitHashAlgorithm, raw: &str) -> Result<Vec<GitOid>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for token in raw.split(',') {
        let oid = match format {
            GitHashAlgorithm::Sha1 => {
                let bytes: [u8; 20] = decode_hex(token)?.try_into().map_err(|_| "bad sha1 oid")?;
                GitOid::Sha1(GitOidSha1::from_bytes(bytes))
            }
            GitHashAlgorithm::Sha256 => {
                let bytes: [u8; 32] = decode_hex(token)?
                    .try_into()
                    .map_err(|_| "bad sha256 oid")?;
                GitOid::Sha256(GitOidSha256::from_bytes(bytes))
            }
        };
        out.push(oid);
    }
    Ok(out)
}

fn parse_u32_list(raw: &str) -> Result<Vec<u32>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(|s| s.parse::<u32>().map_err(|_| "bad u32 list".to_owned()))
        .collect()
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
                "ATP broker path {} is not a directory",
                dir.display()
            ));
        }
        return Ok(());
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create ATP broker dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn acquire_sidecar_lock(path: &Path) -> Result<LockGuard, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err("ATP broker lock slot must be a regular file".into());
        }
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
        .map_err(|e| format!("cannot open ATP broker lock {}: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("cannot acquire ATP broker lock {}: {e}", path.display()))?;
    Ok(LockGuard(file))
}

#[cfg(unix)]
const fn libc_o_nofollow_cloexec() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0x20000 | 0x80000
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
        return Err(format!("ATP broker file {} is not regular", path.display()));
    }
    if meta.len() > MAX_STORE_BYTES as u64 {
        return Err("ATP broker file exceeds 32 MiB ceiling".into());
    }
    let mut file = crate::bounded_file::open_readonly(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_STORE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        return Err("ATP broker file exceeds 32 MiB ceiling".into());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "ATP broker file contains invalid UTF-8".into())
}

fn atomic_write_private(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("broker"),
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
    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot replace {}: {err}", target.display()));
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or("invalid hex")?;
        let lo = hex_nibble(pair[1]).ok_or("invalid hex")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
