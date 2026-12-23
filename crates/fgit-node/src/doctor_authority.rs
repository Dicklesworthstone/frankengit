//! Bounded read-only authority verification for `fg doctor`
//! (`frankengit-doctor-damaged-store-00ziy`).
//!
//! Authenticating `RepositoryAuthorityHead` alone does not prove the immutable
//! bodies referenced by that head (configuration, hidden-ref policy, current
//! ref state, latest decision batches, and latest permitted object closures)
//! can be read to serve a clone, nor does it prove the underlying database
//! B-trees are structurally intact.
//!
//! This module follows the authenticated head within explicit printed bounds,
//! runs `PRAGMA quick_check(16)` through `fgit-authority-fsqlite`'s closed
//! statement set, inspects unclean-WAL and open-migration-repair markers
//! strictly read-only, and reports every observed damage by kind, impact, and
//! operator next step.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use fgit_admission::{
    CanonicalRefState, PermittedObjectClosure, object_closure_root, ref_state_root,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ImmutableRead, read_hidden_ref_policy_async,
    read_repository_incarnation_configuration_async,
};
use fgit_codec::{DecodeLimits, decode_body};
use fgit_types::Digest;

use crate::{
    ADMISSION_CLOSURE_KEY_PREFIX, ADMISSION_REF_STATE_KEY_PREFIX, AUTHORITY_DATABASE_FILE,
    NodeRequestContext, OneNode, OutcomeCheckpointHealthSnapshot, admission_immutable_key,
    capsule_history, repository_commit_id, require_authenticated_head_layout,
};

/// Maximum number of canonical refs verified per `fg doctor` invocation.
pub const DOCTOR_MAX_VERIFIED_REFS: usize = 65_536;

/// Maximum number of recent decision/checkpoint history steps walked per
/// `fg doctor` invocation.
pub const DOCTOR_MAX_OUTCOME_BATCHES: usize = 16;

/// Maximum number of `PRAGMA quick_check` errors collected per invocation
/// (pinned to `integrity.quick_check` in `fgit-authority-fsqlite`).
pub const DOCTOR_DB_INTEGRITY_MAX_ERRORS: usize = 16;

/// Size in bytes of an empty SQLite/FrankenSQLite WAL header (no frames).
const EMPTY_WAL_HEADER_BYTES: u64 = 32;

/// Sidecar suffix written by `fsqlite` when open-time migration repair copies
/// the original database before mutating it.
const PRE_MIGRATION_BACKUP_SUFFIX: &str = ".pre-migration-bak";

/// Sidecar suffix written by `fsqlite` recording whether open-time migration
/// applied any repairs.
const MIGRATION_MARKER_SUFFIX: &str = ".fsqlite-migration-state";

/// Maximum migration-state marker size inspected by `fg doctor`.
const MAX_MIGRATION_MARKER_BYTES: u64 = 64 * 1024;

/// Classification of canonical authority damage observed by `fg doctor`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DoctorAuthorityDamageKind {
    /// `PRAGMA quick_check(16)` reported database structural/constraint damage
    /// or failed to execute against the authority database.
    DatabaseIntegrity,
    /// The repository configuration body named by `head.configuration_root`
    /// could not be read, decoded, or matched to the authenticated head.
    Configuration,
    /// The hidden-ref policy body named by `configuration.policy_root` could
    /// not be read or verified.
    HiddenRefPolicy,
    /// The canonical ref-state body named by `head.ref_root` could not be
    /// read, failed root-digest verification, or carried invalid ref targets.
    RefState,
    /// One or more latest decision/checkpoint history batches could not be
    /// read or failed verification against `head.latest_committed_rcr_id`.
    LatestOutcomes,
    /// A permitted object-closure body referenced by a recent committed RCR
    /// could not be read or failed root-digest verification.
    ObjectClosure,
    /// The newest acknowledged outcome checkpoint or its retained leaves are
    /// missing or corrupt.
    OutcomeCheckpoint,
}

impl DoctorAuthorityDamageKind {
    /// Stable lowercase identifier for human and structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatabaseIntegrity => "database_integrity",
            Self::Configuration => "configuration",
            Self::HiddenRefPolicy => "hidden_ref_policy",
            Self::RefState => "ref_state",
            Self::LatestOutcomes => "latest_outcomes",
            Self::ObjectClosure => "object_closure",
            Self::OutcomeCheckpoint => "outcome_checkpoint",
        }
    }

    /// Stable machine finding code emitted by `fg doctor --json`.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::DatabaseIntegrity => "FG_DOCTOR_DB_INTEGRITY_FAILED",
            Self::Configuration => "FG_DOCTOR_CONFIG_UNREADABLE",
            Self::HiddenRefPolicy => "FG_DOCTOR_HIDDEN_REF_POLICY_UNREADABLE",
            Self::RefState => "FG_DOCTOR_REF_STATE_UNREADABLE",
            Self::LatestOutcomes => "FG_DOCTOR_LATEST_OUTCOMES_UNREADABLE",
            Self::ObjectClosure => "FG_DOCTOR_OBJECT_CLOSURE_UNREADABLE",
            Self::OutcomeCheckpoint => "FG_DOCTOR_OUTCOME_CHECKPOINT_CORRUPT",
        }
    }

    /// Operator-facing statement of which repository operations this damage breaks.
    #[must_use]
    pub const fn affects(self) -> &'static str {
        match self {
            Self::DatabaseIntegrity => {
                "all repository reads and writes (authority database B-tree or row integrity)"
            }
            Self::Configuration => {
                "opening, cloning, fetching, and pushing to the repository (configuration root)"
            }
            Self::HiddenRefPolicy => {
                "clones, fetches, and ref advertisement visibility (`git clone`, `fg refs`)"
            }
            Self::RefState => {
                "clones, fetches, pushes, and reference listing (`git clone`, `fg refs`)"
            }
            Self::LatestOutcomes => {
                "clones, pushes, admission materialization, and outcome history replay"
            }
            Self::ObjectClosure => {
                "clones and fetches (`git clone` object visibility closure verification)"
            }
            Self::OutcomeCheckpoint => "outcome checkpoint continuity and bounded history replay",
        }
    }

    /// Concrete operator next step naming restore or repair action.
    #[must_use]
    pub const fn next_step(self) -> &'static str {
        match self {
            Self::DatabaseIntegrity => {
                "Do not serve or mutate the damaged authority.fsqlite in place; restore the repository from the latest verified backup (`fg backup restore` / verified pre-crash snapshot), or inspect a scratch copy with `--allow-open-repair` only for forensic recovery."
            }
            Self::Configuration => {
                "Restore `authority.fsqlite` and its companion `-wal`/`-shm` files from the latest verified backup; canonical configuration cannot be reconstructed from derived state."
            }
            Self::HiddenRefPolicy => {
                "Restore `authority.fsqlite` from the latest verified backup so the canonical hidden-ref policy body named by the head is intact before serving."
            }
            Self::RefState => {
                "Restore the repository authority store (`authority.fsqlite` + companions) from the latest verified backup; missing or corrupt canonical ref-state bodies prevent clones and pushes."
            }
            Self::LatestOutcomes => {
                "Restore the repository authority store from the latest verified backup without rolling back the authority head; recent decision-batch bodies are missing or corrupt."
            }
            Self::ObjectClosure => {
                "Restore the repository authority store from the latest verified backup; missing or corrupt permitted-object-closure bodies prevent `git clone` from verifying visible objects."
            }
            Self::OutcomeCheckpoint => {
                "Do not roll back to an older checkpoint root; restore verified checkpoint/leaf custody from the latest verified backup or run RaptorQ repair (`fg repair`) before resuming checkpoint publication."
            }
        }
    }
}

/// One concrete authority damage finding collected by `fg doctor`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DoctorAuthorityDamage {
    /// Classification of the unreadable or corrupt canonical component.
    pub kind: DoctorAuthorityDamageKind,
    /// Typed failure detail observed while reading or verifying the component.
    pub detail: String,
}

impl DoctorAuthorityDamage {
    /// Stable JSON finding code for this damage.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        self.kind.stable_code()
    }

    /// What repository operations this damage affects.
    #[must_use]
    pub const fn affects(&self) -> &'static str {
        self.kind.affects()
    }

    /// Concrete next step for the operator.
    #[must_use]
    pub const fn next_step(&self) -> &'static str {
        self.kind.next_step()
    }
}

/// Bounded verification summary attached to [`crate::DoctorReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DoctorAuthorityChecks {
    /// Whether this doctor invocation opened the authority store strictly
    /// read-only without permitting DDL, WAL recovery, or migration repair.
    pub read_only_open: bool,
    /// Whether opening the authority store during this invocation applied
    /// `fsqlite` open-time migration repairs (only possible when opt-in
    /// writable/repair open was requested).
    pub open_repaired_database: bool,
    /// Optional detail describing repairs applied during open.
    pub open_repair_summary: Option<String>,
    /// Whether `<storage-root>/authority.fsqlite.pre-migration-bak` exists on
    /// disk (from this open or an earlier one).
    pub pre_migration_backup_present: bool,
    /// Path to `authority.fsqlite.pre-migration-bak` if present on disk.
    pub pre_migration_backup_path: Option<String>,
    /// Whether uncheckpointed WAL frames (> 32 bytes) or a non-empty rollback
    /// journal were present on disk (signaling an unclean stop or active write).
    pub unclean_wal_detected: bool,
    /// Observed size in bytes of `authority.fsqlite-wal` (or journal if larger).
    pub unclean_wal_bytes: u64,
    /// Whether `PRAGMA quick_check(16)` ran.
    pub db_integrity_checked: bool,
    /// Maximum number of `PRAGMA quick_check` errors requested.
    pub db_integrity_error_bound: usize,
    /// Integrity error strings returned by `PRAGMA quick_check(16)`.
    pub db_integrity_errors: Vec<String>,
    /// Whether `head.configuration_root` decoded and matched the head.
    pub configuration_verified: bool,
    /// Canonical root layout selected by the authenticated head's configuration
    /// (`None` only when configuration could not be read).
    pub root_layout: Option<fgit_types::RootLayoutVersion>,
    /// Whether `configuration.policy_root` (when present) decoded cleanly.
    pub hidden_ref_policy_verified: bool,
    /// Whether `head.ref_root` decoded, matched its canonical root digest, and
    /// had valid ref OID domains up to `refs_bound`.
    pub ref_state_verified: bool,
    /// Total ref count in the decoded canonical ref state (0 if unreadable).
    pub refs_total: usize,
    /// Number of refs checked up to `refs_bound`.
    pub refs_verified: usize,
    /// Configured upper bound on refs verified per invocation.
    pub refs_bound: usize,
    /// Whether `refs_total > refs_bound`.
    pub refs_bound_hit: bool,
    /// Number of decision/checkpoint history steps verified.
    pub outcome_batches_verified: usize,
    /// Configured upper bound on recent history steps walked per invocation.
    pub outcome_batches_bound: usize,
    /// Whether the history walk stopped at `outcome_batches_bound` before
    /// reaching genesis.
    pub outcome_batches_bound_hit: bool,
    /// Number of unique permitted object-closure bodies verified.
    pub object_closures_verified: usize,
    /// Whether the bounded history walk reached genesis.
    pub reached_genesis: bool,
    /// Wall-clock milliseconds spent executing the bounded authority checks.
    pub elapsed_ms: u64,
    /// Error observed when probing directory `sync_all()` on `storage_root`
    /// (`None` when directory sync succeeded). Never treated as full durability.
    pub directory_sync_error: Option<String>,
    /// Every authority damage finding observed during this check.
    pub damages: Vec<DoctorAuthorityDamage>,
}

impl DoctorAuthorityChecks {
    /// Returns `true` when zero authority damage findings were observed.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.damages.is_empty()
    }

    /// Records that opening the authority database during this invocation
    /// triggered an `fsqlite` open-time migration repair.
    pub fn mark_open_repaired_database(
        &mut self,
        backup_path: Option<String>,
        summary: Option<String>,
    ) {
        self.open_repaired_database = true;
        self.open_repair_summary = summary;
        if let Some(path) = backup_path {
            self.pre_migration_backup_present = true;
            self.pre_migration_backup_path = Some(path);
        }
    }
}

/// Read-only snapshot of `fsqlite` migration-repair sidecar state captured
/// before a writable/repair open so `fg doctor` can prove whether opening the
/// store repaired the database (`DELIVER 5`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityOpenRepairSnapshot {
    backup_path: PathBuf,
    backup_exists: bool,
    backup_len: Option<u64>,
    backup_modified: Option<SystemTime>,
    marker_bytes: Option<Vec<u8>>,
}

/// Captures read-only metadata of `authority.fsqlite.pre-migration-bak` and
/// `authority.fsqlite.fsqlite-migration-state` before opening the database.
#[must_use]
pub fn snapshot_authority_repair_markers(storage_root: &Path) -> AuthorityOpenRepairSnapshot {
    let backup_path = authority_sidecar_path(storage_root, PRE_MIGRATION_BACKUP_SUFFIX);
    let (backup_exists, backup_len, backup_modified) = match fs::metadata(&backup_path) {
        Ok(meta) => (true, Some(meta.len()), meta.modified().ok()),
        Err(_) => (false, None, None),
    };
    let marker_path = authority_sidecar_path(storage_root, MIGRATION_MARKER_SUFFIX);
    let marker_bytes = read_bounded_bytes(&marker_path, MAX_MIGRATION_MARKER_BYTES);
    AuthorityOpenRepairSnapshot {
        backup_path,
        backup_exists,
        backup_len,
        backup_modified,
        marker_bytes,
    }
}

/// Compares post-open sidecar state against `before` and returns
/// `Some((backup_path, detail))` when opening the database triggered `fsqlite`
/// migration repairs.
#[must_use]
pub fn detect_open_repair_change(
    before: &AuthorityOpenRepairSnapshot,
    storage_root: &Path,
) -> Option<(Option<String>, String)> {
    let after = snapshot_authority_repair_markers(storage_root);
    let backup_changed = after.backup_exists
        && (!before.backup_exists
            || after.backup_len != before.backup_len
            || after.backup_modified != before.backup_modified);
    let marker_repairs = after
        .marker_bytes
        .as_deref()
        .and_then(extract_non_empty_repairs_applied);
    let marker_changed_with_repairs =
        marker_repairs.is_some() && after.marker_bytes != before.marker_bytes;

    if !backup_changed && !marker_changed_with_repairs {
        return None;
    }
    let backup_display = after
        .backup_exists
        .then(|| after.backup_path.display().to_string());
    let detail = match (marker_repairs, &backup_display) {
        (Some(repairs), Some(path)) => format!(
            "open applied fsqlite migration repairs ({repairs}); original database preserved at {path}"
        ),
        (Some(repairs), None) => format!("open applied fsqlite migration repairs ({repairs})"),
        (None, Some(path)) => {
            format!("open applied fsqlite migration repairs; original database preserved at {path}")
        }
        (None, None) => "open applied fsqlite migration repairs".to_owned(),
    };
    Some((backup_display, detail))
}

fn authority_sidecar_path(storage_root: &Path, suffix: &str) -> PathBuf {
    let mut name = String::from(AUTHORITY_DATABASE_FILE);
    name.push_str(suffix);
    storage_root.join(name)
}

fn read_bounded_bytes(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    fs::read(path).ok()
}

/// Extracts the JSON array contents of `"repairs_applied": [...]` from
/// `authority.fsqlite.fsqlite-migration-state` when non-empty.
fn extract_non_empty_repairs_applied(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let key_idx = text.find("\"repairs_applied\"")?;
    let rest = &text[key_idx + "\"repairs_applied\"".len()..];
    let open = rest.find('[')?;
    let after_open = &rest[open + 1..];
    let close = after_open.find(']')?;
    let inner = after_open[..close].trim();
    if inner.is_empty() {
        return None;
    }
    let cleaned: String = inner
        .split(',')
        .map(|item| item.trim().trim_matches('"'))
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    (!cleaned.is_empty()).then_some(cleaned)
}

fn inspect_unclean_wal(storage_root: &Path) -> (bool, u64) {
    let wal_path = authority_sidecar_path(storage_root, "-wal");
    let wal_bytes = fs::metadata(&wal_path).map_or(0, |meta| meta.len());
    let journal_path = authority_sidecar_path(storage_root, "-journal");
    let journal_bytes = fs::metadata(&journal_path).map_or(0, |meta| meta.len());
    if wal_bytes > EMPTY_WAL_HEADER_BYTES {
        (true, wal_bytes)
    } else if journal_bytes > 0 {
        (true, journal_bytes)
    } else {
        (false, wal_bytes)
    }
}

impl OneNode {
    /// Runs bounded authority verification following `authority_head` to
    /// configuration, hidden-ref policy, current ref state, latest decision
    /// batches, latest object closures, and `PRAGMA quick_check(16)`.
    pub(crate) async fn inspect_doctor_authority_in(
        &self,
        request: &NodeRequestContext,
        authority_head: &AuthenticatedHead,
        outcome_checkpoint_health: &OutcomeCheckpointHealthSnapshot,
    ) -> DoctorAuthorityChecks {
        let started = Instant::now();
        let (unclean_wal_detected, unclean_wal_bytes) = inspect_unclean_wal(&self.storage_root);
        let backup_path = authority_sidecar_path(&self.storage_root, PRE_MIGRATION_BACKUP_SUFFIX);
        let (pre_migration_backup_present, pre_migration_backup_path) = if backup_path.exists() {
            (true, Some(backup_path.display().to_string()))
        } else {
            (false, None)
        };
        let directory_sync_error =
            crate::durable_fs::probe_directory_sync(&self.storage_root).err();

        let mut checks = DoctorAuthorityChecks {
            read_only_open: self.read_only_open,
            open_repaired_database: false,
            open_repair_summary: None,
            pre_migration_backup_present,
            pre_migration_backup_path,
            unclean_wal_detected,
            unclean_wal_bytes,
            db_integrity_checked: true,
            db_integrity_error_bound: DOCTOR_DB_INTEGRITY_MAX_ERRORS,
            db_integrity_errors: Vec::new(),
            configuration_verified: false,
            root_layout: None,
            hidden_ref_policy_verified: false,
            ref_state_verified: false,
            refs_total: 0,
            refs_verified: 0,
            refs_bound: DOCTOR_MAX_VERIFIED_REFS,
            refs_bound_hit: false,
            outcome_batches_verified: 0,
            outcome_batches_bound: DOCTOR_MAX_OUTCOME_BATCHES,
            outcome_batches_bound_hit: false,
            object_closures_verified: 0,
            reached_genesis: false,
            elapsed_ms: 0,
            directory_sync_error,
            damages: Vec::new(),
        };

        // 1. Bounded database structural & constraint check (`PRAGMA quick_check(16)`).
        match self
            .authority
            .integrity_quick_check(request.authority())
            .await
        {
            Ok(errors) if errors.is_empty() => {}
            Ok(errors) => {
                let detail = errors.join("; ");
                checks.db_integrity_errors = errors;
                checks.damages.push(DoctorAuthorityDamage {
                    kind: DoctorAuthorityDamageKind::DatabaseIntegrity,
                    detail,
                });
            }
            Err(error) => {
                let detail = error.to_string();
                checks.db_integrity_errors.push(detail.clone());
                checks.damages.push(DoctorAuthorityDamage {
                    kind: DoctorAuthorityDamageKind::DatabaseIntegrity,
                    detail,
                });
            }
        }

        // 2. Decode head body and follow `head.configuration_root` + optional `policy_root`.
        let head = match authority_head.body() {
            Ok(body) => body,
            Err(error) => {
                checks.damages.push(DoctorAuthorityDamage {
                    kind: DoctorAuthorityDamageKind::Configuration,
                    detail: format!("failed to decode authenticated authority head body: {error}"),
                });
                checks.elapsed_ms =
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                return checks;
            }
        };

        let resolved_layout = match read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &head.configuration_root,
        )
        .await
        {
            Ok(config) => {
                let mut config_ok = true;
                if let Err(layout_err) = require_authenticated_head_layout(config.root_layout) {
                    config_ok = false;
                    checks.damages.push(DoctorAuthorityDamage {
                        kind: DoctorAuthorityDamageKind::Configuration,
                        detail: format!("unsupported authenticated root layout: {layout_err}"),
                    });
                }
                if config.object_format != self.object_format() {
                    config_ok = false;
                    checks.damages.push(DoctorAuthorityDamage {
                        kind: DoctorAuthorityDamageKind::Configuration,
                        detail: format!(
                            "configuration object format {} disagrees with opened repository format {}",
                            config.object_format.as_str(),
                            self.object_format().as_str()
                        ),
                    });
                }
                if config.repository_incarnation_id != self.repository_incarnation_id() {
                    config_ok = false;
                    checks.damages.push(DoctorAuthorityDamage {
                        kind: DoctorAuthorityDamageKind::Configuration,
                        detail: format!(
                            "configuration incarnation {} disagrees with opened repository incarnation {}",
                            config.repository_incarnation_id,
                            self.repository_incarnation_id()
                        ),
                    });
                }
                checks.configuration_verified = config_ok;

                if let Some(policy_root) = config.policy_root {
                    match read_hidden_ref_policy_async(
                        &self.authority,
                        request.authority(),
                        &policy_root,
                    )
                    .await
                    {
                        Ok(_) => checks.hidden_ref_policy_verified = true,
                        Err(error) => {
                            checks.damages.push(DoctorAuthorityDamage {
                                kind: DoctorAuthorityDamageKind::HiddenRefPolicy,
                                detail: format!(
                                    "hidden-ref policy body for policy_root {policy_root} could not be read: {error}"
                                ),
                            });
                        }
                    }
                } else {
                    checks.hidden_ref_policy_verified = true;
                }
                Some(config.root_layout)
            }
            Err(error) => {
                checks.damages.push(DoctorAuthorityDamage {
                    kind: DoctorAuthorityDamageKind::Configuration,
                    detail: format!(
                        "configuration body for configuration_root {} could not be read: {error}",
                        head.configuration_root
                    ),
                });
                None
            }
        };

        // 3. Follow `head.ref_root` to canonical ref state and verify bounded ref set.
        checks.root_layout = resolved_layout;
        let mut refs_non_empty = false;
        if let Some(root_layout) = resolved_layout {
            match admission_immutable_key(
                ADMISSION_REF_STATE_KEY_PREFIX,
                self.repository_id(),
                head.ref_root,
            ) {
                Err(error) => {
                    checks.damages.push(DoctorAuthorityDamage {
                        kind: DoctorAuthorityDamageKind::RefState,
                        detail: format!("failed to derive ref-state key: {error}"),
                    });
                }
                Ok(key) => match AsyncAuthorityStore::read_immutable(
                    &self.authority,
                    request.authority(),
                    &key,
                )
                .await
                {
                    Ok(ImmutableRead::Present(frame)) => {
                        match decode_body::<CanonicalRefState>(&frame, DecodeLimits::DEFAULT) {
                            Ok(state) => match ref_state_root(root_layout, &state) {
                                Ok(computed) if computed == head.ref_root => {
                                    let total = state.refs().len();
                                    refs_non_empty = total > 0;
                                    checks.refs_total = total;
                                    checks.refs_bound_hit = total > DOCTOR_MAX_VERIFIED_REFS;
                                    let mut domain_mismatch: Option<String> = None;
                                    let mut checked = 0usize;
                                    for (ref_name, oid) in
                                        state.refs().iter().take(DOCTOR_MAX_VERIFIED_REFS)
                                    {
                                        if oid.algorithm() != self.object_format() {
                                            domain_mismatch = Some(format!(
                                                "ref {} points to {} OID in a {} repository",
                                                String::from_utf8_lossy(ref_name.as_bytes()),
                                                oid.algorithm().as_str(),
                                                self.object_format().as_str()
                                            ));
                                            break;
                                        }
                                        checked += 1;
                                    }
                                    checks.refs_verified = checked;
                                    if let Some(detail) = domain_mismatch {
                                        checks.damages.push(DoctorAuthorityDamage {
                                            kind: DoctorAuthorityDamageKind::RefState,
                                            detail,
                                        });
                                    } else {
                                        checks.ref_state_verified = true;
                                    }
                                }
                                Ok(computed) => {
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::RefState,
                                        detail: format!(
                                            "ref-state body root digest {computed} disagrees with authenticated head.ref_root {}",
                                            head.ref_root
                                        ),
                                    });
                                }
                                Err(error) => {
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::RefState,
                                        detail: format!(
                                            "failed to recompute canonical ref-state root: {error:?}"
                                        ),
                                    });
                                }
                            },
                            Err(error) => {
                                checks.damages.push(DoctorAuthorityDamage {
                                    kind: DoctorAuthorityDamageKind::RefState,
                                    detail: format!(
                                        "ref-state body for ref_root {} failed canonical decode: {error}",
                                        head.ref_root
                                    ),
                                });
                            }
                        }
                    }
                    Ok(ImmutableRead::Absent) => {
                        checks.damages.push(DoctorAuthorityDamage {
                            kind: DoctorAuthorityDamageKind::RefState,
                            detail: format!(
                                "ref-state body absent for authenticated head.ref_root {}",
                                head.ref_root
                            ),
                        });
                    }
                    Err(error) => {
                        checks.damages.push(DoctorAuthorityDamage {
                            kind: DoctorAuthorityDamageKind::RefState,
                            detail: format!(
                                "ref-state body unreadable for authenticated head.ref_root {}: {error}",
                                head.ref_root
                            ),
                        });
                    }
                },
            }
        }

        // 4. Follow latest outcomes & recent permitted object closures within bounded steps.
        let mut successor = head.clone();
        let mut walked = 0usize;
        let mut latest_rcr_checked = false;
        let mut verified_closures: BTreeSet<Digest> = BTreeSet::new();
        let is_cancelled = || !request.is_live();
        let mut outcome_walk_failed = false;

        for _step in 0..DOCTOR_MAX_OUTCOME_BATCHES {
            match capsule_history::predecessor_in(
                &self.authority,
                request.authority(),
                &successor,
                &mut walked,
                &is_cancelled,
            )
            .await
            {
                Ok(capsule_history::HistoryStep::Genesis) => {
                    checks.reached_genesis = true;
                    if !latest_rcr_checked
                        && (head.latest_committed_rcr_id.is_some() || refs_non_empty)
                    {
                        outcome_walk_failed = true;
                        checks.damages.push(DoctorAuthorityDamage {
                            kind: DoctorAuthorityDamageKind::LatestOutcomes,
                            detail: "reached genesis without finding the committed RCR backing the current head/refs".to_owned(),
                        });
                    }
                    break;
                }
                Ok(capsule_history::HistoryStep::Checkpoint { predecessor, .. }) => {
                    checks.outcome_batches_verified += 1;
                    successor = predecessor.body().clone();
                }
                Ok(capsule_history::HistoryStep::Decision { predecessor, batch }) => {
                    checks.outcome_batches_verified += 1;
                    if !latest_rcr_checked && let Some(record) = batch.committed_rcrs.last() {
                        match repository_commit_id(record) {
                            Ok(record_id) => {
                                if head.latest_committed_rcr_id != Some(record_id) {
                                    outcome_walk_failed = true;
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::LatestOutcomes,
                                        detail: format!(
                                            "latest committed RCR {record_id} disagrees with head.latest_committed_rcr_id {:?}",
                                            head.latest_committed_rcr_id
                                        ),
                                    });
                                } else if record.repository_id != head.repository_id {
                                    outcome_walk_failed = true;
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::LatestOutcomes,
                                        detail: "latest committed RCR repository_id disagrees with authority head".to_owned(),
                                    });
                                } else if record.resulting_ref_root != head.ref_root {
                                    outcome_walk_failed = true;
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::LatestOutcomes,
                                        detail: format!(
                                            "latest committed RCR resulting_ref_root {} disagrees with head.ref_root {}",
                                            record.resulting_ref_root, head.ref_root
                                        ),
                                    });
                                }
                            }
                            Err(error) => {
                                outcome_walk_failed = true;
                                checks.damages.push(DoctorAuthorityDamage {
                                    kind: DoctorAuthorityDamageKind::LatestOutcomes,
                                    detail: format!(
                                        "failed to compute identity of latest committed RCR: {error}"
                                    ),
                                });
                            }
                        }
                        latest_rcr_checked = true;
                    }

                    if let Some(root_layout) = resolved_layout {
                        for record in &batch.committed_rcrs {
                            if verified_closures.len() >= DOCTOR_MAX_OUTCOME_BATCHES {
                                break;
                            }
                            let closure_root = record.object_closure_root;
                            if !verified_closures.insert(closure_root) {
                                continue;
                            }
                            match admission_immutable_key(
                                ADMISSION_CLOSURE_KEY_PREFIX,
                                self.repository_id(),
                                closure_root,
                            ) {
                                Err(error) => {
                                    checks.damages.push(DoctorAuthorityDamage {
                                        kind: DoctorAuthorityDamageKind::ObjectClosure,
                                        detail: format!(
                                            "failed to derive object-closure key for {closure_root}: {error}"
                                        ),
                                    });
                                }
                                Ok(key) => match AsyncAuthorityStore::read_immutable(
                                    &self.authority,
                                    request.authority(),
                                    &key,
                                )
                                .await
                                {
                                    Ok(ImmutableRead::Present(frame)) => {
                                        match decode_body::<PermittedObjectClosure>(
                                            &frame,
                                            DecodeLimits::DEFAULT,
                                        ) {
                                            Ok(closure) => {
                                                match object_closure_root(root_layout, &closure) {
                                                    Ok(computed) if computed == closure_root => {
                                                        checks.object_closures_verified += 1;
                                                    }
                                                    Ok(computed) => {
                                                        checks.damages.push(DoctorAuthorityDamage {
                                                            kind: DoctorAuthorityDamageKind::ObjectClosure,
                                                            detail: format!(
                                                                "object-closure body root {computed} disagrees with committed RCR closure root {closure_root}"
                                                            ),
                                                        });
                                                    }
                                                    Err(error) => {
                                                        checks.damages.push(DoctorAuthorityDamage {
                                                            kind: DoctorAuthorityDamageKind::ObjectClosure,
                                                            detail: format!(
                                                                "failed to recompute object-closure root {closure_root}: {error:?}"
                                                            ),
                                                        });
                                                    }
                                                }
                                            }
                                            Err(error) => {
                                                checks.damages.push(DoctorAuthorityDamage {
                                                    kind: DoctorAuthorityDamageKind::ObjectClosure,
                                                    detail: format!(
                                                        "object-closure body {closure_root} failed canonical decode: {error}"
                                                    ),
                                                });
                                            }
                                        }
                                    }
                                    Ok(ImmutableRead::Absent) => {
                                        checks.damages.push(DoctorAuthorityDamage {
                                            kind: DoctorAuthorityDamageKind::ObjectClosure,
                                            detail: format!(
                                                "object-closure body absent for committed RCR closure root {closure_root}"
                                            ),
                                        });
                                    }
                                    Err(error) => {
                                        checks.damages.push(DoctorAuthorityDamage {
                                            kind: DoctorAuthorityDamageKind::ObjectClosure,
                                            detail: format!(
                                                "object-closure body unreadable for committed RCR closure root {closure_root}: {error}"
                                            ),
                                        });
                                    }
                                },
                            }
                        }
                    }

                    successor = predecessor.body().clone();
                }
                Err(error) => {
                    outcome_walk_failed = true;
                    checks.damages.push(DoctorAuthorityDamage {
                        kind: DoctorAuthorityDamageKind::LatestOutcomes,
                        detail: format!(
                            "latest outcome history step {} unreadable: {error}",
                            checks.outcome_batches_verified + 1
                        ),
                    });
                    break;
                }
            }
        }
        if !checks.reached_genesis
            && !outcome_walk_failed
            && checks.outcome_batches_verified >= DOCTOR_MAX_OUTCOME_BATCHES
        {
            checks.outcome_batches_bound_hit = true;
        }

        // 5. Surface missing/corrupt newest outcome checkpoint as damage when
        //    the base outcome walk itself did not already explain the failure.
        if outcome_checkpoint_health.newest_checkpoint_corrupt_or_missing && !outcome_walk_failed {
            checks.damages.push(DoctorAuthorityDamage {
                kind: DoctorAuthorityDamageKind::OutcomeCheckpoint,
                detail: format!(
                    "newest acknowledged outcome checkpoint evidence is missing or corrupt at head generation {}",
                    outcome_checkpoint_health.head_generation
                ),
            });
        }

        checks.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        checks
    }
}
