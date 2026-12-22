//! Authenticated per-repository storage-features manifest (`storage-features.v1`)
//! preventing older releases from silently misreading newer on-disk storage tiers
//! as missing objects (`frankengit-rollback-after-bulk-push-015yy`).
//!
//! # Contract
//! - Every post-baseline storage feature (such as `batch-segments-v1`,
//!   `compacted-generation-v1`, or `dedup-pool-v1`) is durably recorded in
//!   `<storage_root>/storage-features.v1` strictly BEFORE the first file of that
//!   kind becomes visible on disk.
//! - Every command that opens a store validates `storage-features.v1` read-only
//!   BEFORE creating directories, mutating any file, or opening `authority.fsqlite`.
//!   Any unknown feature fails closed with [`StoreRefusal::UnsupportedStorageFeature`]
//!   naming both the feature and the oldest release that understands it (recorded
//!   inside the authenticated record itself so older binaries can report future
//!   releases without knowing them in advance).
//! - Legacy stores without `storage-features.v1` remain readable as before; any
//!   post-baseline features already present on disk are detected once and recorded
//!   atomically (`temp -> fsync -> rename -> dir fsync`), so a crash in between is
//!   harmless.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{DigestHasher, Sha256Hasher};

use super::{StorageOperation, StoreRefusal, bounded_read, storage_error, sync_directory};

/// Filename of the authenticated per-repository storage-features record.
pub const STORAGE_FEATURES_FILENAME: &str = "storage-features.v1";

/// Exclusive advisory lock file used only when mutating `storage-features.v1`.
pub const STORAGE_FEATURES_LOCK_FILENAME: &str = ".storage-features.lock";

/// Oldest release capable of opening a baseline loose-only repository (no
/// post-baseline storage features active).
pub const BASELINE_OLDEST_RELEASE: &str = "0.1.0-pre";

/// Magic bytes for canonical `storage-features.v1` records (`FGSF`).
pub const STORAGE_FEATURES_MAGIC: &[u8; 4] = b"FGSF";

/// Wire format version for `storage-features.v1`.
pub const STORAGE_FEATURES_VERSION: u16 = 1;

/// Domain separation prefix for the trailing SHA-256 authentication tag.
const STORAGE_FEATURES_DIGEST_DOMAIN: &[u8] = b"frankengit.storage-features.v1\0";

/// Maximum number of features allowed in one authenticated record.
pub const MAX_STORAGE_FEATURES: usize = 64;

/// Maximum byte length of one feature name.
pub const MAX_FEATURE_NAME_BYTES: usize = 64;

/// Maximum byte length of one oldest-release label.
pub const MAX_RELEASE_NAME_BYTES: usize = 64;

/// Maximum total byte length of a `storage-features.v1` file.
pub const MAX_STORAGE_FEATURES_RECORD_BYTES: u64 = 16_384;

/// Maximum directory entries scanned when detecting legacy on-disk features.
const MAX_LEGACY_SCAN_ENTRIES: usize = 4_096;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Storage features understood by this build of FrankenGit.
///
/// Every entry here MUST match a declared entry in
/// `scripts/upgrade_schema_policy.json` (`storage_features`); `scripts/verify_upgrade.py`
/// enforces this mechanically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KnownStorageFeature {
    /// Content-addressed batch microsegments under `segments/<ns>/<digest>.seg`
    /// written by pushes and imports of 64+ objects (`SEGMENT_BATCH_MIN_OBJECTS`).
    BatchSegmentsV1,
    /// Root-last compacted segment generations under `compacted/<ns>/` written by
    /// `fg compact --apply`.
    CompactedGenerationV1,
    /// Opt-in cross-repository deduplication pool binding under
    /// `dedup_pool_binding.fgdp`.
    DedupPoolV1,
}

impl KnownStorageFeature {
    /// All known post-baseline storage features in canonical lexicographic order.
    pub const ALL: [Self; 3] = [
        Self::BatchSegmentsV1,
        Self::CompactedGenerationV1,
        Self::DedupPoolV1,
    ];

    /// Canonical ASCII identifier written into `storage-features.v1` and
    /// `scripts/upgrade_schema_policy.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BatchSegmentsV1 => "batch-segments-v1",
            Self::CompactedGenerationV1 => "compacted-generation-v1",
            Self::DedupPoolV1 => "dedup-pool-v1",
        }
    }

    /// Oldest release capable of safely opening a store that uses this feature.
    #[must_use]
    pub const fn oldest_release(self) -> &'static str {
        match self {
            Self::BatchSegmentsV1 => "0.1.0-rc1",
            Self::CompactedGenerationV1 => "0.1.0-rc1",
            Self::DedupPoolV1 => "0.1.0-rc1",
        }
    }

    /// Look up a known feature by its canonical name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "batch-segments-v1" => Some(Self::BatchSegmentsV1),
            "compacted-generation-v1" => Some(Self::CompactedGenerationV1),
            "dedup-pool-v1" => Some(Self::DedupPoolV1),
            _ => None,
        }
    }

    /// Construct a canonical entry for this feature.
    #[must_use]
    pub fn to_entry(self) -> StorageFeatureEntry {
        StorageFeatureEntry {
            name: self.as_str().to_owned(),
            oldest_release: self.oldest_release().to_owned(),
        }
    }
}

/// One feature entry inside an authenticated `storage-features.v1` record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorageFeatureEntry {
    pub name: String,
    pub oldest_release: String,
}

/// Decoded and integrity-verified `storage-features.v1` record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageFeatureRecord {
    entries: Vec<StorageFeatureEntry>,
}

/// Read-only inspection summary reported by `fg doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFeaturesSummary {
    pub features: Vec<StorageFeatureEntry>,
    pub oldest_release: String,
    pub record_present: bool,
}

impl StorageFeatureRecord {
    /// Construct a canonical record from an arbitrary list of entries, enforcing
    /// strict character-class, length, count, and uniqueness rules (sorted by
    /// feature name; duplicates are refused rather than silently collapsed).
    pub fn new(mut entries: Vec<StorageFeatureEntry>) -> Result<Self, StoreRefusal> {
        if entries.len() > MAX_STORAGE_FEATURES {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!(
                    "feature count {} exceeds maximum {MAX_STORAGE_FEATURES}",
                    entries.len()
                ),
            });
        }
        for entry in &entries {
            validate_feature_name(&entry.name)?;
            validate_release_name(&entry.oldest_release)?;
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        for pair in entries.windows(2) {
            if pair[0].name == pair[1].name {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: format!("duplicate storage feature '{}'", pair[0].name),
                });
            }
        }
        Ok(Self { entries })
    }

    /// Build a canonical record from a set of known features.
    #[must_use]
    pub fn from_known(features: &BTreeSet<KnownStorageFeature>) -> Self {
        let mut entries: Vec<StorageFeatureEntry> = features
            .iter()
            .copied()
            .map(KnownStorageFeature::to_entry)
            .collect();
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Self { entries }
    }

    /// Borrow the strictly sorted, unique entries.
    #[must_use]
    pub fn entries(&self) -> &[StorageFeatureEntry] {
        &self.entries
    }

    /// True if no post-baseline storage features are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encode this record with canonical `FGSF` v1 framing and a trailing
    /// domain-separated SHA-256 authentication tag.
    pub fn encode(&self) -> Result<Vec<u8>, StoreRefusal> {
        if self.entries.len() > MAX_STORAGE_FEATURES {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!(
                    "feature count {} exceeds maximum {MAX_STORAGE_FEATURES}",
                    self.entries.len()
                ),
            });
        }
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(STORAGE_FEATURES_MAGIC);
        payload.extend_from_slice(&STORAGE_FEATURES_VERSION.to_be_bytes());
        payload.extend_from_slice(&0_u16.to_be_bytes());
        let count = u32::try_from(self.entries.len()).map_err(|_| StoreRefusal::LengthOverflow)?;
        payload.extend_from_slice(&count.to_be_bytes());

        let mut prev_name: Option<&str> = None;
        for entry in &self.entries {
            validate_feature_name(&entry.name)?;
            validate_release_name(&entry.oldest_release)?;
            if let Some(prev) = prev_name
                && prev >= entry.name.as_str()
            {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: format!(
                        "features not in strict ascending order ('{prev}' before '{}')",
                        entry.name
                    ),
                });
            }
            prev_name = Some(entry.name.as_str());

            let name_len =
                u16::try_from(entry.name.len()).map_err(|_| StoreRefusal::LengthOverflow)?;
            let release_len = u16::try_from(entry.oldest_release.len())
                .map_err(|_| StoreRefusal::LengthOverflow)?;
            payload.extend_from_slice(&name_len.to_be_bytes());
            payload.extend_from_slice(entry.name.as_bytes());
            payload.extend_from_slice(&release_len.to_be_bytes());
            payload.extend_from_slice(entry.oldest_release.as_bytes());
        }

        let tag = compute_record_tag(&payload);
        payload.extend_from_slice(&tag);
        if payload.len() as u64 > MAX_STORAGE_FEATURES_RECORD_BYTES {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!(
                    "encoded record length {} exceeds maximum {MAX_STORAGE_FEATURES_RECORD_BYTES}",
                    payload.len()
                ),
            });
        }
        Ok(payload)
    }

    /// Decode and cryptographically authenticate a `storage-features.v1` record.
    pub fn decode(bytes: &[u8]) -> Result<Self, StoreRefusal> {
        if bytes.len() as u64 > MAX_STORAGE_FEATURES_RECORD_BYTES {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!(
                    "record length {} exceeds maximum {MAX_STORAGE_FEATURES_RECORD_BYTES}",
                    bytes.len()
                ),
            });
        }
        // Minimum: 4 magic + 2 version + 2 flags + 4 count + 32 SHA-256 tag = 44 bytes.
        if bytes.len() < 44 {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!("record truncated ({} bytes; minimum 44)", bytes.len()),
            });
        }
        if &bytes[..4] != STORAGE_FEATURES_MAGIC {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: "invalid storage-features magic".to_owned(),
            });
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != STORAGE_FEATURES_VERSION {
            return Err(StoreRefusal::UnsupportedStorageFeature {
                feature: format!("storage-features-format-v{version}"),
                oldest_release: "newer FrankenGit release".to_owned(),
            });
        }
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!("unsupported non-zero header flags {flags:#06x}"),
            });
        }

        let body_end = bytes.len() - 32;
        let expected_tag = compute_record_tag(&bytes[..body_end]);
        if expected_tag != bytes[body_end..] {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: "SHA-256 authentication tag mismatch".to_owned(),
            });
        }

        let count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if count > MAX_STORAGE_FEATURES {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!("feature count {count} exceeds maximum {MAX_STORAGE_FEATURES}"),
            });
        }

        let mut cursor = 12_usize;
        let mut entries = Vec::with_capacity(count);
        let mut prev_name: Option<String> = None;

        for _ in 0..count {
            if cursor + 2 > body_end {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: "truncated feature name length".to_owned(),
                });
            }
            let name_len = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;
            if name_len == 0 || name_len > MAX_FEATURE_NAME_BYTES || cursor + name_len > body_end {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: format!("invalid feature name length {name_len}"),
                });
            }
            let name = std::str::from_utf8(&bytes[cursor..cursor + name_len])
                .map_err(|_| StoreRefusal::StorageFeaturesCorrupt {
                    detail: "non-UTF-8 feature name".to_owned(),
                })?
                .to_owned();
            cursor += name_len;
            validate_feature_name(&name)?;

            if let Some(prev) = &prev_name {
                if prev == &name {
                    return Err(StoreRefusal::StorageFeaturesCorrupt {
                        detail: format!("duplicate storage feature '{name}'"),
                    });
                }
                if prev > &name {
                    return Err(StoreRefusal::StorageFeaturesCorrupt {
                        detail: format!("unsorted storage features ('{prev}' precedes '{name}')"),
                    });
                }
            }
            prev_name = Some(name.clone());

            if cursor + 2 > body_end {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: "truncated oldest_release length".to_owned(),
                });
            }
            let release_len = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;
            if release_len == 0
                || release_len > MAX_RELEASE_NAME_BYTES
                || cursor + release_len > body_end
            {
                return Err(StoreRefusal::StorageFeaturesCorrupt {
                    detail: format!("invalid oldest_release length {release_len}"),
                });
            }
            let oldest_release = std::str::from_utf8(&bytes[cursor..cursor + release_len])
                .map_err(|_| StoreRefusal::StorageFeaturesCorrupt {
                    detail: "non-UTF-8 oldest_release".to_owned(),
                })?
                .to_owned();
            cursor += release_len;
            validate_release_name(&oldest_release)?;

            entries.push(StorageFeatureEntry {
                name,
                oldest_release,
            });
        }

        if cursor != body_end {
            return Err(StoreRefusal::StorageFeaturesCorrupt {
                detail: format!("unexpected {} trailing bytes in record", body_end - cursor),
            });
        }

        Ok(Self { entries })
    }

    /// Ensure every recorded feature is understood by this build. Fails closed
    /// on the first unknown feature, surfacing both its name and the oldest
    /// release label recorded alongside it.
    pub fn validate_all_known(&self) -> Result<BTreeSet<KnownStorageFeature>, StoreRefusal> {
        let mut known = BTreeSet::new();
        for entry in &self.entries {
            let Some(feature) = KnownStorageFeature::from_name(&entry.name) else {
                return Err(StoreRefusal::UnsupportedStorageFeature {
                    feature: entry.name.clone(),
                    oldest_release: entry.oldest_release.clone(),
                });
            };
            known.insert(feature);
        }
        Ok(known)
    }

    /// Compute the oldest release capable of opening a store with these entries.
    #[must_use]
    pub fn oldest_supported_release(&self) -> String {
        compute_oldest_release(&self.entries)
    }
}

fn compute_record_tag(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(STORAGE_FEATURES_DIGEST_DOMAIN);
    hasher.update(payload);
    hasher.finish()
}

fn validate_feature_name(name: &str) -> Result<(), StoreRefusal> {
    if name.is_empty() || name.len() > MAX_FEATURE_NAME_BYTES {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!(
                "feature name length {} out of 1..={MAX_FEATURE_NAME_BYTES}",
                name.len()
            ),
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() || *bytes.last().unwrap_or(&b'-') == b'-' {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!("invalid feature name '{name}'"),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!("invalid character in feature name '{name}'"),
        });
    }
    Ok(())
}

fn validate_release_name(release: &str) -> Result<(), StoreRefusal> {
    if release.is_empty() || release.len() > MAX_RELEASE_NAME_BYTES {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!(
                "oldest_release length {} out of 1..={MAX_RELEASE_NAME_BYTES}",
                release.len()
            ),
        });
    }
    if !release.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: "oldest_release must be non-empty printable ASCII without whitespace"
                .to_owned(),
        });
    }
    Ok(())
}

fn compute_oldest_release(entries: &[StorageFeatureEntry]) -> String {
    if entries.is_empty() {
        return BASELINE_OLDEST_RELEASE.to_owned();
    }
    entries
        .iter()
        .map(|entry| entry.oldest_release.as_str())
        .max_by(|left, right| compare_release_labels(left, right))
        .unwrap_or(BASELINE_OLDEST_RELEASE)
        .to_owned()
}

fn compare_release_labels(left: &str, right: &str) -> std::cmp::Ordering {
    fn parse_semver_core(label: &str) -> Option<((u64, u64, u64), Option<&str>)> {
        let trimmed = label.strip_prefix('v').unwrap_or(label);
        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (trimmed, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(((major, minor, patch), pre))
    }

    match (parse_semver_core(left), parse_semver_core(right)) {
        (Some((l_core, l_pre)), Some((r_core, r_pre))) => l_core.cmp(&r_core).then_with(|| {
            // SemVer: release without pre-release sorts newer than pre-release.
            match (l_pre, r_pre) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(lp), Some(rp)) => lp.cmp(rp),
            }
        }),
        _ => left.cmp(right),
    }
}

/// Canonical filesystem path of `<storage_root>/storage-features.v1`.
#[must_use]
pub fn storage_features_path(root: &Path) -> PathBuf {
    root.join(STORAGE_FEATURES_FILENAME)
}

/// Read and validate `<storage_root>/storage-features.v1` strictly read-only,
/// performing ZERO filesystem writes or directory creations.
///
/// - Returns `Ok(None)` when `storage-features.v1` is absent (legacy store).
/// - Returns `Ok(Some((record, known)))` when present, authenticated, and every
///   recorded feature is understood by this build.
/// - Fails closed with [`StoreRefusal::UnsupportedStorageFeature`] on any
///   unknown feature, or [`StoreRefusal::StorageFeaturesCorrupt`] on any
///   symlink, non-regular file, truncation, trailing bytes, ordering/duplicate
///   violation, or SHA-256 mismatch.
pub fn validate_storage_features_read_only(
    root: &Path,
) -> Result<Option<(StorageFeatureRecord, BTreeSet<KnownStorageFeature>)>, StoreRefusal> {
    let path = storage_features_path(root);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
    };
    if !meta.file_type().is_file() {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!("{STORAGE_FEATURES_FILENAME} is not a regular file"),
        });
    }
    let bytes =
        bounded_read::read(&path, MAX_STORAGE_FEATURES_RECORD_BYTES).map_err(|err| match err {
            StoreRefusal::StoredObjectTooLarge { offered, maximum } => {
                StoreRefusal::StorageFeaturesCorrupt {
                    detail: format!(
                        "{STORAGE_FEATURES_FILENAME} length {offered} exceeds maximum {maximum}"
                    ),
                }
            }
            other => other,
        })?;
    let record = StorageFeatureRecord::decode(&bytes)?;
    let known = record.validate_all_known()?;
    Ok(Some((record, known)))
}

/// Strictly read-only scan of post-baseline storage features already present on
/// disk under `root` (for legacy stores created before `storage-features.v1`
/// existed, and for `fg doctor` reporting).
pub fn detect_on_disk_storage_features(
    root: &Path,
) -> Result<BTreeSet<KnownStorageFeature>, StoreRefusal> {
    let mut detected = BTreeSet::new();
    if dir_contains_matching_file(&root.join("segments"), &|name| name.ends_with(".seg"), 2)? {
        detected.insert(KnownStorageFeature::BatchSegmentsV1);
    }
    if dir_contains_matching_file(
        &root.join("compacted"),
        &|name| {
            name.ends_with(".seg")
                || name.ends_with(".gen")
                || name == "active.ptr"
                || name == "hwm.seq"
        },
        3,
    )? {
        detected.insert(KnownStorageFeature::CompactedGenerationV1);
    }
    match fs::symlink_metadata(root.join(crate::dedup_pool::REPOSITORY_BINDING_FILENAME)) {
        Ok(meta) if meta.file_type().is_file() => {
            detected.insert(KnownStorageFeature::DedupPoolV1);
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
    }
    Ok(detected)
}

fn dir_contains_matching_file(
    dir: &Path,
    predicate: &dyn Fn(&str) -> bool,
    max_depth: usize,
) -> Result<bool, StoreRefusal> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
    };
    if !meta.file_type().is_dir() {
        return Ok(false);
    }
    let mut stack = vec![(dir.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;
    while let Some((current, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
        };
        for entry in entries {
            visited += 1;
            if visited > MAX_LEGACY_SCAN_ENTRIES {
                return Err(StoreRefusal::PhysicalInventoryLimitExceeded {
                    maximum: MAX_LEGACY_SCAN_ENTRIES,
                });
            }
            let entry = entry.map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
            let path = entry.path();
            let child_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
            };
            if child_meta.file_type().is_file() {
                if let Some(name) = entry.file_name().to_str()
                    && predicate(name)
                {
                    return Ok(true);
                }
            } else if child_meta.file_type().is_dir() && depth < max_depth {
                stack.push((path, depth + 1));
            }
        }
    }
    Ok(false)
}

/// Strictly read-only inspection summary for `fg doctor`: validates any
/// persisted `storage-features.v1` fail-closed, merges any unrecorded legacy
/// on-disk features, and reports both the active feature list and the oldest
/// release capable of opening the repository.
pub fn inspect_storage_features_read_only(
    root: &Path,
) -> Result<StorageFeaturesSummary, StoreRefusal> {
    let persisted = validate_storage_features_read_only(root)?;
    let detected = detect_on_disk_storage_features(root)?;
    let record_present = persisted.is_some();
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    if let Some((record, _)) = persisted {
        for entry in record.entries() {
            merged.insert(entry.name.clone(), entry.oldest_release.clone());
        }
    }
    for feature in detected {
        merged
            .entry(feature.as_str().to_owned())
            .or_insert_with(|| feature.oldest_release().to_owned());
    }
    let features: Vec<StorageFeatureEntry> = merged
        .into_iter()
        .map(|(name, oldest_release)| StorageFeatureEntry {
            name,
            oldest_release,
        })
        .collect();
    let oldest_release = compute_oldest_release(&features);
    Ok(StorageFeaturesSummary {
        features,
        oldest_release,
        record_present,
    })
}

struct FeaturesLockGuard {
    file: File,
}

impl Drop for FeaturesLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_features_lock(root: &Path) -> Result<FeaturesLockGuard, StoreRefusal> {
    let lock_path = root.join(STORAGE_FEATURES_LOCK_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && !meta.file_type().is_file()
    {
        return Err(StoreRefusal::StorageFeaturesCorrupt {
            detail: format!("{STORAGE_FEATURES_LOCK_FILENAME} is not a regular file"),
        });
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| storage_error(StorageOperation::PublishImmutableBody, err))?;
    file.lock()
        .map_err(|err| storage_error(StorageOperation::PublishImmutableBody, err))?;
    Ok(FeaturesLockGuard { file })
}

/// Durably record `additional` known features in `<root>/storage-features.v1`
/// under an exclusive advisory lock using `temp -> sync_all -> atomic rename ->
/// sync_directory(root)`.
///
/// Fails closed before writing if an existing `storage-features.v1` is corrupt
/// or names an unknown feature. Merges any already-present legacy on-disk
/// features so the resulting record is complete.
pub fn record_storage_features_atomic(
    root: &Path,
    additional: &[KnownStorageFeature],
) -> Result<(StorageFeatureRecord, BTreeSet<KnownStorageFeature>), StoreRefusal> {
    let _lock = acquire_features_lock(root)?;
    let existing = validate_storage_features_read_only(root)?;
    let mut known: BTreeSet<KnownStorageFeature> = existing
        .as_ref()
        .map(|(_, set)| set.clone())
        .unwrap_or_default();
    let detected = detect_on_disk_storage_features(root)?;
    known.extend(detected);
    known.extend(additional.iter().copied());

    let next_record = StorageFeatureRecord::from_known(&known);
    if let Some((existing_record, _)) = existing
        && existing_record == next_record
    {
        return Ok((existing_record, known));
    }

    let encoded = next_record.encode()?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{STORAGE_FEATURES_FILENAME}.tmp.{}.{seq}",
        std::process::id()
    );
    let tmp_path = root.join(tmp_name);
    let final_path = storage_features_path(root);

    let write_res = (|| -> Result<(), StoreRefusal> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| storage_error(StorageOperation::WriteStage, err))?;
        file.write_all(&encoded)
            .map_err(|err| storage_error(StorageOperation::WriteStage, err))?;
        file.sync_all()
            .map_err(|err| storage_error(StorageOperation::SyncStage, err))?;
        drop(file);
        fs::rename(&tmp_path, &final_path)
            .map_err(|err| storage_error(StorageOperation::PublishImmutableBody, err))?;
        sync_directory(root)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok((next_record, known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fabric::{PlacementAdmission, VerifiedObject};
    use crate::local::{LocalCrashPoint, LocalFilesystemConfig, LocalFilesystemFabric};
    use crate::{ObjectEnvelope, ObjectKind, SegmentLimits};
    use fgit_crypto::{GitObjectKind, git_object_id, git_payload_commitment};
    use fgit_resource::{
        Grade, LeakDisposition, ObligationLedger, OpaqueHandle, RegionId, ResourceVector,
    };
    use fgit_types::{CANONICAL_CODEC_VERSION, GitHashAlgorithm};
    use std::collections::BTreeMap;

    fn temp_root(tag: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fg-storage-features-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.file_type().is_dir() {
                    out.insert(rel, Vec::new());
                    walk(base, &path, out);
                } else {
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut map = BTreeMap::new();
        walk(root, root, &mut map);
        map
    }

    #[test]
    fn codec_covers_empty_known_unknown_damaged_duplicate_unsorted_and_too_long() {
        // 1. Empty record round-trips and validates cleanly with baseline release.
        let empty = StorageFeatureRecord::new(Vec::new()).unwrap();
        let encoded_empty = empty.encode().unwrap();
        let decoded_empty = StorageFeatureRecord::decode(&encoded_empty).unwrap();
        assert_eq!(decoded_empty, empty);
        assert!(decoded_empty.validate_all_known().unwrap().is_empty());
        assert_eq!(
            decoded_empty.oldest_supported_release(),
            BASELINE_OLDEST_RELEASE
        );

        // 2. Known features round-trip in canonical order.
        let known_set = BTreeSet::from([
            KnownStorageFeature::CompactedGenerationV1,
            KnownStorageFeature::BatchSegmentsV1,
        ]);
        let known_record = StorageFeatureRecord::from_known(&known_set);
        let encoded_known = known_record.encode().unwrap();
        let decoded_known = StorageFeatureRecord::decode(&encoded_known).unwrap();
        assert_eq!(decoded_known, known_record);
        assert_eq!(decoded_known.validate_all_known().unwrap(), known_set);
        assert_eq!(decoded_known.oldest_supported_release(), "0.1.0-rc1");

        // 3. Unknown future feature decodes cleanly (so older binaries can inspect it)
        //    and fails validate_all_known naming both the feature and its oldest release!
        let future = StorageFeatureRecord::new(vec![
            KnownStorageFeature::BatchSegmentsV1.to_entry(),
            StorageFeatureEntry {
                name: "tiered-pack-v99".to_owned(),
                oldest_release: "9.9.0".to_owned(),
            },
        ])
        .unwrap();
        let encoded_future = future.encode().unwrap();
        let decoded_future = StorageFeatureRecord::decode(&encoded_future).unwrap();
        assert_eq!(decoded_future.oldest_supported_release(), "9.9.0");
        let refusal = decoded_future.validate_all_known().unwrap_err();
        assert_eq!(
            refusal,
            StoreRefusal::UnsupportedStorageFeature {
                feature: "tiered-pack-v99".to_owned(),
                oldest_release: "9.9.0".to_owned(),
            }
        );
        let rendered = refusal.to_string();
        assert!(rendered.contains("tiered-pack-v99"), "{rendered}");
        assert!(rendered.contains("9.9.0"), "{rendered}");

        // 4. Damaged records: bad magic, truncated, trailing bytes, flipped bit, bad flags, future format version.
        let mut bad_magic = encoded_known.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            StorageFeatureRecord::decode(&bad_magic),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        assert!(matches!(
            StorageFeatureRecord::decode(&encoded_known[..encoded_known.len() - 1]),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let mut trailing = encoded_known.clone();
        trailing.push(0);
        assert!(matches!(
            StorageFeatureRecord::decode(&trailing),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let mut flipped = encoded_known.clone();
        flipped[14] ^= 0x01;
        assert!(matches!(
            StorageFeatureRecord::decode(&flipped),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let mut bad_flags = encoded_empty.clone();
        bad_flags[7] = 1;
        let bad_flags_len = bad_flags.len() - 32;
        let new_tag = compute_record_tag(&bad_flags[..bad_flags_len]);
        bad_flags[bad_flags_len..].copy_from_slice(&new_tag);
        assert!(matches!(
            StorageFeatureRecord::decode(&bad_flags),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let mut future_ver = encoded_empty.clone();
        future_ver[4..6].copy_from_slice(&99_u16.to_be_bytes());
        assert!(matches!(
            StorageFeatureRecord::decode(&future_ver),
            Err(StoreRefusal::UnsupportedStorageFeature { ref feature, .. })
                if feature == "storage-features-format-v99"
        ));

        // 5. Duplicate feature refused at construction and at wire decode.
        let dup_err = StorageFeatureRecord::new(vec![
            KnownStorageFeature::BatchSegmentsV1.to_entry(),
            KnownStorageFeature::BatchSegmentsV1.to_entry(),
        ]);
        assert!(matches!(
            dup_err,
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let mut raw_dup = Vec::new();
        raw_dup.extend_from_slice(STORAGE_FEATURES_MAGIC);
        raw_dup.extend_from_slice(&STORAGE_FEATURES_VERSION.to_be_bytes());
        raw_dup.extend_from_slice(&0_u16.to_be_bytes());
        raw_dup.extend_from_slice(&2_u32.to_be_bytes());
        for _ in 0..2 {
            raw_dup.extend_from_slice(&3_u16.to_be_bytes());
            raw_dup.extend_from_slice(b"abc");
            raw_dup.extend_from_slice(&5_u16.to_be_bytes());
            raw_dup.extend_from_slice(b"0.1.0");
        }
        raw_dup.extend_from_slice(&compute_record_tag(&raw_dup));
        assert!(matches!(
            StorageFeatureRecord::decode(&raw_dup),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        // 6. Unsorted features on wire refused.
        let mut raw_unsorted = Vec::new();
        raw_unsorted.extend_from_slice(STORAGE_FEATURES_MAGIC);
        raw_unsorted.extend_from_slice(&STORAGE_FEATURES_VERSION.to_be_bytes());
        raw_unsorted.extend_from_slice(&0_u16.to_be_bytes());
        raw_unsorted.extend_from_slice(&2_u32.to_be_bytes());
        for name in [b"zzz", b"aaa"] {
            raw_unsorted.extend_from_slice(&3_u16.to_be_bytes());
            raw_unsorted.extend_from_slice(name);
            raw_unsorted.extend_from_slice(&5_u16.to_be_bytes());
            raw_unsorted.extend_from_slice(b"0.1.0");
        }
        raw_unsorted.extend_from_slice(&compute_record_tag(&raw_unsorted));
        assert!(matches!(
            StorageFeatureRecord::decode(&raw_unsorted),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        // 7. Too-long feature name, too-long release name, too-many features, invalid chars.
        let too_long_name = "a".repeat(MAX_FEATURE_NAME_BYTES + 1);
        assert!(matches!(
            StorageFeatureRecord::new(vec![StorageFeatureEntry {
                name: too_long_name,
                oldest_release: "0.1.0".to_owned(),
            }]),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let too_long_release = "1".repeat(MAX_RELEASE_NAME_BYTES + 1);
        assert!(matches!(
            StorageFeatureRecord::new(vec![StorageFeatureEntry {
                name: "valid-v1".to_owned(),
                oldest_release: too_long_release,
            }]),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        let too_many: Vec<_> = (0..=MAX_STORAGE_FEATURES)
            .map(|i| StorageFeatureEntry {
                name: format!("feat-{i:03}"),
                oldest_release: "0.1.0".to_owned(),
            })
            .collect();
        assert!(matches!(
            StorageFeatureRecord::new(too_many),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));

        assert!(matches!(
            StorageFeatureRecord::new(vec![StorageFeatureEntry {
                name: "Bad_Upper".to_owned(),
                oldest_release: "0.1.0".to_owned(),
            }]),
            Err(StoreRefusal::StorageFeaturesCorrupt { .. })
        ));
    }

    #[test]
    fn planted_unknown_feature_refuses_open_and_mutates_zero_bytes() {
        let root = temp_root("unknown-zero-mutate");
        let record = StorageFeatureRecord::new(vec![StorageFeatureEntry {
            name: "planted-future-feature-v99".to_owned(),
            oldest_release: "9.9.0".to_owned(),
        }])
        .unwrap();
        fs::write(storage_features_path(&root), record.encode().unwrap()).unwrap();
        let before = snapshot_tree(&root);

        let handle = OpaqueHandle::new(b"test-domain").unwrap();
        let cfg = LocalFilesystemConfig::new(
            root.clone(),
            b"ns-test".to_vec(),
            handle,
            handle,
            1024 * 1024,
            SegmentLimits::default(),
        );
        let err_rw = LocalFilesystemFabric::open(cfg.clone()).unwrap_err();
        assert_eq!(
            err_rw,
            StoreRefusal::UnsupportedStorageFeature {
                feature: "planted-future-feature-v99".to_owned(),
                oldest_release: "9.9.0".to_owned(),
            }
        );
        let err_ro = LocalFilesystemFabric::open_read_only(cfg).unwrap_err();
        assert_eq!(err_ro, err_rw);

        // Zero directories created, zero files modified anywhere in `root`.
        let after = snapshot_tree(&root);
        assert_eq!(before, after);

        // Permitted twin: same root with only known feature opens cleanly!
        let ok_record = StorageFeatureRecord::from_known(&BTreeSet::from([
            KnownStorageFeature::BatchSegmentsV1,
        ]));
        fs::write(storage_features_path(&root), ok_record.encode().unwrap()).unwrap();
        let opened = LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root.clone(),
            b"ns-test".to_vec(),
            handle,
            handle,
            1024 * 1024,
            SegmentLimits::default(),
        ));
        assert!(opened.is_ok(), "known feature twin must open cleanly");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn crash_between_recording_feature_and_linking_first_segment_leaves_clean_reopenable_store() {
        let root = temp_root("crash-before-seg-link");
        let handle = OpaqueHandle::new(b"test-domain").unwrap();
        let limits = SegmentLimits::default();
        let cfg = LocalFilesystemConfig::new(
            root.clone(),
            b"ns-crash".to_vec(),
            handle,
            handle,
            1024 * 1024,
            limits.clone(),
        )
        .with_crash_injection(LocalCrashPoint::BeforeImmutablePublish);
        let fabric = LocalFilesystemFabric::open(cfg).unwrap();

        let payload = b"hello crash boundary\n".to_vec();
        let oid = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, &payload);
        let commitment =
            git_payload_commitment(GitObjectKind::Blob, &payload, CANONICAL_CODEC_VERSION);
        let mut commitment_bytes = [0_u8; 32];
        commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
        let envelope = ObjectEnvelope::new(
            b"ns-crash".to_vec(),
            oid,
            ObjectKind::Blob,
            u64::try_from(payload.len()).unwrap(),
            commitment_bytes,
            b"raw".to_vec(),
            [7; 32],
            None,
            &limits,
        )
        .unwrap();
        let verified = VerifiedObject::new(envelope, payload).unwrap();

        let resources = ResourceVector::from_grades(&[
            (Grade::Bytes, verified.payload().len() as u64),
            (Grade::Objects, 1),
        ]);
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant = ledger.grant(resources).unwrap();
        let err = fabric
            .put_segment_batch_if_absent(
                std::slice::from_ref(&verified),
                PlacementAdmission::new(&ledger, grant),
                &mut || true,
            )
            .unwrap_err();
        assert!(
            matches!(err, StoreRefusal::StorageIo { .. }),
            "crash point must fire before hard_link: {err:?}"
        );
        assert!(ledger.close().is_quiescent());

        // Feature record WAS durably written before the crash, and NO `.seg` was linked.
        let (record, known) = validate_storage_features_read_only(&root)
            .unwrap()
            .expect("storage-features.v1 must exist before segment publication");
        assert!(known.contains(&KnownStorageFeature::BatchSegmentsV1));
        assert_eq!(record.entries().len(), 1);
        assert!(
            !dir_contains_matching_file(&root.join("segments"), &|n| n.ends_with(".seg"), 2)
                .unwrap(),
            "no segment file became visible before crash"
        );

        // Reopening without crash point succeeds cleanly and publishes the batch.
        let recovered = LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root.clone(),
            b"ns-crash".to_vec(),
            handle,
            handle,
            1024 * 1024,
            limits,
        ))
        .expect("reopen after crash succeeds cleanly");
        let ledger2 = ObligationLedger::root(
            RegionId::new(2),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant2 = ledger2.grant(resources).unwrap();
        recovered
            .put_segment_batch_if_absent(
                &[verified],
                PlacementAdmission::new(&ledger2, grant2),
                &mut || true,
            )
            .expect("retry after crash publishes batch cleanly");
        assert!(ledger2.close().is_quiescent());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_store_without_record_auto_detects_and_persists_existing_segments_once() {
        let root = temp_root("legacy-backfill");
        let seg_dir = root.join("segments").join("6e73");
        fs::create_dir_all(&seg_dir).unwrap();
        fs::write(seg_dir.join("0000.seg"), b"legacy-placeholder").unwrap();
        assert!(!storage_features_path(&root).exists());

        // Read-only inspection detects it WITHOUT creating storage-features.v1.
        let summary_ro = inspect_storage_features_read_only(&root).unwrap();
        assert!(!summary_ro.record_present);
        assert_eq!(summary_ro.features.len(), 1);
        assert_eq!(summary_ro.features[0].name, "batch-segments-v1");
        assert!(!storage_features_path(&root).exists());

        // Opening read-write records it once atomically.
        let handle = OpaqueHandle::new(b"test-domain").unwrap();
        let _fabric = LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root.clone(),
            b"ns".to_vec(),
            handle,
            handle,
            1024 * 1024,
            SegmentLimits::default(),
        ))
        .expect("legacy store opens cleanly");

        let (record, known) = validate_storage_features_read_only(&root)
            .unwrap()
            .expect("legacy feature recorded once on open");
        assert!(known.contains(&KnownStorageFeature::BatchSegmentsV1));
        assert_eq!(record.entries()[0].oldest_release, "0.1.0-rc1");

        let _ = fs::remove_dir_all(&root);
    }
}
