//! Pinned operator-owned Ed25519 key ring for the signed web-plane channel
//! (`frankengit-epic-zy8q.25`).
//!
//! File format (`0600` private regular file, non-symlink, `<= 64 KiB`):
//! ```text
//! frankengit-plane-keys-v1 <tenant_hex_32> <repository_hex_32>
//! <key_id> <ed25519_pub_hex_64> <not_before_epoch> <not_after_epoch> <intent1,intent2,...>
//! ```
//!
//! Rotation lists a successor key entry (same or new `key_id`) with its own
//! half-open validity window `[not_before, not_after)`. Each entry binds a
//! closed set of permitted intent kinds so a leaked key for one plane component
//! cannot invoke intents owned by another.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use fgit_crypto::VerifyingKey;
use fgit_forge::event::plane_channel::is_valid_plane_label;
use fgit_types::{RepositoryId, TenantId};

use super::{PlaneIntentKind, PlaneQueryKind};

const HEADER: &str = "frankengit-plane-keys-v1";
const QUERY_HEADER: &str = "frankengit-plane-keys-v2";
const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
const MAX_PINNED_KEYS: usize = 128;

/// One pinned sender key entry with explicit validity window and capability set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedPlaneKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    /// Inclusive Unix epoch second when this key becomes valid.
    pub not_before: u64,
    /// Exclusive Unix epoch second when this key expires (`not_after > not_before`).
    pub not_after: u64,
    /// Closed set of intent kinds this key is permitted to submit.
    pub allowed_intents: BTreeSet<PlaneIntentKind>,
}

impl PinnedPlaneKey {
    #[must_use]
    pub const fn is_valid_at(&self, now_epoch_secs: u64) -> bool {
        now_epoch_secs >= self.not_before && now_epoch_secs < self.not_after
    }

    #[must_use]
    pub fn permits(&self, kind: PlaneIntentKind) -> bool {
        self.allowed_intents.contains(&kind)
    }
}

/// Verified snapshot of an operator-owned pinned key file bound to one repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneKeyRing {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub keys: Vec<PinnedPlaneKey>,
    // Query authority is opt-in and belongs to an exact rotation entry, never
    // merely a reusable key label. Existing v1 files and new() grant none.
    query_permissions: BTreeMap<(String, [u8; 32]), BTreeSet<PlaneQueryKind>>,
}

impl PlaneKeyRing {
    /// Construct an in-memory key ring directly (validated identically to file loads).
    pub fn new(
        tenant_id: TenantId,
        repository_id: RepositoryId,
        keys: Vec<PinnedPlaneKey>,
    ) -> Result<Self, String> {
        if keys.is_empty() || keys.len() > MAX_PINNED_KEYS {
            return Err("plane key ring must contain 1..=128 pinned keys".to_owned());
        }
        let mut seen = BTreeSet::new();
        for key in &keys {
            if !is_valid_plane_label(&key.key_id) {
                return Err(format!("invalid plane key_id {:?}", key.key_id));
            }
            if key.not_before == 0 || key.not_after <= key.not_before {
                return Err(format!(
                    "plane key {:?} has invalid validity window [{}, {})",
                    key.key_id, key.not_before, key.not_after
                ));
            }
            let dedup_key = (key.key_id.clone(), *key.verifying_key.as_bytes());
            if !seen.insert(dedup_key) {
                return Err(format!(
                    "duplicate pinned key entry for key_id {:?}",
                    key.key_id
                ));
            }
        }
        Ok(Self {
            tenant_id,
            repository_id,
            keys,
            query_permissions: BTreeMap::new(),
        })
    }

    /// Explicitly grant read queries to one already-pinned key entry.
    pub fn with_query_permissions(
        mut self,
        key_id: &str,
        verifying_key: &VerifyingKey,
        allowed_queries: BTreeSet<PlaneQueryKind>,
    ) -> Result<Self, String> {
        if !self
            .keys
            .iter()
            .any(|key| key.key_id == key_id && key.verifying_key == *verifying_key)
        {
            return Err("query permissions name an unpinned key entry".to_owned());
        }
        self.query_permissions.insert(
            (key_id.to_owned(), *verifying_key.as_bytes()),
            allowed_queries,
        );
        Ok(self)
    }

    #[must_use]
    pub fn permits_query(&self, key: &PinnedPlaneKey, kind: PlaneQueryKind) -> bool {
        self.query_permissions
            .get(&(key.key_id.clone(), *key.verifying_key.as_bytes()))
            .is_some_and(|allowed| allowed.contains(&kind))
    }

    /// Load and strictly validate an operator-owned private key file.
    ///
    /// Hardened against symlink substitution, FIFO blocking, hardlink aliasing,
    /// and in-place concurrent edits via `O_NOFOLLOW | O_NONBLOCK` + `fstat` checks.
    pub fn load_file(
        path: &Path,
        expected_tenant: TenantId,
        expected_repository: RepositoryId,
    ) -> Result<Self, String> {
        let before = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot inspect plane key file {}: {e}", path.display()))?;
        validate_key_file_metadata(&before, path)?;

        #[cfg(unix)]
        let mut file = {
            use rustix::fs::{Mode, OFlags};
            let fd = rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|e| format!("cannot open plane key file {}: {e}", path.display()))?;
            File::from(fd)
        };
        #[cfg(not(unix))]
        let mut file = File::open(path)
            .map_err(|e| format!("cannot open plane key file {}: {e}", path.display()))?;

        let opened = file.metadata().map_err(|e| {
            format!(
                "cannot inspect opened plane key file {}: {e}",
                path.display()
            )
        })?;
        validate_key_file_metadata(&opened, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if before.dev() != opened.dev() || before.ino() != opened.ino() {
                return Err(format!(
                    "plane key file {} changed between inspection and open",
                    path.display()
                ));
            }
        }

        let initial_cap = usize::try_from(opened.len()).unwrap_or(MAX_KEY_FILE_BYTES);
        let mut raw = Vec::with_capacity(initial_cap.min(MAX_KEY_FILE_BYTES));
        (&mut file)
            .take((MAX_KEY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("cannot read plane key file {}: {e}", path.display()))?;
        if raw.len() > MAX_KEY_FILE_BYTES {
            return Err(format!(
                "plane key file {} exceeds {} bytes",
                path.display(),
                MAX_KEY_FILE_BYTES
            ));
        }

        let after = file
            .metadata()
            .map_err(|e| format!("cannot re-inspect plane key file {}: {e}", path.display()))?;
        validate_key_file_metadata(&after, path)?;
        if opened.len() != after.len()
            || after.len() != raw.len() as u64
            || opened.modified().ok() != after.modified().ok()
        {
            return Err(format!(
                "plane key file {} was modified during read; replace atomically via rename",
                path.display()
            ));
        }

        let text = std::str::from_utf8(&raw)
            .map_err(|_| format!("plane key file {} is not valid UTF-8", path.display()))?;
        Self::parse(text, expected_tenant, expected_repository)
    }

    /// Parse key-ring text and verify tenant/repository binding.
    pub fn parse(
        text: &str,
        expected_tenant: TenantId,
        expected_repository: RepositoryId,
    ) -> Result<Self, String> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let header_line = lines
            .next()
            .ok_or_else(|| "plane key file is missing its header line".to_owned())?;
        let header_parts: Vec<&str> = header_line.split_whitespace().collect();
        if header_parts.len() != 3 || !matches!(header_parts[0], HEADER | QUERY_HEADER) {
            return Err(format!(
                "plane key file header must be '{HEADER} <tenant_hex> <repository_hex>'"
            ));
        }
        let query_format = header_parts[0] == QUERY_HEADER;
        let tenant_id = TenantId::from_hex(header_parts[1])
            .map_err(|_| "plane key file header contains invalid tenant ID".to_owned())?;
        let repository_id = RepositoryId::from_hex(header_parts[2])
            .map_err(|_| "plane key file header contains invalid repository ID".to_owned())?;
        if tenant_id != expected_tenant || repository_id != expected_repository {
            return Err(
                "plane key file tenant/repository binding does not match configured repository"
                    .to_owned(),
            );
        }

        let mut keys = Vec::new();
        let mut query_permissions = BTreeMap::new();
        for (idx, line) in lines.enumerate() {
            if keys.len() >= MAX_PINNED_KEYS {
                return Err(format!("plane key file exceeds {MAX_PINNED_KEYS} entries"));
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != if query_format { 6 } else { 5 } {
                return Err(format!(
                    "plane key entry {} must have {} whitespace-separated fields",
                    idx + 1,
                    if query_format { 6 } else { 5 }
                ));
            }
            let key_id = parts[0].to_owned();
            let pub_bytes = decode_hex_32(parts[1]).ok_or_else(|| {
                format!(
                    "plane key entry {} has invalid 64-char lowercase hex Ed25519 public key",
                    idx + 1
                )
            })?;
            let not_before = parse_strict_u64(parts[2]).ok_or_else(|| {
                format!(
                    "plane key entry {} has invalid not_before timestamp",
                    idx + 1
                )
            })?;
            let not_after = parse_strict_u64(parts[3]).ok_or_else(|| {
                format!(
                    "plane key entry {} has invalid not_after timestamp",
                    idx + 1
                )
            })?;
            let mut allowed_intents = BTreeSet::new();
            if parts[4] != "none" {
                for token in parts[4].split(',') {
                    let kind = PlaneIntentKind::from_wire_name(token).ok_or_else(|| {
                        format!(
                            "plane key entry {} grants unknown intent kind {:?}",
                            idx + 1,
                            token
                        )
                    })?;
                    allowed_intents.insert(kind);
                }
            }
            if query_format {
                let mut allowed_queries = BTreeSet::new();
                if parts[5] != "none" {
                    for token in parts[5].split(',') {
                        let kind = PlaneQueryKind::from_wire_name(token).ok_or_else(|| {
                            format!(
                                "plane key entry {} grants unknown query kind {token:?}",
                                idx + 1
                            )
                        })?;
                        allowed_queries.insert(kind);
                    }
                }
                query_permissions.insert((key_id.clone(), pub_bytes), allowed_queries);
            }
            keys.push(PinnedPlaneKey {
                key_id,
                verifying_key: VerifyingKey::from_bytes(pub_bytes),
                not_before,
                not_after,
                allowed_intents,
            });
        }
        let mut ring = Self::new(tenant_id, repository_id, keys)?;
        ring.query_permissions = query_permissions;
        Ok(ring)
    }

    /// Return all pinned entries matching `key_id` (supports rotation with
    /// overlapping validity windows on the same or distinct key IDs).
    pub fn entries_for(&self, key_id: &str) -> impl Iterator<Item = &PinnedPlaneKey> {
        self.keys.iter().filter(move |k| k.key_id == key_id)
    }
}

fn validate_key_file_metadata(meta: &fs::Metadata, path: &Path) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!(
            "plane key file {} must not be a symbolic link",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "plane key file {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err(format!(
                "plane key file {} must not have hard links (nlink={})",
                path.display(),
                meta.nlink()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "plane key file {} has mode {mode:04o}; group and world permissions must be absent (0600 or 0400)",
                path.display()
            ));
        }
    }
    if meta.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(format!(
            "plane key file {} exceeds {} bytes",
            path.display(),
            MAX_KEY_FILE_BYTES
        ));
    }
    Ok(())
}

fn parse_strict_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

pub(super) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    Some(out)
}
