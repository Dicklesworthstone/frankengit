//! Secret `fgit-crypto` `KeyLifecycle`-governed HMAC keying for `RaptorQ`
//! symbol authentication (`frankengit-fg077-raptorq-permeation-2zav.1`).
//!
//! Symbol authentication keys are NEVER derived from public repository
//! identifiers alone. Every issuing and verifying context is derived via
//! RFC 5869 HKDF-SHA-256 (`fgit_crypto::derive_key`) from an operator-managed
//! or node-managed 256-bit secret key bound to a monotone [`KeyEpoch`],
//! governed by [`fgit_crypto::KeyHistory<Recovery>`], and domain-separated over
//! `(KeyPurpose::Recovery, key_epoch, tenant_id, repository_id, incarnation_id)`.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use asupersync::security::{AuthKey, SecurityContext};
use fgit_crypto::{
    KeyEpoch, KeyHistory, KeyLifecycle, KeyLifecycleError, KeyPurpose, KeyScope, Recovery,
    RootSecret, SecretKey, derive_key, lowercase_hex, verify_mac,
};
use fgit_raptorq::ProtectedKeyMetadata;
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};

use super::StorageMaintenanceRefusal;

const KEYRING_HEADER: &str = "frankengit-raptorq-keyring-v1";
const MAX_KEYRING_BYTES: usize = 64 * 1024;
const MAX_KEYRING_EPOCHS: usize = 1024;
const RAPTORQ_SYMBOL_AUTH_SALT: &[u8] = b"frankengit/raptorq/symbol-auth/v1";

/// One epoch entry inside a [`RaptorKeyRing`].
#[derive(Clone)]
struct KeyEntry {
    epoch: KeyEpoch,
    lifecycle: KeyLifecycle,
    /// `Some(32 bytes)` while `Active | Retired | Revoked`; `None` once `Erased`.
    root_secret: Option<[u8; 32]>,
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KeyEntry(epoch={}, lifecycle={}, material={})",
            self.epoch,
            self.lifecycle,
            if self.root_secret.is_some() {
                "redacted"
            } else {
                "erased"
            }
        )
    }
}

/// Operator- or node-managed secret key ring governing `RaptorQ` symbol MAC
/// issuance, rotation, retirement, revocation, and cryptographic erasure.
#[derive(Clone, Debug)]
pub struct RaptorKeyRing {
    entries: Vec<KeyEntry>,
}

impl RaptorKeyRing {
    /// Creates a new key ring starting with one active secret at `epoch`.
    #[must_use]
    pub fn from_root_secret(epoch: KeyEpoch, secret: [u8; 32]) -> Self {
        Self {
            entries: vec![KeyEntry {
                epoch,
                lifecycle: KeyLifecycle::Active,
                root_secret: Some(secret),
            }],
        }
    }

    /// Generates a new key ring at [`KeyEpoch::FIRST`] using 256 bits of OS
    /// cryptographic entropy (never derived from public repository IDs).
    pub fn generate_random() -> Result<Self, StorageMaintenanceRefusal> {
        let secret = os_random_32()?;
        Ok(Self::from_root_secret(KeyEpoch::FIRST, secret))
    }

    /// Returns the currently active issuing epoch, or `NoActiveEpoch`.
    pub fn active_epoch(&self) -> Result<KeyEpoch, StorageMaintenanceRefusal> {
        self.entries
            .iter()
            .find(|entry| entry.lifecycle == KeyLifecycle::Active)
            .map(|entry| entry.epoch)
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::NoActiveEpoch,
            ))
    }

    /// Returns every `(epoch, lifecycle)` pair in monotone ascending order.
    #[must_use]
    pub fn epochs(&self) -> Vec<(KeyEpoch, KeyLifecycle)> {
        self.entries
            .iter()
            .map(|entry| (entry.epoch, entry.lifecycle))
            .collect()
    }

    /// Rotates to the next monotone epoch with caller-supplied 256-bit secret
    /// material, retiring the previous active epoch so historical segments stay
    /// verifiable while newly protected segments use the new epoch.
    pub fn rotate(&mut self, next_secret: [u8; 32]) -> Result<KeyEpoch, StorageMaintenanceRefusal> {
        if self.entries.len() >= MAX_KEYRING_EPOCHS {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "raptorq key ring reached maximum epoch capacity",
            ));
        }
        let next_epoch = match self.entries.last() {
            Some(last) => last
                .epoch
                .next()
                .ok_or(StorageMaintenanceRefusal::InvalidQuery(
                    "raptorq key epoch exhausted",
                ))?,
            None => KeyEpoch::FIRST,
        };
        for entry in &mut self.entries {
            if entry.lifecycle == KeyLifecycle::Active {
                entry.lifecycle = KeyLifecycle::Retired;
            }
        }
        self.entries.push(KeyEntry {
            epoch: next_epoch,
            lifecycle: KeyLifecycle::Active,
            root_secret: Some(next_secret),
        });
        Ok(next_epoch)
    }

    /// Rotates to the next monotone epoch using fresh 256-bit OS entropy.
    pub fn rotate_random(&mut self) -> Result<KeyEpoch, StorageMaintenanceRefusal> {
        let secret = os_random_32()?;
        self.rotate(secret)
    }

    /// Revokes `epoch`: it may neither issue new symbols nor verify historical ones.
    pub fn revoke(&mut self, epoch: KeyEpoch) -> Result<(), StorageMaintenanceRefusal> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.epoch == epoch)
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochUnknown { epoch },
            ))?;
        if entry.lifecycle == KeyLifecycle::Erased {
            return Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::MaterialErased { epoch },
            ));
        }
        entry.lifecycle = KeyLifecycle::Revoked;
        Ok(())
    }

    /// Cryptographically erases `epoch`, destroying its root secret bytes and
    /// transitioning it terminally to [`KeyLifecycle::Erased`].
    pub fn erase(&mut self, epoch: KeyEpoch) -> Result<(), StorageMaintenanceRefusal> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.epoch == epoch)
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochUnknown { epoch },
            ))?;
        if entry.lifecycle == KeyLifecycle::Erased {
            return Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::MaterialErased { epoch },
            ));
        }
        entry.lifecycle = KeyLifecycle::Erased;
        entry.root_secret = None;
        Ok(())
    }

    /// Reconstructs the authoritative [`fgit_crypto::KeyHistory<Recovery>`]
    /// state machine for `(tenant, repository)`.
    pub fn key_history(
        &self,
        tenant: TenantId,
        repository: RepositoryId,
    ) -> Result<KeyHistory<Recovery>, StorageMaintenanceRefusal> {
        let first = self
            .entries
            .first()
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::NoActiveEpoch,
            ))?;
        let scope = KeyScope::repository(tenant.as_bytes(), repository.as_bytes());
        let derive_typed = |entry: &KeyEntry| -> SecretKey<Recovery> {
            let root = RootSecret::from_bytes(entry.root_secret.unwrap_or([0_u8; 32]));
            SecretKey::<Recovery>::derive(&root, entry.epoch, scope)
        };
        let mut history = KeyHistory::new(&derive_typed(first));
        apply_entry_state(&mut history, first)?;
        for entry in self.entries.iter().skip(1) {
            let typed = derive_typed(entry);
            history
                .rotate(&typed)
                .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
            apply_entry_state(&mut history, entry)?;
        }
        // Replay retired status on non-active entries in case the active epoch
        // was revoked/erased leaving an earlier retired epoch.
        Ok(history)
    }

    /// Derives the active issuing symbol-authentication context and key-epoch
    /// metadata bound to `(tenant, repository, incarnation, active_epoch)`.
    pub fn issuing_context(
        &self,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
    ) -> Result<(ProtectedKeyMetadata, SecurityContext), StorageMaintenanceRefusal> {
        let expected_active = self.active_epoch()?;
        let history = self.key_history(tenant, repository)?;
        let active_epoch = history
            .issuing_epoch()
            .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
        if active_epoch != expected_active {
            return Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::NoActiveEpoch,
            ));
        }
        history
            .authorize_issue(active_epoch)
            .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.epoch == active_epoch)
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochUnknown {
                    epoch: active_epoch,
                },
            ))?;
        let secret = entry
            .root_secret
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::MaterialErased {
                    epoch: active_epoch,
                },
            ))?;
        let scope = KeyScope::repository(tenant.as_bytes(), repository.as_bytes());
        let typed =
            SecretKey::<Recovery>::derive(&RootSecret::from_bytes(secret), active_epoch, scope);
        let commitment = *typed.id().commitment();
        let ctx = derive_symbol_security_context(
            &secret,
            active_epoch,
            tenant,
            repository,
            incarnation,
            &commitment,
        );
        Ok((
            ProtectedKeyMetadata {
                key_epoch: active_epoch.get(),
                key_commitment: commitment,
            },
            ctx,
        ))
    }

    /// Validates `meta.key_epoch` against [`KeyHistory<Recovery>::authorize_verify`]
    /// and verifies `meta.key_commitment` BEFORE returning the epoch's symbol
    /// authentication context. Refuses missing, revoked, erased, unknown, or
    /// mismatched-secret epochs fail-closed before any symbol enters a decoder.
    pub fn verifying_context(
        &self,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        meta: ProtectedKeyMetadata,
    ) -> Result<SecurityContext, StorageMaintenanceRefusal> {
        let epoch = KeyEpoch::new(meta.key_epoch).ok_or(
            StorageMaintenanceRefusal::InvalidQuery("raptorq key epoch must be non-zero"),
        )?;
        let history = self.key_history(tenant, repository)?;
        history
            .authorize_verify(epoch)
            .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.epoch == epoch)
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochUnknown { epoch },
            ))?;
        let secret = entry
            .root_secret
            .ok_or(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::MaterialErased { epoch },
            ))?;
        let scope = KeyScope::repository(tenant.as_bytes(), repository.as_bytes());
        let typed = SecretKey::<Recovery>::derive(&RootSecret::from_bytes(secret), epoch, scope);
        let expected_commitment = *typed.id().commitment();
        if !verify_mac(&expected_commitment, &meta.key_commitment) {
            return Err(StorageMaintenanceRefusal::Raptor(
                fgit_raptorq::RaptorRefusal::AuthenticationRejected,
            ));
        }
        Ok(derive_symbol_security_context(
            &secret,
            epoch,
            tenant,
            repository,
            incarnation,
            &expected_commitment,
        ))
    }

    /// Serializes the key ring into the canonical `frankengit-raptorq-keyring-v1` text format.
    #[must_use]
    pub fn serialize(&self) -> String {
        let mut out = String::from(KEYRING_HEADER);
        out.push('\n');
        for entry in &self.entries {
            match entry.root_secret {
                Some(secret) => {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!(
                            "epoch {} {} {}\n",
                            entry.epoch.get(),
                            entry.lifecycle.token(),
                            lowercase_hex(&secret)
                        ),
                    );
                }
                None => {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!(
                            "epoch {} {} -\n",
                            entry.epoch.get(),
                            entry.lifecycle.token()
                        ),
                    );
                }
            }
        }
        out
    }

    /// Parses and validates a canonical `frankengit-raptorq-keyring-v1` document.
    pub fn parse(text: &str) -> Result<Self, StorageMaintenanceRefusal> {
        if text.len() > MAX_KEYRING_BYTES {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "raptorq key ring file exceeds 64 KiB limit",
            ));
        }
        let mut lines = text.lines();
        let header = lines.next().ok_or(StorageMaintenanceRefusal::InvalidQuery(
            "empty raptorq key ring file",
        ))?;
        if header.trim_end_matches('\r') != KEYRING_HEADER {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "invalid raptorq key ring header",
            ));
        }
        let mut entries: Vec<KeyEntry> = Vec::new();
        let mut active_count = 0_usize;
        for raw_line in lines {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if entries.len() >= MAX_KEYRING_EPOCHS {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "raptorq key ring exceeds maximum epoch count",
                ));
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 4 || parts[0] != "epoch" {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "malformed raptorq key ring line",
                ));
            }
            let raw_epoch: u32 = parts[1].parse().map_err(|_| {
                StorageMaintenanceRefusal::InvalidQuery("invalid raptorq key epoch number")
            })?;
            let epoch = KeyEpoch::new(raw_epoch).ok_or(StorageMaintenanceRefusal::InvalidQuery(
                "raptorq key epoch must be non-zero",
            ))?;
            if let Some(prev) = entries.last()
                && epoch <= prev.epoch
            {
                return Err(StorageMaintenanceRefusal::KeyLifecycle(
                    KeyLifecycleError::EpochNotMonotone {
                        offered: epoch,
                        latest: prev.epoch,
                    },
                ));
            }
            let lifecycle = match parts[2] {
                "active" => {
                    active_count += 1;
                    KeyLifecycle::Active
                }
                "retired" => KeyLifecycle::Retired,
                "revoked" => KeyLifecycle::Revoked,
                "erased" => KeyLifecycle::Erased,
                _ => {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "unknown raptorq key lifecycle state",
                    ));
                }
            };
            let root_secret = if lifecycle == KeyLifecycle::Erased {
                if parts[3] != "-" {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "erased raptorq key epoch must not store secret bytes",
                    ));
                }
                None
            } else {
                Some(parse_hex_32(parts[3])?)
            };
            entries.push(KeyEntry {
                epoch,
                lifecycle,
                root_secret,
            });
        }
        if entries.is_empty() {
            return Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::NoActiveEpoch,
            ));
        }
        if active_count > 1 {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "raptorq key ring may have at most one active epoch",
            ));
        }
        if entries
            .iter()
            .take(entries.len().saturating_sub(1))
            .any(|entry| entry.lifecycle == KeyLifecycle::Active)
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "only the latest raptorq key epoch may be active",
            ));
        }
        Ok(Self { entries })
    }

    /// Loads a key ring from a Unix private (`0600`, regular, unaliased, `O_NOFOLLOW`) file.
    pub fn load_private_file(path: &Path) -> Result<Self, StorageMaintenanceRefusal> {
        let bytes = read_private_key_file(path)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            StorageMaintenanceRefusal::InvalidQuery("raptorq key ring file is not valid UTF-8")
        })?;
        Self::parse(text)
    }

    /// Persists the key ring atomically with private `0600` permissions and directory fsync.
    pub fn save_private_file(&self, path: &Path) -> Result<(), StorageMaintenanceRefusal> {
        write_private_key_file(path, self.serialize().as_bytes())
    }

    /// Loads or (on `protect` when `create_if_missing == true`) initializes the
    /// node-managed random secret key ring at `<maintenance_root>/raptorq.key`.
    /// Never derives secret bytes from public repository identifiers, and never
    /// overwrites an already-created key file during initialization or retry.
    pub(crate) fn load_or_init_node_managed(
        maintenance_root: &Path,
        create_if_missing: bool,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        let key_path = maintenance_root.join("raptorq.key");
        match fs::symlink_metadata(&key_path) {
            Ok(_) => {
                if create_if_missing {
                    crate::durable_fs::sync_dir_strict(
                        maintenance_root,
                        "sync_existing_raptorq_key_dir",
                        "raptorq_repair_keyring",
                    )
                    .map_err(|error| StorageMaintenanceRefusal::Io {
                        operation: "sync_existing_raptorq_key_dir",
                        detail: error.to_string(),
                    })?;
                }
                Self::load_private_file(&key_path)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !create_if_missing {
                    return Err(StorageMaintenanceRefusal::KeyLifecycle(
                        KeyLifecycleError::NoActiveEpoch,
                    ));
                }
                let ring = Self::generate_random()?;
                match create_private_key_file_exclusive(&key_path, ring.serialize().as_bytes())? {
                    true => Ok(ring),
                    false => Self::load_private_file(&key_path),
                }
            }
            Err(err) => Err(StorageMaintenanceRefusal::Io {
                operation: "inspect_raptorq_key_file",
                detail: err.to_string(),
            }),
        }
    }
}

fn apply_entry_state(
    history: &mut KeyHistory<Recovery>,
    entry: &KeyEntry,
) -> Result<(), StorageMaintenanceRefusal> {
    match entry.lifecycle {
        KeyLifecycle::Active | KeyLifecycle::Retired => Ok(()),
        KeyLifecycle::Revoked => {
            history
                .revoke(entry.epoch)
                .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
            Ok(())
        }
        KeyLifecycle::Erased => {
            history
                .erase(entry.epoch)
                .map_err(StorageMaintenanceRefusal::KeyLifecycle)?;
            Ok(())
        }
    }
}

fn derive_symbol_security_context(
    secret: &[u8; 32],
    epoch: KeyEpoch,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    key_commitment: &[u8; 32],
) -> SecurityContext {
    let purpose_tag = KeyPurpose::Recovery.tag().as_bytes();
    let mut info = Vec::with_capacity(purpose_tag.len() + 128);
    info.push(u8::try_from(purpose_tag.len()).expect("purpose tag fits u8"));
    info.extend_from_slice(purpose_tag);
    info.extend_from_slice(&KeyPurpose::Recovery.code_point().to_be_bytes());
    info.extend_from_slice(&epoch.get().to_be_bytes());
    info.extend_from_slice(tenant.as_bytes());
    info.extend_from_slice(repository.as_bytes());
    info.extend_from_slice(incarnation.as_bytes());
    info.extend_from_slice(key_commitment);
    let key_bytes = derive_key(RAPTORQ_SYMBOL_AUTH_SALT, secret, &info);
    let auth_key = AuthKey::from_bytes(key_bytes).expect("32-byte HKDF key is valid");
    SecurityContext::new(auth_key)
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], StorageMaintenanceRefusal> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "raptorq secret key must be 64 ASCII hex digits",
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = super::hex_nibble(chunk[0])?;
        let lo = super::hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(unix)]
pub(super) fn os_random_32() -> Result<[u8; 32], StorageMaintenanceRefusal> {
    use std::io::Read;
    let mut file =
        fs::File::open("/dev/urandom").map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "open_os_entropy",
            detail: error.to_string(),
        })?;
    let mut out = [0_u8; 32];
    file.read_exact(&mut out)
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "read_os_entropy",
            detail: error.to_string(),
        })?;
    Ok(out)
}

#[cfg(not(unix))]
pub(super) fn os_random_32() -> Result<[u8; 32], StorageMaintenanceRefusal> {
    Err(StorageMaintenanceRefusal::Io {
        operation: "read_os_entropy",
        detail: "OS entropy source requires Unix profile".to_owned(),
    })
}

#[cfg(unix)]
fn read_private_key_file(path: &Path) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let before = fs::symlink_metadata(path).map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "inspect_raptorq_key_file",
        detail: error.to_string(),
    })?;
    if !before.is_file()
        || before.mode() & 0o077 != 0
        || before.nlink() != 1
        || before.len() > MAX_KEYRING_BYTES as u64
    {
        return Err(StorageMaintenanceRefusal::Io {
            operation: "inspect_raptorq_key_file",
            detail: "raptorq key file must be a private (0600) unaliased regular file <= 64 KiB"
                .to_owned(),
        });
    }
    let mut file = fs::File::from(
        rustix::fs::openat(
            rustix::fs::CWD,
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "open_raptorq_key_file",
            detail: io::Error::from(error).to_string(),
        })?,
    );
    let opened = file
        .metadata()
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "inspect_raptorq_key_file",
            detail: error.to_string(),
        })?;
    if !opened.is_file()
        || opened.mode() & 0o077 != 0
        || opened.nlink() != 1
        || (opened.dev(), opened.ino()) != (before.dev(), before.ino())
        || opened.len() > MAX_KEYRING_BYTES as u64
    {
        return Err(StorageMaintenanceRefusal::Io {
            operation: "inspect_raptorq_key_file",
            detail: "raptorq key file changed or violated private custody".to_owned(),
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    (&mut file)
        .take((MAX_KEYRING_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "read_raptorq_key_file",
            detail: error.to_string(),
        })?;
    if buf.len() > MAX_KEYRING_BYTES {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "raptorq key ring file exceeds 64 KiB limit",
        ));
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_private_key_file(_path: &Path) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
    Err(StorageMaintenanceRefusal::Io {
        operation: "open_raptorq_key_file",
        detail: "private key custody requires the Unix profile".to_owned(),
    })
}

#[cfg(unix)]
fn write_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), StorageMaintenanceRefusal> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(StorageMaintenanceRefusal::Io {
            operation: "write_raptorq_key_file",
            detail: "refusing to overwrite symlink or non-regular path for raptorq key file"
                .to_owned(),
        });
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| StorageMaintenanceRefusal::Io {
                operation: "create_raptorq_key_parent",
                detail: error.to_string(),
            })?;
    }
    let file_name = path.file_name().and_then(|name| name.to_str()).ok_or(
        StorageMaintenanceRefusal::InvalidQuery("invalid raptorq key file name"),
    )?;
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        crate::durable_fs::rename_and_sync_dir(
            &tmp_path,
            path,
            "write_raptorq_key_file",
            "raptorq_repair_keyring",
        )?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageMaintenanceRefusal::Io {
            operation: "write_raptorq_key_file",
            detail: error.to_string(),
        });
    }
    Ok(())
}

/// Atomically creates a new private (`0600`) key file without ever overwriting
/// an existing key file (`hard_link` create-only + unlink staging + strict
/// parent directory `sync_all()`). Returns `Ok(true)` if this call created the
/// file, or `Ok(false)` if another writer already created it (after syncing the
/// parent directory so the existing key is durable before reading it).
#[cfg(unix)]
fn create_private_key_file_exclusive(
    path: &Path,
    bytes: &[u8],
) -> Result<bool, StorageMaintenanceRefusal> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_INIT_TMP: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .ok_or(StorageMaintenanceRefusal::InvalidQuery(
            "raptorq key path must have a parent directory",
        ))?;
    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| StorageMaintenanceRefusal::Io {
                operation: "create_raptorq_key_parent",
                detail: error.to_string(),
            })?;
    }
    let file_name = path.file_name().and_then(|name| name.to_str()).ok_or(
        StorageMaintenanceRefusal::InvalidQuery("invalid raptorq key file name"),
    )?;
    let tmp_path = parent.join(format!(
        ".{file_name}.init.{}.{}",
        std::process::id(),
        NEXT_INIT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_raptorq_key_stage",
            detail: error.to_string(),
        })?;
    if let Err(error) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageMaintenanceRefusal::Io {
            operation: "write_raptorq_key_stage",
            detail: error.to_string(),
        });
    }
    drop(f);
    let created = match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            true
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            false
        }
        Err(error) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageMaintenanceRefusal::Io {
                operation: "link_raptorq_key_file",
                detail: error.to_string(),
            });
        }
    };
    crate::durable_fs::sync_dir_strict(
        parent,
        "create_raptorq_key_file_exclusive",
        "raptorq_repair_keyring",
    )
    .map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "create_raptorq_key_file_exclusive",
        detail: error.to_string(),
    })?;
    Ok(created)
}

#[cfg(not(unix))]
fn create_private_key_file_exclusive(
    _path: &Path,
    _bytes: &[u8],
) -> Result<bool, StorageMaintenanceRefusal> {
    Err(StorageMaintenanceRefusal::Io {
        operation: "create_raptorq_key_file_exclusive",
        detail: "private key custody requires the Unix profile".to_owned(),
    })
}

#[cfg(not(unix))]
fn write_private_key_file(_path: &Path, _bytes: &[u8]) -> Result<(), StorageMaintenanceRefusal> {
    Err(StorageMaintenanceRefusal::Io {
        operation: "write_raptorq_key_file",
        detail: "private key custody requires the Unix profile".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (TenantId, RepositoryId, RepositoryIncarnationId) {
        (
            TenantId::from_bytes([0x11; 16]),
            RepositoryId::from_bytes([0x22; 16]),
            RepositoryIncarnationId::from_bytes([0x33; 16]),
        )
    }

    #[test]
    fn parse_enforces_header_monotonicity_single_latest_active_and_erased_purge() {
        let mut ring = RaptorKeyRing::from_root_secret(KeyEpoch::FIRST, [0xA1; 32]);
        let e2 = ring.rotate([0xB2; 32]).expect("rotate to epoch 2");
        assert_eq!(e2.get(), 2);
        ring.revoke(KeyEpoch::FIRST).expect("revoke epoch 1");
        let text = ring.serialize();
        let parsed = RaptorKeyRing::parse(&text).expect("round-trip parse");
        assert_eq!(parsed.epochs(), ring.epochs());

        // Reject wrong header.
        assert!(RaptorKeyRing::parse("bad-header\n").is_err());
        // Reject non-monotone epochs.
        let non_monotone = format!(
            "{KEYRING_HEADER}\nepoch 2 retired {}\nepoch 2 active {}\n",
            lowercase_hex(&[0x11; 32]),
            lowercase_hex(&[0x22; 32]),
        );
        assert!(matches!(
            RaptorKeyRing::parse(&non_monotone),
            Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochNotMonotone { .. }
            ))
        ));
        // Reject earlier epoch marked active when a later epoch exists.
        let stale_active = format!(
            "{KEYRING_HEADER}\nepoch 1 active {}\nepoch 2 retired {}\n",
            lowercase_hex(&[0x11; 32]),
            lowercase_hex(&[0x22; 32]),
        );
        assert!(matches!(
            RaptorKeyRing::parse(&stale_active),
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
        // Reject erased epoch carrying raw secret bytes.
        let erased_leak = format!(
            "{KEYRING_HEADER}\nepoch 1 erased {}\n",
            lowercase_hex(&[0x11; 32]),
        );
        assert!(matches!(
            RaptorKeyRing::parse(&erased_leak),
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
    }

    #[test]
    fn hkdf_domain_separation_and_lifecycle_transitions_fail_closed() {
        let (tenant, repo, incarnation) = ids();
        let mut ring = RaptorKeyRing::from_root_secret(KeyEpoch::FIRST, [0x44; 32]);
        let (meta1, _ctx1) = ring
            .issuing_context(tenant, repo, incarnation)
            .expect("issue epoch 1");
        assert_eq!(meta1.key_epoch, 1);

        // Rotate: epoch 1 becomes Retired (still verifies!), epoch 2 becomes Active.
        let epoch2 = ring.rotate([0x55; 32]).expect("rotate");
        let (meta2, _ctx2) = ring
            .issuing_context(tenant, repo, incarnation)
            .expect("issue epoch 2");
        assert_eq!(meta2.key_epoch, epoch2.get());
        assert_ne!(meta1.key_commitment, meta2.key_commitment);
        assert!(
            ring.verifying_context(tenant, repo, incarnation, meta1)
                .is_ok(),
            "retired epoch 1 must still verify historical segments"
        );

        // Cross-repository commitment replay must fail closed!
        let other_repo = RepositoryId::from_bytes([0x99; 16]);
        assert!(matches!(
            ring.verifying_context(tenant, other_repo, incarnation, meta1),
            Err(StorageMaintenanceRefusal::Raptor(
                fgit_raptorq::RaptorRefusal::AuthenticationRejected
            ))
        ));

        // Revoking epoch 1 refuses verification before any symbol enters a decoder.
        ring.revoke(KeyEpoch::FIRST).expect("revoke epoch 1");
        assert!(matches!(
            ring.verifying_context(tenant, repo, incarnation, meta1),
            Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::EpochRevoked { .. }
            ))
        ));

        // Erasing epoch 2 removes secret bytes and refuses issuing & verification.
        ring.erase(epoch2).expect("erase epoch 2");
        assert!(ring.serialize().contains("epoch 2 erased -"));
        assert!(matches!(
            ring.issuing_context(tenant, repo, incarnation),
            Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::NoActiveEpoch
            ))
        ));
        assert!(matches!(
            ring.verifying_context(tenant, repo, incarnation, meta2),
            Err(StorageMaintenanceRefusal::KeyLifecycle(
                KeyLifecycleError::MaterialErased { .. }
            ))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_refuses_loose_permissions_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("fg-keyring-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let key_path = dir.join("raptorq.key");
        let ring = RaptorKeyRing::from_root_secret(KeyEpoch::FIRST, [0x77; 32]);
        ring.save_private_file(&key_path).expect("save 0600 key");
        assert!(RaptorKeyRing::load_private_file(&key_path).is_ok());

        // Symlink alias MUST refuse both load and save.
        let alias = dir.join("alias.key");
        std::os::unix::fs::symlink(&key_path, &alias).expect("symlink");
        assert!(RaptorKeyRing::load_private_file(&alias).is_err());
        assert!(ring.save_private_file(&alias).is_err());

        // Group/world-readable permissions MUST refuse load.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(RaptorKeyRing::load_private_file(&key_path).is_err());

        // Restoring 0600 succeeds again (permitted twin).
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        assert!(RaptorKeyRing::load_private_file(&key_path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symbol_mac_depends_on_secret_and_refuses_secretless_hkdf_forgery() {
        use fgit_object_fabric::{
            CryptoDigest, DigestAlgorithm, MicrosegmentBuilder, ObjectEnvelope, ObjectKind,
            SegmentLimits, SegmentRecordInput,
        };
        use fgit_raptorq::{
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE, RaptorRefusal, RaptorSegmentTier, protect_segment,
            reconstruct_microsegment,
        };
        use fgit_types::GitHashAlgorithm;

        let (tenant, repo, incarnation) = ids();
        let ring_a = RaptorKeyRing::from_root_secret(KeyEpoch::FIRST, [0xA1; 32]);
        let ring_b = RaptorKeyRing::from_root_secret(KeyEpoch::FIRST, [0xB2; 32]);
        let (meta_a, ctx_a) = ring_a
            .issuing_context(tenant, repo, incarnation)
            .expect("issue context A");
        // Derive two contexts with IDENTICAL public inputs (epoch, tenant, repo,
        // incarnation, key_commitment) differing ONLY in the root secret!
        let ctx_b_same_public = derive_symbol_security_context(
            &[0xB2; 32],
            KeyEpoch::FIRST,
            tenant,
            repo,
            incarnation,
            &meta_a.key_commitment,
        );
        // Secret-less attacker uses all-zero secret (and empty-secret HKDF)
        // with the EXACT same public HKDF info bytes and salt!
        let attacker_zero_secret = derive_symbol_security_context(
            &[0x00; 32],
            KeyEpoch::FIRST,
            tenant,
            repo,
            incarnation,
            &meta_a.key_commitment,
        );
        let purpose_tag = KeyPurpose::Recovery.tag().as_bytes();
        let mut exact_public_info = Vec::new();
        exact_public_info.push(u8::try_from(purpose_tag.len()).unwrap());
        exact_public_info.extend_from_slice(purpose_tag);
        exact_public_info.extend_from_slice(&KeyPurpose::Recovery.code_point().to_be_bytes());
        exact_public_info.extend_from_slice(&KeyEpoch::FIRST.get().to_be_bytes());
        exact_public_info.extend_from_slice(tenant.as_bytes());
        exact_public_info.extend_from_slice(repo.as_bytes());
        exact_public_info.extend_from_slice(incarnation.as_bytes());
        exact_public_info.extend_from_slice(&meta_a.key_commitment);
        let attacker_empty_secret = SecurityContext::new(
            AuthKey::from_bytes(derive_key(
                RAPTORQ_SYMBOL_AUTH_SALT,
                &[],
                &exact_public_info,
            ))
            .expect("32-byte key"),
        );

        let limits = SegmentLimits::default();
        let payload = b"secret-dependent-mac-test-payload\n";
        let oid = fgit_crypto::git_object_id(
            GitHashAlgorithm::Sha256,
            fgit_crypto::GitObjectKind::Blob,
            payload,
        );
        let payload_commitment = CryptoDigest
            .payload_commitment(ObjectKind::Blob, payload)
            .expect("payload commitment");
        let envelope = ObjectEnvelope::new(
            b"ns-mac-test".to_vec(),
            oid,
            ObjectKind::Blob,
            u64::try_from(payload.len()).expect("len fits u64"),
            payload_commitment,
            b"canonical-codec".to_vec(),
            payload_commitment,
            None,
            &limits,
        )
        .expect("valid envelope");
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, limits.clone());
        builder
            .push(SegmentRecordInput {
                envelope,
                payload: payload.to_vec(),
            })
            .expect("push record");
        let seg = builder.build().expect("build segment");

        let prot_a = protect_segment(
            seg.as_bytes(),
            &limits,
            RaptorSegmentTier::MicrosegmentV1,
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
            &ctx_a,
        )
        .expect("protect with secret A");
        let prot_b = protect_segment(
            seg.as_bytes(),
            &limits,
            RaptorSegmentTier::MicrosegmentV1,
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
            &ctx_b_same_public,
        )
        .expect("protect with secret B on identical public inputs");
        assert_eq!(
            prot_a.symbols()[0].symbol().data(),
            prot_b.symbols()[0].symbol().data(),
            "encoded symbol payload bytes must be identical for the same segment"
        );
        let wire_a = prot_a.encode_wire_v2(meta_a).expect("encode wire A");
        let wire_b = prot_b.encode_wire_v2(meta_a).expect("encode wire B");
        assert_ne!(
            wire_a, wire_b,
            "two different root secrets with identical public inputs MUST produce distinct MAC tags"
        );

        // Both secret-less HKDF forgeries and wrong-secret bundle MUST fail
        // closed with AuthenticationRejected!
        let verify_a = ring_a
            .verifying_context(tenant, repo, incarnation, meta_a)
            .expect("verify context A");
        let err_b = reconstruct_microsegment(prot_b.scope(), prot_b.symbols(), &limits, &verify_a)
            .expect_err("different root secret with identical public inputs must reject");
        assert!(
            matches!(err_b, RaptorRefusal::AuthenticationRejected),
            "different root secret must return AuthenticationRejected, got {err_b:?}"
        );
        for (label, attacker_ctx) in [
            ("all-zero secret HKDF", attacker_zero_secret),
            ("empty secret HKDF", attacker_empty_secret),
        ] {
            let forged = protect_segment(
                seg.as_bytes(),
                &limits,
                RaptorSegmentTier::MicrosegmentV1,
                DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
                &attacker_ctx,
            )
            .expect("attacker encodes forged bundle");
            let err =
                reconstruct_microsegment(forged.scope(), forged.symbols(), &limits, &verify_a)
                    .expect_err("secret-less HKDF forgery must be rejected");
            assert!(
                matches!(err, RaptorRefusal::AuthenticationRejected),
                "{label} must return AuthenticationRejected, got {err:?}"
            );
        }

        // Cross-ring verification (ring_b verifying ring_a's bundle) also rejects!
        assert!(matches!(
            ring_b.verifying_context(tenant, repo, incarnation, meta_a),
            Err(StorageMaintenanceRefusal::Raptor(
                RaptorRefusal::AuthenticationRejected
            ))
        ));

        // Permitted twin: genuine secret A verifies and reconstructs cleanly!
        let verified =
            reconstruct_microsegment(prot_a.scope(), prot_a.symbols(), &limits, &verify_a)
                .expect("genuine secret A must verify and reconstruct");
        assert_eq!(verified.bytes(), seg.as_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn keyring_init_and_rotate_refuse_dir_sync_failure_and_retry_never_replaces_key() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-keyring-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();

        // AC 1: Injected folder sync failure during initial creation reports an error.
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = RaptorKeyRing::load_or_init_node_managed(&root, true)
                .expect_err("dir sync failure during key creation must return error");
            assert!(matches!(err, StorageMaintenanceRefusal::Io { .. }));
        }
        // Record the exact bytes that became visible before the injected dir-sync failure
        // (simulating a crash between link/rename and folder sync — AC 4).
        let key_path = root.join("raptorq.key");
        let on_disk_after_crash = fs::read(&key_path).unwrap();

        // AC 2: Retry completes cleanly, leaves exactly one file, and NEVER replaces the key!
        let retried = RaptorKeyRing::load_or_init_node_managed(&root, true)
            .expect("retry after dir sync failure must succeed");
        assert_eq!(
            retried.serialize().as_bytes(),
            on_disk_after_crash.as_slice(),
            "retry MUST preserve the existing repair key and never replace it with a different key"
        );
        let entries: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1, "exactly one key file must exist");

        // AC 1 + AC 2 on rotation save: injected failure refuses, retry completes cleanly with intact ring.
        let mut rotated = retried.clone();
        rotated.rotate([0xCC; 32]).unwrap();
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(rotated.save_private_file(&key_path).is_err());
        }
        rotated.save_private_file(&key_path).unwrap();
        let reopened = RaptorKeyRing::load_private_file(&key_path).unwrap();
        assert_eq!(reopened.serialize(), rotated.serialize());
        assert_eq!(
            fs::read_dir(&root).unwrap().filter_map(Result::ok).count(),
            1
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn keyring_crash_between_rename_and_dir_sync_child_helper() {
        let Some(root_os) = std::env::var_os("FGIT_TEST_KEYRING_CRASH_ROOT") else {
            return;
        };
        let root = std::path::PathBuf::from(root_os);
        let mode = std::env::var("FGIT_TEST_KEYRING_CRASH_MODE").unwrap_or_default();
        if mode == "rotate" {
            let key_path = root.join("raptorq.key");
            let mut ring = RaptorKeyRing::load_private_file(&key_path).unwrap();
            ring.rotate([0xDD; 32]).unwrap();
            let _ = ring.save_private_file(&key_path);
        } else {
            let _ = RaptorKeyRing::load_or_init_node_managed(&root, true);
        }
    }

    #[cfg(unix)]
    #[test]
    fn keyring_process_kill_between_rename_and_dir_sync_reopens_complete_state() {
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-keyring-crash-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let exe = std::env::current_exe().unwrap();

        // Phase 1: kill child between exclusive link and folder sync during initial key creation.
        let status = Command::new(&exe)
            .arg("keyring_crash_between_rename_and_dir_sync_child_helper")
            .arg("--nocapture")
            .env("FGIT_TEST_KEYRING_CRASH_ROOT", &root)
            .env("FGIT_TEST_KEYRING_CRASH_MODE", "init")
            .env(
                crate::durable_fs::CRASH_BEFORE_DIR_SYNC_ENV,
                "create_raptorq_key_file_exclusive",
            )
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "child process must terminate abruptly between link and folder sync"
        );
        let key_path = root.join("raptorq.key");
        let existing_bytes = fs::read(&key_path).ok();
        let reopened = RaptorKeyRing::load_or_init_node_managed(&root, true)
            .expect("reopen after crash between link and folder sync must succeed");
        if let Some(bytes) = existing_bytes {
            assert_eq!(
                reopened.serialize().as_bytes(),
                bytes.as_slice(),
                "reopen must preserve the complete new key and never replace it"
            );
        }

        // Phase 2: kill child between rename and folder sync during key rotation.
        let old_serialized = reopened.serialize();
        let mut expected_rotated = reopened.clone();
        expected_rotated.rotate([0xDD; 32]).unwrap();
        let new_serialized = expected_rotated.serialize();
        let status2 = Command::new(&exe)
            .arg("keyring_crash_between_rename_and_dir_sync_child_helper")
            .arg("--nocapture")
            .env("FGIT_TEST_KEYRING_CRASH_ROOT", &root)
            .env("FGIT_TEST_KEYRING_CRASH_MODE", "rotate")
            .env(
                crate::durable_fs::CRASH_BEFORE_DIR_SYNC_ENV,
                "write_raptorq_key_file",
            )
            .status()
            .unwrap();
        assert!(
            !status2.success(),
            "child process must terminate abruptly between rotation rename and folder sync"
        );
        let after_rotate_crash = RaptorKeyRing::load_private_file(&key_path)
            .expect("key file after crash must decode cleanly");
        let after_serialized = after_rotate_crash.serialize();
        assert!(
            after_serialized == old_serialized || after_serialized == new_serialized,
            "reopened key file must equal either the complete old state or the complete new state"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
