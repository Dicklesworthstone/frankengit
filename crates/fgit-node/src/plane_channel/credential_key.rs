//! Node-owned, restart-stable minting for signed-plane credential intents.
//!
//! A credential's canonical digest participates in its transaction seal. Minting
//! fresh randomness on a retry would therefore change the sealed request. This
//! key derives the same candidate from the exact authenticated frame, while the
//! ordinary admission path still decides whether that candidate may be issued.
//! Only the successful canonical publication may release the credential.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use fgit_crypto::{DigestHasher, HmacSha256, Sha256Hasher, lowercase_hex, verify_mac};
use fgit_types::RepositoryIncarnationId;

use super::{PlaneChannelRefusal, VerifiedPlaneMessage};

const FILE_HEADER: &[u8] = b"frankengit-plane-credential-key-v1\n";
const KEY_FILE_BYTES: usize = FILE_HEADER.len() + 64 + 1;
const KEY_ID_DOMAIN: &[u8] = b"frankengit/plane-credential/key-id/v1\0";
const MINT_DOMAIN: &[u8] = b"frankengit/plane-credential/mint/v1\0";

/// Private node-side entropy for minting credentials from signed plane intents.
///
/// The public [`Self::key_id`] commitment pins the selected key in each intent,
/// so key replacement cannot silently change an already sealed credential.
/// Operators must retain the same secret across restart and unfinished retries.
/// Like the existing `fgit_crypto` HMAC implementation, this type makes no claim
/// that secret memory is zeroized on drop.
pub struct PlaneCredentialKey {
    seed: [u8; 32],
}

impl fmt::Debug for PlaneCredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlaneCredentialKey")
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl PlaneCredentialKey {
    /// Construct from 256 bits of operator-owned secret entropy.
    ///
    /// Rejects an all-zero placeholder. The caller must obtain the seed from a
    /// cryptographically secure entropy source, never from public identifiers.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, String> {
        if seed.iter().all(|byte| *byte == 0) {
            return Err("plane credential key must not be all-zero".to_owned());
        }
        Ok(Self { seed })
    }

    /// Public, domain-separated commitment to the selected private key.
    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        let mut hash = Sha256Hasher::new();
        DigestHasher::update(&mut hash, KEY_ID_DOMAIN);
        DigestHasher::update(&mut hash, &self.seed);
        DigestHasher::finish(hash)
    }

    /// Load the exact versioned format from a bounded private regular file.
    ///
    /// The file is exactly `frankengit-plane-credential-key-v1\n`, 64 lowercase
    /// hexadecimal digits, and a final newline. On Unix, loading refuses
    /// symlinks, hard links, group/world permissions and files replaced or
    /// modified while reading. Platforms without the no-follow open contract
    /// return an error rather than reading a potentially substituted secret.
    pub fn load(path: &Path) -> Result<Self, String> {
        let before = fs::symlink_metadata(path)
            .map_err(|error| format!("cannot inspect plane credential key file: {error}"))?;
        validate_file_metadata(&before)?;
        let mut file = open_private_file(path)?;
        let opened = file
            .metadata()
            .map_err(|error| format!("cannot inspect opened plane credential key file: {error}"))?;
        validate_file_metadata(&opened)?;
        if !crate::bounded_file::same_identity(&before, &opened) {
            return Err("plane credential key file changed during open".to_owned());
        }

        let mut raw = Vec::with_capacity(KEY_FILE_BYTES);
        (&mut file)
            .take((KEY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|error| format!("cannot read plane credential key file: {error}"))?;
        let after = file
            .metadata()
            .map_err(|error| format!("cannot re-inspect plane credential key file: {error}"))?;
        validate_file_metadata(&after)?;
        if raw.len() != KEY_FILE_BYTES
            || opened.len() != after.len()
            || after.len() != raw.len() as u64
            || opened.modified().ok() != after.modified().ok()
        {
            return Err(
                "plane credential key file has invalid length or changed during read".to_owned(),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.ctime() != after.ctime() || opened.ctime_nsec() != after.ctime_nsec() {
                return Err("plane credential key file changed during read".to_owned());
            }
        }
        if !raw.starts_with(FILE_HEADER) || raw.last() != Some(&b'\n') {
            return Err("plane credential key file has invalid versioned format".to_owned());
        }
        let hex = std::str::from_utf8(&raw[FILE_HEADER.len()..raw.len() - 1])
            .map_err(|_| "plane credential key must be 64 lowercase hex digits".to_owned())?;
        let seed = super::keyring::decode_hex_32(hex)
            .ok_or_else(|| "plane credential key must be 64 lowercase hex digits".to_owned())?;
        Self::from_seed(seed)
    }

    /// Derive one candidate without publishing or disclosing it to the plane.
    ///
    /// The authenticated frame digest binds sender key, sequence, intent kind,
    /// body, validity window and signature. The canonical repository incarnation
    /// prevents a recreated repository with the same tenant, repository and key
    /// from reissuing an old bearer secret. The HMAC input is exactly the mint
    /// domain, tenant (16 bytes), repository (16), incarnation (16), signed-frame
    /// SHA-256 (32), and the closed credential prefix (`fg_ses_`, `fg_pat_`, or
    /// `fgagent_`, respectively seven, seven, or eight bytes), in that order.
    pub(crate) fn mint(
        &self,
        verified: &VerifiedPlaneMessage,
        incarnation: RepositoryIncarnationId,
        expected_key_id: &[u8; 32],
        prefix: &str,
    ) -> Result<String, PlaneChannelRefusal> {
        if !verify_mac(&self.key_id(), expected_key_id) {
            return Err(PlaneChannelRefusal::CredentialKeyMismatch);
        }
        if !matches!(prefix, "fg_ses_" | "fg_pat_" | "fgagent_") {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "unsupported plane credential kind".to_owned(),
            });
        }
        let mut mac = HmacSha256::new(&self.seed);
        mac.update(MINT_DOMAIN);
        mac.update(verified.message.tenant_id.as_bytes());
        mac.update(verified.message.repository_id.as_bytes());
        mac.update(incarnation.as_bytes());
        mac.update(&verified.message_sha256);
        mac.update(prefix.as_bytes());
        Ok(format!("{prefix}{}", lowercase_hex(&mac.finish())))
    }
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> Result<File, String> {
    crate::bounded_file::open_readonly(path)
        .map_err(|error| format!("cannot open plane credential key file: {error}"))
}

#[cfg(not(unix))]
fn open_private_file(_path: &Path) -> Result<File, String> {
    Err("secure plane credential key file loading is unsupported on this platform".to_owned())
}

fn validate_file_metadata(metadata: &fs::Metadata) -> Result<(), String> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("plane credential key file must be a regular file, not a symlink".to_owned());
    }
    if metadata.len() > KEY_FILE_BYTES as u64 {
        return Err("plane credential key file exceeds its fixed format size".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err("plane credential key file must not have hard links".to_owned());
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                "plane credential key file must not grant group or world permissions".to_owned(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use fgit_crypto::DsseEd25519SigningKey;
    use fgit_forge::event::account::{AccountAction, AccountCommand};
    use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion};
    use fgit_types::{PrincipalId, RepositoryId, TenantId};

    use super::*;
    use crate::plane_channel::{
        AccountPlaneIntent, PLANE_CHANNEL_VERSION, PinnedPlaneKey, PlaneIntentKind, PlaneKeyRing,
        PlaneMessage, verify_signed_frame,
    };

    const NOW: u64 = 1_750_000_000;
    const SEED: [u8; 32] = [0x71; 32];
    const INCARNATION: RepositoryIncarnationId = RepositoryIncarnationId::from_bytes([0x33; 16]);

    fn message() -> PlaneMessage {
        let intent = AccountPlaneIntent {
            actor: PrincipalId::from_bytes([0x31; 16]),
            command: AccountCommand {
                number: AccountNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: AccountAction::EndAllSessions {
                    reason: "end".to_owned(),
                },
            },
        };
        PlaneMessage {
            channel_version: PLANE_CHANNEL_VERSION,
            tenant_id: TenantId::from_bytes([0x11; 16]),
            repository_id: RepositoryId::from_bytes([0x22; 16]),
            key_id: "accounts".to_owned(),
            sequence: 1,
            issued_at: NOW - 10,
            expires_at: NOW + 60,
            intent_kind: PlaneIntentKind::EndAllAccountSessions
                .wire_name()
                .to_owned(),
            intent_body: intent.encode().unwrap(),
            staged_file: None,
        }
    }

    fn verified(message: PlaneMessage, signing_seed: u8) -> VerifiedPlaneMessage {
        let signing = DsseEd25519SigningKey::from_seed([signing_seed; 32]);
        let ring = PlaneKeyRing::new(
            message.tenant_id,
            message.repository_id,
            vec![PinnedPlaneKey {
                key_id: message.key_id.clone(),
                verifying_key: signing.verifying_key(),
                not_before: NOW - 3600,
                not_after: NOW + 3600,
                allowed_intents: [
                    PlaneIntentKind::EndAllAccountSessions,
                    PlaneIntentKind::UpdateAccountAttribution,
                ]
                .into_iter()
                .collect(),
            }],
        )
        .unwrap();
        verify_signed_frame(&message.sign_frame(&signing).unwrap(), &ring, None, NOW).unwrap()
    }

    #[test]
    fn key_commitment_and_mint_match_independent_sha256_hmac_vectors() {
        // Pinned with Python hashlib/hmac, independent of fgit_crypto. The
        // digest is fixed here to test the exact minter preimage independently
        // of the already separately tested signature and frame codec.
        let key = PlaneCredentialKey::from_seed(SEED).unwrap();
        assert_eq!(
            lowercase_hex(&key.key_id()),
            "43c9e85565d1ea5c1f263a8234f3df38c2cf147a8b54c2e09b7211d5e47ea4e6"
        );
        let mut request = verified(message(), 0x61);
        request.message_sha256 = [0x44; 32];
        assert_eq!(
            key.mint(&request, INCARNATION, &key.key_id(), "fg_ses_")
                .unwrap(),
            "fg_ses_9a73c2e3bd620cfacec4992dac3de54ae879bffb03f7cc9caef7805d7b1578ac"
        );
        assert_eq!(
            key.mint(&request, INCARNATION, &key.key_id(), "fg_pat_")
                .unwrap(),
            "fg_pat_01ae052fbc69f2c91cfcd782f7fa859be02415d72e26eba667e69a3d2c88575f"
        );
    }

    #[test]
    fn exact_retry_is_stable_and_signed_contexts_are_distinct() {
        let key = PlaneCredentialKey::from_seed(SEED).unwrap();
        let request = verified(message(), 0x61);
        let original = key
            .mint(&request, INCARNATION, &key.key_id(), "fg_ses_")
            .unwrap();
        assert_eq!(
            original,
            PlaneCredentialKey::from_seed(SEED)
                .unwrap()
                .mint(
                    &verified(message(), 0x61),
                    INCARNATION,
                    &key.key_id(),
                    "fg_ses_"
                )
                .unwrap()
        );
        let mut variants = Vec::new();
        let mut other = message();
        other.tenant_id = TenantId::from_bytes([0x12; 16]);
        variants.push(other);
        let mut other = message();
        other.repository_id = RepositoryId::from_bytes([0x23; 16]);
        variants.push(other);
        let mut other = message();
        other.key_id = "accounts-next".to_owned();
        variants.push(other);
        let mut other = message();
        other.sequence += 1;
        variants.push(other);
        let mut other = message();
        other.issued_at -= 1;
        variants.push(other);
        let mut other = message();
        other.expires_at += 1;
        variants.push(other);
        let mut other = message();
        other.intent_kind = PlaneIntentKind::UpdateAccountAttribution
            .wire_name()
            .to_owned();
        variants.push(other);
        let mut other = message();
        other.intent_body[0] ^= 1;
        variants.push(other);
        let mut other = message();
        other.intent_body[23] = 2;
        variants.push(other);
        let mut other = message();
        other.intent_body[31] = 2;
        variants.push(other);
        let mut other = message();
        *other.intent_body.last_mut().unwrap() = b's';
        variants.push(other);

        let mut issued = BTreeSet::from([original]);
        for other in variants {
            assert!(
                issued.insert(
                    key.mint(
                        &verified(other, 0x61),
                        INCARNATION,
                        &key.key_id(),
                        "fg_ses_"
                    )
                    .unwrap()
                )
            );
        }
        assert!(
            issued.insert(
                key.mint(
                    &verified(message(), 0x62),
                    INCARNATION,
                    &key.key_id(),
                    "fg_ses_"
                )
                .unwrap()
            )
        );
        assert!(
            issued.insert(
                key.mint(&request, INCARNATION, &key.key_id(), "fg_pat_")
                    .unwrap()
            )
        );
        assert!(
            issued.insert(
                key.mint(
                    &request,
                    RepositoryIncarnationId::from_bytes([0x34; 16]),
                    &key.key_id(),
                    "fg_ses_",
                )
                .unwrap()
            )
        );
        let replacement = PlaneCredentialKey::from_seed([0x72; 32]).unwrap();
        assert!(
            issued.insert(
                replacement
                    .mint(&request, INCARNATION, &replacement.key_id(), "fg_ses_")
                    .unwrap()
            )
        );
    }

    #[test]
    fn wrong_key_unknown_prefix_and_zero_seed_fail_without_disclosure() {
        assert!(PlaneCredentialKey::from_seed([0; 32]).is_err());
        let key = PlaneCredentialKey::from_seed(SEED).unwrap();
        let request = verified(message(), 0x61);
        let replacement = PlaneCredentialKey::from_seed([0x72; 32]).unwrap();
        assert_eq!(
            replacement.mint(&request, INCARNATION, &key.key_id(), "fg_ses_"),
            Err(PlaneChannelRefusal::CredentialKeyMismatch)
        );
        for prefix in ["", "fg_ses", "fg_agent_", "fg_pat_\n", "FG_SES_"] {
            let error = key
                .mint(&request, INCARNATION, &key.key_id(), prefix)
                .unwrap_err();
            assert!(matches!(
                error,
                PlaneChannelRefusal::MalformedMessage { .. }
            ));
            assert!(!error.to_string().contains(&lowercase_hex(&SEED)));
        }
        let debug = format!("{key:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains(&lowercase_hex(&SEED)));
        assert!(!debug.contains(&format!("{SEED:?}")));
    }

    #[cfg(unix)]
    struct Scratch(PathBuf);

    #[cfg(unix)]
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "fg-plane-credential-key-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let path = self.0.join(name);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
            path
        }
    }

    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn file_bytes(seed: &[u8; 32]) -> Vec<u8> {
        let mut bytes = FILE_HEADER.to_vec();
        bytes.extend_from_slice(lowercase_hex(seed).as_bytes());
        bytes.push(b'\n');
        bytes
    }

    #[cfg(unix)]
    #[test]
    fn private_file_reload_preserves_credential_across_restart() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new();
        let path = scratch.write("key", &file_bytes(&SEED));
        let request = verified(message(), 0x61);
        let key = PlaneCredentialKey::load(&path).unwrap();
        let token = key
            .mint(&request, INCARNATION, &key.key_id(), "fg_pat_")
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let restarted = PlaneCredentialKey::load(&path).unwrap();
        assert_eq!(key.key_id(), restarted.key_id());
        assert_eq!(
            token,
            restarted
                .mint(&request, INCARNATION, &key.key_id(), "fg_pat_")
                .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn loading_refuses_exposed_aliased_and_nonregular_secret_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let scratch = Scratch::new();
        let path = scratch.write("key", &file_bytes(&SEED));
        for mode in [0o604, 0o640, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(PlaneCredentialKey::load(&path).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = scratch.0.join("symlink");
        symlink(&path, &link).unwrap();
        assert!(PlaneCredentialKey::load(&link).is_err());
        let alias = scratch.0.join("hardlink");
        fs::hard_link(&path, &alias).unwrap();
        assert!(PlaneCredentialKey::load(&path).is_err());
        assert!(PlaneCredentialKey::load(&alias).is_err());
        assert!(PlaneCredentialKey::load(&scratch.0).is_err());
        let fifo = scratch.0.join("fifo");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        assert!(PlaneCredentialKey::load(&fifo).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn invalid_key_file_formats_never_echo_secret_material() {
        let scratch = Scratch::new();
        let valid = file_bytes(&SEED);
        let mut uppercase = valid.clone();
        uppercase[FILE_HEADER.len()] = b'A';
        let mut invalid_hex = valid.clone();
        invalid_hex[FILE_HEADER.len()] = b'g';
        let mut invalid_utf8 = valid.clone();
        invalid_utf8[FILE_HEADER.len()] = 0xff;
        let mut wrong_header = valid.clone();
        wrong_header[0] = b'F';
        let mut extra = valid.clone();
        extra.push(b'\n');
        for (index, bytes) in [
            Vec::new(),
            valid[..valid.len() - 1].to_vec(),
            uppercase,
            invalid_hex,
            invalid_utf8,
            wrong_header,
            extra,
            file_bytes(&[0; 32]),
        ]
        .iter()
        .enumerate()
        {
            let path = scratch.write(&format!("invalid-{index}"), bytes);
            let error = PlaneCredentialKey::load(&path).unwrap_err();
            assert!(!error.contains(&lowercase_hex(&SEED)));
        }
    }
}
