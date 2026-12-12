//! Canonical revocable and rotatable SSH Ed25519 deploy keys
//! (`frankengit-root-doctrine-x2mv.4.13`).
//!
//! Only the 32-byte Ed25519 public verifying key is recorded in canonical state
//! (never any secret key). Revocation and rotation publish canonical events
//! through `RepositoryAuthorityHead` CAS and take effect on the very next SSH
//! command.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, DeployKeyNumber, ExpectedVersion};

/// Bit flag permitting `git-upload-pack` reads.
pub const DEPLOY_KEY_SCOPE_READ: u8 = 1 << 0;
/// Bit flag permitting `git-receive-pack` writes.
pub const DEPLOY_KEY_SCOPE_WRITE: u8 = 1 << 1;
/// Mask of all recognized deploy-key scope bits.
pub const DEPLOY_KEY_SCOPE_ALL: u8 = DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE;

pub const MAX_DEPLOY_KEY_LABEL_BYTES: usize = 128;
pub const MAX_DEPLOY_KEY_REVOKE_REASON_BYTES: usize = 256;
pub const MAX_DEPLOY_KEY_REF_SCOPE_BYTES: usize = 2048;

/// Lifecycle state of a canonical deploy key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeployKeyState {
    Active,
    Revoked,
}

/// Canonical mutations on one SSH deploy-key stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeployKeyAction {
    /// Register an active Ed25519 public key bound to one principal and scope mask.
    Create {
        principal: PrincipalId,
        public_key: [u8; 32],
        /// Nonzero subset of `DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE`.
        scope_bits: u8,
        /// Optional ref-write ceiling (`""` or `"all"` or `"none"` or exact/prefix rules).
        ref_scope_spec: String,
        label: String,
    },
    /// Atomically replace the active Ed25519 public key so the old key is immediately refused.
    Rotate { new_public_key: [u8; 32] },
    /// Permanently and irreversibly revoke this deploy key.
    Revoke { reason: String },
}

impl DeployKeyAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                label,
            } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("deploy_key.principal"));
                }
                validate_ed25519_public_key(public_key)?;
                if *scope_bits == 0 || (*scope_bits & !DEPLOY_KEY_SCOPE_ALL) != 0 {
                    return Err(invalid_native("deploy_key.scopes"));
                }
                if ref_scope_spec.len() > MAX_DEPLOY_KEY_REF_SCOPE_BYTES
                    || ref_scope_spec.chars().any(char::is_control)
                {
                    return Err(invalid_native("deploy_key.ref_scope"));
                }
                if label.trim().is_empty()
                    || label.len() > MAX_DEPLOY_KEY_LABEL_BYTES
                    || label.chars().any(char::is_control)
                {
                    return Err(invalid_native("deploy_key.label"));
                }
                Ok(())
            }
            Self::Rotate { new_public_key } => validate_ed25519_public_key(new_public_key),
            Self::Revoke { reason } => {
                if reason.len() > MAX_DEPLOY_KEY_REVOKE_REASON_BYTES
                    || reason.chars().any(char::is_control)
                {
                    return Err(invalid_native("deploy_key.revoke_reason"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Create {
                principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                label,
            } => {
                out.write_scalar(1_u32);
                out.write_opaque_id(principal.as_bytes());
                out.write_raw(public_key);
                out.write_scalar(*scope_bits);
                out.write_bytes("deploy_key.ref_scope", ref_scope_spec.as_bytes())?;
                out.write_bytes("deploy_key.label", label.as_bytes())?;
            }
            Self::Rotate { new_public_key } => {
                out.write_scalar(2_u32);
                out.write_raw(new_public_key);
            }
            Self::Revoke { reason } => {
                out.write_scalar(3_u32);
                out.write_bytes("deploy_key.revoke_reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("deploy_key.action")? {
            1 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("deploy_key.principal")?);
                let mut public_key = [0_u8; 32];
                public_key.copy_from_slice(input.take("deploy_key.public_key", 32)?);
                let scope_bits = input.read_scalar::<u8>("deploy_key.scopes")?;
                let ref_scope_spec = read_utf8(
                    input,
                    "deploy_key.ref_scope",
                    MAX_DEPLOY_KEY_REF_SCOPE_BYTES,
                )?;
                let label = read_utf8(input, "deploy_key.label", MAX_DEPLOY_KEY_LABEL_BYTES)?;
                Self::Create {
                    principal,
                    public_key,
                    scope_bits,
                    ref_scope_spec,
                    label,
                }
            }
            2 => {
                let mut new_public_key = [0_u8; 32];
                new_public_key.copy_from_slice(input.take("deploy_key.new_public_key", 32)?);
                Self::Rotate { new_public_key }
            }
            3 => {
                let reason = read_utf8(
                    input,
                    "deploy_key.revoke_reason",
                    MAX_DEPLOY_KEY_REVOKE_REASON_BYTES,
                )?;
                Self::Revoke { reason }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "deploy_key.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for an SSH deploy-key transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDeployKeyEvent {
    pub actor: PrincipalId,
    pub action: DeployKeyAction,
}

impl NativeDeployKeyEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("deploy_key.actor")?);
        let action = DeployKeyAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeployKeyCommand {
    pub number: DeployKeyNumber,
    pub expected_version: ExpectedVersion,
    pub action: DeployKeyAction,
}

impl DeployKeyCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, DeployKeyAction::Create { .. }) => AggregateVersion::FIRST,
            (
                ExpectedVersion::Exactly(prev),
                DeployKeyAction::Rotate { .. } | DeployKeyAction::Revoke { .. },
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::DeployKey(self.number),
            version,
            payload: ForgeEventPayload::DeployKeyChangedNative(NativeDeployKeyEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one SSH deploy key at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeployKeySnapshot {
    pub number: DeployKeyNumber,
    pub version: AggregateVersion,
    pub state: DeployKeyState,
    pub principal: PrincipalId,
    pub public_key: [u8; 32],
    pub scope_bits: u8,
    pub ref_scope_spec: String,
    pub label: String,
    pub rotation_count: u64,
    pub revoke_reason: Option<String>,
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl DeployKeySnapshot {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.state, DeployKeyState::Active)
    }

    #[must_use]
    pub const fn permits_read(&self) -> bool {
        (self.scope_bits & DEPLOY_KEY_SCOPE_READ) != 0
    }

    #[must_use]
    pub const fn permits_write(&self) -> bool {
        (self.scope_bits & DEPLOY_KEY_SCOPE_WRITE) != 0
    }
}

/// Apply one canonical deploy-key event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&DeployKeySnapshot>,
    event: &ForgeEvent,
) -> Result<DeployKeySnapshot, RefusalCode> {
    let (AggregateId::DeployKey(number), ForgeEventPayload::DeployKeyChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &ev.action) {
        (
            None,
            DeployKeyAction::Create {
                principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                label,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(DeployKeySnapshot {
                number,
                version: event.version,
                state: DeployKeyState::Active,
                principal: *principal,
                public_key: *public_key,
                scope_bits: *scope_bits,
                ref_scope_spec: ref_scope_spec.clone(),
                label: label.clone(),
                rotation_count: 0,
                revoke_reason: None,
                created_by: ev.actor,
                last_actor: ev.actor,
            })
        }
        (Some(prev), DeployKeyAction::Rotate { new_public_key }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != DeployKeyState::Active
                || prev.public_key == *new_public_key
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.public_key = *new_public_key;
            next.rotation_count = next.rotation_count.saturating_add(1);
            next.last_actor = ev.actor;
            Ok(next)
        }
        (Some(prev), DeployKeyAction::Revoke { reason }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != DeployKeyState::Active
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.state = DeployKeyState::Revoked;
            next.revoke_reason = Some(reason.clone());
            next.last_actor = ev.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::DeployKey(_));
    let is_payload = matches!(event.payload, ForgeEventPayload::DeployKeyChangedNative(_));
    if is_agg != is_payload {
        return Err(invalid_native("deploy_key.aggregate_kind"));
    }
    if let ForgeEventPayload::DeployKeyChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

/// Known Ed25519 small-order (torsion) compressed points rejected by strict
/// verification (`ed25519_dalek::VerifyingKey::is_weak`).
const ED25519_SMALL_ORDER_POINTS: [[u8; 32]; 8] = [
    [0x00; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
];

pub(crate) fn validate_ed25519_public_key(bytes: &[u8; 32]) -> Result<(), CodecRefusal> {
    if ED25519_SMALL_ORDER_POINTS.contains(bytes) {
        return Err(invalid_native("deploy_key.public_key"));
    }
    let key = fgit_crypto::VerifyingKey::from_bytes(*bytes);
    match fgit_crypto::verify_dsse_ed25519(&key, "fgit/key-check", b"", &[0_u8; 64]) {
        Err(fgit_crypto::DsseSignatureError::Signature(
            fgit_crypto::SignatureError::MalformedVerifyingKey,
        )) => Err(invalid_native("deploy_key.public_key")),
        _ => Ok(()),
    }
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max_len: usize,
) -> Result<String, CodecRefusal> {
    let raw = input.read_bytes(field)?;
    if raw.len() > max_len {
        return Err(CodecRefusal::ValueUnrepresentable {
            field,
            observed: raw.len() as u64,
            limit: max_len as u64,
        });
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ForgeEventBatch;
    use fgit_codec::{DecodeLimits, decode_body, encode_body};
    use fgit_crypto::DsseEd25519SigningKey;

    fn actor() -> PrincipalId {
        PrincipalId::from_bytes([0x31; 16])
    }

    fn principal() -> PrincipalId {
        PrincipalId::from_bytes([0x32; 16])
    }

    fn pubkey(seed: u8) -> [u8; 32] {
        let sk = DsseEd25519SigningKey::from_seed([seed; 32]);
        *sk.verifying_key().as_bytes()
    }

    #[test]
    fn deploy_key_create_rotate_revoke_and_paired_refusals() {
        let k1 = pubkey(1);
        let k2 = pubkey(2);
        let create = DeployKeyCommand {
            number: DeployKeyNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: DeployKeyAction::Create {
                principal: principal(),
                public_key: k1,
                scope_bits: DEPLOY_KEY_SCOPE_ALL,
                ref_scope_spec: "all".into(),
                label: "deploy-ssh-1".into(),
            },
        };
        let ev1 = create.proposed_event(actor()).unwrap();
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);

        let snap1 = apply_event(None, &ev1).unwrap();
        assert!(snap1.is_active() && snap1.permits_read() && snap1.permits_write());

        let rot = DeployKeyCommand {
            number: DeployKeyNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: DeployKeyAction::Rotate { new_public_key: k2 },
        }
        .proposed_event(actor())
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &rot).unwrap();
        assert_eq!(snap2.public_key, k2);
        assert_eq!(snap2.rotation_count, 1);

        let rev = DeployKeyCommand {
            number: DeployKeyNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: DeployKeyAction::Revoke {
                reason: "decommissioned runner".into(),
            },
        }
        .proposed_event(actor())
        .unwrap();
        let snap3 = apply_event(Some(&snap2), &rev).unwrap();
        assert!(!snap3.is_active());

        // Zero key and empty scopes are refused.
        let bad = DeployKeyAction::Create {
            principal: principal(),
            public_key: [0; 32],
            scope_bits: DEPLOY_KEY_SCOPE_READ,
            ref_scope_spec: String::new(),
            label: "bad".into(),
        };
        assert!(bad.validate().is_err());
    }
}
