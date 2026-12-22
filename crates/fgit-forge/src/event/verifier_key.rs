//! Canonical repository-controlled, scoped, and revocable agent verifier keys
//! (`frankengit-agent-verifier-trust-root-iwv2p`).
//!
//! Follows the same administrator-controlled trust rule as
//! [`crate::event::protection::RequiredWorkflowCheck`] and
//! [`crate::event::deploy_key`]:
//! - An administrator enrolls each trusted Ed25519 verifying key (never a
//!   secret key) with explicit operation scopes (`ecc`, `autonomous_merge`),
//!   explicit branch scope (`ref_scope_spec`), and administrator-established
//!   independence-dimension facts.
//! - Any independence dimension left `None` in the enrollment record is
//!   `"not_established"` and counts as NOT independent — callers cannot
//!   fabricate independence via CLI flags or seeds.
//! - Revocation publishes through `RepositoryAuthorityHead` CAS, is permanent,
//!   and takes effect at both pre-verification and final publication checks.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_crypto::sha256_digest;
use fgit_types::{PrincipalId, RefName, RefusalCode};

use super::{
    ForgeEvent, ForgeEventPayload, deploy_key::validate_ed25519_public_key, invalid_native,
};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion, VerifierKeyNumber};

/// Bit flag permitting verifying Evidence-Carrying Changes (`execute-ecc`).
pub const VERIFIER_SCOPE_ECC: u8 = 1 << 0;
/// Bit flag permitting verifying autonomous merge queue landings (`land-autonomous`).
pub const VERIFIER_SCOPE_AUTONOMOUS_MERGE: u8 = 1 << 1;
/// Mask of all recognized verifier-key scope bits.
pub const VERIFIER_SCOPE_ALL: u8 = VERIFIER_SCOPE_ECC | VERIFIER_SCOPE_AUTONOMOUS_MERGE;

pub const MAX_VERIFIER_KEY_LABEL_BYTES: usize = 128;
pub const MAX_VERIFIER_KEY_REVOKE_REASON_BYTES: usize = 256;
pub const MAX_VERIFIER_KEY_REF_SCOPE_BYTES: usize = 2048;

const VERIFIER_KEY_ID_DOMAIN: &[u8] = b"frankengit/verifier-key-id/v1\0";

/// Lifecycle state of a canonical enrolled verifier key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifierKeyState {
    Active,
    Revoked,
}

/// Administrator-established independence-dimension facts for one enrolled
/// verifier key (`NORMATIVE_PROTOCOL_CONTRACTS.md` §28, `AGENTS.md` §9).
///
/// Any `None` dimension is `"not_established"` and counts as NOT independent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct EnrolledVerifierFacts {
    pub workspace: Option<u128>,
    pub credentials: Option<u128>,
    pub model_harness: Option<u128>,
    pub context: Option<u128>,
    pub oracle: Option<u128>,
    pub sponsor: Option<u128>,
    pub human: Option<u128>,
}

impl EnrolledVerifierFacts {
    /// Every dimension unestablished (`None` = counts as not independent).
    #[must_use]
    pub const fn all_not_established() -> Self {
        Self {
            workspace: None,
            credentials: None,
            model_harness: None,
            context: None,
            oracle: None,
            sponsor: None,
            human: None,
        }
    }

    /// Names of every dimension whose independence was not canonically established.
    #[must_use]
    pub fn unestablished_dimension_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.workspace.is_none() {
            out.push("workspace");
        }
        if self.credentials.is_none() {
            out.push("credentials");
        }
        if self.model_harness.is_none() {
            out.push("model_harness");
        }
        if self.context.is_none() {
            out.push("context");
        }
        if self.oracle.is_none() {
            out.push("oracle");
        }
        if self.sponsor.is_none() {
            out.push("sponsor");
        }
        if self.human.is_none() {
            out.push("human");
        }
        out
    }

    fn write(&self, out: &mut Encoder) {
        for opt in [
            self.workspace,
            self.credentials,
            self.model_harness,
            self.context,
            self.oracle,
            self.sponsor,
            self.human,
        ] {
            match opt {
                Some(v) => {
                    out.write_scalar(1_u8);
                    out.write_raw(&v.to_be_bytes());
                }
                None => out.write_scalar(0_u8),
            }
        }
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let mut read_opt = |field: &'static str| -> Result<Option<u128>, CodecRefusal> {
            match input.read_scalar::<u8>(field)? {
                0 => Ok(None),
                1 => {
                    let mut raw = [0_u8; 16];
                    raw.copy_from_slice(input.take(field, 16)?);
                    Ok(Some(u128::from_be_bytes(raw)))
                }
                _ => Err(invalid_native(field)),
            }
        };
        Ok(Self {
            workspace: read_opt("verifier_key.fact.workspace")?,
            credentials: read_opt("verifier_key.fact.credentials")?,
            model_harness: read_opt("verifier_key.fact.model_harness")?,
            context: read_opt("verifier_key.fact.context")?,
            oracle: read_opt("verifier_key.fact.oracle")?,
            sponsor: read_opt("verifier_key.fact.sponsor")?,
            human: read_opt("verifier_key.fact.human")?,
        })
    }
}

/// Canonical mutations on one repository verifier-key stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifierKeyAction {
    /// Enroll an active Ed25519 verifying key with explicit scopes and
    /// administrator-established independence facts.
    Enroll {
        principal: PrincipalId,
        sponsor_principal: Option<PrincipalId>,
        public_key: [u8; 32],
        scope_bits: u8,
        /// Branch scope ceiling: `""`/`"all"`, `"none"`, or comma-separated
        /// exact refs (`refs/heads/main`) / trailing-wildcard prefixes (`refs/heads/agent/*`).
        ref_scope_spec: String,
        established_facts: EnrolledVerifierFacts,
        label: String,
    },
    /// Permanently and irreversibly revoke this verifier key.
    Revoke { reason: String },
}

impl VerifierKeyAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Enroll {
                principal,
                sponsor_principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                label,
                ..
            } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("verifier_key.principal"));
                }
                if let Some(sponsor) = sponsor_principal
                    && sponsor.as_bytes() == &[0; 16]
                {
                    return Err(invalid_native("verifier_key.sponsor_principal"));
                }
                validate_ed25519_public_key(public_key)?;
                if *scope_bits == 0 || (*scope_bits & !VERIFIER_SCOPE_ALL) != 0 {
                    return Err(invalid_native("verifier_key.scopes"));
                }
                validate_ref_scope_spec(ref_scope_spec)?;
                if label.trim().is_empty()
                    || label.len() > MAX_VERIFIER_KEY_LABEL_BYTES
                    || label.chars().any(char::is_control)
                {
                    return Err(invalid_native("verifier_key.label"));
                }
                Ok(())
            }
            Self::Revoke { reason } => {
                if reason.len() > MAX_VERIFIER_KEY_REVOKE_REASON_BYTES
                    || reason.chars().any(char::is_control)
                {
                    return Err(invalid_native("verifier_key.revoke_reason"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Enroll {
                principal,
                sponsor_principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                established_facts,
                label,
            } => {
                out.write_scalar(1_u32);
                out.write_opaque_id(principal.as_bytes());
                match sponsor_principal {
                    Some(sponsor) => {
                        out.write_scalar(1_u8);
                        out.write_opaque_id(sponsor.as_bytes());
                    }
                    None => out.write_scalar(0_u8),
                }
                out.write_raw(public_key);
                out.write_scalar(*scope_bits);
                out.write_bytes("verifier_key.ref_scope", ref_scope_spec.as_bytes())?;
                established_facts.write(out);
                out.write_bytes("verifier_key.label", label.as_bytes())?;
            }
            Self::Revoke { reason } => {
                out.write_scalar(2_u32);
                out.write_bytes("verifier_key.revoke_reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("verifier_key.action")? {
            1 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("verifier_key.principal")?);
                let sponsor_principal = match input.read_scalar::<u8>("verifier_key.has_sponsor")? {
                    0 => None,
                    1 => Some(PrincipalId::from_bytes(
                        input.read_opaque_id("verifier_key.sponsor_principal")?,
                    )),
                    _ => return Err(invalid_native("verifier_key.has_sponsor")),
                };
                let mut public_key = [0_u8; 32];
                public_key.copy_from_slice(input.take("verifier_key.public_key", 32)?);
                let scope_bits = input.read_scalar::<u8>("verifier_key.scopes")?;
                let ref_scope_spec = read_utf8(
                    input,
                    "verifier_key.ref_scope",
                    MAX_VERIFIER_KEY_REF_SCOPE_BYTES,
                )?;
                let established_facts = EnrolledVerifierFacts::read(input)?;
                let label = read_utf8(input, "verifier_key.label", MAX_VERIFIER_KEY_LABEL_BYTES)?;
                Self::Enroll {
                    principal,
                    sponsor_principal,
                    public_key,
                    scope_bits,
                    ref_scope_spec,
                    established_facts,
                    label,
                }
            }
            2 => {
                let reason = read_utf8(
                    input,
                    "verifier_key.revoke_reason",
                    MAX_VERIFIER_KEY_REVOKE_REASON_BYTES,
                )?;
                Self::Revoke { reason }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "verifier_key.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for one verifier-key lifecycle transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeVerifierKeyEvent {
    pub actor: PrincipalId,
    pub action: VerifierKeyAction,
}

impl NativeVerifierKeyEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("verifier_key.actor")?);
        let action = VerifierKeyAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierKeyCommand {
    pub number: VerifierKeyNumber,
    pub expected_version: ExpectedVersion,
    pub action: VerifierKeyAction,
}

impl VerifierKeyCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, VerifierKeyAction::Enroll { .. }) => {
                AggregateVersion::FIRST
            }
            (ExpectedVersion::Exactly(prev), VerifierKeyAction::Revoke { .. }) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::VerifierKey(self.number),
            version,
            payload: ForgeEventPayload::VerifierKeyChangedNative(NativeVerifierKeyEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one enrolled verifier key at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierKeySnapshot {
    pub number: VerifierKeyNumber,
    pub version: AggregateVersion,
    pub state: VerifierKeyState,
    pub principal: PrincipalId,
    pub sponsor_principal: Option<PrincipalId>,
    pub public_key: [u8; 32],
    pub scope_bits: u8,
    pub ref_scope_spec: String,
    pub established_facts: EnrolledVerifierFacts,
    pub label: String,
    pub revoke_reason: Option<String>,
    pub enrolled_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl VerifierKeySnapshot {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.state, VerifierKeyState::Active)
    }

    #[must_use]
    pub const fn permits_ecc(&self) -> bool {
        (self.scope_bits & VERIFIER_SCOPE_ECC) != 0
    }

    #[must_use]
    pub const fn permits_autonomous_merge(&self) -> bool {
        (self.scope_bits & VERIFIER_SCOPE_AUTONOMOUS_MERGE) != 0
    }

    /// Deterministic 128-bit verifier key identifier matching
    /// `fgit_agent::derive_verifier_key_id`.
    #[must_use]
    pub fn verifier_key_id(&self) -> u128 {
        let mut preimage = Vec::with_capacity(VERIFIER_KEY_ID_DOMAIN.len() + 32);
        preimage.extend_from_slice(VERIFIER_KEY_ID_DOMAIN);
        preimage.extend_from_slice(&self.public_key);
        let digest = sha256_digest(&preimage);
        let mut id_bytes = [0_u8; 16];
        id_bytes.copy_from_slice(&digest[..16]);
        u128::from_be_bytes(id_bytes)
    }

    /// True when `target_ref` is permitted by this verifier key's enrolled branch scope.
    #[must_use]
    pub fn permits_ref(&self, target_ref: &RefName) -> bool {
        let spec = self.ref_scope_spec.trim();
        if spec.is_empty() || spec == "all" {
            return true;
        }
        if spec == "none" {
            return false;
        }
        let target = target_ref.as_bytes();
        for rule in spec.split(',') {
            let trimmed = rule.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(prefix) = trimmed.strip_suffix("/*") {
                if target.starts_with(prefix.as_bytes()) && target.get(prefix.len()) == Some(&b'/')
                {
                    return true;
                }
            } else if target == trimmed.as_bytes() {
                return true;
            }
        }
        false
    }
}

/// Apply one canonical verifier-key event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&VerifierKeySnapshot>,
    event: &ForgeEvent,
) -> Result<VerifierKeySnapshot, RefusalCode> {
    let (AggregateId::VerifierKey(number), ForgeEventPayload::VerifierKeyChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &ev.action) {
        (
            None,
            VerifierKeyAction::Enroll {
                principal,
                sponsor_principal,
                public_key,
                scope_bits,
                ref_scope_spec,
                established_facts,
                label,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(VerifierKeySnapshot {
                number,
                version: event.version,
                state: VerifierKeyState::Active,
                principal: *principal,
                sponsor_principal: *sponsor_principal,
                public_key: *public_key,
                scope_bits: *scope_bits,
                ref_scope_spec: ref_scope_spec.clone(),
                established_facts: *established_facts,
                label: label.clone(),
                revoke_reason: None,
                enrolled_by: ev.actor,
                last_actor: ev.actor,
            })
        }
        (Some(prev), VerifierKeyAction::Revoke { reason }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != VerifierKeyState::Active
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.state = VerifierKeyState::Revoked;
            next.revoke_reason = Some(reason.clone());
            next.last_actor = ev.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::VerifierKey(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::VerifierKeyChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("verifier_key.aggregate_kind"));
    }
    if let ForgeEventPayload::VerifierKeyChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

fn validate_ref_scope_spec(spec: &str) -> Result<(), CodecRefusal> {
    if spec.len() > MAX_VERIFIER_KEY_REF_SCOPE_BYTES || spec.chars().any(char::is_control) {
        return Err(invalid_native("verifier_key.ref_scope"));
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "all" || trimmed == "none" {
        return Ok(());
    }
    let mut count = 0usize;
    for part in trimmed.split(',') {
        let rule = part.trim();
        if rule.is_empty() {
            return Err(invalid_native("verifier_key.ref_scope"));
        }
        count += 1;
        if count > 64 {
            return Err(invalid_native("verifier_key.ref_scope"));
        }
        let check_ref = rule.strip_suffix("/*").unwrap_or(rule);
        if !check_ref.starts_with("refs/") || check_ref.contains('*') || check_ref.contains("..") {
            return Err(invalid_native("verifier_key.ref_scope"));
        }
    }
    Ok(())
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

    fn admin() -> PrincipalId {
        PrincipalId::from_bytes([0x41; 16])
    }

    fn verifier_principal() -> PrincipalId {
        PrincipalId::from_bytes([0x42; 16])
    }

    fn pubkey(seed: u8) -> [u8; 32] {
        *DsseEd25519SigningKey::from_seed([seed; 32])
            .verifying_key()
            .as_bytes()
    }

    #[test]
    fn verifier_key_enroll_scope_and_irreversible_revoke_round_trip() {
        let key = pubkey(7);
        let facts = EnrolledVerifierFacts {
            workspace: Some(10),
            credentials: Some(20),
            model_harness: Some(30),
            context: None,
            oracle: Some(50),
            sponsor: Some(60),
            human: None,
        };
        let enroll = VerifierKeyCommand {
            number: VerifierKeyNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: VerifierKeyAction::Enroll {
                principal: verifier_principal(),
                sponsor_principal: None,
                public_key: key,
                scope_bits: VERIFIER_SCOPE_ECC,
                ref_scope_spec: "refs/heads/main,refs/heads/agent/*".into(),
                established_facts: facts,
                label: "independent-ci-verifier-1".into(),
            },
        };
        let ev1 = enroll.proposed_event(admin()).expect("proposed event");
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).expect("encode");
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).expect("decode");
        assert_eq!(decoded.events, vec![ev1.clone()]);

        let snap1 = apply_event(None, &ev1).expect("apply enroll");
        assert!(snap1.is_active());
        assert!(snap1.permits_ecc());
        assert!(!snap1.permits_autonomous_merge());
        assert!(snap1.permits_ref(&RefName::try_new(b"refs/heads/main").unwrap()));
        assert!(snap1.permits_ref(&RefName::try_new(b"refs/heads/agent/task-1").unwrap()));
        assert!(!snap1.permits_ref(&RefName::try_new(b"refs/heads/agent-other").unwrap()));
        assert!(!snap1.permits_ref(&RefName::try_new(b"refs/heads/release").unwrap()));
        assert_eq!(
            snap1.established_facts.unestablished_dimension_names(),
            vec!["context", "human"]
        );

        let rev = VerifierKeyCommand {
            number: VerifierKeyNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: VerifierKeyAction::Revoke {
                reason: "key rotated".into(),
            },
        }
        .proposed_event(admin())
        .expect("revoke event");
        let snap2 = apply_event(Some(&snap1), &rev).expect("apply revoke");
        assert!(!snap2.is_active());
        assert_eq!(snap2.revoke_reason.as_deref(), Some("key rotated"));

        // Second revoke on an already-revoked key fails closed.
        let rev2 = VerifierKeyCommand {
            number: VerifierKeyNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: VerifierKeyAction::Revoke {
                reason: "duplicate".into(),
            },
        }
        .proposed_event(admin())
        .expect("revoke2");
        assert!(apply_event(Some(&snap2), &rev2).is_err());

        // Zero key and invalid ref scope refuse.
        let bad_key = VerifierKeyAction::Enroll {
            principal: verifier_principal(),
            sponsor_principal: None,
            public_key: [0; 32],
            scope_bits: VERIFIER_SCOPE_ALL,
            ref_scope_spec: "all".into(),
            established_facts: EnrolledVerifierFacts::all_not_established(),
            label: "bad".into(),
        };
        assert!(bad_key.validate().is_err());
    }
}
