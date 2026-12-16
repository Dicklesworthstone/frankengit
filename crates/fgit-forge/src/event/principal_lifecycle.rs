//! Canonical principal deprovisioning receipts and reactivation lifecycle
//! (`frankengit-epic-zy8q.69`).
//!
//! Records every `fg principal deprovision` / SCIM deprovision receipt durably
//! under `AggregateId::PrincipalLifecycle(PrincipalId)` in canonical
//! `RepositoryAuthorityHead` state so:
//! - a rerun with the same `idempotency_key` returns the exact original receipt
//!   verbatim and revokes nothing new;
//! - every revoked credential and every containment failure is durably audited;
//! - reactivation restores ONLY the recorded organisation and team memberships
//!   and NEVER restores any revoked credential.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::organisation::OrganisationRole;
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{
    AggregateId, AggregateVersion, ExpectedVersion, OrganisationNumber, TeamNumber,
};

pub const MAX_DEPROVISION_KEY_BYTES: usize = 128;
pub const MAX_RECEIPT_ID_BYTES: usize = 128;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_LOCATION_BYTES: usize = 256;
pub const MAX_REASON_BYTES: usize = 256;
pub const MAX_ID_DIGEST_BYTES: usize = 128;
pub const MAX_REVOKED_ITEMS_PER_RECEIPT: usize = 1024;
pub const MAX_MEMBERSHIPS_PER_RECEIPT: usize = 256;
pub const MAX_CONTAINMENT_FAILURES_PER_RECEIPT: usize = 256;
pub const MAX_RETAINED_RECEIPTS_PER_PRINCIPAL: usize = 64;

/// Lifecycle state of one canonical principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalLifecycleStatus {
    Active,
    Deprovisioned,
}

impl PrincipalLifecycleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deprovisioned => "deprovisioned",
        }
    }
}

/// Kind of credential revoked or observed still-live during deprovisioning.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeprovisionedCredentialKind {
    AccountSession,
    PersonalAccessToken,
    AccountSshKey,
    CanonicalDeployKey,
    AgentCredential,
    HttpFileToken,
    SshFileDeployKey,
    RepositoryCollaborator,
    OrganisationMembership,
    TeamMembership,
}

impl DeprovisionedCredentialKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountSession => "account_session",
            Self::PersonalAccessToken => "personal_access_token",
            Self::AccountSshKey => "account_ssh_key",
            Self::CanonicalDeployKey => "canonical_deploy_key",
            Self::AgentCredential => "agent_credential",
            Self::HttpFileToken => "http_file_token",
            Self::SshFileDeployKey => "ssh_file_deploy_key",
            Self::RepositoryCollaborator => "repository_collaborator",
            Self::OrganisationMembership => "organisation_membership",
            Self::TeamMembership => "team_membership",
        }
    }

    #[must_use]
    pub const fn code_point(self) -> u32 {
        match self {
            Self::AccountSession => 1,
            Self::PersonalAccessToken => 2,
            Self::AccountSshKey => 3,
            Self::CanonicalDeployKey => 4,
            Self::AgentCredential => 5,
            Self::HttpFileToken => 6,
            Self::SshFileDeployKey => 7,
            Self::RepositoryCollaborator => 8,
            Self::OrganisationMembership => 9,
            Self::TeamMembership => 10,
        }
    }

    pub const fn from_code_point(v: u32) -> Result<Self, CodecRefusal> {
        match v {
            1 => Ok(Self::AccountSession),
            2 => Ok(Self::PersonalAccessToken),
            3 => Ok(Self::AccountSshKey),
            4 => Ok(Self::CanonicalDeployKey),
            5 => Ok(Self::AgentCredential),
            6 => Ok(Self::HttpFileToken),
            7 => Ok(Self::SshFileDeployKey),
            8 => Ok(Self::RepositoryCollaborator),
            9 => Ok(Self::OrganisationMembership),
            10 => Ok(Self::TeamMembership),
            _ => Err(invalid_native("principal_lifecycle.credential_kind")),
        }
    }
}

/// One durably revoked credential recorded inside a deprovision receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokedCredentialEntry {
    pub kind: DeprovisionedCredentialKind,
    /// Non-secret SHA-256 hex digest or canonical identifier of the revoked credential.
    pub id_digest: String,
    pub label: String,
    pub location: String,
    pub revoked_at: u64,
}

impl RevokedCredentialEntry {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_text(
            &self.id_digest,
            1,
            MAX_ID_DIGEST_BYTES,
            "principal_lifecycle.id_digest",
        )?;
        validate_text(&self.label, 0, MAX_LABEL_BYTES, "principal_lifecycle.label")?;
        validate_text(
            &self.location,
            1,
            MAX_LOCATION_BYTES,
            "principal_lifecycle.location",
        )?;
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(self.kind.code_point());
        out.write_bytes("principal_lifecycle.id_digest", self.id_digest.as_bytes())?;
        out.write_bytes("principal_lifecycle.label", self.label.as_bytes())?;
        out.write_bytes("principal_lifecycle.location", self.location.as_bytes())?;
        out.write_scalar(self.revoked_at);
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let kind = DeprovisionedCredentialKind::from_code_point(
            input.read_scalar::<u32>("principal_lifecycle.credential_kind")?,
        )?;
        let id_digest = read_utf8(input, "principal_lifecycle.id_digest", MAX_ID_DIGEST_BYTES)?;
        let label = read_utf8(input, "principal_lifecycle.label", MAX_LABEL_BYTES)?;
        let location = read_utf8(input, "principal_lifecycle.location", MAX_LOCATION_BYTES)?;
        let revoked_at = input.read_scalar::<u64>("principal_lifecycle.revoked_at")?;
        let item = Self {
            kind,
            id_digest,
            label,
            location,
            revoked_at,
        };
        item.validate()?;
        Ok(item)
    }
}

/// One credential or membership that remained live when deprovisioning could
/// not complete (surfaced as a typed containment failure).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainmentFailureEntry {
    pub kind: DeprovisionedCredentialKind,
    pub id_digest: String,
    pub location: String,
    pub reason: String,
}

impl ContainmentFailureEntry {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_text(
            &self.id_digest,
            1,
            MAX_ID_DIGEST_BYTES,
            "principal_lifecycle.failure_digest",
        )?;
        validate_text(
            &self.location,
            1,
            MAX_LOCATION_BYTES,
            "principal_lifecycle.failure_location",
        )?;
        validate_text(
            &self.reason,
            1,
            MAX_REASON_BYTES,
            "principal_lifecycle.failure_reason",
        )?;
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(self.kind.code_point());
        out.write_bytes(
            "principal_lifecycle.failure_digest",
            self.id_digest.as_bytes(),
        )?;
        out.write_bytes(
            "principal_lifecycle.failure_location",
            self.location.as_bytes(),
        )?;
        out.write_bytes("principal_lifecycle.failure_reason", self.reason.as_bytes())?;
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let kind = DeprovisionedCredentialKind::from_code_point(
            input.read_scalar::<u32>("principal_lifecycle.failure_kind")?,
        )?;
        let id_digest = read_utf8(
            input,
            "principal_lifecycle.failure_digest",
            MAX_ID_DIGEST_BYTES,
        )?;
        let location = read_utf8(
            input,
            "principal_lifecycle.failure_location",
            MAX_LOCATION_BYTES,
        )?;
        let reason = read_utf8(
            input,
            "principal_lifecycle.failure_reason",
            MAX_REASON_BYTES,
        )?;
        let item = Self {
            kind,
            id_digest,
            location,
            reason,
        };
        item.validate()?;
        Ok(item)
    }
}

/// Canonical organisation membership removed during deprovisioning and eligible
/// for membership-only restoration on reactivation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RemovedOrganisationMembership {
    pub organisation: OrganisationNumber,
    pub role: OrganisationRole,
}

impl RemovedOrganisationMembership {
    fn write(self, out: &mut Encoder) {
        out.write_scalar(self.organisation.get());
        out.write_scalar(self.role.code_point());
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let raw_org = input.read_scalar::<u64>("principal_lifecycle.organisation")?;
        let organisation = OrganisationNumber::try_new(raw_org)
            .ok_or_else(|| invalid_native("principal_lifecycle.organisation"))?;
        let role = OrganisationRole::from_code_point(
            input.read_scalar::<u8>("principal_lifecycle.org_role")?,
        )?;
        Ok(Self { organisation, role })
    }
}

/// Durable receipt recorded for one idempotent deprovision operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalDeprovisionReceipt {
    pub idempotency_key: String,
    pub receipt_id: String,
    pub recorded_at: u64,
    pub reason: String,
    pub revoked_credentials: Vec<RevokedCredentialEntry>,
    pub removed_organisations: Vec<RemovedOrganisationMembership>,
    pub removed_teams: Vec<TeamNumber>,
    pub containment_failures: Vec<ContainmentFailureEntry>,
}

impl CanonicalDeprovisionReceipt {
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.containment_failures.is_empty()
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_text(
            &self.idempotency_key,
            1,
            MAX_DEPROVISION_KEY_BYTES,
            "principal_lifecycle.idempotency_key",
        )?;
        validate_text(
            &self.receipt_id,
            1,
            MAX_RECEIPT_ID_BYTES,
            "principal_lifecycle.receipt_id",
        )?;
        validate_text(
            &self.reason,
            0,
            MAX_REASON_BYTES,
            "principal_lifecycle.reason",
        )?;
        if self.revoked_credentials.len() > MAX_REVOKED_ITEMS_PER_RECEIPT
            || self.removed_organisations.len() > MAX_MEMBERSHIPS_PER_RECEIPT
            || self.removed_teams.len() > MAX_MEMBERSHIPS_PER_RECEIPT
            || self.containment_failures.len() > MAX_CONTAINMENT_FAILURES_PER_RECEIPT
        {
            return Err(invalid_native("principal_lifecycle.receipt_bounds"));
        }
        for item in &self.revoked_credentials {
            item.validate()?;
        }
        for item in &self.containment_failures {
            item.validate()?;
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes(
            "principal_lifecycle.idempotency_key",
            self.idempotency_key.as_bytes(),
        )?;
        out.write_bytes("principal_lifecycle.receipt_id", self.receipt_id.as_bytes())?;
        out.write_scalar(self.recorded_at);
        out.write_bytes("principal_lifecycle.reason", self.reason.as_bytes())?;
        out.write_scalar(
            u32::try_from(self.revoked_credentials.len())
                .map_err(|_| invalid_native("principal_lifecycle.revoked_len"))?,
        );
        for item in &self.revoked_credentials {
            item.write(out)?;
        }
        out.write_scalar(
            u32::try_from(self.removed_organisations.len())
                .map_err(|_| invalid_native("principal_lifecycle.orgs_len"))?,
        );
        for org in &self.removed_organisations {
            org.write(out);
        }
        out.write_scalar(
            u32::try_from(self.removed_teams.len())
                .map_err(|_| invalid_native("principal_lifecycle.teams_len"))?,
        );
        for team in &self.removed_teams {
            out.write_scalar(team.get());
        }
        out.write_scalar(
            u32::try_from(self.containment_failures.len())
                .map_err(|_| invalid_native("principal_lifecycle.failures_len"))?,
        );
        for item in &self.containment_failures {
            item.write(out)?;
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let idempotency_key = read_utf8(
            input,
            "principal_lifecycle.idempotency_key",
            MAX_DEPROVISION_KEY_BYTES,
        )?;
        let receipt_id = read_utf8(
            input,
            "principal_lifecycle.receipt_id",
            MAX_RECEIPT_ID_BYTES,
        )?;
        let recorded_at = input.read_scalar::<u64>("principal_lifecycle.recorded_at")?;
        let reason = read_utf8(input, "principal_lifecycle.reason", MAX_REASON_BYTES)?;
        let rev_len = input.read_scalar::<u32>("principal_lifecycle.revoked_len")? as usize;
        if rev_len > MAX_REVOKED_ITEMS_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.revoked_len"));
        }
        let mut revoked_credentials = Vec::with_capacity(rev_len);
        for _ in 0..rev_len {
            revoked_credentials.push(RevokedCredentialEntry::read(input)?);
        }
        let org_len = input.read_scalar::<u32>("principal_lifecycle.orgs_len")? as usize;
        if org_len > MAX_MEMBERSHIPS_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.orgs_len"));
        }
        let mut removed_organisations = Vec::with_capacity(org_len);
        for _ in 0..org_len {
            removed_organisations.push(RemovedOrganisationMembership::read(input)?);
        }
        let team_len = input.read_scalar::<u32>("principal_lifecycle.teams_len")? as usize;
        if team_len > MAX_MEMBERSHIPS_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.teams_len"));
        }
        let mut removed_teams = Vec::with_capacity(team_len);
        for _ in 0..team_len {
            let raw = input.read_scalar::<u64>("principal_lifecycle.team")?;
            let team = TeamNumber::try_new(raw)
                .ok_or_else(|| invalid_native("principal_lifecycle.team"))?;
            removed_teams.push(team);
        }
        let fail_len = input.read_scalar::<u32>("principal_lifecycle.failures_len")? as usize;
        if fail_len > MAX_CONTAINMENT_FAILURES_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.failures_len"));
        }
        let mut containment_failures = Vec::with_capacity(fail_len);
        for _ in 0..fail_len {
            containment_failures.push(ContainmentFailureEntry::read(input)?);
        }
        let receipt = Self {
            idempotency_key,
            receipt_id,
            recorded_at,
            reason,
            revoked_credentials,
            removed_organisations,
            removed_teams,
            containment_failures,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Durable reactivation record restoring membership only (never credentials).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalReactivationRecord {
    pub idempotency_key: String,
    pub recorded_at: u64,
    pub reason: String,
    pub restored_organisations: Vec<RemovedOrganisationMembership>,
    pub restored_teams: Vec<TeamNumber>,
}

impl CanonicalReactivationRecord {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_text(
            &self.idempotency_key,
            1,
            MAX_DEPROVISION_KEY_BYTES,
            "principal_lifecycle.reactivate_key",
        )?;
        validate_text(
            &self.reason,
            0,
            MAX_REASON_BYTES,
            "principal_lifecycle.reactivate_reason",
        )?;
        if self.restored_organisations.len() > MAX_MEMBERSHIPS_PER_RECEIPT
            || self.restored_teams.len() > MAX_MEMBERSHIPS_PER_RECEIPT
        {
            return Err(invalid_native("principal_lifecycle.reactivate_bounds"));
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes(
            "principal_lifecycle.reactivate_key",
            self.idempotency_key.as_bytes(),
        )?;
        out.write_scalar(self.recorded_at);
        out.write_bytes(
            "principal_lifecycle.reactivate_reason",
            self.reason.as_bytes(),
        )?;
        out.write_scalar(
            u32::try_from(self.restored_organisations.len())
                .map_err(|_| invalid_native("principal_lifecycle.restored_orgs_len"))?,
        );
        for org in &self.restored_organisations {
            org.write(out);
        }
        out.write_scalar(
            u32::try_from(self.restored_teams.len())
                .map_err(|_| invalid_native("principal_lifecycle.restored_teams_len"))?,
        );
        for team in &self.restored_teams {
            out.write_scalar(team.get());
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let idempotency_key = read_utf8(
            input,
            "principal_lifecycle.reactivate_key",
            MAX_DEPROVISION_KEY_BYTES,
        )?;
        let recorded_at = input.read_scalar::<u64>("principal_lifecycle.reactivate_at")?;
        let reason = read_utf8(
            input,
            "principal_lifecycle.reactivate_reason",
            MAX_REASON_BYTES,
        )?;
        let org_len = input.read_scalar::<u32>("principal_lifecycle.restored_orgs_len")? as usize;
        if org_len > MAX_MEMBERSHIPS_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.restored_orgs_len"));
        }
        let mut restored_organisations = Vec::with_capacity(org_len);
        for _ in 0..org_len {
            restored_organisations.push(RemovedOrganisationMembership::read(input)?);
        }
        let team_len = input.read_scalar::<u32>("principal_lifecycle.restored_teams_len")? as usize;
        if team_len > MAX_MEMBERSHIPS_PER_RECEIPT {
            return Err(invalid_native("principal_lifecycle.restored_teams_len"));
        }
        let mut restored_teams = Vec::with_capacity(team_len);
        for _ in 0..team_len {
            let raw = input.read_scalar::<u64>("principal_lifecycle.restored_team")?;
            let team = TeamNumber::try_new(raw)
                .ok_or_else(|| invalid_native("principal_lifecycle.restored_team"))?;
            restored_teams.push(team);
        }
        let rec = Self {
            idempotency_key,
            recorded_at,
            reason,
            restored_organisations,
            restored_teams,
        };
        rec.validate()?;
        Ok(rec)
    }
}

/// Canonical mutations on one principal's deprovision/reactivation stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrincipalLifecycleAction {
    RecordDeprovision(CanonicalDeprovisionReceipt),
    Reactivate(CanonicalReactivationRecord),
}

impl PrincipalLifecycleAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::RecordDeprovision(receipt) => receipt.validate(),
            Self::Reactivate(record) => record.validate(),
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        match self {
            Self::RecordDeprovision(receipt) => {
                out.write_scalar(1_u32);
                receipt.write(out)
            }
            Self::Reactivate(record) => {
                out.write_scalar(2_u32);
                record.write(out)
            }
        }
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        match input.read_scalar::<u32>("principal_lifecycle.action")? {
            1 => Ok(Self::RecordDeprovision(CanonicalDeprovisionReceipt::read(
                input,
            )?)),
            2 => Ok(Self::Reactivate(CanonicalReactivationRecord::read(input)?)),
            observed => Err(CodecRefusal::VariantUnknown {
                field: "principal_lifecycle.action",
                observed,
                offset,
            }),
        }
    }
}

/// Canonical forge event payload for principal lifecycle transitions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePrincipalLifecycleEvent {
    pub actor: PrincipalId,
    pub action: PrincipalLifecycleAction,
}

impl NativePrincipalLifecycleEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.actor.as_bytes() == &[0; 16] {
            return Err(invalid_native("principal_lifecycle.actor"));
        }
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("principal_lifecycle.actor")?);
        let action = PrincipalLifecycleAction::read(input)?;
        let ev = Self { actor, action };
        ev.validate()?;
        Ok(ev)
    }
}

/// Exact-version command targeting one principal's lifecycle stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalLifecycleCommand {
    pub principal: PrincipalId,
    pub expected_version: ExpectedVersion,
    pub action: PrincipalLifecycleAction,
}

impl PrincipalLifecycleCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        if self.principal.as_bytes() == &[0; 16] || actor.as_bytes() == &[0; 16] {
            return Err(RefusalCode::CanonicalFramingInvalid);
        }
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, PrincipalLifecycleAction::RecordDeprovision(_)) => {
                AggregateVersion::FIRST
            }
            (
                ExpectedVersion::Exactly(prev),
                PrincipalLifecycleAction::RecordDeprovision(_)
                | PrincipalLifecycleAction::Reactivate(_),
            ) => AggregateVersion::try_new(
                prev.get()
                    .checked_add(1)
                    .ok_or(RefusalCode::ResourceBudgetExceeded)?,
            )
            .ok_or(RefusalCode::ResourceBudgetExceeded)?,
            (ExpectedVersion::NewStream, PrincipalLifecycleAction::Reactivate(_)) => {
                return Err(RefusalCode::EvidenceStale);
            }
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::PrincipalLifecycle(self.principal),
            version,
            payload: ForgeEventPayload::PrincipalLifecycleChangedNative(
                NativePrincipalLifecycleEvent {
                    actor,
                    action: self.action.clone(),
                },
            ),
        })
    }
}

/// Materialized canonical principal lifecycle state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalLifecycleSnapshot {
    pub principal: PrincipalId,
    pub version: AggregateVersion,
    pub status: PrincipalLifecycleStatus,
    pub last_actor: PrincipalId,
    /// Ordered history of durable deprovision receipts (newest last).
    pub deprovision_receipts: Vec<CanonicalDeprovisionReceipt>,
    /// Ordered history of durable reactivation records (newest last).
    pub reactivations: Vec<CanonicalReactivationRecord>,
    /// Organisation memberships removed by the latest deprovision, eligible for
    /// membership-only restoration on reactivation.
    pub restorable_organisations: Vec<RemovedOrganisationMembership>,
    /// Team memberships removed by the latest deprovision, eligible for
    /// membership-only restoration on reactivation.
    pub restorable_teams: Vec<TeamNumber>,
}

impl PrincipalLifecycleSnapshot {
    #[must_use]
    pub fn receipt_for_key(&self, key: &str) -> Option<&CanonicalDeprovisionReceipt> {
        self.deprovision_receipts
            .iter()
            .find(|r| r.idempotency_key == key)
    }

    #[must_use]
    pub fn reactivation_for_key(&self, key: &str) -> Option<&CanonicalReactivationRecord> {
        self.reactivations.iter().find(|r| r.idempotency_key == key)
    }

    #[must_use]
    pub fn latest_receipt(&self) -> Option<&CanonicalDeprovisionReceipt> {
        self.deprovision_receipts.last()
    }
}

/// Pure deterministic transition for one principal's lifecycle stream.
pub fn apply_event(
    previous: Option<&PrincipalLifecycleSnapshot>,
    event: &ForgeEvent,
) -> Result<PrincipalLifecycleSnapshot, RefusalCode> {
    let (
        AggregateId::PrincipalLifecycle(principal),
        ForgeEventPayload::PrincipalLifecycleChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    if principal.as_bytes() == &[0; 16] {
        return Err(RefusalCode::CanonicalFramingInvalid);
    }
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;

    match (previous, &ev.action) {
        (None, PrincipalLifecycleAction::RecordDeprovision(receipt)) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(PrincipalLifecycleSnapshot {
                principal,
                version: event.version,
                status: PrincipalLifecycleStatus::Deprovisioned,
                last_actor: ev.actor,
                restorable_organisations: receipt.removed_organisations.clone(),
                restorable_teams: receipt.removed_teams.clone(),
                deprovision_receipts: vec![receipt.clone()],
                reactivations: Vec::new(),
            })
        }
        (Some(prev), PrincipalLifecycleAction::RecordDeprovision(receipt)) => {
            if prev.principal != principal
                || !prev.version.is_immediate_predecessor_of(event.version)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev
                .deprovision_receipts
                .iter()
                .any(|existing| existing.idempotency_key == receipt.idempotency_key)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.deprovision_receipts.len() >= MAX_RETAINED_RECEIPTS_PER_PRINCIPAL {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.status = PrincipalLifecycleStatus::Deprovisioned;
            next.last_actor = ev.actor;
            // Accumulate restorable memberships if a retry/subsequent deprovision
            // removes any additional memberships while already deprovisioned;
            // replace cleanly if transitioning from Active -> Deprovisioned.
            if prev.status == PrincipalLifecycleStatus::Active {
                next.restorable_organisations
                    .clone_from(&receipt.removed_organisations);
                next.restorable_teams.clone_from(&receipt.removed_teams);
            } else {
                for org in &receipt.removed_organisations {
                    if !next.restorable_organisations.contains(org) {
                        next.restorable_organisations.push(*org);
                    }
                }
                for team in &receipt.removed_teams {
                    if !next.restorable_teams.contains(team) {
                        next.restorable_teams.push(*team);
                    }
                }
            }
            next.deprovision_receipts.push(receipt.clone());
            Ok(next)
        }
        (Some(prev), PrincipalLifecycleAction::Reactivate(record)) => {
            if prev.principal != principal
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.status != PrincipalLifecycleStatus::Deprovisioned
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev
                .reactivations
                .iter()
                .any(|existing| existing.idempotency_key == record.idempotency_key)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.reactivations.len() >= MAX_RETAINED_RECEIPTS_PER_PRINCIPAL {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.status = PrincipalLifecycleStatus::Active;
            next.last_actor = ev.actor;
            next.restorable_organisations.clear();
            next.restorable_teams.clear();
            next.reactivations.push(record.clone());
            Ok(next)
        }
        (None, PrincipalLifecycleAction::Reactivate(_)) => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::PrincipalLifecycle(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::PrincipalLifecycleChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("principal_lifecycle.aggregate_kind"));
    }
    if let AggregateId::PrincipalLifecycle(principal) = event.aggregate
        && principal.as_bytes() == &[0; 16]
    {
        return Err(invalid_native("principal_lifecycle.principal"));
    }
    if let ForgeEventPayload::PrincipalLifecycleChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

fn validate_text(
    raw: &str,
    min: usize,
    max: usize,
    field: &'static str,
) -> Result<(), CodecRefusal> {
    if raw.len() < min || raw.len() > max || raw.chars().any(char::is_control) {
        return Err(invalid_native(field));
    }
    Ok(())
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max: usize,
) -> Result<String, CodecRefusal> {
    let bytes = input.read_bytes(field)?;
    if bytes.len() > max {
        return Err(invalid_native(field));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[cfg(test)]
mod tests {
    use fgit_codec::DecodeLimits;
    use fgit_codec::wire::{decode_body, encode_body};

    use super::*;

    const ADMIN: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
    const ALICE: PrincipalId = PrincipalId::from_bytes([0x22; 16]);

    #[test]
    fn deprovision_receipt_and_membership_only_reactivation_round_trip() {
        let receipt = CanonicalDeprovisionReceipt {
            idempotency_key: "deprov-alice-1".to_owned(),
            receipt_id: "rcpt-0001".to_owned(),
            recorded_at: 1_760_000_000,
            reason: "offboarding".to_owned(),
            revoked_credentials: vec![RevokedCredentialEntry {
                kind: DeprovisionedCredentialKind::PersonalAccessToken,
                id_digest: "aa".repeat(32),
                label: "alice-pat".to_owned(),
                location: "canonical:principal-token/1".to_owned(),
                revoked_at: 1_760_000_000,
            }],
            removed_organisations: vec![RemovedOrganisationMembership {
                organisation: OrganisationNumber::try_new(1).unwrap(),
                role: OrganisationRole::Member,
            }],
            removed_teams: vec![TeamNumber::try_new(2).unwrap()],
            containment_failures: Vec::new(),
        };
        let ev1 = PrincipalLifecycleCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalLifecycleAction::RecordDeprovision(receipt.clone()),
        }
        .proposed_event(ADMIN)
        .expect("deprovision event");
        let wire = encode_body(&ev1).expect("encode");
        let decoded: ForgeEvent = decode_body(&wire, DecodeLimits::DEFAULT).expect("decode");
        assert_eq!(decoded, ev1);

        let snap1 = apply_event(None, &ev1).expect("apply deprovision");
        assert_eq!(snap1.status, PrincipalLifecycleStatus::Deprovisioned);
        assert_eq!(snap1.receipt_for_key("deprov-alice-1"), Some(&receipt));
        assert_eq!(snap1.restorable_organisations.len(), 1);
        assert_eq!(snap1.restorable_teams.len(), 1);

        // Duplicate idempotency key in a second event is refused at state-machine level.
        let dup = PrincipalLifecycleCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: PrincipalLifecycleAction::RecordDeprovision(receipt),
        }
        .proposed_event(ADMIN)
        .expect("dup event");
        assert_eq!(
            apply_event(Some(&snap1), &dup),
            Err(RefusalCode::EvidenceStale)
        );

        // Reactivate restores membership record and marks principal Active.
        let react = CanonicalReactivationRecord {
            idempotency_key: "react-alice-1".to_owned(),
            recorded_at: 1_760_000_500,
            reason: "rehired".to_owned(),
            restored_organisations: snap1.restorable_organisations.clone(),
            restored_teams: snap1.restorable_teams.clone(),
        };
        let ev2 = PrincipalLifecycleCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: PrincipalLifecycleAction::Reactivate(react.clone()),
        }
        .proposed_event(ADMIN)
        .expect("reactivate event");
        let wire2 = encode_body(&ev2).expect("encode reactivate");
        let decoded2: ForgeEvent =
            decode_body(&wire2, DecodeLimits::DEFAULT).expect("decode reactivate");
        assert_eq!(decoded2, ev2);

        let snap2 = apply_event(Some(&snap1), &ev2).expect("apply reactivate");
        assert_eq!(snap2.status, PrincipalLifecycleStatus::Active);
        assert!(snap2.restorable_organisations.is_empty());
        assert!(snap2.restorable_teams.is_empty());
        assert_eq!(snap2.reactivation_for_key("react-alice-1"), Some(&react));
        assert_eq!(snap2.deprovision_receipts.len(), 1);
    }
}
