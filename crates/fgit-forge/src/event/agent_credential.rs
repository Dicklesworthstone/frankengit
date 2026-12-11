//! Canonical sponsored authentication for bounded source work and forge metadata.
//!
//! These immutable grants identify an agent and its operator-attested sponsor.
//! Source publication additionally requires an explicit immutable ref/path
//! ceiling. Grants never authorize review decisions, merges, administration, or an agent
//! run by themselves.
//! A host must additionally establish and enforce its sponsored IntentRun before
//! using any granted operation. Issuance and revocation become authoritative
//! only when ordinary repository admission selects these events.

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::{AggregateId, AggregateVersion, ExpectedVersion};
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode, RepositoryId, RepositoryIncarnationId, TenantId};

mod source_scope;
pub use source_scope::{MAX_SOURCE_PATH_BYTES, MAX_SOURCE_PATH_PREFIXES, SourcePublicationScope};

pub const ISSUES_READ: u32 = 1 << 0;
pub const ISSUES_WRITE: u32 = 1 << 1;
pub const PULLS_READ: u32 = 1 << 2;
pub const PULLS_WRITE: u32 = 1 << 3;
pub const DISCUSSIONS_READ: u32 = 1 << 4;
pub const DISCUSSIONS_WRITE: u32 = 1 << 5;
pub const OUTCOMES_READ: u32 = 1 << 6;
/// Bounded current source, search and context reads through the native API.
/// The host must enforce its closed read-route profile and canonical visibility;
/// this flag does not grant Git transport, history snapshots or candidate work.
pub const SOURCE_READ: u32 = 1 << 7;
/// Bounded history, blame, historical tree/blob and reference-diff reads.
/// This is independently granted from current-source and metadata operations. Hosts must select
/// only their closed read-only history routes and retain canonical visibility;
/// it grants no arbitrary-object access, candidate work or review mutation.
pub const SOURCE_HISTORY_READ: u32 = 1 << 8;
/// Prepare exact-patch candidates and inspect supplied single-parent bundles
/// against an explicitly selected current branch. This independently grants
/// source disclosure through those operations and finite in-memory TreeFS work,
/// never durable staging, ref publication, review, merge or process execution.
pub const SOURCE_CANDIDATES: u32 = 1 << 9;
/// Native milestone summaries, exact lifecycle history and same-snapshot issue
/// counts. This does not grant issue text, source access or milestone mutations.
pub const MILESTONES_READ: u32 = 1 << 10;
/// Open, edit, close and reopen native milestones. Issue membership changes
/// still require ISSUES_WRITE; this scope grants neither issue nor milestone reads.
pub const MILESTONES_WRITE: u32 = 1 << 11;
/// Apply an inspected single-parent source candidate within the explicit
/// immutable ref/path ceiling. This grants no arbitrary Git push or merge.
pub const SOURCE_PUBLISH: u32 = 1 << 12;
/// Complete ref-anchored blob proofs at an independently selected authority
/// head. Original tree witnesses disclose sibling entries, so current-source
/// and history grants do not imply this separate proof-disclosure permission.
pub const SOURCE_VERIFIED_READ: u32 = 1 << 13;
/// Read the exact code comparison selected by a native pull request. This
/// independently grants its necessary PR/source disclosure, not general PR or
/// source APIs, review approval, candidate work or code publication.
pub const PULLS_DIFF_READ: u32 = 1 << 14;
/// Read bounded pull-request review pages and canonical check summaries. This
/// independently grants their necessary PR feedback disclosure, not review or
/// check writes, evidence bodies, logs, artifacts, code diffs or publication.
pub const PULLS_FEEDBACK_READ: u32 = 1 << 15;
/// Create an absent task branch at an exact currently visible branch tip.
/// The immutable source ref ceiling is mandatory. This does not grant source
/// edits, arbitrary Git receive, updates, deletion, force, reviews or merges.
/// Grants containing this bit use scoped action codes 5/6 and a u32 mask;
/// historical action codes 1..4 retain their exact u16 operation bytes.
pub const SOURCE_BRANCH_CREATE: u32 = 1 << 16;
/// Read bounded evidence for one canonical pull-request check, pinned to its
/// exact head and evidence digest. This independently grants that diagnostic
/// disclosure, never generic artifact access, check execution, source writes,
/// review decisions or merges. Evidence-only grants need no source ceiling.
pub const PULLS_CHECK_EVIDENCE_READ: u32 = 1 << 17;
/// Read native release records and download release asset payloads. Independent
/// of release writes, attachment grants, general repository reads, and workflow artifacts.
pub const RELEASES_READ: u32 = 1 << 18;
/// Create releases, attach verified release assets, and delete release records.
/// Does not grant release reads, tag/ref mutation, or attachment mutations.
pub const RELEASES_WRITE: u32 = 1 << 19;
/// Read native attachment records and download attachment payload bytes.
/// Independent of attachment writes, release grants, and issue/PR reads.
pub const ATTACHMENTS_READ: u32 = 1 << 20;
/// Create and delete native attachment records and upload verified attachment bytes.
/// Does not grant attachment reads, release writes, or issue/PR mutations.
pub const ATTACHMENTS_WRITE: u32 = 1 << 21;
/// Closed known operation vocabulary. No existing bit or retained credential
/// is reinterpreted when an independently granted operation is added.
pub const ALL_OPERATIONS: u32 = (1 << 22) - 1;
const LEGACY_OPERATION_MASK: u32 = 0xffff;
/// A grant cannot survive indefinitely without a new sponsor decision.
pub const MAX_LIFETIME_SECONDS: u64 = 30 * 24 * 60 * 60;
const LABEL_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// SHA-256 commitment to the bearer bytes. No secret is stored in forge history.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AgentCredentialId([u8; 32]);

impl AgentCredentialId {
    #[must_use]
    pub fn try_new(bytes: [u8; 32]) -> Option<Self> {
        bytes.iter().any(|byte| *byte != 0).then_some(Self(bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lossless lowercase RFC 4648 base32 fits the 64-byte forge-label bound.
    #[must_use]
    pub fn aggregate_label(&self) -> String {
        let mut label = String::with_capacity(58);
        label.push_str("agent/");
        for index in 0..52 {
            let mut value = 0usize;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                value <<= 1;
                if bit_index < 256 {
                    value |= usize::from((self.0[bit_index / 8] >> (7 - bit_index % 8)) & 1);
                }
            }
            label.push(char::from(LABEL_ALPHABET[value]));
        }
        label
    }

    /// Only the canonical lowercase spelling selects a stream. Padding, aliases,
    /// nonzero unused bits and the reserved zero identity are refused.
    #[must_use]
    pub fn from_aggregate_label(label: &str) -> Option<Self> {
        let encoded = label.strip_prefix("agent/")?.as_bytes();
        if encoded.len() != 52 {
            return None;
        }
        let mut result = [0_u8; 32];
        for (index, &byte) in encoded.iter().enumerate() {
            let value = LABEL_ALPHABET
                .iter()
                .position(|candidate| *candidate == byte)?;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                let bit = (value >> (4 - shift)) & 1;
                if bit_index >= 256 {
                    if bit != 0 {
                        return None;
                    }
                } else {
                    result[bit_index / 8] |= u8::try_from(bit).ok()? << (7 - bit_index % 8);
                }
            }
        }
        Self::try_new(result)
    }
}

impl core::fmt::Display for AgentCredentialId {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Explicit operator attestation; possession of a token never infers this kind.
/// Agent sponsorship and transitive delegation are outside this closed profile.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SponsorKind {
    Human,
    Service,
}

impl SponsorKind {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Service => "service",
        }
    }

    #[must_use]
    pub const fn code_point(self) -> u32 {
        match self {
            Self::Human => 1,
            Self::Service => 2,
        }
    }

    #[must_use]
    pub const fn from_code_point(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Human),
            2 => Some(Self::Service),
            _ => None,
        }
    }
}

/// One repository incarnation, one agent, one sponsoring human or service.
/// Times are Unix seconds, checked by the authenticating host. They are not an
/// Agent Protocol logical clock or an assertion of canonical-read freshness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgentCredentialGrant {
    pub agent: PrincipalId,
    pub sponsor: PrincipalId,
    pub sponsor_kind: SponsorKind,
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Independent explicit flags. Write never grants read or another effect.
    pub operations: u32,
}

impl AgentCredentialGrant {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if [
            self.agent.as_bytes(),
            self.sponsor.as_bytes(),
            self.tenant.as_bytes(),
            self.repository.as_bytes(),
            self.incarnation.as_bytes(),
        ]
        .iter()
        .any(|id| id.iter().all(|byte| *byte == 0))
            || self.agent == self.sponsor
        {
            return Err(invalid_native("agent_credential.principals_and_binding"));
        }
        if self.issued_at == 0
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > MAX_LIFETIME_SECONDS
        {
            return Err(invalid_native("agent_credential.lifetime"));
        }
        if self.operations == 0 || self.operations & !ALL_OPERATIONS != 0 {
            return Err(invalid_native("agent_credential.operations"));
        }
        Ok(())
    }

    /// Every requested flag must be explicit and known. Zero or a malformed
    /// grant never authorizes an operation, including an otherwise known bit.
    #[must_use]
    pub const fn permits(&self, operation: u32) -> bool {
        operation != 0
            && operation & !ALL_OPERATIONS == 0
            && self.operations & !ALL_OPERATIONS == 0
            && self.operations & operation == operation
    }

    /// Both source-changing and task-branch grants require the explicit
    /// canonical reference ceiling. Older unscoped grants keep their bytes.
    #[must_use]
    pub const fn requires_source_scope(&self) -> bool {
        self.operations & (SOURCE_PUBLISH | SOURCE_BRANCH_CREATE) != 0
    }

    const fn extended_operations(&self) -> bool {
        self.operations & !LEGACY_OPERATION_MASK != 0
    }

    fn write(&self, out: &mut Encoder, extended: bool) -> Result<(), CodecRefusal> {
        self.validate()?;
        if extended != self.extended_operations() {
            return Err(invalid_native("agent_credential.operation_encoding"));
        }
        out.write_opaque_id(self.agent.as_bytes());
        out.write_opaque_id(self.sponsor.as_bytes());
        out.write_scalar(self.sponsor_kind.code_point());
        out.write_opaque_id(self.tenant.as_bytes());
        out.write_opaque_id(self.repository.as_bytes());
        out.write_opaque_id(self.incarnation.as_bytes());
        out.write_scalar(self.issued_at);
        out.write_scalar(self.expires_at);
        if extended {
            out.write_scalar(self.operations);
        } else {
            out.write_scalar(
                u16::try_from(self.operations)
                    .map_err(|_| invalid_native("agent_credential.operation_encoding"))?,
            );
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>, extended: bool) -> Result<Self, CodecRefusal> {
        let agent = PrincipalId::from_bytes(input.read_opaque_id("agent_credential.agent")?);
        let sponsor = PrincipalId::from_bytes(input.read_opaque_id("agent_credential.sponsor")?);
        let offset = input.offset();
        let observed = input.read_scalar::<u32>("agent_credential.sponsor_kind")?;
        let sponsor_kind =
            SponsorKind::from_code_point(observed).ok_or(CodecRefusal::VariantUnknown {
                field: "agent_credential.sponsor_kind",
                observed,
                offset,
            })?;
        let value = Self {
            agent,
            sponsor,
            sponsor_kind,
            tenant: TenantId::from_bytes(input.read_opaque_id("agent_credential.tenant")?),
            repository: RepositoryId::from_bytes(
                input.read_opaque_id("agent_credential.repository")?,
            ),
            incarnation: RepositoryIncarnationId::from_bytes(
                input.read_opaque_id("agent_credential.incarnation")?,
            ),
            issued_at: input.read_scalar("agent_credential.issued_at")?,
            expires_at: input.read_scalar("agent_credential.expires_at")?,
            operations: if extended {
                input.read_scalar::<u32>("agent_credential.operations")?
            } else {
                u32::from(input.read_scalar::<u16>("agent_credential.operations")?)
            },
        };
        value.validate()?;
        // Codes 5..8 are not alternate spellings of old grants. A canonical
        // extended action must actually need at least one known high bit.
        if extended != value.extended_operations() {
            return Err(invalid_native("agent_credential.operation_encoding"));
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentCredentialAction {
    /// Unscoped issuance. Code 1 retains its u16 mask; code 7 requires a known
    /// high operation bit and encodes a u32 mask without a source ceiling.
    Issue(AgentCredentialGrant),
    /// Permanent tombstone retaining the original grant at the current frontier.
    /// Codes 2/8 use the same legacy/extended distinction as issuance.
    Revoke(AgentCredentialGrant),
    /// Scoped issuance. Codes 3/4 retain u16 masks; codes 5/6 require a known
    /// high operation bit and encode u32 masks. Existing bytes stay unchanged.
    IssueSource {
        grant: AgentCredentialGrant,
        scope: SourcePublicationScope,
    },
    /// Permanent revocation retains the complete original source ceiling.
    RevokeSource {
        grant: AgentCredentialGrant,
        scope: SourcePublicationScope,
    },
}

impl AgentCredentialAction {
    #[must_use]
    pub const fn grant(&self) -> &AgentCredentialGrant {
        match self {
            Self::Issue(grant)
            | Self::Revoke(grant)
            | Self::IssueSource { grant, .. }
            | Self::RevokeSource { grant, .. } => grant,
        }
    }

    #[must_use]
    pub const fn source_scope(&self) -> Option<&SourcePublicationScope> {
        match self {
            Self::IssueSource { scope, .. } | Self::RevokeSource { scope, .. } => Some(scope),
            Self::Issue(_) | Self::Revoke(_) => None,
        }
    }

    #[must_use]
    pub const fn is_issue(&self) -> bool {
        matches!(self, Self::Issue(_) | Self::IssueSource { .. })
    }

    #[must_use]
    pub const fn is_revocation(&self) -> bool {
        matches!(self, Self::Revoke(_) | Self::RevokeSource { .. })
    }

    #[must_use]
    pub fn issuance(grant: AgentCredentialGrant, scope: Option<SourcePublicationScope>) -> Self {
        match scope {
            Some(scope) => Self::IssueSource { grant, scope },
            None => Self::Issue(grant),
        }
    }

    #[must_use]
    pub fn revocation(grant: AgentCredentialGrant, scope: Option<SourcePublicationScope>) -> Self {
        match scope {
            Some(scope) => Self::RevokeSource { grant, scope },
            None => Self::Revoke(grant),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAgentCredentialEvent {
    pub actor: PrincipalId,
    pub action: AgentCredentialAction,
}

impl NativeAgentCredentialEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.actor.as_bytes().iter().all(|byte| *byte == 0) {
            return Err(invalid_native("agent_credential.actor"));
        }
        self.action.grant().validate()?;
        if self.action.grant().requires_source_scope() != self.action.source_scope().is_some() {
            return Err(invalid_native("agent_credential.source_scope_required"));
        }
        if let Some(scope) = self.action.source_scope() {
            scope.validate()?;
        }
        if self.action.is_issue() && self.actor != self.action.grant().sponsor {
            return Err(invalid_native("agent_credential.sponsor_actor"));
        }
        Ok(())
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        match &self.action {
            AgentCredentialAction::Issue(grant) => {
                let extended = grant.extended_operations();
                out.write_scalar(if extended { 7u32 } else { 1 });
                grant.write(out, extended)?;
            }
            AgentCredentialAction::Revoke(grant) => {
                let extended = grant.extended_operations();
                out.write_scalar(if extended { 8u32 } else { 2 });
                grant.write(out, extended)?;
            }
            AgentCredentialAction::IssueSource { grant, scope } => {
                let extended = grant.extended_operations();
                out.write_scalar(if extended { 5u32 } else { 3 });
                grant.write(out, extended)?;
                scope.write(out)?;
            }
            AgentCredentialAction::RevokeSource { grant, scope } => {
                let extended = grant.extended_operations();
                out.write_scalar(if extended { 6u32 } else { 4 });
                grant.write(out, extended)?;
                scope.write(out)?;
            }
        }
        Ok(())
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("agent_credential.actor")?);
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("agent_credential.action")? {
            1 => AgentCredentialAction::Issue(AgentCredentialGrant::read(input, false)?),
            2 => AgentCredentialAction::Revoke(AgentCredentialGrant::read(input, false)?),
            3 => AgentCredentialAction::IssueSource {
                grant: AgentCredentialGrant::read(input, false)?,
                scope: SourcePublicationScope::read(input)?,
            },
            4 => AgentCredentialAction::RevokeSource {
                grant: AgentCredentialGrant::read(input, false)?,
                scope: SourcePublicationScope::read(input)?,
            },
            5 => AgentCredentialAction::IssueSource {
                grant: AgentCredentialGrant::read(input, true)?,
                scope: SourcePublicationScope::read(input)?,
            },
            6 => AgentCredentialAction::RevokeSource {
                grant: AgentCredentialGrant::read(input, true)?,
                scope: SourcePublicationScope::read(input)?,
            },
            7 => AgentCredentialAction::Issue(AgentCredentialGrant::read(input, true)?),
            8 => AgentCredentialAction::Revoke(AgentCredentialGrant::read(input, true)?),
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "agent_credential.action",
                    observed,
                    offset,
                });
            }
        };
        let value = Self { actor, action };
        value.validate()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentCredentialCommand {
    pub id: AgentCredentialId,
    pub expected_version: ExpectedVersion,
    pub action: AgentCredentialAction,
}

impl AgentCredentialCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        let version = match self.expected_version {
            ExpectedVersion::NewStream => AggregateVersion::FIRST,
            ExpectedVersion::Exactly(previous) => previous
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
        };
        let event = ForgeEvent {
            aggregate: AggregateId::AgentCredential(self.id),
            version,
            payload: ForgeEventPayload::AgentCredentialChangedNative(NativeAgentCredentialEvent {
                actor,
                action: self.action.clone(),
            }),
        };
        validate_event(&event).map_err(|_| RefusalCode::EvidenceInvalid)?;
        Ok(event)
    }
}

/// Derived state of exactly one canonical issue/revoke stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentCredentialSnapshot {
    pub id: AgentCredentialId,
    pub version: AggregateVersion,
    pub grant: AgentCredentialGrant,
    pub source_scope: Option<SourcePublicationScope>,
    pub revoked: bool,
    pub last_actor: PrincipalId,
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    if matches!(event.aggregate, AggregateId::AgentCredential(_))
        != matches!(
            event.payload,
            ForgeEventPayload::AgentCredentialChangedNative(_)
        )
    {
        return Err(invalid_native("agent_credential.aggregate_kind"));
    }
    if let ForgeEventPayload::AgentCredentialChangedNative(change) = &event.payload {
        change.validate()?;
        let required_version = if change.action.is_issue() { 1 } else { 2 };
        if event.version.get() != required_version {
            return Err(invalid_native("agent_credential.aggregate_version"));
        }
    }
    Ok(())
}

/// Replay refuses any change to sponsor or scope in a permanent revocation.
/// Administrator authorization belongs to admission, not this structural fold.
pub fn apply_event(
    previous: Option<&AgentCredentialSnapshot>,
    event: &ForgeEvent,
) -> Result<AgentCredentialSnapshot, RefusalCode> {
    validate_event(event).map_err(|_| RefusalCode::EvidenceInvalid)?;
    let (AggregateId::AgentCredential(id), ForgeEventPayload::AgentCredentialChangedNative(change)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    match previous {
        None if change.action.is_issue() => Ok(AgentCredentialSnapshot {
            id,
            version: event.version,
            grant: *change.action.grant(),
            source_scope: change.action.source_scope().cloned(),
            revoked: false,
            last_actor: change.actor,
        }),
        Some(previous)
            if change.action.is_revocation()
                && previous.id == id
                && !previous.revoked
                && previous.grant == *change.action.grant()
                && previous.source_scope.as_ref() == change.action.source_scope()
                && previous.version.is_immediate_predecessor_of(event.version) =>
        {
            Ok(AgentCredentialSnapshot {
                version: event.version,
                revoked: true,
                last_actor: change.actor,
                ..previous.clone()
            })
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

#[cfg(test)]
mod tests;
