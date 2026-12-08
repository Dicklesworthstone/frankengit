//! Schema evolution, immutable versioned event types, and deterministic
//! upcasting (`COMPREHENSIVE_PLAN` §24.5, `FG-045`).
//!
//! Guarantees enforced here:
//! - Historical v1 issue events (`forge-issue-event@1.0`) remain immutable and
//!   independently verifiable from their original raw bytes and SHA-256 digest.
//! - Deterministic pure upcasting upgrades verified v1 envelopes to current v2
//!   (`forge-issue-event@2.0`) without mutating historical bytes.
//! - Every projected snapshot explicitly names BOTH the canonical event schema
//!   version and the projector version.
//! - Unknown **required** event types block authoritative (and non-authoritative)
//!   projection with `SchemaEvolutionRefusal::UnknownRequiredEvent`.
//! - Unknown **optional** extensions block authoritative projections, while
//!   non-authoritative views may skip them and MUST record explicit
//!   `ProjectionCompleteness::IncompleteOptionalExtensions`.

use std::collections::BTreeMap;
use std::fmt;

use fgit_codec::wire::CanonicalBody;
use fgit_codec::{CodecRefusal, DecodeLimits, Decoder, Encoder, decode_body, encode_body};
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_types::{DomainTag, PrincipalId, RefusalCode, SchemaFamily, SchemaId};

use crate::aggregate::{AggregateId, AggregateVersion, IssueNumber};
use crate::event::issue::{
    IssueAction, IssueEdit, IssueSnapshot, MAX_BODY_BYTES, MAX_TITLE_BYTES, NativeIssueEvent,
    apply_event,
};
use crate::event::{ForgeEvent, ForgeEventPayload, invalid_native};

/// Historical immutable v1 issue event schema (pre-labels, pre-assignees,
/// pre-locks, pre-milestones, pre-cross-references, pre-anchors).
pub const ISSUE_EVENT_SCHEMA_V1: SchemaId =
    SchemaId::new(SchemaFamily::from_static("forge-issue-event"), 1, 0);

/// Current canonical v2 issue event schema (`NativeIssueEvent`).
pub const ISSUE_EVENT_SCHEMA_V2: SchemaId =
    SchemaId::new(SchemaFamily::from_static("forge-issue-event"), 2, 0);

/// Versioned envelope framing schema.
pub const VERSIONED_ENVELOPE_SCHEMA: SchemaId = SchemaId::new(
    SchemaFamily::from_static("forge-versioned-event-envelope"),
    1,
    0,
);

/// Current issue projector version stamped onto every snapshot.
pub const ISSUE_PROJECTOR_VERSION_V2: SchemaId =
    SchemaId::new(SchemaFamily::from_static("forge-issue-projector"), 2, 0);

const ENVELOPE_DIGEST_DOMAIN: &[u8] = b"frankengit/forge-versioned-envelope/v1\0";
const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_SKIPPED_SCHEMAS_RECORDED: usize = 64;

/// Immutable historical v1 issue actions (before labels/assignees/locks/milestones/cross-refs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IssueActionV1 {
    Open {
        title: String,
        body: String,
    },
    Edit {
        title: Option<String>,
        body: Option<String>,
    },
    Close,
    Reopen,
    Comment {
        body: String,
    },
}

impl IssueActionV1 {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Open { title, body } => {
                validate_v1_title(title)?;
                validate_v1_body(body)
            }
            Self::Edit { title, body } => {
                if title.is_none() && body.is_none() {
                    return Err(invalid_native("issue_v1.empty_edit"));
                }
                if let Some(title) = title {
                    validate_v1_title(title)?;
                }
                if let Some(body) = body {
                    validate_v1_body(body)?;
                }
                Ok(())
            }
            Self::Comment { body } => {
                validate_v1_body(body)?;
                if body.trim().is_empty() {
                    return Err(invalid_native("issue_v1.empty_comment"));
                }
                Ok(())
            }
            Self::Close | Self::Reopen => Ok(()),
        }
    }
}

fn validate_v1_title(title: &str) -> Result<(), CodecRefusal> {
    if title.trim().is_empty()
        || title.len() > MAX_TITLE_BYTES
        || title.chars().any(char::is_control)
    {
        return Err(invalid_native("issue_v1.title"));
    }
    Ok(())
}

fn validate_v1_body(body: &str) -> Result<(), CodecRefusal> {
    if body.len() > MAX_BODY_BYTES || body.contains('\0') {
        return Err(invalid_native("issue_v1.body"));
    }
    Ok(())
}

fn read_text(
    input: &mut Decoder<'_>,
    field: &'static str,
    limit: usize,
) -> Result<String, CodecRefusal> {
    let bytes = input.read_bytes(field)?;
    if bytes.len() > limit {
        return Err(invalid_native(field));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

/// Immutable v1 issue event payload. Old bytes remain canonical and verifiable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueEventV1 {
    pub actor: PrincipalId,
    pub action: IssueActionV1,
}

impl CanonicalBody for IssueEventV1 {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/forge-issue-event-v1/v1");
    const SCHEMA_FAMILY: SchemaFamily = ISSUE_EVENT_SCHEMA_V1.family();
    const SCHEMA_MAJOR: u16 = ISSUE_EVENT_SCHEMA_V1.major();
    const SCHEMA_MINOR: u16 = ISSUE_EVENT_SCHEMA_V1.minor();

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.action.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        match &self.action {
            IssueActionV1::Open { title, body } => {
                out.write_scalar(1u32);
                out.write_bytes("issue_v1.title", title.as_bytes())?;
                out.write_bytes("issue_v1.body", body.as_bytes())?;
            }
            IssueActionV1::Edit { title, body } => {
                out.write_scalar(2u32);
                out.write_bool(title.is_some());
                if let Some(title) = title {
                    out.write_bytes("issue_v1.title", title.as_bytes())?;
                }
                out.write_bool(body.is_some());
                if let Some(body) = body {
                    out.write_bytes("issue_v1.body", body.as_bytes())?;
                }
            }
            IssueActionV1::Close => out.write_scalar(3u32),
            IssueActionV1::Reopen => out.write_scalar(4u32),
            IssueActionV1::Comment { body } => {
                out.write_scalar(5u32);
                out.write_bytes("issue_v1.comment", body.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("issue_v1.actor")?);
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("issue_v1.action")? {
            1 => IssueActionV1::Open {
                title: read_text(input, "issue_v1.title", MAX_TITLE_BYTES)?,
                body: read_text(input, "issue_v1.body", MAX_BODY_BYTES)?,
            },
            2 => IssueActionV1::Edit {
                title: if input.read_bool("issue_v1.has_title")? {
                    Some(read_text(input, "issue_v1.title", MAX_TITLE_BYTES)?)
                } else {
                    None
                },
                body: if input.read_bool("issue_v1.has_body")? {
                    Some(read_text(input, "issue_v1.body", MAX_BODY_BYTES)?)
                } else {
                    None
                },
            },
            3 => IssueActionV1::Close,
            4 => IssueActionV1::Reopen,
            5 => IssueActionV1::Comment {
                body: read_text(input, "issue_v1.comment", MAX_BODY_BYTES)?,
            },
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "issue_v1.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(Self { actor, action })
    }
}

/// Whether an event type is required for authoritative truth or an optional
/// extension that non-authoritative projections may skip with explicit
/// incompleteness reporting (`COMPREHENSIVE_PLAN` §24.5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventRequirement {
    Required,
    OptionalExtension,
}

impl EventRequirement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::OptionalExtension => "optional_extension",
        }
    }
}

/// Owned schema identifier preserved in versioned envelopes and snapshots,
/// including unknown future schema families that have no static `&'static str`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EventSchemaName {
    pub family: String,
    pub major: u16,
    pub minor: u16,
}

impl EventSchemaName {
    #[must_use]
    pub fn from_schema_id(schema: SchemaId) -> Self {
        Self {
            family: schema.family().as_str().to_owned(),
            major: schema.major(),
            minor: schema.minor(),
        }
    }

    #[must_use]
    pub fn matches(&self, schema: SchemaId) -> bool {
        self.family == schema.family().as_str()
            && self.major == schema.major()
            && self.minor == schema.minor()
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.family.is_empty()
            || self.family.len() > 128
            || !self
                .family
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(invalid_native("evolution.schema_family"));
        }
        Ok(())
    }
}

impl fmt::Display for EventSchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}.{}", self.family, self.major, self.minor)
    }
}

/// Immutable versioned event envelope carrying original raw payload bytes and
/// their domain-separated SHA-256 digest so historical bytes stay verifiable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionedForgeEventEnvelope {
    pub issue: IssueNumber,
    pub version: AggregateVersion,
    pub schema: EventSchemaName,
    pub requirement: EventRequirement,
    pub payload_bytes: Vec<u8>,
    pub payload_digest: [u8; 32],
}

impl VersionedForgeEventEnvelope {
    /// Compute the canonical domain-separated SHA-256 commitment over an
    /// envelope's schema, requirement, aggregate coordinates, and raw payload.
    #[must_use]
    pub fn compute_digest(
        issue: IssueNumber,
        version: AggregateVersion,
        schema: &EventSchemaName,
        requirement: EventRequirement,
        payload_bytes: &[u8],
    ) -> [u8; 32] {
        let mut hasher = Sha256Hasher::new();
        hasher.update(ENVELOPE_DIGEST_DOMAIN);
        hasher.update(&issue.get().to_be_bytes());
        hasher.update(&version.get().to_be_bytes());
        hasher.update(&(schema.family.len() as u64).to_be_bytes());
        hasher.update(schema.family.as_bytes());
        hasher.update(&schema.major.to_be_bytes());
        hasher.update(&schema.minor.to_be_bytes());
        hasher.update(&[match requirement {
            EventRequirement::Required => 1,
            EventRequirement::OptionalExtension => 2,
        }]);
        hasher.update(&(payload_bytes.len() as u64).to_be_bytes());
        hasher.update(payload_bytes);
        hasher.finish()
    }

    /// Wrap an immutable historical v1 issue event in a verifiable envelope.
    pub fn from_issue_v1(
        issue: IssueNumber,
        version: AggregateVersion,
        event: &IssueEventV1,
    ) -> Result<Self, CodecRefusal> {
        let payload_bytes = encode_body(event)?;
        let schema = EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V1);
        let payload_digest = Self::compute_digest(
            issue,
            version,
            &schema,
            EventRequirement::Required,
            &payload_bytes,
        );
        Ok(Self {
            issue,
            version,
            schema,
            requirement: EventRequirement::Required,
            payload_bytes,
            payload_digest,
        })
    }

    /// Wrap a current canonical v2 issue `ForgeEvent` in a verifiable envelope.
    pub fn from_issue_v2(event: &ForgeEvent) -> Result<Self, CodecRefusal> {
        let (AggregateId::Issue(issue), ForgeEventPayload::IssueChangedNative(_)) =
            (event.aggregate, &event.payload)
        else {
            return Err(invalid_native("evolution.v2_issue_event"));
        };
        let payload_bytes = encode_body(event)?;
        let schema = EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V2);
        let payload_digest = Self::compute_digest(
            issue,
            event.version,
            &schema,
            EventRequirement::Required,
            &payload_bytes,
        );
        Ok(Self {
            issue,
            version: event.version,
            schema,
            requirement: EventRequirement::Required,
            payload_bytes,
            payload_digest,
        })
    }

    /// Construct an envelope carrying an unknown/future schema (either required
    /// or optional extension) with verified canonical digest.
    pub fn from_extension(
        issue: IssueNumber,
        version: AggregateVersion,
        schema: EventSchemaName,
        requirement: EventRequirement,
        payload_bytes: Vec<u8>,
    ) -> Result<Self, CodecRefusal> {
        schema.validate()?;
        if schema.matches(ISSUE_EVENT_SCHEMA_V1) || schema.matches(ISSUE_EVENT_SCHEMA_V2) {
            return Err(invalid_native("evolution.extension_schema_reserved"));
        }
        if payload_bytes.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
            return Err(invalid_native("evolution.payload_bytes"));
        }
        let payload_digest =
            Self::compute_digest(issue, version, &schema, requirement, &payload_bytes);
        Ok(Self {
            issue,
            version,
            schema,
            requirement,
            payload_bytes,
            payload_digest,
        })
    }

    /// Verify that the immutable historical bytes match the recorded digest.
    #[must_use]
    pub fn verify_bytes(&self) -> bool {
        self.payload_bytes.len() <= MAX_ENVELOPE_PAYLOAD_BYTES
            && self.schema.validate().is_ok()
            && Self::compute_digest(
                self.issue,
                self.version,
                &self.schema,
                self.requirement,
                &self.payload_bytes,
            ) == self.payload_digest
    }
}

impl CanonicalBody for VersionedForgeEventEnvelope {
    const DOMAIN: DomainTag =
        DomainTag::from_static("frankengit/forge-versioned-event-envelope/v1");
    const SCHEMA_FAMILY: SchemaFamily = VERSIONED_ENVELOPE_SCHEMA.family();
    const SCHEMA_MAJOR: u16 = VERSIONED_ENVELOPE_SCHEMA.major();
    const SCHEMA_MINOR: u16 = VERSIONED_ENVELOPE_SCHEMA.minor();

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.schema.validate()?;
        if self.payload_bytes.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
            return Err(invalid_native("evolution.payload_bytes"));
        }
        out.write_scalar(self.issue.get());
        out.write_scalar(self.version.get());
        out.write_bytes("evolution.schema_family", self.schema.family.as_bytes())?;
        out.write_scalar(self.schema.major);
        out.write_scalar(self.schema.minor);
        out.write_scalar(match self.requirement {
            EventRequirement::Required => 1u32,
            EventRequirement::OptionalExtension => 2u32,
        });
        out.write_bytes("evolution.payload_bytes", &self.payload_bytes)?;
        out.write_bytes("evolution.payload_digest", &self.payload_digest)?;
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let issue = IssueNumber::try_new(input.read_scalar::<u64>("evolution.issue")?)
            .ok_or_else(|| invalid_native("evolution.issue"))?;
        let version = AggregateVersion::try_new(input.read_scalar::<u64>("evolution.version")?)
            .ok_or_else(|| invalid_native("evolution.version"))?;
        let family = read_text(input, "evolution.schema_family", 128)?;
        let major = input.read_scalar::<u16>("evolution.schema_major")?;
        let minor = input.read_scalar::<u16>("evolution.schema_minor")?;
        let schema = EventSchemaName {
            family,
            major,
            minor,
        };
        schema.validate()?;
        let req_offset = input.offset();
        let requirement = match input.read_scalar::<u32>("evolution.requirement")? {
            1 => EventRequirement::Required,
            2 => EventRequirement::OptionalExtension,
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "evolution.requirement",
                    observed,
                    offset: req_offset,
                });
            }
        };
        let payload_bytes = input.read_bytes("evolution.payload_bytes")?.to_vec();
        if payload_bytes.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
            return Err(invalid_native("evolution.payload_bytes"));
        }
        let digest_bytes = input.read_bytes("evolution.payload_digest")?;
        let payload_digest: [u8; 32] = digest_bytes
            .try_into()
            .map_err(|_| invalid_native("evolution.payload_digest"))?;
        Ok(Self {
            issue,
            version,
            schema,
            requirement,
            payload_bytes,
            payload_digest,
        })
    }
}

/// Projection authority mode controlling how unknown optional extensions behave.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionMode {
    /// Authoritative projection: refuses unknown required AND unknown optional
    /// events so authoritative state never silently drops information.
    Authoritative,
    /// Non-authoritative view: refuses unknown required events, skips declared
    /// optional extensions and records explicit incompleteness.
    NonAuthoritative,
}

/// Completeness receipt carried by every projected snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectionCompleteness {
    Complete,
    IncompleteOptionalExtensions {
        skipped_count: usize,
        skipped_schemas: Vec<EventSchemaName>,
        first_skipped_position: u64,
    },
}

/// Typed refusal from schema-versioned event upcasting or projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchemaEvolutionRefusal {
    /// Historical bytes failed their SHA-256 commitment check.
    TamperedHistoricalBytes { position: u64 },
    /// Position sequence was zero or did not strictly advance.
    PositionOutOfOrder { expected_above: u64, observed: u64 },
    /// Known schema payload failed canonical decoding or validation.
    MalformedPayload {
        schema: EventSchemaName,
        position: u64,
    },
    /// Unknown required event type blocks projection (`COMPREHENSIVE_PLAN` §24.5).
    UnknownRequiredEvent {
        schema: EventSchemaName,
        position: u64,
    },
    /// Unknown optional extension is rejected in authoritative projection mode.
    UnknownOptionalExtension {
        schema: EventSchemaName,
        position: u64,
    },
    /// Upcasted or native v2 event failed issue aggregate transition rules.
    IssueTransitionRefused {
        issue: IssueNumber,
        position: u64,
        code: RefusalCode,
    },
}

impl fmt::Display for SchemaEvolutionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TamperedHistoricalBytes { position } => {
                write!(f, "tampered historical event bytes at position {position}")
            }
            Self::PositionOutOfOrder {
                expected_above,
                observed,
            } => write!(
                f,
                "event position {observed} is not strictly greater than {expected_above}"
            ),
            Self::MalformedPayload { schema, position } => {
                write!(f, "malformed {schema} payload at position {position}")
            }
            Self::UnknownRequiredEvent { schema, position } => {
                write!(
                    f,
                    "unknown required event schema {schema} blocks projection at position {position}"
                )
            }
            Self::UnknownOptionalExtension { schema, position } => {
                write!(
                    f,
                    "unknown optional extension {schema} rejected by authoritative projection at position {position}"
                )
            }
            Self::IssueTransitionRefused {
                issue,
                position,
                code,
            } => write!(
                f,
                "issue #{issue} transition refused at position {position}: {code:?}"
            ),
        }
    }
}

impl std::error::Error for SchemaEvolutionRefusal {}

/// Deterministic, pure v1 -> v2 upcaster (`forge-issue-event@1.0` -> `2.0`).
///
/// Verifies the original immutable v1 bytes first; never mutates the envelope.
pub fn upcast_issue_v1_to_v2(
    envelope: &VersionedForgeEventEnvelope,
    position: u64,
) -> Result<ForgeEvent, SchemaEvolutionRefusal> {
    if !envelope.verify_bytes() {
        return Err(SchemaEvolutionRefusal::TamperedHistoricalBytes { position });
    }
    if !envelope.schema.matches(ISSUE_EVENT_SCHEMA_V1) {
        return Err(SchemaEvolutionRefusal::UnknownRequiredEvent {
            schema: envelope.schema.clone(),
            position,
        });
    }
    if envelope.requirement != EventRequirement::Required {
        return Err(SchemaEvolutionRefusal::MalformedPayload {
            schema: envelope.schema.clone(),
            position,
        });
    }
    let decoded: IssueEventV1 = decode_body(&envelope.payload_bytes, DecodeLimits::default())
        .map_err(|_| SchemaEvolutionRefusal::MalformedPayload {
            schema: envelope.schema.clone(),
            position,
        })?;
    let action = match decoded.action {
        IssueActionV1::Open { title, body } => IssueAction::Open {
            title,
            body,
            labels: Vec::new(),
        },
        IssueActionV1::Edit { title, body } => IssueAction::Edit(IssueEdit {
            title,
            body,
            labels: None,
        }),
        IssueActionV1::Close => IssueAction::Close,
        IssueActionV1::Reopen => IssueAction::Reopen,
        IssueActionV1::Comment { body } => IssueAction::Comment { body },
    };
    Ok(ForgeEvent {
        aggregate: AggregateId::Issue(envelope.issue),
        version: envelope.version,
        payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
            actor: decoded.actor,
            action,
        }),
    })
}

/// Snapshot produced by projecting a versioned issue stream.
/// Explicitly names BOTH the canonical target event schema and projector version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionedIssueProjectionSnapshot {
    pub event_schema: EventSchemaName,
    pub projector_version: EventSchemaName,
    pub mode: ProjectionMode,
    pub last_position: u64,
    pub events_replayed: usize,
    pub upcasted_events: usize,
    pub completeness: ProjectionCompleteness,
    pub issues: BTreeMap<IssueNumber, IssueSnapshot>,
}

/// Replay a positioned sequence of versioned issue envelopes through the
/// current v2 issue projector (`forge-issue-projector@2.0`).
pub fn project_versioned_issue_stream(
    records: &[(u64, VersionedForgeEventEnvelope)],
    mode: ProjectionMode,
) -> Result<VersionedIssueProjectionSnapshot, SchemaEvolutionRefusal> {
    let mut last_position = 0u64;
    let mut events_replayed = 0usize;
    let mut upcasted_events = 0usize;
    let mut skipped_count = 0usize;
    let mut skipped_schemas: Vec<EventSchemaName> = Vec::new();
    let mut first_skipped_position: Option<u64> = None;
    let mut issues: BTreeMap<IssueNumber, IssueSnapshot> = BTreeMap::new();

    for (position, envelope) in records {
        if *position == 0 || *position <= last_position {
            return Err(SchemaEvolutionRefusal::PositionOutOfOrder {
                expected_above: last_position,
                observed: *position,
            });
        }
        if !envelope.verify_bytes() {
            return Err(SchemaEvolutionRefusal::TamperedHistoricalBytes {
                position: *position,
            });
        }

        let canonical_event = if envelope.schema.matches(ISSUE_EVENT_SCHEMA_V1) {
            let upgraded = upcast_issue_v1_to_v2(envelope, *position)?;
            upcasted_events += 1;
            upgraded
        } else if envelope.schema.matches(ISSUE_EVENT_SCHEMA_V2) {
            if envelope.requirement != EventRequirement::Required {
                return Err(SchemaEvolutionRefusal::MalformedPayload {
                    schema: envelope.schema.clone(),
                    position: *position,
                });
            }
            let decoded: ForgeEvent = decode_body(&envelope.payload_bytes, DecodeLimits::default())
                .map_err(|_| SchemaEvolutionRefusal::MalformedPayload {
                    schema: envelope.schema.clone(),
                    position: *position,
                })?;
            if decoded.aggregate != AggregateId::Issue(envelope.issue)
                || decoded.version != envelope.version
                || !matches!(decoded.payload, ForgeEventPayload::IssueChangedNative(_))
            {
                return Err(SchemaEvolutionRefusal::MalformedPayload {
                    schema: envelope.schema.clone(),
                    position: *position,
                });
            }
            decoded
        } else {
            match (envelope.requirement, mode) {
                (EventRequirement::Required, _) => {
                    return Err(SchemaEvolutionRefusal::UnknownRequiredEvent {
                        schema: envelope.schema.clone(),
                        position: *position,
                    });
                }
                (EventRequirement::OptionalExtension, ProjectionMode::Authoritative) => {
                    return Err(SchemaEvolutionRefusal::UnknownOptionalExtension {
                        schema: envelope.schema.clone(),
                        position: *position,
                    });
                }
                (EventRequirement::OptionalExtension, ProjectionMode::NonAuthoritative) => {
                    skipped_count += 1;
                    if first_skipped_position.is_none() {
                        first_skipped_position = Some(*position);
                    }
                    if skipped_schemas.len() < MAX_SKIPPED_SCHEMAS_RECORDED
                        && !skipped_schemas.contains(&envelope.schema)
                    {
                        skipped_schemas.push(envelope.schema.clone());
                    }
                    last_position = *position;
                    continue;
                }
            }
        };

        let next = apply_event(issues.get(&envelope.issue), &canonical_event).map_err(|code| {
            SchemaEvolutionRefusal::IssueTransitionRefused {
                issue: envelope.issue,
                position: *position,
                code,
            }
        })?;
        issues.insert(envelope.issue, next);
        events_replayed += 1;
        last_position = *position;
    }

    skipped_schemas.sort();
    let completeness = match first_skipped_position {
        None => ProjectionCompleteness::Complete,
        Some(first) => ProjectionCompleteness::IncompleteOptionalExtensions {
            skipped_count,
            skipped_schemas,
            first_skipped_position: first,
        },
    };

    Ok(VersionedIssueProjectionSnapshot {
        event_schema: EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V2),
        projector_version: EventSchemaName::from_schema_id(ISSUE_PROJECTOR_VERSION_V2),
        mode,
        last_position,
        events_replayed,
        upcasted_events,
        completeness,
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::{ExpectedVersion, PullRequestNumber};
    use crate::event::issue::{CrossReferenceTarget, IssueCommand};

    fn actor(byte: u8) -> PrincipalId {
        PrincipalId::from_bytes([byte; 16])
    }

    fn v(n: u64) -> AggregateVersion {
        AggregateVersion::try_new(n).unwrap()
    }

    #[test]
    fn v1_bytes_stay_verifiable_and_upcast_matches_native_v2_projection() {
        let v1_open = VersionedForgeEventEnvelope::from_issue_v1(
            IssueNumber::FIRST,
            v(1),
            &IssueEventV1 {
                actor: actor(1),
                action: IssueActionV1::Open {
                    title: "Legacy v1 issue".into(),
                    body: "Created under schema v1".into(),
                },
            },
        )
        .unwrap();
        let v1_comment = VersionedForgeEventEnvelope::from_issue_v1(
            IssueNumber::FIRST,
            v(2),
            &IssueEventV1 {
                actor: actor(2),
                action: IssueActionV1::Comment {
                    body: "Legacy v1 comment".into(),
                },
            },
        )
        .unwrap();
        let v1_edit = VersionedForgeEventEnvelope::from_issue_v1(
            IssueNumber::FIRST,
            v(3),
            &IssueEventV1 {
                actor: actor(1),
                action: IssueActionV1::Edit {
                    title: Some("Updated v1 title".into()),
                    body: None,
                },
            },
        )
        .unwrap();

        // Envelope codec round-trip preserves raw v1 bytes & digest.
        let encoded = encode_body(&v1_open).unwrap();
        let decoded: VersionedForgeEventEnvelope =
            decode_body(&encoded, DecodeLimits::default()).unwrap();
        assert_eq!(decoded, v1_open);
        assert!(decoded.verify_bytes());

        // Tampering with old v1 bytes fails verification before upcasting.
        let mut tampered = decoded.clone();
        tampered.payload_bytes[0] ^= 0xff;
        assert!(!tampered.verify_bytes());
        assert_eq!(
            project_versioned_issue_stream(&[(1, tampered)], ProjectionMode::Authoritative),
            Err(SchemaEvolutionRefusal::TamperedHistoricalBytes { position: 1 })
        );

        // Append a native v2 typed cross-reference after v1 history.
        let v2_link_event = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(v(3)),
            action: IssueAction::AddCrossReference {
                target: CrossReferenceTarget::PullRequest(PullRequestNumber::try_new(9).unwrap()),
                note: "linked in v2".into(),
            },
        }
        .proposed_event(actor(3))
        .unwrap();
        let v2_link = VersionedForgeEventEnvelope::from_issue_v2(&v2_link_event).unwrap();

        let mixed = vec![
            (1, v1_open.clone()),
            (2, v1_comment.clone()),
            (3, v1_edit.clone()),
            (4, v2_link.clone()),
        ];
        let mixed_snap =
            project_versioned_issue_stream(&mixed, ProjectionMode::Authoritative).unwrap();
        assert_eq!(
            mixed_snap.event_schema,
            EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V2)
        );
        assert_eq!(
            mixed_snap.projector_version,
            EventSchemaName::from_schema_id(ISSUE_PROJECTOR_VERSION_V2)
        );
        assert_eq!(mixed_snap.upcasted_events, 3);
        assert_eq!(mixed_snap.events_replayed, 4);
        assert_eq!(mixed_snap.last_position, 4);
        assert_eq!(mixed_snap.completeness, ProjectionCompleteness::Complete);

        // Equivalent pure-v2 stream produces the EXACT same IssueSnapshot.
        let pure_v2_events = [
            IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Legacy v1 issue".into(),
                    body: "Created under schema v1".into(),
                    labels: Vec::new(),
                },
            }
            .proposed_event(actor(1))
            .unwrap(),
            IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(v(1)),
                action: IssueAction::Comment {
                    body: "Legacy v1 comment".into(),
                },
            }
            .proposed_event(actor(2))
            .unwrap(),
            IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(v(2)),
                action: IssueAction::Edit(IssueEdit {
                    title: Some("Updated v1 title".into()),
                    body: None,
                    labels: None,
                }),
            }
            .proposed_event(actor(1))
            .unwrap(),
            v2_link_event,
        ];
        let pure_v2: Vec<_> = pure_v2_events
            .iter()
            .enumerate()
            .map(|(i, ev)| {
                (
                    (i + 1) as u64,
                    VersionedForgeEventEnvelope::from_issue_v2(ev).unwrap(),
                )
            })
            .collect();
        let pure_snap =
            project_versioned_issue_stream(&pure_v2, ProjectionMode::Authoritative).unwrap();
        assert_eq!(mixed_snap.issues, pure_snap.issues);
        assert_eq!(pure_snap.upcasted_events, 0);
    }

    #[test]
    fn unknown_required_blocks_all_projections_and_optional_degrades_non_authoritative_only() {
        let open = VersionedForgeEventEnvelope::from_issue_v1(
            IssueNumber::FIRST,
            v(1),
            &IssueEventV1 {
                actor: actor(1),
                action: IssueActionV1::Open {
                    title: "Evolution test".into(),
                    body: "body".into(),
                },
            },
        )
        .unwrap();

        let unknown_required = VersionedForgeEventEnvelope::from_extension(
            IssueNumber::FIRST,
            v(2),
            EventSchemaName {
                family: "forge-issue-event".into(),
                major: 9,
                minor: 0,
            },
            EventRequirement::Required,
            b"future-required-payload".to_vec(),
        )
        .unwrap();

        for mode in [
            ProjectionMode::Authoritative,
            ProjectionMode::NonAuthoritative,
        ] {
            assert_eq!(
                project_versioned_issue_stream(
                    &[(1, open.clone()), (2, unknown_required.clone())],
                    mode
                ),
                Err(SchemaEvolutionRefusal::UnknownRequiredEvent {
                    schema: EventSchemaName {
                        family: "forge-issue-event".into(),
                        major: 9,
                        minor: 0,
                    },
                    position: 2,
                })
            );
        }

        let optional_ext = VersionedForgeEventEnvelope::from_extension(
            IssueNumber::FIRST,
            v(2),
            EventSchemaName {
                family: "forge-issue-reaction-ext".into(),
                major: 1,
                minor: 0,
            },
            EventRequirement::OptionalExtension,
            b"optional-emoji-extension".to_vec(),
        )
        .unwrap();

        // Authoritative projection refuses unknown optional extension.
        assert_eq!(
            project_versioned_issue_stream(
                &[(1, open.clone()), (2, optional_ext.clone())],
                ProjectionMode::Authoritative
            ),
            Err(SchemaEvolutionRefusal::UnknownOptionalExtension {
                schema: EventSchemaName {
                    family: "forge-issue-reaction-ext".into(),
                    major: 1,
                    minor: 0,
                },
                position: 2,
            })
        );

        // Non-authoritative projection skips optional extension and reports explicit incompleteness.
        let degraded = project_versioned_issue_stream(
            &[(1, open), (2, optional_ext)],
            ProjectionMode::NonAuthoritative,
        )
        .unwrap();
        assert_eq!(degraded.events_replayed, 1);
        assert_eq!(degraded.upcasted_events, 1);
        assert_eq!(degraded.last_position, 2);
        assert_eq!(
            degraded.completeness,
            ProjectionCompleteness::IncompleteOptionalExtensions {
                skipped_count: 1,
                skipped_schemas: vec![EventSchemaName {
                    family: "forge-issue-reaction-ext".into(),
                    major: 1,
                    minor: 0,
                }],
                first_skipped_position: 2,
            }
        );
    }

    #[test]
    fn replay_determinism_and_rebuild_property_across_v1_v2_sequences() {
        // Deterministic pseudo-random multi-issue v1+v2 stream rebuilds identically
        // across repeated full wipes/replays and matches direct sequential application.
        let mut seed = 0x51a7_9b23_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed
        };

        let mut stream = Vec::new();
        let mut versions = [0u64; 4];
        let mut closed = [false; 4];
        let mut position = 0u64;

        for step in 0..48u64 {
            let idx = (next() % 4) as usize;
            let issue = IssueNumber::try_new((idx + 1) as u64).unwrap();
            let who = actor(((step % 5) + 1) as u8);
            position += 1;

            if versions[idx] == 0 {
                versions[idx] = 1;
                let env = if step % 2 == 0 {
                    VersionedForgeEventEnvelope::from_issue_v1(
                        issue,
                        v(1),
                        &IssueEventV1 {
                            actor: who,
                            action: IssueActionV1::Open {
                                title: format!("Issue {}", idx + 1),
                                body: format!("Body {step}"),
                            },
                        },
                    )
                    .unwrap()
                } else {
                    let ev = IssueCommand {
                        number: issue,
                        expected_version: ExpectedVersion::NewStream,
                        action: IssueAction::Open {
                            title: format!("Issue {}", idx + 1),
                            body: format!("Body {step}"),
                            labels: vec!["triage".into()],
                        },
                    }
                    .proposed_event(who)
                    .unwrap();
                    VersionedForgeEventEnvelope::from_issue_v2(&ev).unwrap()
                };
                stream.push((position, env));
                continue;
            }

            let prev = v(versions[idx]);
            let next_v = v(versions[idx] + 1);
            versions[idx] += 1;

            let op = next() % 4;
            let env = match op {
                0 => VersionedForgeEventEnvelope::from_issue_v1(
                    issue,
                    next_v,
                    &IssueEventV1 {
                        actor: who,
                        action: IssueActionV1::Comment {
                            body: format!("v1 comment {step}"),
                        },
                    },
                )
                .unwrap(),
                1 => {
                    let action = if closed[idx] {
                        closed[idx] = false;
                        IssueActionV1::Reopen
                    } else {
                        closed[idx] = true;
                        IssueActionV1::Close
                    };
                    VersionedForgeEventEnvelope::from_issue_v1(
                        issue,
                        next_v,
                        &IssueEventV1 { actor: who, action },
                    )
                    .unwrap()
                }
                2 => {
                    let ev = IssueCommand {
                        number: issue,
                        expected_version: ExpectedVersion::Exactly(prev),
                        action: IssueAction::Edit(IssueEdit {
                            title: Some(format!("Edited {step}")),
                            body: None,
                            labels: None,
                        }),
                    }
                    .proposed_event(who)
                    .unwrap();
                    VersionedForgeEventEnvelope::from_issue_v2(&ev).unwrap()
                }
                _ => {
                    let ev = IssueCommand {
                        number: issue,
                        expected_version: ExpectedVersion::Exactly(prev),
                        action: IssueAction::Comment {
                            body: format!("v2 comment {step}"),
                        },
                    }
                    .proposed_event(who)
                    .unwrap();
                    VersionedForgeEventEnvelope::from_issue_v2(&ev).unwrap()
                }
            };
            stream.push((position, env));
        }

        let first = project_versioned_issue_stream(&stream, ProjectionMode::Authoritative).unwrap();
        let rebuilt =
            project_versioned_issue_stream(&stream, ProjectionMode::Authoritative).unwrap();
        assert_eq!(first, rebuilt);
        assert_eq!(first.events_replayed, 48);
        assert!(first.upcasted_events > 0);
        assert_eq!(first.issues.len(), 4);
    }

    #[test]
    fn core_v1_and_v2_schemas_cannot_be_smuggled_as_optional_extensions() {
        let issue = IssueNumber::FIRST;
        let v1_schema = EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V1);
        let v2_schema = EventSchemaName::from_schema_id(ISSUE_EVENT_SCHEMA_V2);

        // from_extension refuses core v1/v2 schemas regardless of requirement flag.
        for schema in [&v1_schema, &v2_schema] {
            for requirement in [
                EventRequirement::Required,
                EventRequirement::OptionalExtension,
            ] {
                assert!(
                    VersionedForgeEventEnvelope::from_extension(
                        issue,
                        v(1),
                        schema.clone(),
                        requirement,
                        b"payload".to_vec(),
                    )
                    .is_err(),
                    "from_extension must reject reserved core schema {schema}"
                );
            }
        }

        // Crafted/wire-decoded core envelopes marked OptionalExtension fail closed
        // even in NonAuthoritative projection mode and during direct upcasting.
        let valid_v1 = VersionedForgeEventEnvelope::from_issue_v1(
            issue,
            v(1),
            &IssueEventV1 {
                actor: actor(1),
                action: IssueActionV1::Open {
                    title: "Core v1".into(),
                    body: "Body".into(),
                },
            },
        )
        .unwrap();
        let crafted_v1 = VersionedForgeEventEnvelope {
            issue,
            version: v(1),
            schema: v1_schema.clone(),
            requirement: EventRequirement::OptionalExtension,
            payload_bytes: valid_v1.payload_bytes.clone(),
            payload_digest: VersionedForgeEventEnvelope::compute_digest(
                issue,
                v(1),
                &v1_schema,
                EventRequirement::OptionalExtension,
                &valid_v1.payload_bytes,
            ),
        };
        assert_eq!(
            upcast_issue_v1_to_v2(&crafted_v1, 1),
            Err(SchemaEvolutionRefusal::MalformedPayload {
                schema: v1_schema.clone(),
                position: 1,
            })
        );
        for mode in [
            ProjectionMode::Authoritative,
            ProjectionMode::NonAuthoritative,
        ] {
            assert_eq!(
                project_versioned_issue_stream(&[(1, crafted_v1.clone())], mode),
                Err(SchemaEvolutionRefusal::MalformedPayload {
                    schema: v1_schema.clone(),
                    position: 1,
                })
            );
        }

        let v2_event = IssueCommand {
            number: issue,
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Core v2".into(),
                body: "Body".into(),
                labels: Vec::new(),
            },
        }
        .proposed_event(actor(1))
        .unwrap();
        let valid_v2 = VersionedForgeEventEnvelope::from_issue_v2(&v2_event).unwrap();
        let crafted_v2 = VersionedForgeEventEnvelope {
            issue,
            version: v(1),
            schema: v2_schema.clone(),
            requirement: EventRequirement::OptionalExtension,
            payload_bytes: valid_v2.payload_bytes.clone(),
            payload_digest: VersionedForgeEventEnvelope::compute_digest(
                issue,
                v(1),
                &v2_schema,
                EventRequirement::OptionalExtension,
                &valid_v2.payload_bytes,
            ),
        };
        for mode in [
            ProjectionMode::Authoritative,
            ProjectionMode::NonAuthoritative,
        ] {
            assert_eq!(
                project_versioned_issue_stream(&[(1, crafted_v2.clone())], mode),
                Err(SchemaEvolutionRefusal::MalformedPayload {
                    schema: v2_schema.clone(),
                    position: 1,
                })
            );
        }
    }
}
