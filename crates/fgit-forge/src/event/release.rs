//! Canonical repository release records (`frankengit-epic-zy8q.32`).
//!
//! A release record is bound to an existing canonical Git tag (`refs/tags/*`)
//! and records immutable asset commitments (name, media type, exact byte length,
//! SHA-256). Asset payload bytes live in `fgit_object_fabric::artifact::storage`
//! scoped to `(tenant, repository, incarnation, "forge-release-assets-v1")`.
//! Deletion publishes a canonical `Delete` event; physical asset bytes become
//! unreachable and are reclaimed only through the authenticated `fg gc` path.

use std::collections::BTreeSet;

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefName, RefusalCode};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion, ReleaseNumber};

/// Maximum UTF-8 byte length of a release display name.
pub const MAX_RELEASE_NAME_BYTES: usize = 256;
/// Maximum UTF-8 byte length of a release body/notes field.
pub const MAX_RELEASE_BODY_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 byte length of one asset filename.
pub const MAX_ASSET_NAME_BYTES: usize = 255;
/// Maximum ASCII byte length of one asset media type (`type/subtype`).
pub const MAX_MEDIA_TYPE_BYTES: usize = 128;
/// Maximum number of assets attached to a single release record.
pub const MAX_RELEASE_ASSETS: usize = 64;
/// Default per-asset byte ceiling matching `LocalArtifactStore` default (64 MiB).
pub const DEFAULT_MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
/// Hard per-asset byte ceiling matching `LocalArtifactStore` maximum (512 MiB).
pub const HARD_MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;

/// Lifecycle state of a canonical release record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseState {
    Live,
    Deleted,
}

/// Immutable commitment to one release asset stored in content-addressed custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseAssetMeta {
    pub name: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

impl ReleaseAssetMeta {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_safe_filename(&self.name, "release.asset.name")?;
        validate_media_type(&self.media_type, "release.asset.media_type")?;
        if self.byte_length > HARD_MAX_ASSET_BYTES {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "release.asset.byte_length",
                observed: self.byte_length,
                limit: HARD_MAX_ASSET_BYTES,
            });
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes("release.asset.name", self.name.as_bytes())?;
        out.write_bytes("release.asset.media_type", self.media_type.as_bytes())?;
        out.write_scalar(self.byte_length);
        out.write_raw(&self.sha256);
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let name = read_utf8(input, "release.asset.name", MAX_ASSET_NAME_BYTES)?;
        let media_type = read_utf8(input, "release.asset.media_type", MAX_MEDIA_TYPE_BYTES)?;
        let byte_length = input.read_scalar::<u64>("release.asset.byte_length")?;
        let mut sha256 = [0_u8; 32];
        sha256.copy_from_slice(input.take("release.asset.sha256", 32)?);
        let meta = Self {
            name,
            media_type,
            byte_length,
            sha256,
        };
        meta.validate()?;
        Ok(meta)
    }
}

/// Canonical release mutations admitted through ordinary repository admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseAction {
    Create {
        tag_name: RefName,
        name: String,
        body: String,
        draft: bool,
        prerelease: bool,
        assets: Vec<ReleaseAssetMeta>,
    },
    AttachAsset {
        asset: ReleaseAssetMeta,
    },
    Delete,
}

impl ReleaseAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                tag_name,
                name,
                body,
                assets,
                ..
            } => {
                if !tag_name.as_bytes().starts_with(b"refs/tags/")
                    || tag_name.as_bytes().len() <= b"refs/tags/".len()
                {
                    return Err(invalid_native("release.tag_name"));
                }
                validate_release_name(name)?;
                validate_release_body(body)?;
                if assets.len() > MAX_RELEASE_ASSETS {
                    return Err(CodecRefusal::ValueUnrepresentable {
                        field: "release.assets",
                        observed: assets.len() as u64,
                        limit: MAX_RELEASE_ASSETS as u64,
                    });
                }
                let mut seen_names = BTreeSet::new();
                for asset in assets {
                    asset.validate()?;
                    if !seen_names.insert(asset.name.as_str()) {
                        return Err(invalid_native("release.asset.duplicate_name"));
                    }
                }
                Ok(())
            }
            Self::AttachAsset { asset } => asset.validate(),
            Self::Delete => Ok(()),
        }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::AttachAsset { .. } => "attach-asset",
            Self::Delete => "delete",
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(match self {
            Self::Create { .. } => 1_u32,
            Self::AttachAsset { .. } => 2_u32,
            Self::Delete => 3_u32,
        });
        match self {
            Self::Create {
                tag_name,
                name,
                body,
                draft,
                prerelease,
                assets,
            } => {
                out.write_bytes("release.tag_name", tag_name.as_bytes())?;
                out.write_bytes("release.name", name.as_bytes())?;
                out.write_bytes("release.body", body.as_bytes())?;
                out.write_bool(*draft);
                out.write_bool(*prerelease);
                out.write_scalar(
                    u32::try_from(assets.len()).map_err(|_| invalid_native("release.assets"))?,
                );
                for asset in assets {
                    asset.write(out)?;
                }
            }
            Self::AttachAsset { asset } => asset.write(out)?,
            Self::Delete => {}
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("release.action")? {
            1 => {
                let tag_raw = input.read_bytes("release.tag_name")?;
                let tag_name = RefName::try_new(tag_raw).map_err(CodecRefusal::from)?;
                let name = read_utf8(input, "release.name", MAX_RELEASE_NAME_BYTES)?;
                let body = read_utf8(input, "release.body", MAX_RELEASE_BODY_BYTES)?;
                let draft = input.read_bool("release.draft")?;
                let prerelease = input.read_bool("release.prerelease")?;
                let count = input.read_scalar::<u32>("release.assets.len")? as usize;
                if count > MAX_RELEASE_ASSETS {
                    return Err(CodecRefusal::ValueUnrepresentable {
                        field: "release.assets",
                        observed: count as u64,
                        limit: MAX_RELEASE_ASSETS as u64,
                    });
                }
                let mut assets = Vec::with_capacity(count);
                for _ in 0..count {
                    assets.push(ReleaseAssetMeta::read(input)?);
                }
                Self::Create {
                    tag_name,
                    name,
                    body,
                    draft,
                    prerelease,
                    assets,
                }
            }
            2 => Self::AttachAsset {
                asset: ReleaseAssetMeta::read(input)?,
            },
            3 => Self::Delete,
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "release.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for a native release transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeReleaseEvent {
    pub actor: PrincipalId,
    pub action: ReleaseAction,
}

impl NativeReleaseEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("release.actor")?);
        let action = ReleaseAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical repository admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseCommand {
    pub number: ReleaseNumber,
    pub expected_version: ExpectedVersion,
    pub action: ReleaseAction,
}

impl ReleaseCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, ReleaseAction::Create { .. }) => AggregateVersion::FIRST,
            (
                ExpectedVersion::Exactly(prev),
                ReleaseAction::AttachAsset { .. } | ReleaseAction::Delete,
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::Release(self.number),
            version,
            payload: ForgeEventPayload::ReleaseChangedNative(NativeReleaseEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one release record at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseSnapshot {
    pub number: ReleaseNumber,
    pub version: AggregateVersion,
    pub state: ReleaseState,
    pub tag_name: RefName,
    pub name: String,
    pub body: String,
    pub draft: bool,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAssetMeta>,
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl ReleaseSnapshot {
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self.state, ReleaseState::Live)
    }

    /// Exact sum of stored asset byte lengths for this release when live (0 when deleted).
    #[must_use]
    pub fn live_asset_bytes(&self) -> u64 {
        if !self.is_live() {
            return 0;
        }
        self.assets
            .iter()
            .fold(0_u64, |acc, a| acc.saturating_add(a.byte_length))
    }
}

/// Apply one canonical release event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&ReleaseSnapshot>,
    event: &ForgeEvent,
) -> Result<ReleaseSnapshot, RefusalCode> {
    let (AggregateId::Release(number), ForgeEventPayload::ReleaseChangedNative(change)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    change
        .validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &change.action) {
        (
            None,
            ReleaseAction::Create {
                tag_name,
                name,
                body,
                draft,
                prerelease,
                assets,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(ReleaseSnapshot {
                number,
                version: event.version,
                state: ReleaseState::Live,
                tag_name: tag_name.clone(),
                name: name.clone(),
                body: body.clone(),
                draft: *draft,
                prerelease: *prerelease,
                assets: assets.clone(),
                created_by: change.actor,
                last_actor: change.actor,
            })
        }
        (Some(prev), ReleaseAction::AttachAsset { asset }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != ReleaseState::Live
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.assets.len() >= MAX_RELEASE_ASSETS {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            if prev
                .assets
                .iter()
                .any(|existing| existing.name == asset.name)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.last_actor = change.actor;
            next.assets.push(asset.clone());
            Ok(next)
        }
        (Some(prev), ReleaseAction::Delete) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != ReleaseState::Live
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.state = ReleaseState::Deleted;
            next.last_actor = change.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::Release(_));
    let is_payload = matches!(event.payload, ForgeEventPayload::ReleaseChangedNative(_));
    if is_agg != is_payload {
        return Err(invalid_native("release.aggregate_kind"));
    }
    if let ForgeEventPayload::ReleaseChangedNative(change) = &event.payload {
        change.validate()?;
    }
    Ok(())
}

pub(crate) fn validate_safe_filename(name: &str, field: &'static str) -> Result<(), CodecRefusal> {
    if name.is_empty()
        || name.len() > MAX_ASSET_NAME_BYTES
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err(invalid_native(field));
    }
    Ok(())
}

pub(crate) fn validate_media_type(
    media_type: &str,
    field: &'static str,
) -> Result<(), CodecRefusal> {
    if media_type.is_empty() || media_type.len() > MAX_MEDIA_TYPE_BYTES {
        return Err(invalid_native(field));
    }
    let Some((major, minor)) = media_type.split_once('/') else {
        return Err(invalid_native(field));
    };
    if major.is_empty() || minor.is_empty() || minor.contains('/') {
        return Err(invalid_native(field));
    }
    if !media_type
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b'"' | b'\\'))
    {
        return Err(invalid_native(field));
    }
    Ok(())
}

fn validate_release_name(name: &str) -> Result<(), CodecRefusal> {
    if name.trim().is_empty()
        || name.len() > MAX_RELEASE_NAME_BYTES
        || name.chars().any(char::is_control)
    {
        return Err(invalid_native("release.name"));
    }
    Ok(())
}

fn validate_release_body(body: &str) -> Result<(), CodecRefusal> {
    if body.len() > MAX_RELEASE_BODY_BYTES
        || body
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(invalid_native("release.body"));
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
    use fgit_codec::{decode_body, encode_body};

    fn actor() -> PrincipalId {
        PrincipalId::from_bytes([0xA1; 16])
    }

    fn tag(name: &str) -> RefName {
        RefName::try_new(name.as_bytes()).unwrap()
    }

    fn sample_asset(name: &str, len: u64) -> ReleaseAssetMeta {
        ReleaseAssetMeta {
            name: name.to_owned(),
            media_type: "application/octet-stream".to_owned(),
            byte_length: len,
            sha256: [0x5A; 32],
        }
    }

    #[test]
    fn release_encoding_transitions_bounds_and_paired_refusals() {
        let create = ReleaseCommand {
            number: ReleaseNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: ReleaseAction::Create {
                tag_name: tag("refs/tags/v1.0.0"),
                name: "v1.0.0".to_owned(),
                body: "First release\n- deterministic".to_owned(),
                draft: false,
                prerelease: true,
                assets: vec![sample_asset("fg-linux.tar.gz", 1024)],
            },
        };
        let ev1 = create.proposed_event(actor()).unwrap();
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch =
            decode_body(&bytes, fgit_codec::DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);

        let snap1 = apply_event(None, &ev1).unwrap();
        assert!(snap1.is_live());
        assert_eq!(snap1.live_asset_bytes(), 1024);

        // Attach second asset succeeds; duplicate name refuses.
        let ev2 = ReleaseCommand {
            number: ReleaseNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: ReleaseAction::AttachAsset {
                asset: sample_asset("SHA256SUMS", 256),
            },
        }
        .proposed_event(actor())
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &ev2).unwrap();
        assert_eq!(snap2.assets.len(), 2);
        assert_eq!(snap2.live_asset_bytes(), 1280);

        let dup_ev = ReleaseCommand {
            number: ReleaseNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: ReleaseAction::AttachAsset {
                asset: sample_asset("SHA256SUMS", 128),
            },
        }
        .proposed_event(actor())
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap2), &dup_ev),
            Err(RefusalCode::EvidenceStale)
        );

        // Delete transitions to Deleted and drops live_asset_bytes to 0; second delete refuses.
        let ev3 = ReleaseCommand {
            number: ReleaseNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: ReleaseAction::Delete,
        }
        .proposed_event(actor())
        .unwrap();
        let snap3 = apply_event(Some(&snap2), &ev3).unwrap();
        assert!(!snap3.is_live());
        assert_eq!(snap3.live_asset_bytes(), 0);
        let ev4 = ReleaseCommand {
            number: ReleaseNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap3.version),
            action: ReleaseAction::Delete,
        }
        .proposed_event(actor())
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap3), &ev4),
            Err(RefusalCode::EvidenceStale)
        );

        // Paired refusals: non-tag ref, path-traversal filename, bad media type, >512 MiB asset.
        let bad_tag = ReleaseAction::Create {
            tag_name: tag("refs/heads/main"),
            name: "bad".to_owned(),
            body: String::new(),
            draft: false,
            prerelease: false,
            assets: Vec::new(),
        };
        assert!(bad_tag.validate().is_err());

        let bad_filename = sample_asset("../evil.bin", 10);
        assert!(bad_filename.validate().is_err());

        let mut bad_media = sample_asset("ok.bin", 10);
        bad_media.media_type = "not-a-mime".to_owned();
        assert!(bad_media.validate().is_err());

        let over_hard_cap = sample_asset("huge.bin", HARD_MAX_ASSET_BYTES + 1);
        assert!(over_hard_cap.validate().is_err());
        let at_hard_cap = sample_asset("max.bin", HARD_MAX_ASSET_BYTES);
        assert!(at_hard_cap.validate().is_ok());
    }
}
