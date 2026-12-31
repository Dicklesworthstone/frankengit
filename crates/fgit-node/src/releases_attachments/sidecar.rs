//! Deterministic JSON sidecar export/import and canonical JSON renderers for
//! native release and attachment records (`frankengit-epic-zy8q.32`).
//!
//! Standard Git tags stay native `refs/tags/*`. Export produces:
//! - `<out_dir>/sidecar.json` (schema `frankengit.forge-records-sidecar.v1`)
//! - `<out_dir>/assets/releases/<sha256>` (verified immutable asset bytes)
//! - `<out_dir>/assets/attachments/<sha256>` (verified immutable attachment bytes)
//!
//! Importing into a fresh repository verifies every asset and attachment file's
//! byte length, active ceiling, and SHA-256 BEFORE staging custody and
//! publishing canonical release/attachment events.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_SIDECAR_STAGE: AtomicU64 = AtomicU64::new(1);

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::{attachments, releases};
use fgit_authority::IdempotencyKey;
use fgit_forge::event::attachment::{
    AttachmentAction, AttachmentCommand, AttachmentSnapshot, AttachmentState, AttachmentTarget,
};
use fgit_forge::event::release::{
    ReleaseAction, ReleaseAssetMeta, ReleaseCommand, ReleaseSnapshot, ReleaseState,
};
use fgit_forge::{AttachmentNumber, ExpectedVersion, ReleaseNumber};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{DecisionOutcome, PrincipalId, RefName, RepositoryAuthorityHeadId};

use super::custody::{
    CustodyDomain, ForgeCustodyStore, open_regular_file_nofollow, verify_existing_regular_file,
};
use super::{CustodyByteTotals, ReleaseAttachmentRefusal};
use crate::{AuthenticatedReceiveSession, LoopbackReceiveSession, NodeRequestContext, OneNode};

/// Canonical schema string for exported release/attachment JSON sidecars.
pub const RECORDS_SIDECAR_SCHEMA: &str = "frankengit.forge-records-sidecar.v1";
/// Maximum sidecar manifest file size accepted on import (16 MiB).
pub const MAX_SIDECAR_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 32;

/// Summary returned by [`OneNode::export_records_sidecar_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SidecarExportReceipt {
    pub live_releases: usize,
    pub live_release_assets: usize,
    pub unique_release_asset_files: usize,
    pub live_attachments: usize,
    pub unique_attachment_files: usize,
    pub totals: CustodyByteTotals,
}

/// Summary returned by [`OneNode::import_records_sidecar_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SidecarImportReceipt {
    pub releases_imported: usize,
    pub release_assets_imported: usize,
    pub attachments_imported: usize,
    pub total_bytes_imported: u64,
}

/// Parsed release entry from a `frankengit.forge-records-sidecar.v1` manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SidecarReleaseRecord {
    pub number: ReleaseNumber,
    pub tag_name: RefName,
    pub name: String,
    pub body: String,
    pub draft: bool,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAssetMeta>,
}

/// Parsed attachment entry from a `frankengit.forge-records-sidecar.v1` manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SidecarAttachmentRecord {
    pub number: AttachmentNumber,
    pub target: AttachmentTarget,
    pub filename: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

/// Parsed sidecar manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedSidecar {
    pub releases: Vec<SidecarReleaseRecord>,
    pub attachments: Vec<SidecarAttachmentRecord>,
}

/// Format a 32-byte digest as lowercase hex.
#[must_use]
pub fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Format a 16-byte ID as lowercase hex.
#[must_use]
pub fn hex_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parse a 64-character lowercase hex SHA-256 string.
pub fn parse_hex_32(raw: &str) -> Result<[u8; 32], ReleaseAttachmentRefusal> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReleaseAttachmentRefusal::InvalidRequest(
            "sha256 must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid hex digest".to_owned())
        })?;
    }
    Ok(out)
}

/// Escape and quote a JSON string deterministically.
#[must_use]
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render a `ReleaseAssetMeta` to JSON.
#[must_use]
pub fn render_release_asset_json(asset: &ReleaseAssetMeta) -> String {
    format!(
        "{{\"name\":{},\"media_type\":{},\"byte_length\":{},\"sha256\":{}}}",
        json_quote(&asset.name),
        json_quote(&asset.media_type),
        asset.byte_length,
        json_quote(&hex_32(&asset.sha256)),
    )
}

/// Render one `ReleaseSnapshot` to deterministic JSON.
#[must_use]
pub fn render_release_json(snapshot: &ReleaseSnapshot) -> String {
    let state = match snapshot.state {
        ReleaseState::Live => "live",
        ReleaseState::Deleted => "deleted",
    };
    let tag_utf8 = String::from_utf8_lossy(snapshot.tag_name.as_bytes());
    let mut assets_sorted = snapshot.assets.clone();
    assets_sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let assets_json: Vec<String> = assets_sorted
        .iter()
        .map(render_release_asset_json)
        .collect();
    format!(
        concat!(
            "{{\"number\":{},\"version\":{},\"state\":{},\"tag_name\":{},",
            "\"name\":{},\"body\":{},\"draft\":{},\"prerelease\":{},",
            "\"live_asset_bytes\":{},\"assets\":[{}],\"created_by\":{},\"last_actor\":{}}}"
        ),
        snapshot.number.get(),
        snapshot.version.get(),
        json_quote(state),
        json_quote(&tag_utf8),
        json_quote(&snapshot.name),
        json_quote(&snapshot.body),
        snapshot.draft,
        snapshot.prerelease,
        snapshot.live_asset_bytes(),
        assets_json.join(","),
        json_quote(&hex_16(snapshot.created_by.as_bytes())),
        json_quote(&hex_16(snapshot.last_actor.as_bytes())),
    )
}

/// Render one `AttachmentSnapshot` to deterministic JSON.
#[must_use]
pub fn render_attachment_json(snapshot: &AttachmentSnapshot) -> String {
    let state = match snapshot.state {
        AttachmentState::Live => "live",
        AttachmentState::Deleted => "deleted",
    };
    format!(
        concat!(
            "{{\"number\":{},\"version\":{},\"state\":{},\"target\":{},",
            "\"filename\":{},\"media_type\":{},\"byte_length\":{},\"sha256\":{},",
            "\"created_by\":{},\"last_actor\":{}}}"
        ),
        snapshot.number.get(),
        snapshot.version.get(),
        json_quote(state),
        json_quote(&snapshot.target.wire_label()),
        json_quote(&snapshot.filename),
        json_quote(&snapshot.media_type),
        snapshot.byte_length,
        json_quote(&hex_32(&snapshot.sha256)),
        json_quote(&hex_16(snapshot.created_by.as_bytes())),
        json_quote(&hex_16(snapshot.last_actor.as_bytes())),
    )
}

/// Render `CustodyByteTotals` to deterministic JSON.
#[must_use]
pub fn render_totals_json(totals: &CustodyByteTotals) -> String {
    format!(
        concat!(
            "{{\"live_releases\":{},\"live_release_assets\":{},\"release_asset_bytes\":{},",
            "\"live_attachments\":{},\"attachment_bytes\":{},\"total_bytes\":{},",
            "\"unique_custody_bytes\":{}}}"
        ),
        totals.live_releases,
        totals.live_release_assets,
        totals.release_asset_bytes,
        totals.live_attachments,
        totals.attachment_bytes,
        totals.total_bytes,
        totals.unique_custody_bytes,
    )
}

/// Render a complete canonical sidecar JSON document (live releases and/or live attachments).
#[must_use]
pub fn render_sidecar_json(
    tenant_hex: &str,
    repository_hex: &str,
    releases: &[ReleaseSnapshot],
    attachments: &[AttachmentSnapshot],
    totals: &CustodyByteTotals,
) -> String {
    let mut live_releases: Vec<&ReleaseSnapshot> =
        releases.iter().filter(|r| r.is_live()).collect();
    live_releases.sort_by_key(|r| r.number.get());
    let releases_json: Vec<String> = live_releases
        .iter()
        .map(|r| render_release_json(r))
        .collect();

    let mut live_attachments: Vec<&AttachmentSnapshot> =
        attachments.iter().filter(|a| a.is_live()).collect();
    live_attachments.sort_by_key(|a| a.number.get());
    let attachments_json: Vec<String> = live_attachments
        .iter()
        .map(|a| render_attachment_json(a))
        .collect();

    format!(
        concat!(
            "{{\"schema\":{},\"tenant_id\":{},\"repository_id\":{},",
            "\"totals\":{},\"releases\":[{}],\"attachments\":[{}]}}\n"
        ),
        json_quote(RECORDS_SIDECAR_SCHEMA),
        json_quote(tenant_hex),
        json_quote(repository_hex),
        render_totals_json(totals),
        releases_json.join(","),
        attachments_json.join(","),
    )
}

/// Parse and strictly validate a `frankengit.forge-records-sidecar.v1` JSON manifest.
pub fn parse_sidecar_json(bytes: &[u8]) -> Result<ParsedSidecar, ReleaseAttachmentRefusal> {
    if bytes.len() > MAX_SIDECAR_JSON_BYTES {
        return Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
            "sidecar manifest exceeds {MAX_SIDECAR_JSON_BYTES} byte limit"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ReleaseAttachmentRefusal::InvalidRequest("sidecar manifest is not valid UTF-8".to_owned())
    })?;
    let root = JsonParser::new(text).parse_root()?;
    let obj = root.as_object().ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("sidecar root must be a JSON object".to_owned())
    })?;
    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("sidecar missing schema field".to_owned())
        })?;
    if schema != RECORDS_SIDECAR_SCHEMA {
        return Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
            "unsupported sidecar schema: {schema}"
        )));
    }

    let mut releases = Vec::new();
    let mut seen_release_numbers = BTreeSet::new();
    if let Some(rel_val) = obj.get("releases") {
        let arr = rel_val.as_array().ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("releases must be a JSON array".to_owned())
        })?;
        for item in arr {
            let r = parse_sidecar_release(item)?;
            if !seen_release_numbers.insert(r.number) {
                return Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
                    "duplicate release number {} in sidecar",
                    r.number.get()
                )));
            }
            releases.push(r);
        }
    }
    releases.sort_by_key(|r| r.number.get());

    let mut attachments = Vec::new();
    let mut seen_attachment_numbers = BTreeSet::new();
    if let Some(att_val) = obj.get("attachments") {
        let arr = att_val.as_array().ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("attachments must be a JSON array".to_owned())
        })?;
        for item in arr {
            let a = parse_sidecar_attachment(item)?;
            if !seen_attachment_numbers.insert(a.number) {
                return Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
                    "duplicate attachment number {} in sidecar",
                    a.number.get()
                )));
            }
            attachments.push(a);
        }
    }
    attachments.sort_by_key(|a| a.number.get());

    Ok(ParsedSidecar {
        releases,
        attachments,
    })
}

fn parse_sidecar_release(
    val: &JsonValue,
) -> Result<SidecarReleaseRecord, ReleaseAttachmentRefusal> {
    let obj = val.as_object().ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("release entry must be a JSON object".to_owned())
    })?;
    let number_raw = req_u64(obj, "number")?;
    let number = ReleaseNumber::try_new(number_raw).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("release number must be >= 1".to_owned())
    })?;
    let tag_str = req_str(obj, "tag_name")?;
    let tag_name = RefName::try_new(tag_str.as_bytes()).map_err(|_| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("invalid release tag_name: {tag_str}"))
    })?;
    let name = req_str(obj, "name")?.to_owned();
    let body = req_str(obj, "body")?.to_owned();
    let draft = req_bool(obj, "draft")?;
    let prerelease = req_bool(obj, "prerelease")?;
    let assets_arr = obj
        .get("assets")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("release missing assets array".to_owned())
        })?;
    let mut assets = Vec::with_capacity(assets_arr.len());
    for a_val in assets_arr {
        let a_obj = a_val.as_object().ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest(
                "release asset entry must be a JSON object".to_owned(),
            )
        })?;
        let asset = ReleaseAssetMeta {
            name: req_str(a_obj, "name")?.to_owned(),
            media_type: req_str(a_obj, "media_type")?.to_owned(),
            byte_length: req_u64(a_obj, "byte_length")?,
            sha256: parse_hex_32(req_str(a_obj, "sha256")?)?,
        };
        asset.validate().map_err(|e| {
            ReleaseAttachmentRefusal::InvalidRequest(format!("invalid release asset: {e:?}"))
        })?;
        assets.push(asset);
    }
    let action = ReleaseAction::Create {
        tag_name: tag_name.clone(),
        name: name.clone(),
        body: body.clone(),
        draft,
        prerelease,
        assets: assets.clone(),
    };
    action.validate().map_err(|e| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("invalid release record: {e:?}"))
    })?;
    Ok(SidecarReleaseRecord {
        number,
        tag_name,
        name,
        body,
        draft,
        prerelease,
        assets,
    })
}

fn parse_sidecar_attachment(
    val: &JsonValue,
) -> Result<SidecarAttachmentRecord, ReleaseAttachmentRefusal> {
    let obj = val.as_object().ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(
            "attachment entry must be a JSON object".to_owned(),
        )
    })?;
    let number_raw = req_u64(obj, "number")?;
    let number = AttachmentNumber::try_new(number_raw).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("attachment number must be >= 1".to_owned())
    })?;
    let target_str = req_str(obj, "target")?;
    let target = AttachmentTarget::parse_wire_label(target_str).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("invalid attachment target: {target_str}"))
    })?;
    let filename = req_str(obj, "filename")?.to_owned();
    let media_type = req_str(obj, "media_type")?.to_owned();
    let byte_length = req_u64(obj, "byte_length")?;
    let sha256 = parse_hex_32(req_str(obj, "sha256")?)?;
    let action = AttachmentAction::Create {
        target,
        filename: filename.clone(),
        media_type: media_type.clone(),
        byte_length,
        sha256,
    };
    action.validate().map_err(|e| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("invalid attachment record: {e:?}"))
    })?;
    Ok(SidecarAttachmentRecord {
        number,
        target,
        filename,
        media_type,
        byte_length,
        sha256,
    })
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, ReleaseAttachmentRefusal> {
    obj.get(key).and_then(JsonValue::as_str).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("missing or non-string field '{key}'"))
    })
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, ReleaseAttachmentRefusal> {
    obj.get(key).and_then(JsonValue::as_u64).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("missing or non-integer field '{key}'"))
    })
}

fn req_bool(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<bool, ReleaseAttachmentRefusal> {
    obj.get(key).and_then(JsonValue::as_bool).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("missing or non-boolean field '{key}'"))
    })
}

impl OneNode {
    /// Export all live release and attachment records into `out_dir`:
    /// - `<out_dir>/sidecar.json`
    /// - `<out_dir>/assets/releases/<sha256>`
    /// - `<out_dir>/assets/attachments/<sha256>`
    ///
    /// Standard Git tags remain native `refs/tags/*`.
    pub async fn export_records_sidecar_in(
        &self,
        request: &NodeRequestContext,
        out_dir: &Path,
    ) -> Result<SidecarExportReceipt, ReleaseAttachmentRefusal> {
        self.export_records_sidecar_at_pinned_head_in(request, out_dir)
            .await
            .map(|(_, receipt)| receipt)
    }

    /// Export all live release and attachment records at ONE single authenticated
    /// `RepositoryAuthorityHead`, returning both that exact head ID and the
    /// export receipt.
    pub async fn export_records_sidecar_at_pinned_head_in(
        &self,
        request: &NodeRequestContext,
        out_dir: &Path,
    ) -> Result<(RepositoryAuthorityHeadId, SidecarExportReceipt), ReleaseAttachmentRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReleaseAttachmentRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let basis = selected.basis();
        let head_id = basis.id();
        let releases = releases::read_all_at(&self.authority, request.authority(), basis, &|| {
            !request.is_live()
        })
        .await
        .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let attachments =
            attachments::read_all_at(&self.authority, request.authority(), basis, &|| {
                !request.is_live()
            })
            .await
            .map_err(|e| ReleaseAttachmentRefusal::Authority(e.to_string()))?;
        let totals = super::compute_custody_totals(&releases, &attachments);

        ensure_dir_private(out_dir)?;
        let assets_root = out_dir.join("assets");
        let release_assets_dir = assets_root.join("releases");
        let attachment_assets_dir = assets_root.join("attachments");
        ensure_dir_private(&assets_root)?;
        ensure_dir_private(&release_assets_dir)?;
        ensure_dir_private(&attachment_assets_dir)?;

        let timeout = Duration::from_secs(300);
        let live_check = || request.is_live();

        let mut exported_release_files = BTreeSet::new();
        let mut live_releases = 0usize;
        let mut live_release_assets = 0usize;
        #[cfg(unix)]
        let release_store = ForgeCustodyStore::open_if_present(
            self.storage_root(),
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            CustodyDomain::ReleaseAsset,
            super::custody::HARD_MAX_CUSTODY_BYTES,
        )?;
        for rel in releases.iter().filter(|r| r.is_live()) {
            live_releases += 1;
            for asset in &rel.assets {
                live_release_assets += 1;
                let digest_hex = hex_32(&asset.sha256);
                let dest = release_assets_dir.join(&digest_hex);
                #[cfg(unix)]
                {
                    let store = release_store
                        .as_ref()
                        .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
                    store.export_verified_to_file(
                        asset.sha256,
                        asset.byte_length,
                        &dest,
                        true,
                        timeout,
                        &live_check,
                    )?;
                }
                #[cfg(not(unix))]
                {
                    let _ = dest;
                    return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                        "sidecar export requires Unix artifact custody",
                    ));
                }
                exported_release_files.insert(asset.sha256);
            }
        }

        let mut exported_attachment_files = BTreeSet::new();
        let mut live_attachments = 0usize;
        #[cfg(unix)]
        let attachment_store = ForgeCustodyStore::open_if_present(
            self.storage_root(),
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            CustodyDomain::Attachment,
            super::custody::HARD_MAX_CUSTODY_BYTES,
        )?;
        for att in attachments.iter().filter(|a| a.is_live()) {
            live_attachments += 1;
            let digest_hex = hex_32(&att.sha256);
            let dest = attachment_assets_dir.join(&digest_hex);
            #[cfg(unix)]
            {
                let store = attachment_store
                    .as_ref()
                    .ok_or(ReleaseAttachmentRefusal::AssetNotFound)?;
                store.export_verified_to_file(
                    att.sha256,
                    att.byte_length,
                    &dest,
                    true,
                    timeout,
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = dest;
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "sidecar export requires Unix artifact custody",
                ));
            }
            exported_attachment_files.insert(att.sha256);
        }

        let sidecar_json = render_sidecar_json(
            &hex_16(self.tenant_id.as_bytes()),
            &hex_16(self.repository_id.as_bytes()),
            &releases,
            &attachments,
            &totals,
        );
        write_atomic_private_file(&out_dir.join("sidecar.json"), sidecar_json.as_bytes())?;

        Ok((
            head_id,
            SidecarExportReceipt {
                live_releases,
                live_release_assets,
                unique_release_asset_files: exported_release_files.len(),
                live_attachments,
                unique_attachment_files: exported_attachment_files.len(),
                totals,
            },
        ))
    }

    /// Verify and import a `frankengit.forge-records-sidecar.v1` directory into
    /// this repository, staging every verified payload into custody before
    /// publishing canonical release and attachment records.
    ///
    /// Tags referenced by releases and parent issues/PRs referenced by attachments
    /// must already exist in canonical repository state.
    pub async fn import_records_sidecar_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        idempotency_prefix: &str,
        in_dir: &Path,
        limits: AdmissionLimits,
    ) -> Result<SidecarImportReceipt, ReleaseAttachmentRefusal> {
        if idempotency_prefix.is_empty() || idempotency_prefix.len() > 128 {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "idempotency prefix must be 1..=128 bytes".to_owned(),
            ));
        }
        let manifest_path = in_dir.join("sidecar.json");
        let manifest_file = open_regular_file_nofollow(&manifest_path)?;
        let meta = manifest_file
            .metadata()
            .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                operation: "stat_sidecar_manifest",
                detail: err.to_string(),
            })?;
        if meta.len() > MAX_SIDECAR_JSON_BYTES as u64 {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
                "sidecar manifest exceeds {MAX_SIDECAR_JSON_BYTES} byte limit"
            )));
        }
        let mut manifest_bytes = Vec::new();
        manifest_file
            .take((MAX_SIDECAR_JSON_BYTES as u64).saturating_add(1))
            .read_to_end(&mut manifest_bytes)
            .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
                operation: "read_sidecar_manifest",
                detail: err.to_string(),
            })?;
        let parsed = parse_sidecar_json(&manifest_bytes)?;
        let ceiling = self.service_config.forge_custody_max_bytes();

        // Phase 1: pre-verify EVERY payload file's ceiling, length, and SHA-256
        // BEFORE staging custody or publishing any canonical record.
        let release_assets_dir = in_dir.join("assets").join("releases");
        let attachment_assets_dir = in_dir.join("assets").join("attachments");
        for rel in &parsed.releases {
            for asset in &rel.assets {
                if asset.byte_length > ceiling {
                    return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                        observed: asset.byte_length,
                        ceiling,
                    });
                }
                let path = release_assets_dir.join(hex_32(&asset.sha256));
                verify_existing_regular_file(&path, asset.sha256, asset.byte_length)?;
            }
        }
        for att in &parsed.attachments {
            if att.byte_length > ceiling {
                return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                    observed: att.byte_length,
                    ceiling,
                });
            }
            let path = attachment_assets_dir.join(hex_32(&att.sha256));
            verify_existing_regular_file(&path, att.sha256, att.byte_length)?;
        }

        // Phase 2: hold shared publication custody while staging verified payloads
        // and admitting canonical release and attachment events so concurrent GC
        // cannot reclaim freshly staged custody bytes prior to head publication.
        let _custody_fence = self.try_object_publication_custody().map_err(|_| {
            ReleaseAttachmentRefusal::CustodyIo {
                operation: "acquire_publication_custody",
                detail: "concurrent GC holds exclusive fence; retry import".to_owned(),
            }
        })?;
        let timeout = Duration::from_secs(300);
        let live_check = || request.is_live();
        #[cfg(unix)]
        let release_store = ForgeCustodyStore::open_or_create(
            self.storage_root(),
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            CustodyDomain::ReleaseAsset,
            ceiling,
        )?;
        #[cfg(unix)]
        let attachment_store = ForgeCustodyStore::open_or_create(
            self.storage_root(),
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
            CustodyDomain::Attachment,
            ceiling,
        )?;

        let mut releases_imported = 0usize;
        let mut release_assets_imported = 0usize;
        let mut total_bytes_imported = 0_u64;

        for rel in &parsed.releases {
            for asset in &rel.assets {
                let path = release_assets_dir.join(hex_32(&asset.sha256));
                #[cfg(unix)]
                {
                    let mut file = open_regular_file_nofollow(&path)?;
                    release_store.put_verified_reader(
                        asset.sha256,
                        asset.byte_length,
                        &mut file,
                        timeout,
                        &live_check,
                    )?;
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                        "sidecar import requires Unix artifact custody",
                    ));
                }
            }
            let key_bytes =
                format!("{idempotency_prefix}:release:{}", rel.number.get()).into_bytes();
            let key = IdempotencyKey::new(key_bytes).map_err(|_| {
                ReleaseAttachmentRefusal::InvalidRequest("invalid idempotency key".to_owned())
            })?;
            let session = LoopbackReceiveSession::Authenticated(AuthenticatedReceiveSession::new(
                principal, key,
            ));
            let cmd = ReleaseCommand {
                number: rel.number,
                expected_version: ExpectedVersion::NewStream,
                action: ReleaseAction::Create {
                    tag_name: rel.tag_name.clone(),
                    name: rel.name.clone(),
                    body: rel.body.clone(),
                    draft: rel.draft,
                    prerelease: rel.prerelease,
                    assets: rel.assets.clone(),
                },
            };
            let (_, outcome) = self
                .admit_release_durable_in(request, &session, &cmd, limits)
                .await
                .map_err(ReleaseAttachmentRefusal::from_transport)?;
            match outcome.outcome {
                DecisionOutcome::Committed { .. } => {
                    releases_imported += 1;
                    release_assets_imported += rel.assets.len();
                    for asset in &rel.assets {
                        total_bytes_imported =
                            total_bytes_imported.saturating_add(asset.byte_length);
                    }
                }
                DecisionOutcome::Refused { code, .. } => {
                    return Err(ReleaseAttachmentRefusal::AdmissionRefused(code));
                }
            }
        }

        let mut attachments_imported = 0usize;
        for att in &parsed.attachments {
            let path = attachment_assets_dir.join(hex_32(&att.sha256));
            #[cfg(unix)]
            {
                let mut file = open_regular_file_nofollow(&path)?;
                attachment_store.put_verified_reader(
                    att.sha256,
                    att.byte_length,
                    &mut file,
                    timeout,
                    &live_check,
                )?;
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(ReleaseAttachmentRefusal::CustodyUnavailable(
                    "sidecar import requires Unix artifact custody",
                ));
            }
            let key_bytes =
                format!("{idempotency_prefix}:attachment:{}", att.number.get()).into_bytes();
            let key = IdempotencyKey::new(key_bytes).map_err(|_| {
                ReleaseAttachmentRefusal::InvalidRequest("invalid idempotency key".to_owned())
            })?;
            let session = LoopbackReceiveSession::Authenticated(AuthenticatedReceiveSession::new(
                principal, key,
            ));
            let cmd = AttachmentCommand {
                number: att.number,
                expected_version: ExpectedVersion::NewStream,
                action: AttachmentAction::Create {
                    target: att.target,
                    filename: att.filename.clone(),
                    media_type: att.media_type.clone(),
                    byte_length: att.byte_length,
                    sha256: att.sha256,
                },
            };
            let (_, outcome) = self
                .admit_attachment_durable_in(request, &session, &cmd, limits)
                .await
                .map_err(ReleaseAttachmentRefusal::from_transport)?;
            match outcome.outcome {
                DecisionOutcome::Committed { .. } => {
                    attachments_imported += 1;
                    total_bytes_imported = total_bytes_imported.saturating_add(att.byte_length);
                }
                DecisionOutcome::Refused { code, .. } => {
                    return Err(ReleaseAttachmentRefusal::AdmissionRefused(code));
                }
            }
        }

        Ok(SidecarImportReceipt {
            releases_imported,
            release_assets_imported,
            attachments_imported,
            total_bytes_imported,
        })
    }
}

fn sync_export_dir_parent(path: &Path) -> Result<(), ReleaseAttachmentRefusal> {
    if let Some(raw_parent) = path.parent() {
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        crate::durable_fs::sync_dir_strict(
            parent,
            "create_export_dir",
            "release_attachment_custody",
        )
        .map_err(|e| ReleaseAttachmentRefusal::CustodyIo {
            operation: "sync_export_dir_parent",
            detail: e.to_string(),
        })?;
    }
    Ok(())
}

fn ensure_dir_private(path: &Path) -> Result<(), ReleaseAttachmentRefusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
            // Re-sync the parent directory on retry so a prior run whose folder
            // entry creation succeeded before its parent sync failed cannot leave
            // an unsynced directory entry behind after reporting success.
            sync_export_dir_parent(path)
        }
        Ok(_) => Err(ReleaseAttachmentRefusal::UnsafeCustodyPath(
            "export directory must be a non-symlink directory",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path)
                    .map_err(|e| ReleaseAttachmentRefusal::CustodyIo {
                        operation: "create_export_dir",
                        detail: e.to_string(),
                    })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(path).map_err(|e| ReleaseAttachmentRefusal::CustodyIo {
                    operation: "create_export_dir",
                    detail: e.to_string(),
                })?;
            }
            sync_export_dir_parent(path)
        }
        Err(err) => Err(ReleaseAttachmentRefusal::CustodyIo {
            operation: "stat_export_dir",
            detail: err.to_string(),
        }),
    }
}

fn write_atomic_private_file(path: &Path, bytes: &[u8]) -> Result<(), ReleaseAttachmentRefusal> {
    let raw_parent = path
        .parent()
        .ok_or(ReleaseAttachmentRefusal::UnsafeCustodyPath(
            "atomic write target needs a parent directory",
        ))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let _ = path.file_name().and_then(|n| n.to_str()).ok_or(
        ReleaseAttachmentRefusal::UnsafeCustodyPath("atomic write target needs a UTF-8 file name"),
    )?;
    let seq = NEXT_SIDECAR_STAGE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".fg-sidecar-{}-{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
            operation: "create_sidecar_stage",
            detail: err.to_string(),
        })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ReleaseAttachmentRefusal::CustodyIo {
            operation: "write_sidecar_stage",
            detail: err.to_string(),
        });
    }
    drop(file);
    crate::durable_fs::rename_and_sync_dir(
        &tmp,
        path,
        "rename_sidecar_file",
        "release_attachment_sidecar",
    )
    .map_err(|err| ReleaseAttachmentRefusal::CustodyIo {
        operation: "rename_sidecar_file",
        detail: err.to_string(),
    })?;
    Ok(())
}

// Strict integer-only JSON parser (zero floats, bounded depth, no extra dependencies).
#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    const fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            _ => None,
        }
    }

    const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn parse_root(mut self) -> Result<JsonValue, ReleaseAttachmentRefusal> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "trailing bytes after JSON document".to_owned(),
            ));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ReleaseAttachmentRefusal> {
        if depth > MAX_JSON_DEPTH {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "unexpected end of JSON input".to_owned(),
            ));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.consume_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.consume_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.consume_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::Uint),
            _ => Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
                "unexpected JSON byte at offset {}",
                self.pos
            ))),
        }
    }

    fn consume_literal(
        &mut self,
        expected: &[u8],
        val: JsonValue,
    ) -> Result<JsonValue, ReleaseAttachmentRefusal> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(ReleaseAttachmentRefusal::InvalidRequest(
                "malformed JSON literal".to_owned(),
            ))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, ReleaseAttachmentRefusal> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            self.pos += 1;
            if self
                .bytes
                .get(self.pos)
                .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
            {
                return Err(ReleaseAttachmentRefusal::InvalidRequest(
                    "invalid or non-integer JSON number".to_owned(),
                ));
            }
            return Ok(0);
        }
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b'.' | b'e' | b'E'))
        {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "floating-point JSON numbers are not accepted".to_owned(),
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid JSON integer".to_owned())
        })?;
        s.parse::<u64>().map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("JSON integer out of u64 range".to_owned())
        })
    }

    fn parse_string(&mut self) -> Result<String, ReleaseAttachmentRefusal> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                "expected JSON string".to_owned(),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(ReleaseAttachmentRefusal::InvalidRequest(
                            "unterminated JSON escape".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.read_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(ReleaseAttachmentRefusal::InvalidRequest(
                                        "unpaired UTF-16 high surrogate in JSON".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ReleaseAttachmentRefusal::InvalidRequest(
                                        "invalid UTF-16 low surrogate in JSON".to_owned(),
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    ReleaseAttachmentRefusal::InvalidRequest(
                                        "invalid Unicode scalar in JSON".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    ReleaseAttachmentRefusal::InvalidRequest(
                                        "invalid Unicode scalar in JSON".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(ReleaseAttachmentRefusal::InvalidRequest(
                                "unknown JSON escape sequence".to_owned(),
                            ));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(ReleaseAttachmentRefusal::InvalidRequest(
                        "unescaped control character in JSON string".to_owned(),
                    ));
                }
                c if c < 0x80 => {
                    out.push(c as char);
                    self.pos += 1;
                }
                _ => {
                    let ch = self.text[self.pos..].chars().next().ok_or_else(|| {
                        ReleaseAttachmentRefusal::InvalidRequest(
                            "unterminated JSON string".to_owned(),
                        )
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ReleaseAttachmentRefusal::InvalidRequest(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn read_hex4(&mut self) -> Result<u16, ReleaseAttachmentRefusal> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("truncated \\uXXXX escape".to_owned())
        })?;
        self.pos += 4;
        let s = std::str::from_utf8(slice).map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid \\uXXXX escape".to_owned())
        })?;
        u16::from_str_radix(s, 16).map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid hex in \\uXXXX escape".to_owned())
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ReleaseAttachmentRefusal> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(ReleaseAttachmentRefusal::InvalidRequest(
                        "expected ',' or ']' in JSON array".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ReleaseAttachmentRefusal> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(ReleaseAttachmentRefusal::InvalidRequest(
                    "expected ':' after JSON object key".to_owned(),
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err(ReleaseAttachmentRefusal::InvalidRequest(
                    "duplicate key in JSON object".to_owned(),
                ));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(ReleaseAttachmentRefusal::InvalidRequest(
                        "expected ',' or '}' in JSON object".to_owned(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn sidecar_atomic_write_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-sidecar-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let dest = root.join("sidecar.json");

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = write_atomic_private_file(&dest, b"{}")
                .expect_err("injected folder sync failure must refuse sidecar write");
            assert!(matches!(err, ReleaseAttachmentRefusal::CustodyIo { .. }));
        }
        write_atomic_private_file(&dest, b"{}").expect("permitted twin must succeed");
        assert_eq!(fs::read(&dest).unwrap(), b"{}");
        assert_eq!(
            fs::read_dir(&root).unwrap().filter_map(Result::ok).count(),
            1
        );
        let _ = fs::remove_dir_all(&root);
    }
}
