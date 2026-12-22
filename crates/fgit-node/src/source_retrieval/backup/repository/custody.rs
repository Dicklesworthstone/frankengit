#![forbid(unsafe_code)]
//! Custody payload backup (`export-custody`) and payload-only restore
//! (`restore-custody`) bound to the exact captured canonical authority state
//! (`frankengit-installation-backup-complete-utb5q`).
//!
//! - `export-custody` reads the verified `.fgsrc` archive's portable authority
//!   bundle directly in memory (via [`BundleAuthorityView`]) without mutating
//!   `<storage-root>`, copies ONLY release assets, issue/PR attachments, and
//!   (when configured) workflow artifacts referenced by that captured authority
//!   head, verifies every SHA-256 while copying, and writes a deterministic
//!   `custody-manifest.json` whose SHA-256 is returned.
//! - `restore-custody` reads the restored repository's live canonical authority
//!   head, pre-verifies every required payload from the custody backup against
//!   canonical commitments, installs ONLY the missing/verified custody payloads
//!   (never replaying canonical events!), re-verifies read-only, and exits 0.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_admission::merge::native::{attachments, load_forge_positions, releases, workflow_checks};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityRefusal,
    AuthorityVersionToken, CasOutcome, HeadInit, HeadKey, HeadRead, HeadReadReceipt, ImmutableKey,
    ImmutableRead, PutOutcome, StoreInstanceId, VERSION_TOKEN_BYTES, authority_head_identity,
};
use fgit_authority_fsqlite::ExportBundle;
use fgit_chronicle::PublicationBasis;
use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
use fgit_forge::event::workflow_check::WorkflowCheckId;
use fgit_object_fabric::artifact::{
    ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile,
};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_schema::json as bounded_json;
use fgit_types::{
    Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, HeadGeneration, RepositoryId,
    TenantId,
};

use crate::releases_attachments::custody::{
    CustodyDomain, FORGE_CUSTODY_SUBDIR, HARD_MAX_CUSTODY_BYTES, open_regular_file_nofollow,
    verify_existing_regular_file,
};
use crate::releases_attachments::sidecar::{hex_32, parse_hex_32};
use crate::{NodeConfig, OneNode, TRUSTED_WORKFLOW_ARTIFACT_TRUST};

#[cfg(unix)]
use crate::releases_attachments::custody::ForgeCustodyStore;
#[cfg(unix)]
use fgit_object_fabric::artifact::storage::{
    ArtifactOperation, ArtifactScope, LocalArtifactStore, MAX_PAYLOAD_BYTES as MAX_ARTIFACT_PAYLOAD,
};

use super::super::{emit, hex, quote, require_absent, sync_directory};
use super::input::PinnedArchive;
use super::profile::{Deadline, Profile, ProfileFlags};
use super::restore::digest;

const CUSTODY_MANIFEST_SCHEMA: &str = "frankengit.custody-backup-manifest.v1";
const MAX_CUSTODY_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_WORKFLOW_EVIDENCE_BYTES: usize = 1024 * 1024;
const MAX_WORKFLOW_ARTIFACTS: usize = 65_536;

pub(super) const EXPORT_USAGE: &str =
    "usage: fg backup export-custody <storage-root> <source-archive.fgsrc> <new-out-dir>
         --trusted-local --expected-archive-sha256 <64-lowercase-hex>
         [--workflow-artifact-root <existing-root>]
         [--max-archive-bytes <1..1099511627776>] [--timeout-secs <1..86400>]
         [--max-blob-bytes <1..1099511627776>] [--max-objects <1..1000000>]

Reads canonical release assets, issue/PR attachments, and (when configured)
workflow check artifact references directly from the verified source archive's
captured authority state, verifies and copies each referenced payload from
<storage-root>/forge-custody (and --workflow-artifact-root) into <new-out-dir>,
and emits a manifest digest.";

pub(super) const RESTORE_USAGE: &str =
    "usage: fg backup restore-custody <restored-storage-root> <custody-dir> <tenant-id> <repository-id>
         --trusted-local [--expected-manifest-sha256 <64-lowercase-hex>]
         [--workflow-artifact-root <destination-root>]
         [--object-format sha1|sha256] [--timeout-secs <1..86400>]

Payload-only custody restore for an already-restored repository. Reads live
canonical release assets, attachments, and workflow artifact references from
<restored-storage-root>, verifies every required payload in <custody-dir>
against canonical commitments, installs verified payloads into custody without
replaying canonical events, re-verifies read-only, and exits 0.";

/// Read-only in-memory [`AsyncAuthorityStore`] backed strictly by the verified
/// portable [`ExportBundle`] embedded inside an `.fgsrc` archive.
struct BundleAuthorityView<'a> {
    bundle: &'a ExportBundle,
}

impl AsyncAuthorityStore for BundleAuthorityView<'_> {
    type Context = ();

    fn instance_id(&self) -> StoreInstanceId {
        StoreInstanceId::from_raw(self.bundle.instance)
    }

    fn limits(&self) -> AuthorityLimits {
        AuthorityLimits::default()
    }

    fn put_if_absent(
        &self,
        _cx: &Self::Context,
        _key: &ImmutableKey,
        _body: &[u8],
    ) -> impl std::future::Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        async {
            Err(AuthorityFailure::Refused(
                AuthorityRefusal::OperationUnsupported,
            ))
        }
    }

    fn read_immutable(
        &self,
        _cx: &Self::Context,
        key: &ImmutableKey,
    ) -> impl std::future::Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        let found = self
            .bundle
            .bodies
            .binary_search_by(|item| item.key.as_slice().cmp(key.as_bytes()))
            .ok()
            .map(|idx| self.bundle.bodies[idx].body.clone());
        async move {
            Ok(match found {
                Some(body) => ImmutableRead::Present(body),
                None => ImmutableRead::Absent,
            })
        }
    }

    fn initialize_head(
        &self,
        _cx: &Self::Context,
        _key: &HeadKey,
        _generation: HeadGeneration,
        _body: &[u8],
    ) -> impl std::future::Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        async {
            Err(AuthorityFailure::Refused(
                AuthorityRefusal::OperationUnsupported,
            ))
        }
    }

    fn read_head(
        &self,
        _cx: &Self::Context,
        key: &HeadKey,
    ) -> impl std::future::Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        let found = self.bundle.head.as_ref().and_then(|head| {
            if head.key.as_slice() != key.as_bytes() {
                return None;
            }
            let generation = HeadGeneration::try_new(head.generation).ok()?;
            let raw_token: [u8; VERSION_TOKEN_BYTES] = head.token.as_slice().try_into().ok()?;
            let token = AuthorityVersionToken::from_opaque_bytes(raw_token);
            Some(HeadReadReceipt::new(
                key.clone(),
                token,
                generation,
                head.body.clone(),
            ))
        });
        async move {
            Ok(match found {
                Some(receipt) => HeadRead::Present(receipt),
                None => HeadRead::Absent,
            })
        }
    }

    fn compare_exchange_head(
        &self,
        _cx: &Self::Context,
        _key: &HeadKey,
        _expected: AuthorityVersionToken,
        _new_generation: HeadGeneration,
        _new_body: &[u8],
    ) -> impl std::future::Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        async {
            Err(AuthorityFailure::Refused(
                AuthorityRefusal::OperationUnsupported,
            ))
        }
    }

    fn authenticate_head_receipt(
        &self,
        _cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> impl std::future::Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        let valid = self.bundle.head.as_ref().is_some_and(|head| {
            head.key.as_slice() == receipt.key().as_bytes()
                && head.token.as_slice() == receipt.token().to_opaque_bytes().as_slice()
                && head.generation == receipt.generation().get()
                && head.body.as_slice() == receipt.body()
        });
        let receipt = receipt.clone();
        let instance = self.instance_id();
        async move {
            if valid {
                Ok(AuthenticatedHead::new(receipt, instance))
            } else {
                Err(AuthorityFailure::Refused(
                    AuthorityRefusal::UnknownVersionToken,
                ))
            }
        }
    }
}

struct CanonicalPayloadReferences {
    release_assets: BTreeMap<([u8; 32], u64), Vec<String>>,
    attachments: BTreeMap<([u8; 32], u64), Vec<String>>,
    workflow_artifact_ids: BTreeSet<Digest>,
}

fn collect_workflow_artifact_ids_from_value(
    value: &bounded_json::Value,
    out: &mut BTreeSet<Digest>,
) {
    match value {
        bounded_json::Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "artifact_id_sha256" | "manifest_id_sha256" | "producer_manifest_id_sha256"
                ) && let Some(hex_str) = v.text()
                    && let Ok(raw) = parse_hex_32(hex_str)
                    && let Ok(bytes) = DigestBytes::try_new(&raw)
                {
                    let digest = Digest::new(
                        DigestAlgorithmId::try_new(2).expect("registered SHA-256"),
                        bytes,
                    );
                    out.insert(digest);
                }
                collect_workflow_artifact_ids_from_value(v, out);
            }
        }
        bounded_json::Value::Array(items) => {
            for item in items {
                collect_workflow_artifact_ids_from_value(item, out);
            }
        }
        _ => {}
    }
}

fn extract_workflow_artifact_ids_from_json(bytes: &[u8], out: &mut BTreeSet<Digest>) {
    if bytes.is_empty() || bytes.len() > MAX_WORKFLOW_EVIDENCE_BYTES {
        return;
    }
    let limits = bounded_json::Limits {
        input: MAX_WORKFLOW_EVIDENCE_BYTES,
        ..bounded_json::REQUEST_LIMITS
    };
    if let Ok(value) = bounded_json::parse_with(bytes, limits) {
        collect_workflow_artifact_ids_from_value(&value, out);
    }
}

async fn collect_canonical_references<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    include_workflow_checks: bool,
    deadline: Deadline,
) -> Result<CanonicalPayloadReferences, String> {
    let cancelled = || deadline.check().is_err();
    let live_releases = releases::read_all_at(store, cx, basis, &cancelled)
        .await
        .map_err(|e| format!("failed to read canonical releases from captured state: {e}"))?;
    let live_attachments = attachments::read_all_at(store, cx, basis, &cancelled)
        .await
        .map_err(|e| format!("failed to read canonical attachments from captured state: {e}"))?;

    let mut release_assets: BTreeMap<([u8; 32], u64), Vec<String>> = BTreeMap::new();
    for rel in live_releases.iter().filter(|r| r.is_live()) {
        for asset in &rel.assets {
            release_assets
                .entry((asset.sha256, asset.byte_length))
                .or_default()
                .push(format!("release#{}:{}", rel.number.get(), asset.name));
        }
    }
    for names in release_assets.values_mut() {
        names.sort();
        names.dedup();
    }

    let mut attachment_map: BTreeMap<([u8; 32], u64), Vec<String>> = BTreeMap::new();
    for att in live_attachments.iter().filter(|a| a.is_live()) {
        attachment_map
            .entry((att.sha256, att.byte_length))
            .or_default()
            .push(format!("attachment#{}:{}", att.number.get(), att.filename));
    }
    for names in attachment_map.values_mut() {
        names.sort();
        names.dedup();
    }

    let mut workflow_artifact_ids = BTreeSet::new();
    if include_workflow_checks {
        let positions = load_forge_positions(store, cx, basis)
            .await
            .map_err(|e| format!("failed to load forge positions from captured state: {e}"))?;
        let mut check_ids = Vec::new();
        for entry in positions.entries() {
            if let Some(id) = WorkflowCheckId::from_label(entry.stream().as_str()) {
                check_ids.push(id);
            }
        }
        check_ids.sort();
        for id in check_ids {
            deadline.check()?;
            if let Some(obs) = workflow_checks::read_at(store, cx, basis, id, &cancelled)
                .await
                .map_err(|e| format!("failed to read workflow check {id}: {e}"))?
            {
                extract_workflow_artifact_ids_from_json(
                    &obs.record.evidence,
                    &mut workflow_artifact_ids,
                );
            }
        }
    }

    Ok(CanonicalPayloadReferences {
        release_assets,
        attachments: attachment_map,
        workflow_artifact_ids,
    })
}

fn basis_from_bundle(bundle: &ExportBundle) -> Result<PublicationBasis, String> {
    let head = bundle
        .head
        .as_ref()
        .ok_or("captured archive has no authority head")?;
    let key = HeadKey::new(head.key.clone())
        .map_err(|e| format!("invalid authority head key in archive: {e}"))?;
    let generation = HeadGeneration::try_new(head.generation)
        .map_err(|_| "invalid authority head generation in archive")?;
    let raw_token: [u8; VERSION_TOKEN_BYTES] = head
        .token
        .as_slice()
        .try_into()
        .map_err(|_| "invalid authority head version token length in archive")?;
    let token = AuthorityVersionToken::from_opaque_bytes(raw_token);
    let receipt = HeadReadReceipt::new(key, token, generation, head.body.clone());
    let authenticated = AuthenticatedHead::new(receipt, StoreInstanceId::from_raw(bundle.instance));
    let decoded = authenticated
        .body()
        .map_err(|e| format!("invalid authority head body in archive: {e}"))?;
    let head_id = authority_head_identity(&decoded)
        .map_err(|e| format!("failed to derive authority head id: {e}"))?;
    Ok(PublicationBasis::new(head_id, decoded))
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "expected private directory (not symlink) at {}",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .recursive(true)
                .create(path)
                .map_err(|e| format!("cannot create private directory {}: {e}", path.display()))
        }
        Err(err) => Err(format!("cannot inspect {}: {err}", path.display())),
    }
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("missing parent directory")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid manifest file name")?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to stage {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write {}: {err}", tmp.display()));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to publish {}: {e}", path.display())
    })?;
    let _ = sync_directory(parent);
    Ok(())
}

/// Inspect `<storage-root>/forge-custody` strictly read-only. If the directory
/// exists on disk, verify it is a readable non-symlink directory (so `chmod 000`
/// fails closed even before opening a domain store!).
fn check_forge_custody_readable(storage_root: &Path, required: bool) -> Result<bool, String> {
    let canonical = fs::canonicalize(storage_root)
        .map_err(|e| format!("cannot canonicalize storage root: {e}"))?;
    let root = canonical.join(FORGE_CUSTODY_SUBDIR);
    match fs::symlink_metadata(&root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "{FORGE_CUSTODY_SUBDIR} must be a regular directory (not symlink)"
                ));
            }
            fs::read_dir(&root)
                .map_err(|e| format!("{FORGE_CUSTODY_SUBDIR} is unreadable: {e}"))?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if required {
                Err(format!(
                    "{FORGE_CUSTODY_SUBDIR} is missing while captured canonical state references custody payloads"
                ))
            } else {
                Ok(false)
            }
        }
        Err(err) => Err(format!("{FORGE_CUSTODY_SUBDIR} cannot be inspected: {err}")),
    }
}

struct ExportCustodyOptions {
    storage_root: PathBuf,
    archive_path: PathBuf,
    out_dir: PathBuf,
    expected_archive_sha256: [u8; 32],
    workflow_artifact_root: Option<PathBuf>,
    profile: Profile,
}

fn parse_export_custody(args: &[String]) -> Result<ExportCustodyOptions, String> {
    if !(6..=20).contains(&args.len())
        || args[0] != "export-custody"
        || args[1].is_empty()
        || args[2].is_empty()
        || args[3].is_empty()
    {
        return Err(EXPORT_USAGE.into());
    }
    let mut trusted = false;
    let mut expected = None;
    let mut workflow_root = None;
    let mut profile = ProfileFlags::default();
    let mut cursor = 4;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        if flag == "--trusted-local" && !trusted {
            trusted = true;
            continue;
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--expected-archive-sha256" if expected.is_none() => expected = Some(digest(value)?),
            "--workflow-artifact-root" if workflow_root.is_none() && !value.is_empty() => {
                workflow_root = Some(PathBuf::from(value));
            }
            "--max-archive-bytes" | "--max-blob-bytes" | "--max-objects" | "--timeout-secs" => {
                profile.set(flag, value)?;
            }
            _ => {
                return Err(format!(
                    "unknown or duplicate export-custody option: {flag}"
                ));
            }
        }
    }
    if !trusted {
        return Err("export-custody requires --trusted-local".into());
    }
    Ok(ExportCustodyOptions {
        storage_root: PathBuf::from(&args[1]),
        archive_path: PathBuf::from(&args[2]),
        out_dir: PathBuf::from(&args[3]),
        expected_archive_sha256: expected.ok_or("--expected-archive-sha256 is required")?,
        workflow_artifact_root: workflow_root,
        profile: profile.finish(),
    })
}

pub(super) fn run_export(
    args: &[String],
    output: &mut impl Write,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if args == ["export-custody", "--help"] {
        return emit(output, EXPORT_USAGE);
    }
    let mut options = parse_export_custody(args)?;
    options.profile = options.profile.with_timeout_cap(timeout)?;
    let deadline = options.profile.start();
    deadline.check()?;
    require_absent(&options.out_dir)?;

    let pinned = PinnedArchive::open(
        &options.archive_path,
        options.expected_archive_sha256,
        options.profile.transfer,
        deadline,
    )?;
    let header = pinned.header();
    let identity = header.identity;
    let head_gen = header.authority.head.as_ref().map_or(0, |h| h.generation);
    let basis = basis_from_bundle(&header.authority)?;

    let runtime: NodeRuntime = RuntimeProfile::production(2)
        .build()
        .map_err(|e| e.to_string())?;
    let view = BundleAuthorityView {
        bundle: &header.authority,
    };
    let refs_res = runtime.block_on(collect_canonical_references(
        &view,
        &(),
        &basis,
        options.workflow_artifact_root.is_some(),
        deadline,
    ));
    let drained = runtime.join_root(Duration::from_secs(5));
    let refs = refs_res?;
    if !drained {
        return Err("export-custody runtime did not drain".into());
    }

    let needs_custody = !refs.release_assets.is_empty() || !refs.attachments.is_empty();
    let custody_present = check_forge_custody_readable(&options.storage_root, needs_custody)?;

    ensure_private_dir(&options.out_dir)?;
    let result = export_custody_payloads(
        &options,
        identity,
        head_gen,
        &refs,
        custody_present,
        deadline,
    );
    match result {
        Ok(receipt) => emit(output, &receipt),
        Err(err) => {
            let _ = fs::remove_dir_all(&options.out_dir);
            Err(err)
        }
    }
}

fn export_custody_payloads(
    options: &ExportCustodyOptions,
    identity: super::archive::Identity,
    head_gen: u64,
    refs: &CanonicalPayloadReferences,
    custody_present: bool,
    deadline: Deadline,
) -> Result<String, String> {
    #[cfg(not(unix))]
    {
        let _ = (options, identity, head_gen, refs, custody_present, deadline);
        return Err("custody payload backup requires Unix private directory custody".into());
    }
    #[cfg(unix)]
    {
        let releases_dir = options.out_dir.join("forge-custody").join("releases");
        let attachments_dir = options.out_dir.join("forge-custody").join("attachments");
        ensure_private_dir(&releases_dir)?;
        ensure_private_dir(&attachments_dir)?;

        let live_check = || deadline.check().is_ok();
        let timeout = deadline.remaining()?;

        let mut release_entries_json = Vec::new();
        let mut release_asset_bytes = 0_u64;
        if !refs.release_assets.is_empty() {
            let store = ForgeCustodyStore::open_if_present(
                &options.storage_root,
                identity.tenant,
                identity.repository,
                identity.incarnation,
                CustodyDomain::ReleaseAsset,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|e| format!("forge-custody (release_asset) open failed: {e}"))?
            .ok_or("forge-custody missing while canonical state references release assets")?;
            for (&(sha, len), names) in &refs.release_assets {
                deadline.check()?;
                let digest_hex = hex_32(&sha);
                let dest = releases_dir.join(&digest_hex);
                let label = names.first().map_or("release_asset", String::as_str);
                store
                    .export_verified_to_file(sha, len, &dest, true, timeout, &live_check)
                    .map_err(|e| {
                        format!("release asset {label} (sha256={digest_hex}) failed custody verification: {e}")
                    })?;
                release_asset_bytes = release_asset_bytes.saturating_add(len);
                let names_json: Vec<String> = names.iter().map(|n| quote(n)).collect();
                release_entries_json.push(format!(
                    "{{\"sha256\":{},\"byte_length\":{},\"names\":[{}]}}",
                    quote(&digest_hex),
                    len,
                    names_json.join(",")
                ));
            }
        } else if custody_present {
            // Still verify domain directory readability if present on disk.
            let _ = ForgeCustodyStore::open_if_present(
                &options.storage_root,
                identity.tenant,
                identity.repository,
                identity.incarnation,
                CustodyDomain::ReleaseAsset,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|e| format!("forge-custody (release_asset) unreadable: {e}"))?;
        }

        let mut attachment_entries_json = Vec::new();
        let mut attachment_bytes = 0_u64;
        if !refs.attachments.is_empty() {
            let store = ForgeCustodyStore::open_if_present(
                &options.storage_root,
                identity.tenant,
                identity.repository,
                identity.incarnation,
                CustodyDomain::Attachment,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|e| format!("forge-custody (attachment) open failed: {e}"))?
            .ok_or("forge-custody missing while canonical state references attachments")?;
            for (&(sha, len), names) in &refs.attachments {
                deadline.check()?;
                let digest_hex = hex_32(&sha);
                let dest = attachments_dir.join(&digest_hex);
                let label = names.first().map_or("attachment", String::as_str);
                store
                    .export_verified_to_file(sha, len, &dest, true, timeout, &live_check)
                    .map_err(|e| {
                        format!("attachment {label} (sha256={digest_hex}) failed custody verification: {e}")
                    })?;
                attachment_bytes = attachment_bytes.saturating_add(len);
                let names_json: Vec<String> = names.iter().map(|n| quote(n)).collect();
                attachment_entries_json.push(format!(
                    "{{\"sha256\":{},\"byte_length\":{},\"filenames\":[{}]}}",
                    quote(&digest_hex),
                    len,
                    names_json.join(",")
                ));
            }
        } else if custody_present {
            let _ = ForgeCustodyStore::open_if_present(
                &options.storage_root,
                identity.tenant,
                identity.repository,
                identity.incarnation,
                CustodyDomain::Attachment,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|e| format!("forge-custody (attachment) unreadable: {e}"))?;
        }

        let mut workflow_entries_json = Vec::new();
        let mut workflow_artifact_bytes = 0_u64;
        let workflow_configured = options.workflow_artifact_root.is_some();
        if let Some(wf_root) = &options.workflow_artifact_root {
            let wf_meta = fs::symlink_metadata(wf_root).map_err(|e| {
                format!(
                    "workflow artifact root {} unreadable: {e}",
                    wf_root.display()
                )
            })?;
            if wf_meta.file_type().is_symlink() || !wf_meta.is_dir() {
                return Err(format!(
                    "workflow artifact root {} must be a regular directory",
                    wf_root.display()
                ));
            }
            let scope = ArtifactScope::new(
                identity.tenant,
                identity.repository,
                identity.incarnation,
                TRUSTED_WORKFLOW_ARTIFACT_TRUST,
            )
            .map_err(|e| format!("workflow artifact scope invalid: {e:?}"))?;
            let store = LocalArtifactStore::open(wf_root, scope)
                .map_err(|e| format!("workflow artifact store unreadable: {e:?}"))?;
            let wf_out_dir = options.out_dir.join("workflow-artifacts");
            ensure_private_dir(&wf_out_dir)?;

            // Expand manifest -> output artifact IDs bounded by MAX_WORKFLOW_ARTIFACTS.
            let mut pending: Vec<Digest> = refs.workflow_artifact_ids.iter().copied().collect();
            let mut visited: BTreeSet<Digest> = BTreeSet::new();
            let op_bytes = HARD_MAX_CUSTODY_BYTES.min(MAX_ARTIFACT_PAYLOAD);
            let op_timeout = timeout.min(Duration::from_secs(3600));
            let op = ArtifactOperation::new(op_bytes, op_timeout, &live_check)
                .map_err(|e| format!("workflow artifact operation budget invalid: {e:?}"))?;
            while let Some(art_id) = pending.pop() {
                if !visited.insert(art_id) {
                    continue;
                }
                if visited.len() > MAX_WORKFLOW_ARTIFACTS {
                    return Err("workflow artifact reference closure exceeded limit".into());
                }
                deadline.check()?;
                let id_hex = hex(art_id.bytes().as_bytes());
                let dest = wf_out_dir.join(&id_hex);
                let art_identity = store.export(&art_id, &dest, &op).map_err(|e| {
                    format!("workflow artifact {id_hex} failed verification: {e:?}")
                })?;
                workflow_artifact_bytes =
                    workflow_artifact_bytes.saturating_add(art_identity.payload_len());

                // If this artifact is a JSON provenance/log manifest, also collect any
                // referenced output artifact IDs so the full referenced closure is exported.
                if art_identity.payload_len() <= MAX_WORKFLOW_EVIDENCE_BYTES as u64
                    && art_identity.media_type().as_str().contains("json")
                    && let Ok(bytes) = fs::read(&dest)
                {
                    let mut nested = BTreeSet::new();
                    extract_workflow_artifact_ids_from_json(&bytes, &mut nested);
                    for nested_id in nested {
                        if !visited.contains(&nested_id) {
                            pending.push(nested_id);
                        }
                    }
                }
                workflow_entries_json.push(render_workflow_artifact_entry(&art_identity));
            }
            workflow_entries_json.sort();
        }

        let release_count = release_entries_json.len();
        let attachment_count = attachment_entries_json.len();
        let workflow_count = workflow_entries_json.len();
        let total_count = release_count + attachment_count + workflow_count;
        let total_bytes = release_asset_bytes
            .saturating_add(attachment_bytes)
            .saturating_add(workflow_artifact_bytes);

        let manifest_json = format!(
            concat!(
                "{{\"schema\":{},\"source_archive_sha256\":{},",
                "\"tenant_id\":{},\"repository_id\":{},\"incarnation_id\":{},",
                "\"object_format\":{},\"head_generation\":{},",
                "\"workflow_artifacts_configured\":{},",
                "\"counts\":{{\"release_assets\":{},\"attachments\":{},\"workflow_artifacts\":{},\"total_payloads\":{}}},",
                "\"total_bytes\":{},",
                "\"release_assets\":[{}],\"attachments\":[{}],\"workflow_artifacts\":[{}]}}\n"
            ),
            quote(CUSTODY_MANIFEST_SCHEMA),
            quote(&hex(&options.expected_archive_sha256)),
            quote(&identity.tenant.to_string()),
            quote(&identity.repository.to_string()),
            quote(&identity.incarnation.to_string()),
            quote(identity.format.as_str()),
            head_gen,
            workflow_configured,
            release_count,
            attachment_count,
            workflow_count,
            total_count,
            total_bytes,
            release_entries_json.join(","),
            attachment_entries_json.join(","),
            workflow_entries_json.join(","),
        );
        let manifest_sha = sha256_digest(manifest_json.as_bytes());
        write_atomic_private(
            &options.out_dir.join("custody-manifest.json"),
            manifest_json.as_bytes(),
        )?;

        Ok(format!(
            concat!(
                "{{\"type\":\"repository_custody_backup_export\",\"schema_version\":1,",
                "\"complete\":true,\"manifest_sha256\":{},",
                "\"payload_count\":{},\"payload_bytes\":{},",
                "\"release_asset_count\":{},\"release_asset_bytes\":{},",
                "\"attachment_count\":{},\"attachment_bytes\":{},",
                "\"workflow_artifacts_configured\":{},",
                "\"workflow_artifact_count\":{},\"workflow_artifact_bytes\":{}}}"
            ),
            quote(&hex(&manifest_sha)),
            total_count,
            total_bytes,
            release_count,
            release_asset_bytes,
            attachment_count,
            attachment_bytes,
            workflow_configured,
            workflow_count,
            workflow_artifact_bytes,
        ))
    }
}

fn render_workflow_artifact_entry(identity: &ArtifactIdentity) -> String {
    let opt_hex = |d: Option<&Digest>| match d {
        Some(v) => quote(&hex(v.bytes().as_bytes())),
        None => "null".to_owned(),
    };
    format!(
        concat!(
            "{{\"artifact_id\":{},\"payload_sha256\":{},\"payload_bytes\":{},",
            "\"media_type\":{},\"kind_code\":{},",
            "\"build_capsule_sha256\":{},\"check_receipt_sha256\":{},\"source_rcr_sha256\":{},",
            "\"retention_canonical_hex\":{}}}"
        ),
        quote(&hex(identity.artifact_id().bytes().as_bytes())),
        quote(&hex(identity.payload_digest().bytes().as_bytes())),
        identity.payload_len(),
        quote(identity.media_type().as_str()),
        identity.payload_kind().wire_code(),
        opt_hex(identity.build_capsule_id()),
        opt_hex(identity.check_receipt_id()),
        opt_hex(identity.source_rcr()),
        quote(&hex(&identity.retention_profile().encode_canonical())),
    )
}

fn parse_workflow_artifact_entry(obj: &bounded_json::Object) -> Result<ArtifactIdentity, String> {
    let parse_req_digest = |key: &str| -> Result<Digest, String> {
        let s = obj
            .get(key)
            .and_then(bounded_json::Value::text)
            .ok_or_else(|| format!("workflow artifact manifest missing {key}"))?;
        let raw = parse_hex_32(s).map_err(|e| e.to_string())?;
        Ok(Digest::new(
            DigestAlgorithmId::try_new(2).expect("registered SHA-256"),
            DigestBytes::try_new(&raw).expect("32-byte SHA-256"),
        ))
    };
    let parse_opt_digest = |key: &str| -> Result<Option<Digest>, String> {
        match obj.get(key) {
            None | Some(bounded_json::Value::Null) => Ok(None),
            Some(v) => {
                let s = v
                    .text()
                    .ok_or_else(|| format!("workflow artifact manifest invalid {key}"))?;
                let raw = parse_hex_32(s).map_err(|e| e.to_string())?;
                Ok(Some(Digest::new(
                    DigestAlgorithmId::try_new(2).expect("registered SHA-256"),
                    DigestBytes::try_new(&raw).expect("32-byte SHA-256"),
                )))
            }
        }
    };
    let expected_art_id = parse_req_digest("artifact_id")?;
    let payload_digest = parse_req_digest("payload_sha256")?;
    let payload_bytes = obj
        .get("payload_bytes")
        .and_then(bounded_json::Value::unsigned)
        .ok_or("workflow artifact manifest missing payload_bytes")?;
    let media_raw = obj
        .get("media_type")
        .and_then(bounded_json::Value::text)
        .ok_or("workflow artifact manifest missing media_type")?;
    let media = MediaType::parse(media_raw).map_err(|e| format!("invalid media_type: {e:?}"))?;
    let kind_code = obj
        .get("kind_code")
        .and_then(bounded_json::Value::unsigned)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or("workflow artifact manifest invalid kind_code")?;
    let kind = ArtifactPayloadKind::from_wire_code(kind_code)
        .map_err(|e| format!("invalid kind_code: {e:?}"))?;
    let retention_hex = obj
        .get("retention_canonical_hex")
        .and_then(bounded_json::Value::text)
        .ok_or("workflow artifact manifest missing retention_canonical_hex")?;
    let retention_bytes = decode_hex_bytes(retention_hex)?;
    let retention = RetentionProfile::decode_canonical(&retention_bytes)
        .map_err(|e| format!("invalid retention_canonical_hex: {e:?}"))?;
    let identity = ArtifactIdentity::new(
        payload_digest,
        payload_bytes,
        media,
        kind,
        parse_opt_digest("build_capsule_sha256")?,
        parse_opt_digest("check_receipt_sha256")?,
        parse_opt_digest("source_rcr_sha256")?,
        retention,
    );
    if *identity.artifact_id() != expected_art_id {
        return Err("workflow artifact manifest identity mismatch".into());
    }
    Ok(identity)
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    if !raw.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("invalid lowercase hex byte".into()),
    }
}

struct RestoreCustodyOptions {
    storage_root: PathBuf,
    custody_dir: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    expected_manifest_sha256: Option<[u8; 32]>,
    workflow_artifact_root: Option<PathBuf>,
    profile: Profile,
}

fn parse_restore_custody(args: &[String]) -> Result<RestoreCustodyOptions, String> {
    if !(6..=16).contains(&args.len())
        || args[0] != "restore-custody"
        || args[1].is_empty()
        || args[2].is_empty()
    {
        return Err(RESTORE_USAGE.into());
    }
    let mut trusted = false;
    let mut format = None;
    let mut expected_manifest = None;
    let mut workflow_root = None;
    let mut profile = ProfileFlags::default();
    let mut cursor = 5;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        if flag == "--trusted-local" && !trusted {
            trusted = true;
            continue;
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--expected-manifest-sha256" if expected_manifest.is_none() => {
                expected_manifest = Some(digest(value)?);
            }
            "--workflow-artifact-root" if workflow_root.is_none() && !value.is_empty() => {
                workflow_root = Some(PathBuf::from(value));
            }
            "--object-format" if format.is_none() => {
                format = Some(match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                });
            }
            "--timeout-secs" => profile.set(flag, value)?,
            _ => {
                return Err(format!(
                    "unknown or duplicate restore-custody option: {flag}"
                ));
            }
        }
    }
    if !trusted {
        return Err("restore-custody requires --trusted-local".into());
    }
    Ok(RestoreCustodyOptions {
        storage_root: PathBuf::from(&args[1]),
        custody_dir: PathBuf::from(&args[2]),
        tenant: TenantId::from_hex(&args[3]).map_err(|e| e.to_string())?,
        repository: RepositoryId::from_hex(&args[4]).map_err(|e| e.to_string())?,
        format: format.unwrap_or(GitHashAlgorithm::Sha1),
        expected_manifest_sha256: expected_manifest,
        workflow_artifact_root: workflow_root,
        profile: profile.finish(),
    })
}

pub(super) fn run_restore(
    args: &[String],
    output: &mut impl Write,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if args == ["restore-custody", "--help"] {
        return emit(output, RESTORE_USAGE);
    }
    #[cfg(not(unix))]
    {
        let _ = (args, output, timeout);
        return Err("restore-custody requires Unix private directory custody".into());
    }
    #[cfg(unix)]
    {
        let mut options = parse_restore_custody(args)?;
        options.profile = options.profile.with_timeout_cap(timeout)?;
        let deadline = options.profile.start();
        deadline.check()?;

        // 1. Read and verify custody-manifest.json (and optional pinned SHA-256).
        let manifest_path = options.custody_dir.join("custody-manifest.json");
        let manifest_file = open_regular_file_nofollow(&manifest_path)
            .map_err(|e| format!("cannot open custody-manifest.json: {e}"))?;
        let manifest_meta = manifest_file.metadata().map_err(|e| e.to_string())?;
        if manifest_meta.len() > MAX_CUSTODY_MANIFEST_BYTES as u64 {
            return Err("custody-manifest.json exceeds size bound".into());
        }
        let mut manifest_bytes = Vec::new();
        manifest_file
            .take((MAX_CUSTODY_MANIFEST_BYTES as u64).saturating_add(1))
            .read_to_end(&mut manifest_bytes)
            .map_err(|e| format!("cannot read custody-manifest.json: {e}"))?;
        let actual_manifest_sha = sha256_digest(&manifest_bytes);
        if let Some(expected) = options.expected_manifest_sha256
            && actual_manifest_sha != expected
        {
            return Err(format!(
                "custody-manifest.json SHA-256 mismatch (expected {}, observed {})",
                hex(&expected),
                hex(&actual_manifest_sha)
            ));
        }
        let limits = bounded_json::Limits {
            input: MAX_CUSTODY_MANIFEST_BYTES,
            ..bounded_json::REQUEST_LIMITS
        };
        let manifest_val = bounded_json::parse_with(&manifest_bytes, limits)
            .map_err(|e| format!("malformed custody-manifest.json: {e}"))?;
        let manifest_obj = manifest_val
            .object()
            .ok_or("custody-manifest.json must be a JSON object")?;
        if manifest_obj
            .get("schema")
            .and_then(bounded_json::Value::text)
            != Some(CUSTODY_MANIFEST_SCHEMA)
        {
            return Err("unsupported custody-manifest.json schema".into());
        }
        let mut wf_identities: BTreeMap<Digest, ArtifactIdentity> = BTreeMap::new();
        if let Some(bounded_json::Value::Array(wf_arr)) = manifest_obj.get("workflow_artifacts") {
            for item in wf_arr {
                let obj = item
                    .object()
                    .ok_or("invalid workflow_artifacts entry in manifest")?;
                let id = parse_workflow_artifact_entry(obj)?;
                wf_identities.insert(*id.artifact_id(), id);
            }
        }

        // 2. Open the already-restored node and read live canonical payload references.
        let config = NodeConfig::new(
            options.storage_root.clone(),
            options.tenant,
            options.repository,
        )
        .with_object_format(options.format)
        .with_forge_custody_max_bytes(HARD_MAX_CUSTODY_BYTES)
        .with_runtime_budgets(options.profile.node_budgets()?);

        let mut node = OneNode::open_existing(config).map_err(|e| e.to_string())?;
        let res = (|| -> Result<String, String> {
            node.bring_into_service_at_current_head()
                .map(|_| ())
                .map_err(|e| e.to_string())?;
            let request = node.session_request_context_with_timeout(deadline.remaining()?);
            let selected = node
                .runtime()
                .block_on(node.materialize_admission_in(&request))
                .map_err(|e| e.to_string())?;
            let basis = selected.basis();
            let incarnation = node.repository_incarnation_id();

            let refs = node.runtime().block_on(collect_canonical_references(
                node.authority_store(),
                request.authority(),
                basis,
                options.workflow_artifact_root.is_some(),
                deadline,
            ))?;

            let releases_in = options.custody_dir.join("forge-custody").join("releases");
            let attachments_in = options
                .custody_dir
                .join("forge-custody")
                .join("attachments");

            // Phase 1: pre-verify EVERY payload required by canonical state BEFORE writing.
            for (&(sha, len), names) in &refs.release_assets {
                deadline.check()?;
                let p = releases_in.join(hex_32(&sha));
                let label = names.first().map_or("release_asset", String::as_str);
                verify_existing_regular_file(&p, sha, len).map_err(|e| {
                    format!(
                        "release asset {label} (sha256={}) missing or corrupt in custody backup: {e}",
                        hex_32(&sha)
                    )
                })?;
            }
            for (&(sha, len), names) in &refs.attachments {
                deadline.check()?;
                let p = attachments_in.join(hex_32(&sha));
                let label = names.first().map_or("attachment", String::as_str);
                verify_existing_regular_file(&p, sha, len).map_err(|e| {
                    format!(
                        "attachment {label} (sha256={}) missing or corrupt in custody backup: {e}",
                        hex_32(&sha)
                    )
                })?;
            }

            // Phase 2: stage verified payloads into <restored-storage-root>/forge-custody
            // (payload-only; zero canonical event replay!).
            let live_check = || deadline.check().is_ok();
            let op_timeout = deadline.remaining()?.min(Duration::from_secs(3600));
            let op_bytes = HARD_MAX_CUSTODY_BYTES.min(MAX_ARTIFACT_PAYLOAD);
            let mut restored_release_assets = 0_usize;
            let mut restored_release_bytes = 0_u64;
            if !refs.release_assets.is_empty() {
                let store = ForgeCustodyStore::open_or_create(
                    &options.storage_root,
                    options.tenant,
                    options.repository,
                    incarnation,
                    CustodyDomain::ReleaseAsset,
                    HARD_MAX_CUSTODY_BYTES,
                )
                .map_err(|e| {
                    format!("cannot open destination forge-custody (release_asset): {e}")
                })?;
                for &(sha, len) in refs.release_assets.keys() {
                    deadline.check()?;
                    let p = releases_in.join(hex_32(&sha));
                    let mut f = open_regular_file_nofollow(&p).map_err(|e| e.to_string())?;
                    store
                        .put_verified_reader(sha, len, &mut f, op_timeout, &live_check)
                        .map_err(|e| {
                            format!("failed to restore release asset {}: {e}", hex_32(&sha))
                        })?;
                    restored_release_assets += 1;
                    restored_release_bytes = restored_release_bytes.saturating_add(len);
                }
                // Phase 3: read-only verification of every restored payload in custody.
                let verify_op = ArtifactOperation::new(op_bytes, op_timeout, &live_check)
                    .map_err(|e| format!("verify op invalid: {e:?}"))?;
                for &(sha, len) in refs.release_assets.keys() {
                    let _ = store
                        .open_verified_reader(sha, len, &verify_op)
                        .map_err(|e| {
                            format!(
                                "post-restore verify failed for release asset {}: {e}",
                                hex_32(&sha)
                            )
                        })?;
                }
            }

            let mut restored_attachments = 0_usize;
            let mut restored_attachment_bytes = 0_u64;
            if !refs.attachments.is_empty() {
                let store = ForgeCustodyStore::open_or_create(
                    &options.storage_root,
                    options.tenant,
                    options.repository,
                    incarnation,
                    CustodyDomain::Attachment,
                    HARD_MAX_CUSTODY_BYTES,
                )
                .map_err(|e| format!("cannot open destination forge-custody (attachment): {e}"))?;
                for &(sha, len) in refs.attachments.keys() {
                    deadline.check()?;
                    let p = attachments_in.join(hex_32(&sha));
                    let mut f = open_regular_file_nofollow(&p).map_err(|e| e.to_string())?;
                    store
                        .put_verified_reader(sha, len, &mut f, op_timeout, &live_check)
                        .map_err(|e| {
                            format!("failed to restore attachment {}: {e}", hex_32(&sha))
                        })?;
                    restored_attachments += 1;
                    restored_attachment_bytes = restored_attachment_bytes.saturating_add(len);
                }
                let verify_op = ArtifactOperation::new(op_bytes, op_timeout, &live_check)
                    .map_err(|e| format!("verify op invalid: {e:?}"))?;
                for &(sha, len) in refs.attachments.keys() {
                    let _ = store
                        .open_verified_reader(sha, len, &verify_op)
                        .map_err(|e| {
                            format!(
                                "post-restore verify failed for attachment {}: {e}",
                                hex_32(&sha)
                            )
                        })?;
                }
            }

            let mut restored_wf_count = 0_usize;
            let mut restored_wf_bytes = 0_u64;
            if let Some(wf_dest_root) = &options.workflow_artifact_root {
                ensure_private_dir(wf_dest_root)?;
                let scope = ArtifactScope::new(
                    options.tenant,
                    options.repository,
                    incarnation,
                    TRUSTED_WORKFLOW_ARTIFACT_TRUST,
                )
                .map_err(|e| format!("workflow artifact scope invalid: {e:?}"))?;
                let store = LocalArtifactStore::open(wf_dest_root, scope).map_err(|e| {
                    format!("cannot open destination workflow artifact store: {e:?}")
                })?;
                let wf_in_dir = options.custody_dir.join("workflow-artifacts");
                let op = ArtifactOperation::new(op_bytes, op_timeout, &live_check)
                    .map_err(|e| format!("workflow op invalid: {e:?}"))?;
                // Restore every canonical-referenced workflow artifact (plus all manifest-listed
                // transitive outputs verified by their ArtifactIdentity).
                let mut required_ids: BTreeSet<Digest> = refs.workflow_artifact_ids.clone();
                for id in wf_identities.keys() {
                    required_ids.insert(*id);
                }
                for art_id in required_ids {
                    deadline.check()?;
                    let id_hex = hex(art_id.bytes().as_bytes());
                    let art_identity = wf_identities.get(&art_id).ok_or_else(|| {
                        format!("workflow artifact {id_hex} referenced by canonical state is absent from custody manifest")
                    })?;
                    let src = wf_in_dir.join(&id_hex);
                    let mut file = open_regular_file_nofollow(&src).map_err(|e| {
                        format!("workflow artifact payload {id_hex} missing or unreadable: {e}")
                    })?;
                    verify_reader_sha256(
                        &src,
                        art_identity.payload_digest().bytes().as_bytes(),
                        art_identity.payload_len(),
                    )?;
                    store
                        .put_reader(art_identity, &mut file, &op)
                        .map_err(|e| {
                            format!("failed to restore workflow artifact {id_hex}: {e:?}")
                        })?;
                    store.inspect(&art_id, &op).map_err(|e| {
                        format!("post-restore inspect failed for workflow artifact {id_hex}: {e:?}")
                    })?;
                    restored_wf_count += 1;
                    restored_wf_bytes =
                        restored_wf_bytes.saturating_add(art_identity.payload_len());
                }
            }

            let total_count = restored_release_assets + restored_attachments + restored_wf_count;
            let total_bytes = restored_release_bytes
                .saturating_add(restored_attachment_bytes)
                .saturating_add(restored_wf_bytes);

            Ok(format!(
                concat!(
                    "{{\"type\":\"repository_custody_backup_restore\",\"schema_version\":1,",
                    "\"complete\":true,\"manifest_sha256\":{},",
                    "\"payloads_restored\":{},\"total_bytes\":{},",
                    "\"release_assets_restored\":{},\"attachments_restored\":{},",
                    "\"workflow_artifacts_restored\":{}}}"
                ),
                quote(&hex(&actual_manifest_sha)),
                total_count,
                total_bytes,
                restored_release_assets,
                restored_attachments,
                restored_wf_count,
            ))
        })();
        let cleanup = node.shutdown().map_err(|e| e.to_string());
        let report = match (res, cleanup) {
            (Ok(report), Ok(())) => report,
            (Err(err), Ok(())) => return Err(err),
            (Ok(_), Err(err)) => {
                return Err(format!(
                    "restore-custody finished but node shutdown failed: {err}"
                ));
            }
            (Err(err), Err(close)) => {
                return Err(format!("{err}; node shutdown also failed: {close}"));
            }
        };
        emit(output, &report)
    }
}

fn verify_reader_sha256(path: &Path, expected_sha: &[u8], expected_len: u64) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_len {
            return Err(format!(
                "workflow artifact {} length exceeded declared {expected_len}",
                path.display()
            ));
        }
        DigestHasher::update(&mut hasher, &buf[..n]);
    }
    if total != expected_len {
        return Err(format!(
            "workflow artifact {} length mismatch (expected {expected_len}, observed {total})",
            path.display()
        ));
    }
    let observed = DigestHasher::finish(hasher);
    if observed.as_slice() != expected_sha {
        return Err(format!(
            "workflow artifact {} SHA-256 mismatch",
            path.display()
        ));
    }
    Ok(())
}
