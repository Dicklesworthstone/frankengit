//! Streaming per-repository part exporters (`git`, `issues` v2, `pulls`,
//! `discussions`, `releases_attachments`) for account export (`frankengit-epic-zy8q.41`).
//!
//! Every part reads directly from `OneNode`'s canonical stores at one pinned
//! `RepositoryAuthorityHead` (never mutating state, working identically in
//! `CellState::VerifiedReadOnly` and `CellState::Serving`), streams pages or
//! payloads to private (`0600`) files, enforces explicit bounds before writing,
//! and writes its root commitment file (`archive.json` / `sidecar.json` /
//! renamed `git.bundle`) LAST so a partial or refused part is never complete.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use fgit_admission::merge::native::{attachments, releases};
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryAuthorityHeadId, RepositoryId};
use fgit_wire::visibility::RefVisibility;

use crate::releases_attachments::{
    CustodyDomain, compute_custody_totals,
    sidecar::{hex_16 as sidecar_hex_16, render_sidecar_json},
};
#[cfg(unix)]
use crate::releases_attachments::{ForgeCustodyStore, HARD_MAX_CUSTODY_BYTES};
use crate::smart_http::server::archive_encoders;
use crate::{NodeRequestContext, OneNode, StreamBundleExportRefusal};

use super::format::{
    archive_page_filename, build_archive_href, canonicalize_json_ecma262, create_private_subdir,
    format_snapshot_token, hex_32, json_quote_ecma262, write_new_private_file,
};
use super::{
    AccountExportBounds, AccountExportRefusal, DISCUSSION_ARCHIVE_SCHEMA, ExportBoundKind,
    ExportPartKind, ExportPartManifest, ExportedFileEntry, ISSUE_ARCHIVE_SCHEMA_V2,
    PULL_ARCHIVE_SCHEMA, git_limits,
};

/// Running cumulative byte counter across all parts of an account export.
pub struct ExportByteBudget {
    pub(crate) total_bytes: u64,
    pub(crate) max_total_bytes: u64,
}

impl ExportByteBudget {
    pub(crate) const fn new(max_total_bytes: u64) -> Self {
        Self {
            total_bytes: 0,
            max_total_bytes,
        }
    }

    pub(crate) const fn charge(
        &mut self,
        repository_id: RepositoryId,
        part: ExportPartKind,
        bytes: u64,
    ) -> Result<(), AccountExportRefusal> {
        let next = self.total_bytes.saturating_add(bytes);
        if next > self.max_total_bytes {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id,
                part,
                bound: ExportBoundKind::MaxTotalBytes,
                limit: self.max_total_bytes,
                observed: next,
            });
        }
        self.total_bytes = next;
        Ok(())
    }
}

/// Export the Git data part (`repositories/<repo>/git.bundle` or empty marker).
pub async fn export_git_part_in(
    node: &OneNode,
    request: &NodeRequestContext,
    repo_dir: &Path,
    repo_rel: &str,
    bounds: &AccountExportBounds,
    budget: &mut ExportByteBudget,
    allowed: Duration,
) -> Result<ExportPartManifest, AccountExportRefusal> {
    let repo_id = node.repository_id;
    let visibility = RefVisibility::new();

    // Probe visible refs first so an empty repository (e.g., issues-only before
    // initial push) exports cleanly as `git-empty-v1` instead of failing.
    let (probe_head, first_refs, _) = node
        .list_refs_in(request, &visibility, None, 1, None)
        .await
        .map_err(|err| AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::Git,
            detail: err.to_string(),
        })?;
    if first_refs.is_empty() {
        return Ok(ExportPartManifest {
            part: ExportPartKind::Git,
            schema: "git-empty-v1".to_owned(),
            snapshot: probe_head.to_string(),
            snapshot_token: format_snapshot_token(probe_head),
            records: 0,
            bytes_out: 0,
            root_file: None,
            root_sha256: None,
            files: Vec::new(),
        });
    }

    let stage_path = repo_dir.join(".git.bundle.stage");
    let final_path = repo_dir.join("git.bundle");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let stage_file = opts
        .open(&stage_path)
        .map_err(|err| AccountExportRefusal::Io {
            operation: "create_git_bundle_stage",
            detail: err.to_string(),
        })?;

    let mut writer = BoundedHashingWriter {
        file: stage_file,
        hasher: Sha256Hasher::new(),
        written: 0,
        max_git_bytes: bounds.max_git_bundle_bytes,
        already_exported: budget.total_bytes,
        max_total_bytes: budget.max_total_bytes,
        exceeded: None,
    };

    let query = git_limits::query(bounds, allowed);
    let longest = query.timeout;
    let exported = node
        .export_full_git_bundle_stream_in(request, &visibility, query, &mut writer)
        .await;

    let selected = match exported {
        Ok(selected) => selected,
        Err(err) => {
            let exceeded = writer
                .exceeded
                .or_else(|| git_limits::reached(&err, bounds));
            drop(writer);
            let _ = fs::remove_file(&stage_path);
            if let Some((bound, limit, observed)) = exceeded {
                return Err(AccountExportRefusal::BoundExceeded {
                    repository_id: repo_id,
                    part: ExportPartKind::Git,
                    bound,
                    limit,
                    observed,
                });
            }
            if matches!(err, StreamBundleExportRefusal::Deadline) {
                return Err(AccountExportRefusal::TimeExpired {
                    repository_id: repo_id,
                    part: ExportPartKind::Git,
                    allowed: longest,
                });
            }
            return Err(AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Git,
                detail: err.to_string(),
            });
        }
    };

    if let Some((bound, limit, observed)) = writer.exceeded {
        drop(writer);
        let _ = fs::remove_file(&stage_path);
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Git,
            bound,
            limit,
            observed,
        });
    }

    let bytes_written = writer.written;
    if let Err(err) = writer.file.sync_all() {
        drop(writer);
        let _ = fs::remove_file(&stage_path);
        return Err(AccountExportRefusal::Io {
            operation: "sync_git_bundle_stage",
            detail: err.to_string(),
        });
    }
    let sha256 = DigestHasher::finish(writer.hasher);
    drop(writer.file);

    if sha256 != selected.receipt().bundle_sha256()
        || bytes_written != selected.receipt().bundle_bytes() as u64
    {
        let _ = fs::remove_file(&stage_path);
        return Err(AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::Git,
            detail: "streamed Git bundle SHA-256 or byte length disagreed with receipt".to_owned(),
        });
    }

    budget.charge(repo_id, ExportPartKind::Git, bytes_written)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&stage_path);
            return Err(AccountExportRefusal::Io {
                operation: "chmod_git_bundle",
                detail: err.to_string(),
            });
        }
    }
    crate::durable_fs::rename_and_sync_dir(
        &stage_path,
        &final_path,
        "publish_git_bundle",
        "account_export_git_bundle",
    )
    .map_err(|err| AccountExportRefusal::Io {
        operation: "publish_git_bundle",
        detail: err.to_string(),
    })?;

    // Count exact visible refs at the bundle's exact snapshot head.
    let ref_count = count_visible_refs_at_head(node, request, &visibility, selected.head())
        .await
        .map_err(|detail| AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::Git,
            detail,
        })?;

    let rel_path = format!("{repo_rel}/git.bundle");
    let schema = match selected.receipt().format() {
        GitHashAlgorithm::Sha1 => "git-bundle-v2",
        GitHashAlgorithm::Sha256 => "git-bundle-v3",
    };

    Ok(ExportPartManifest {
        part: ExportPartKind::Git,
        schema: schema.to_owned(),
        snapshot: selected.head().to_string(),
        snapshot_token: format_snapshot_token(selected.head()),
        records: ref_count,
        bytes_out: bytes_written,
        root_file: Some(rel_path.clone()),
        root_sha256: Some(sha256),
        files: vec![ExportedFileEntry {
            path: rel_path,
            byte_length: bytes_written,
            sha256,
        }],
    })
}

async fn count_visible_refs_at_head(
    node: &OneNode,
    request: &NodeRequestContext,
    visibility: &RefVisibility,
    head: RepositoryAuthorityHeadId,
) -> Result<u64, String> {
    let mut after = None;
    let mut count: u64 = 0;
    loop {
        let (_, page, next) = node
            .list_refs_in(request, visibility, after.as_ref(), 100, Some(head))
            .await
            .map_err(|e| e.to_string())?;
        count = count.saturating_add(page.len() as u64);
        match next {
            Some(cursor) => after = Some(cursor),
            None => return Ok(count),
        }
    }
}

struct BoundedHashingWriter {
    file: fs::File,
    hasher: Sha256Hasher,
    written: u64,
    max_git_bytes: u64,
    already_exported: u64,
    max_total_bytes: u64,
    exceeded: Option<git_limits::Reached>,
}

impl Write for BoundedHashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_git_bytes {
            self.exceeded = Some((ExportBoundKind::MaxGitBundleBytes, self.max_git_bytes, next));
            return Err(io::Error::other("git bundle export byte bound exceeded"));
        }
        let total = self.already_exported.saturating_add(next);
        if total > self.max_total_bytes {
            self.exceeded = Some((ExportBoundKind::MaxTotalBytes, self.max_total_bytes, total));
            return Err(io::Error::other("total account export byte bound exceeded"));
        }
        let n = self.file.write(buf)?;
        DigestHasher::update(&mut self.hasher, &buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Export the issue + milestone v2 archive (`frankengit-issue-read-archive-v2`),
/// matching `scripts/archive_native_issues.mjs --include-milestones` page order
/// and canonical ECMA-262 JSON format byte-for-byte.
pub async fn export_issues_v2_part_in(
    node: &OneNode,
    request: &NodeRequestContext,
    repo_dir: &Path,
    repo_rel: &str,
    route: &str,
    url_prefix: &str,
    page_size: u16,
    bounds: &AccountExportBounds,
    budget: &mut ExportByteBudget,
) -> Result<ExportPartManifest, AccountExportRefusal> {
    let repo_id = node.repository_id;
    let href = build_archive_href(url_prefix, route, "/ui/issues/")?;
    let part_dir = repo_dir.join("issues");
    create_private_subdir(&part_dir)?;
    let part_rel = format!("{repo_rel}/issues");

    let mut pinned_head: Option<RepositoryAuthorityHeadId> = None;
    let mut milestone_count: u64 = 0;
    let mut issue_count: u64 = 0;
    let mut event_count: u64 = 0;
    let mut data_bytes: u64 = 0;
    let mut files: Vec<ExportedFileEntry> = Vec::new();
    type IssuePageDescriptor = (&'static str, Option<u64>, u64, [u8; 32], u64);
    let mut descriptors: Vec<IssuePageDescriptor> = Vec::new();

    // Helper closure to record one page with full bound enforcement.
    let mut save_page = |kind: &'static str,
                         number: Option<u64>,
                         cursor: u64,
                         raw_json: String,
                         budget: &mut ExportByteBudget|
     -> Result<(), AccountExportRefusal> {
        let next_pages = (descriptors.len() as u64).saturating_add(1);
        if next_pages > bounds.max_pages_per_part {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                bound: ExportBoundKind::MaxPagesPerPart,
                limit: bounds.max_pages_per_part,
                observed: next_pages,
            });
        }
        let canonical = canonicalize_json_ecma262(&raw_json).map_err(|detail| {
            AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                detail,
            }
        })?;
        let page_len = canonical.len() as u64;
        if page_len > bounds.max_page_bytes as u64 {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                bound: ExportBoundKind::MaxPageBytes,
                limit: bounds.max_page_bytes as u64,
                observed: page_len,
            });
        }
        let next_part_bytes = data_bytes.saturating_add(page_len);
        if next_part_bytes > bounds.max_part_bytes {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                bound: ExportBoundKind::MaxPartBytes,
                limit: bounds.max_part_bytes,
                observed: next_part_bytes,
            });
        }
        budget.charge(repo_id, ExportPartKind::Issues, page_len)?;
        let fname = archive_page_filename(descriptors.len());
        let (sha256, written_len) = write_new_private_file(&part_dir.join(&fname), &canonical)?;
        data_bytes = next_part_bytes;
        descriptors.push((kind, number, cursor, sha256, written_len));
        files.push(ExportedFileEntry {
            path: format!("{part_rel}/{fname}"),
            byte_length: written_len,
            sha256,
        });
        Ok(())
    };

    // Phase 1: Milestones (list page, then each listed milestone's history pages).
    let mut milestone_after: u64 = 0;
    loop {
        let page = node
            .read_milestones_in(request, milestone_after, page_size, pinned_head)
            .await
            .map_err(|err| AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                detail: err.to_string(),
            })?;
        let head = match pinned_head {
            Some(expected) => {
                if page.source_head != expected {
                    return Err(AccountExportRefusal::SnapshotMoved {
                        repository_id: repo_id,
                        part: ExportPartKind::Issues,
                    });
                }
                expected
            }
            None => {
                pinned_head = Some(page.source_head);
                page.source_head
            }
        };
        let next_milestones = milestone_count.saturating_add(page.milestones.len() as u64);
        if next_milestones > bounds.max_milestones {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                bound: ExportBoundKind::MaxMilestones,
                limit: bounds.max_milestones,
                observed: next_milestones,
            });
        }
        milestone_count = next_milestones;
        let raw = archive_encoders::encode_milestone_list_page_for_archive(
            node,
            milestone_after,
            page_size,
            Some(head),
            &page,
            bounds.max_page_bytes,
        )
        .map_err(|err| map_page_encode_error(repo_id, ExportPartKind::Issues, bounds, err))?;
        save_page("milestone", None, milestone_after, raw, budget)?;

        for row in &page.milestones {
            let num = row.milestone.number;
            let mut after_ver: u64 = 0;
            loop {
                let hist = node
                    .read_milestone_history_in(request, num, after_ver, page_size, Some(head))
                    .await
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::Issues,
                        detail: err.to_string(),
                    })?;
                let next_events = event_count.saturating_add(hist.events.len() as u64);
                if next_events > bounds.max_events {
                    return Err(AccountExportRefusal::BoundExceeded {
                        repository_id: repo_id,
                        part: ExportPartKind::Issues,
                        bound: ExportBoundKind::MaxEvents,
                        limit: bounds.max_events,
                        observed: next_events,
                    });
                }
                event_count = next_events;
                let raw_hist = archive_encoders::encode_milestone_history_page_for_archive(
                    node,
                    num,
                    after_ver,
                    page_size,
                    Some(head),
                    &hist,
                    bounds.max_page_bytes,
                )
                .map_err(|err| {
                    map_page_encode_error(repo_id, ExportPartKind::Issues, bounds, err)
                })?;
                save_page("milestone", Some(num.get()), after_ver, raw_hist, budget)?;
                match hist.next_after {
                    Some(next) => after_ver = next,
                    None => break,
                }
            }
        }
        match page.next_after {
            Some(next) => milestone_after = next,
            None => break,
        }
    }

    let head = pinned_head.ok_or_else(|| AccountExportRefusal::Source {
        repository_id: repo_id,
        part: ExportPartKind::Issues,
        detail: "missing snapshot head after milestone walk".to_owned(),
    })?;

    // Phase 2: Issues (list page, then each listed issue's history pages).
    let mut issue_after: u64 = 0;
    loop {
        let page = node
            .read_issues_in(request, issue_after, page_size, Some(head))
            .await
            .map_err(|err| AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                detail: err.to_string(),
            })?;
        let next_issues = issue_count.saturating_add(page.issues.len() as u64);
        if next_issues > bounds.max_issues {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Issues,
                bound: ExportBoundKind::MaxIssues,
                limit: bounds.max_issues,
                observed: next_issues,
            });
        }
        issue_count = next_issues;
        let raw = archive_encoders::encode_issue_list_page_for_archive(
            node,
            issue_after,
            page_size,
            Some(head),
            &page,
            bounds.max_page_bytes,
        )
        .map_err(|err| map_page_encode_error(repo_id, ExportPartKind::Issues, bounds, err))?;
        save_page("issue", None, issue_after, raw, budget)?;

        for row in &page.issues {
            let num = row.number;
            let mut after_ver: u64 = 0;
            loop {
                let hist = node
                    .read_issue_history_in(request, num, after_ver, page_size, Some(head))
                    .await
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::Issues,
                        detail: err.to_string(),
                    })?;
                let next_events = event_count.saturating_add(hist.events.len() as u64);
                if next_events > bounds.max_events {
                    return Err(AccountExportRefusal::BoundExceeded {
                        repository_id: repo_id,
                        part: ExportPartKind::Issues,
                        bound: ExportBoundKind::MaxEvents,
                        limit: bounds.max_events,
                        observed: next_events,
                    });
                }
                event_count = next_events;
                let raw_hist = archive_encoders::encode_issue_history_page_for_archive(
                    node,
                    num,
                    after_ver,
                    page_size,
                    Some(head),
                    &hist,
                    bounds.max_page_bytes,
                )
                .map_err(|err| {
                    map_page_encode_error(repo_id, ExportPartKind::Issues, bounds, err)
                })?;
                save_page("issue", Some(num.get()), after_ver, raw_hist, budget)?;
                match hist.next_after {
                    Some(next) => after_ver = next,
                    None => break,
                }
            }
        }
        match page.next_after {
            Some(next) => issue_after = next,
            None => break,
        }
    }

    // Build and write `issues/archive.json` LAST.
    let snapshot_token = format_snapshot_token(head);
    let mut manifest = String::new();
    let _ = write!(
        manifest,
        concat!(
            "{{\"schema\":{},\"href\":{},\"tenant_id\":{},\"repository_id\":{},",
            "\"snapshot_token\":{},\"source_head\":{},\"page_size\":{},",
            "\"milestone_count\":{},\"issue_count\":{},\"event_count\":{},",
            "\"data_bytes\":{},\"pages\":["
        ),
        json_quote_ecma262(ISSUE_ARCHIVE_SCHEMA_V2),
        json_quote_ecma262(&href),
        json_quote_ecma262(&node.tenant_id.to_string()),
        json_quote_ecma262(&repo_id.to_string()),
        json_quote_ecma262(&snapshot_token),
        json_quote_ecma262(&head.to_string()),
        page_size,
        milestone_count,
        issue_count,
        event_count,
        data_bytes,
    );
    for (idx, (kind, number, cursor, sha, len)) in descriptors.iter().enumerate() {
        if idx != 0 {
            manifest.push(',');
        }
        let num_str = number.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let _ = write!(
            manifest,
            "[{},{},{},{},{}]",
            json_quote_ecma262(kind),
            num_str,
            cursor,
            json_quote_ecma262(&hex_32(sha)),
            len,
        );
    }
    manifest.push_str("]}\n");

    let manifest_bytes = manifest.into_bytes();
    let manifest_len = manifest_bytes.len() as u64;
    if manifest_len > bounds.max_page_bytes as u64 {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Issues,
            bound: ExportBoundKind::MaxPageBytes,
            limit: bounds.max_page_bytes as u64,
            observed: manifest_len,
        });
    }
    let total_part_bytes = data_bytes.saturating_add(manifest_len);
    if total_part_bytes > bounds.max_part_bytes {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Issues,
            bound: ExportBoundKind::MaxPartBytes,
            limit: bounds.max_part_bytes,
            observed: total_part_bytes,
        });
    }
    budget.charge(repo_id, ExportPartKind::Issues, manifest_len)?;

    let (archive_sha256, archive_len) =
        write_new_private_file(&part_dir.join("archive.json"), &manifest_bytes)?;
    let root_rel = format!("{part_rel}/archive.json");
    files.push(ExportedFileEntry {
        path: root_rel.clone(),
        byte_length: archive_len,
        sha256: archive_sha256,
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(ExportPartManifest {
        part: ExportPartKind::Issues,
        schema: ISSUE_ARCHIVE_SCHEMA_V2.to_owned(),
        snapshot: head.to_string(),
        snapshot_token,
        records: milestone_count.saturating_add(issue_count),
        bytes_out: total_part_bytes,
        root_file: Some(root_rel),
        root_sha256: Some(archive_sha256),
        files,
    })
}

/// Export the pull-request archive (`frankengit-pull-read-archive-v1`),
/// matching `scripts/archive_native_pulls.mjs` page order (`list` -> `show` ->
/// `reviews` -> `comments`) and canonical ECMA-262 JSON format byte-for-byte.
pub async fn export_pulls_part_in(
    node: &OneNode,
    request: &NodeRequestContext,
    repo_dir: &Path,
    repo_rel: &str,
    route: &str,
    url_prefix: &str,
    page_size: u16,
    bounds: &AccountExportBounds,
    budget: &mut ExportByteBudget,
) -> Result<ExportPartManifest, AccountExportRefusal> {
    let repo_id = node.repository_id;
    let href = build_archive_href(url_prefix, route, "/ui/pulls/")?;
    let part_dir = repo_dir.join("pulls");
    create_private_subdir(&part_dir)?;
    let part_rel = format!("{repo_rel}/pulls");
    let visibility = RefVisibility::new();

    let mut pinned_head: Option<RepositoryAuthorityHeadId> = None;
    let mut pull_count: u64 = 0;
    let mut review_count: u64 = 0;
    let mut comment_count: u64 = 0;
    let mut data_bytes: u64 = 0;
    let mut files: Vec<ExportedFileEntry> = Vec::new();
    type PullPageDescriptor = (&'static str, Option<u64>, PullCursor, [u8; 32], u64);
    let mut descriptors: Vec<PullPageDescriptor> = Vec::new();

    enum PullCursor {
        Num(u64),
        Principal(Option<PrincipalId>),
    }

    let mut save_page = |kind: &'static str,
                         number: Option<u64>,
                         cursor: PullCursor,
                         raw_json: String,
                         budget: &mut ExportByteBudget|
     -> Result<(), AccountExportRefusal> {
        let next_pages = (descriptors.len() as u64).saturating_add(1);
        if next_pages > bounds.max_pages_per_part {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                bound: ExportBoundKind::MaxPagesPerPart,
                limit: bounds.max_pages_per_part,
                observed: next_pages,
            });
        }
        let canonical = canonicalize_json_ecma262(&raw_json).map_err(|detail| {
            AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                detail,
            }
        })?;
        let page_len = canonical.len() as u64;
        if page_len > bounds.max_page_bytes as u64 {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                bound: ExportBoundKind::MaxPageBytes,
                limit: bounds.max_page_bytes as u64,
                observed: page_len,
            });
        }
        let next_part_bytes = data_bytes.saturating_add(page_len);
        if next_part_bytes > bounds.max_part_bytes {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                bound: ExportBoundKind::MaxPartBytes,
                limit: bounds.max_part_bytes,
                observed: next_part_bytes,
            });
        }
        budget.charge(repo_id, ExportPartKind::Pulls, page_len)?;
        let fname = archive_page_filename(descriptors.len());
        let (sha256, written_len) = write_new_private_file(&part_dir.join(&fname), &canonical)?;
        data_bytes = next_part_bytes;
        descriptors.push((kind, number, cursor, sha256, written_len));
        files.push(ExportedFileEntry {
            path: format!("{part_rel}/{fname}"),
            byte_length: written_len,
            sha256,
        });
        Ok(())
    };

    let mut list_after: u64 = 0;
    loop {
        let page = node
            .read_pull_requests_in(request, &visibility, list_after, page_size, pinned_head)
            .await
            .map_err(|err| AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                detail: err.to_string(),
            })?;
        let head = match pinned_head {
            Some(expected) => {
                if page.source_head != expected {
                    return Err(AccountExportRefusal::SnapshotMoved {
                        repository_id: repo_id,
                        part: ExportPartKind::Pulls,
                    });
                }
                expected
            }
            None => {
                pinned_head = Some(page.source_head);
                page.source_head
            }
        };
        let next_pulls = pull_count.saturating_add(page.pull_requests.len() as u64);
        if next_pulls > bounds.max_pulls {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Pulls,
                bound: ExportBoundKind::MaxPulls,
                limit: bounds.max_pulls,
                observed: next_pulls,
            });
        }
        pull_count = next_pulls;
        let raw_list = archive_encoders::encode_pull_list_page_for_archive(
            node,
            list_after,
            page_size,
            Some(head),
            &page,
            bounds.max_page_bytes,
        )
        .map_err(|err| map_page_encode_error(repo_id, ExportPartKind::Pulls, bounds, err))?;
        save_page("list", None, PullCursor::Num(list_after), raw_list, budget)?;

        for row in &page.pull_requests {
            let num = row.number;
            // 1. Exact show page for PR `num`.
            let show_res = node
                .read_pull_requests_in(request, &visibility, num.get() - 1, 1, Some(head))
                .await
                .map_err(|err| AccountExportRefusal::Source {
                    repository_id: repo_id,
                    part: ExportPartKind::Pulls,
                    detail: err.to_string(),
                })?;
            let merge_review_policy = if let Some(data) = show_res
                .pull_requests
                .first()
                .filter(|pr| pr.number == num)
                .and_then(|pr| pr.data.as_ref())
            {
                let derived = node
                    .read_branch_review_policy_at_in(
                        request,
                        show_res.source_head,
                        &data.target_ref,
                    )
                    .await
                    .map_err(|err| {
                        if err.is_snapshot_unavailable() {
                            AccountExportRefusal::SnapshotMoved {
                                repository_id: repo_id,
                                part: ExportPartKind::Pulls,
                            }
                        } else {
                            AccountExportRefusal::Source {
                                repository_id: repo_id,
                                part: ExportPartKind::Pulls,
                                detail: err.to_string(),
                            }
                        }
                    })?;
                Some(derived)
            } else {
                None
            };
            let (found, raw_show) = archive_encoders::encode_pull_show_page_for_archive(
                node,
                num,
                Some(head),
                &show_res,
                merge_review_policy.as_ref(),
                bounds.max_page_bytes,
            )
            .map_err(|err| map_page_encode_error(repo_id, ExportPartKind::Pulls, bounds, err))?;
            if !found {
                return Err(AccountExportRefusal::SnapshotMoved {
                    repository_id: repo_id,
                    part: ExportPartKind::Pulls,
                });
            }
            save_page(
                "show",
                Some(num.get()),
                PullCursor::Num(0),
                raw_show,
                budget,
            )?;

            // 2. Review pages for PR `num`.
            let mut rev_after: Option<PrincipalId> = None;
            loop {
                let rev_page = node
                    .read_reviews_in(request, &visibility, num, rev_after, page_size, Some(head))
                    .await
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::Pulls,
                        detail: err.to_string(),
                    })?;
                if let Some(rp) = &rev_page {
                    let next_revs = review_count.saturating_add(rp.reviews.len() as u64);
                    if next_revs > bounds.max_reviews {
                        return Err(AccountExportRefusal::BoundExceeded {
                            repository_id: repo_id,
                            part: ExportPartKind::Pulls,
                            bound: ExportBoundKind::MaxReviews,
                            limit: bounds.max_reviews,
                            observed: next_revs,
                        });
                    }
                    review_count = next_revs;
                }
                let raw_rev = archive_encoders::encode_pull_reviews_page_for_archive(
                    node,
                    num,
                    rev_after,
                    page_size,
                    Some(head),
                    rev_page.as_ref(),
                    bounds.max_page_bytes,
                )
                .map_err(|err| {
                    map_page_encode_error(repo_id, ExportPartKind::Pulls, bounds, err)
                })?;
                save_page(
                    "reviews",
                    Some(num.get()),
                    PullCursor::Principal(rev_after),
                    raw_rev,
                    budget,
                )?;
                match rev_page.and_then(|rp| rp.next_after) {
                    Some(next) => rev_after = Some(next),
                    None => break,
                }
            }

            // 3. Conversation comment pages for PR `num`.
            let mut comment_after: u64 = 0;
            loop {
                let c_page = node
                    .read_pull_request_comments_in(
                        request,
                        &visibility,
                        num,
                        comment_after,
                        page_size,
                        Some(head),
                    )
                    .await
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::Pulls,
                        detail: err.to_string(),
                    })?;
                if let Some(cp) = &c_page {
                    let next_comments = comment_count.saturating_add(cp.comments.len() as u64);
                    if next_comments > bounds.max_comments {
                        return Err(AccountExportRefusal::BoundExceeded {
                            repository_id: repo_id,
                            part: ExportPartKind::Pulls,
                            bound: ExportBoundKind::MaxComments,
                            limit: bounds.max_comments,
                            observed: next_comments,
                        });
                    }
                    comment_count = next_comments;
                }
                let mut live = || request.is_live();
                let raw_comments = archive_encoders::encode_pull_comments_page_for_archive(
                    node,
                    num,
                    comment_after,
                    page_size,
                    Some(head),
                    c_page.as_ref(),
                    bounds.max_page_bytes,
                    &mut live,
                )
                .map_err(|err| {
                    map_page_encode_error(repo_id, ExportPartKind::Pulls, bounds, err)
                })?;
                save_page(
                    "comments",
                    Some(num.get()),
                    PullCursor::Num(comment_after),
                    raw_comments,
                    budget,
                )?;
                match c_page.and_then(|cp| cp.next_after) {
                    Some(next) => comment_after = next,
                    None => break,
                }
            }
        }
        match page.next_after {
            Some(next) => list_after = next,
            None => break,
        }
    }

    let head = pinned_head.ok_or_else(|| AccountExportRefusal::Source {
        repository_id: repo_id,
        part: ExportPartKind::Pulls,
        detail: "missing snapshot head after PR walk".to_owned(),
    })?;
    let snapshot_token = format_snapshot_token(head);
    let mut manifest = String::new();
    let _ = write!(
        manifest,
        concat!(
            "{{\"schema\":{},\"href\":{},\"tenant_id\":{},\"repository_id\":{},",
            "\"repository_incarnation\":{},\"object_format\":{},\"snapshot_token\":{},",
            "\"source_head\":{},\"page_size\":{},\"pull_count\":{},\"review_count\":{},",
            "\"comment_count\":{},\"data_bytes\":{},\"pages\":["
        ),
        json_quote_ecma262(PULL_ARCHIVE_SCHEMA),
        json_quote_ecma262(&href),
        json_quote_ecma262(&node.tenant_id.to_string()),
        json_quote_ecma262(&repo_id.to_string()),
        json_quote_ecma262(&node.repository_incarnation_id().to_string()),
        json_quote_ecma262(node.object_format.as_str()),
        json_quote_ecma262(&snapshot_token),
        json_quote_ecma262(&head.to_string()),
        page_size,
        pull_count,
        review_count,
        comment_count,
        data_bytes,
    );
    for (idx, (kind, number, cursor, sha, len)) in descriptors.iter().enumerate() {
        if idx != 0 {
            manifest.push(',');
        }
        let num_str = number.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let cursor_str = match cursor {
            PullCursor::Num(n) => n.to_string(),
            PullCursor::Principal(None) => "null".to_owned(),
            PullCursor::Principal(Some(p)) => json_quote_ecma262(&p.to_string()),
        };
        let _ = write!(
            manifest,
            "{{\"kind\":{},\"number\":{},\"cursor\":{},\"sha256\":{},\"bytes\":{}}}",
            json_quote_ecma262(kind),
            num_str,
            cursor_str,
            json_quote_ecma262(&hex_32(sha)),
            len,
        );
    }
    manifest.push_str("]}\n");

    let manifest_bytes = manifest.into_bytes();
    let manifest_len = manifest_bytes.len() as u64;
    if manifest_len > bounds.max_pull_manifest_bytes as u64 {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Pulls,
            bound: ExportBoundKind::MaxPageBytes,
            limit: bounds.max_pull_manifest_bytes as u64,
            observed: manifest_len,
        });
    }
    let total_part_bytes = data_bytes.saturating_add(manifest_len);
    if total_part_bytes > bounds.max_part_bytes {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Pulls,
            bound: ExportBoundKind::MaxPartBytes,
            limit: bounds.max_part_bytes,
            observed: total_part_bytes,
        });
    }
    budget.charge(repo_id, ExportPartKind::Pulls, manifest_len)?;

    let (archive_sha256, archive_len) =
        write_new_private_file(&part_dir.join("archive.json"), &manifest_bytes)?;
    let root_rel = format!("{part_rel}/archive.json");
    files.push(ExportedFileEntry {
        path: root_rel.clone(),
        byte_length: archive_len,
        sha256: archive_sha256,
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(ExportPartManifest {
        part: ExportPartKind::Pulls,
        schema: PULL_ARCHIVE_SCHEMA.to_owned(),
        snapshot: head.to_string(),
        snapshot_token,
        records: pull_count,
        bytes_out: total_part_bytes,
        root_file: Some(root_rel),
        root_sha256: Some(archive_sha256),
        files,
    })
}

/// Export standalone discussions (`frankengit-discussion-read-archive-v1`),
/// matching `scripts/archive_native_discussions.mjs` page order and canonical
/// ECMA-262 JSON format byte-for-byte.
pub async fn export_discussions_part_in(
    node: &OneNode,
    request: &NodeRequestContext,
    repo_dir: &Path,
    repo_rel: &str,
    route: &str,
    url_prefix: &str,
    page_size: u16,
    bounds: &AccountExportBounds,
    budget: &mut ExportByteBudget,
) -> Result<ExportPartManifest, AccountExportRefusal> {
    let repo_id = node.repository_id;
    let href = build_archive_href(url_prefix, route, "/ui/discussions/")?;
    let part_dir = repo_dir.join("discussions");
    create_private_subdir(&part_dir)?;
    let part_rel = format!("{repo_rel}/discussions");

    let mut pinned_head: Option<RepositoryAuthorityHeadId> = None;
    let mut discussion_count: u64 = 0;
    let mut event_count: u64 = 0;
    let mut data_bytes: u64 = 0;
    let mut files: Vec<ExportedFileEntry> = Vec::new();
    let mut descriptors: Vec<(Option<u64>, u64, [u8; 32], u64)> = Vec::new();

    let mut save_page = |number: Option<u64>,
                         cursor: u64,
                         raw_json: String,
                         budget: &mut ExportByteBudget|
     -> Result<(), AccountExportRefusal> {
        let next_pages = (descriptors.len() as u64).saturating_add(1);
        if next_pages > bounds.max_pages_per_part {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                bound: ExportBoundKind::MaxPagesPerPart,
                limit: bounds.max_pages_per_part,
                observed: next_pages,
            });
        }
        let canonical = canonicalize_json_ecma262(&raw_json).map_err(|detail| {
            AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                detail,
            }
        })?;
        let page_len = canonical.len() as u64;
        if page_len > bounds.max_page_bytes as u64 {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                bound: ExportBoundKind::MaxPageBytes,
                limit: bounds.max_page_bytes as u64,
                observed: page_len,
            });
        }
        let next_part_bytes = data_bytes.saturating_add(page_len);
        if next_part_bytes > bounds.max_part_bytes {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                bound: ExportBoundKind::MaxPartBytes,
                limit: bounds.max_part_bytes,
                observed: next_part_bytes,
            });
        }
        budget.charge(repo_id, ExportPartKind::Discussions, page_len)?;
        let fname = archive_page_filename(descriptors.len());
        let (sha256, written_len) = write_new_private_file(&part_dir.join(&fname), &canonical)?;
        data_bytes = next_part_bytes;
        descriptors.push((number, cursor, sha256, written_len));
        files.push(ExportedFileEntry {
            path: format!("{part_rel}/{fname}"),
            byte_length: written_len,
            sha256,
        });
        Ok(())
    };

    let mut list_after: u64 = 0;
    loop {
        let page = node
            .read_discussions_in(request, list_after, page_size, pinned_head)
            .await
            .map_err(|err| AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                detail: err.to_string(),
            })?;
        let head = match pinned_head {
            Some(expected) => {
                if page.source_head != expected {
                    return Err(AccountExportRefusal::SnapshotMoved {
                        repository_id: repo_id,
                        part: ExportPartKind::Discussions,
                    });
                }
                expected
            }
            None => {
                pinned_head = Some(page.source_head);
                page.source_head
            }
        };
        let next_discussions = discussion_count.saturating_add(page.discussions.len() as u64);
        if next_discussions > bounds.max_discussions {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::Discussions,
                bound: ExportBoundKind::MaxDiscussions,
                limit: bounds.max_discussions,
                observed: next_discussions,
            });
        }
        discussion_count = next_discussions;
        let raw_list = archive_encoders::encode_discussion_list_page_for_archive(
            node,
            list_after,
            page_size,
            Some(head),
            &page,
            bounds.max_page_bytes,
        )
        .map_err(|err| map_page_encode_error(repo_id, ExportPartKind::Discussions, bounds, err))?;
        save_page(None, list_after, raw_list, budget)?;

        for row in &page.discussions {
            let num = row.number;
            let mut after_ver: u64 = 0;
            loop {
                let hist = node
                    .read_discussion_history_in(request, num, after_ver, page_size, Some(head))
                    .await
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::Discussions,
                        detail: err.to_string(),
                    })?;
                let next_events = event_count.saturating_add(hist.events.len() as u64);
                if next_events > bounds.max_events {
                    return Err(AccountExportRefusal::BoundExceeded {
                        repository_id: repo_id,
                        part: ExportPartKind::Discussions,
                        bound: ExportBoundKind::MaxEvents,
                        limit: bounds.max_events,
                        observed: next_events,
                    });
                }
                event_count = next_events;
                let raw_hist = archive_encoders::encode_discussion_history_page_for_archive(
                    node,
                    num,
                    after_ver,
                    page_size,
                    Some(head),
                    &hist,
                    bounds.max_page_bytes,
                )
                .map_err(|err| {
                    map_page_encode_error(repo_id, ExportPartKind::Discussions, bounds, err)
                })?;
                save_page(Some(num.get()), after_ver, raw_hist, budget)?;
                match hist.next_after {
                    Some(next) => after_ver = next,
                    None => break,
                }
            }
        }
        match page.next_after {
            Some(next) => list_after = next,
            None => break,
        }
    }

    let head = pinned_head.ok_or_else(|| AccountExportRefusal::Source {
        repository_id: repo_id,
        part: ExportPartKind::Discussions,
        detail: "missing snapshot head after discussion walk".to_owned(),
    })?;
    let snapshot_token = format_snapshot_token(head);
    let mut manifest = String::new();
    let _ = write!(
        manifest,
        concat!(
            "{{\"schema\":{},\"href\":{},\"tenant_id\":{},\"repository_id\":{},",
            "\"snapshot_token\":{},\"source_head\":{},\"page_size\":{},",
            "\"discussion_count\":{},\"event_count\":{},\"data_bytes\":{},\"pages\":["
        ),
        json_quote_ecma262(DISCUSSION_ARCHIVE_SCHEMA),
        json_quote_ecma262(&href),
        json_quote_ecma262(&node.tenant_id.to_string()),
        json_quote_ecma262(&repo_id.to_string()),
        json_quote_ecma262(&snapshot_token),
        json_quote_ecma262(&head.to_string()),
        page_size,
        discussion_count,
        event_count,
        data_bytes,
    );
    for (idx, (number, cursor, sha, len)) in descriptors.iter().enumerate() {
        if idx != 0 {
            manifest.push(',');
        }
        let num_str = number.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let _ = write!(
            manifest,
            "[{},{},{},{}]",
            num_str,
            cursor,
            json_quote_ecma262(&hex_32(sha)),
            len,
        );
    }
    manifest.push_str("]}\n");

    let manifest_bytes = manifest.into_bytes();
    let manifest_len = manifest_bytes.len() as u64;
    if manifest_len > bounds.max_page_bytes as u64 {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Discussions,
            bound: ExportBoundKind::MaxPageBytes,
            limit: bounds.max_page_bytes as u64,
            observed: manifest_len,
        });
    }
    let total_part_bytes = data_bytes.saturating_add(manifest_len);
    if total_part_bytes > bounds.max_part_bytes {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::Discussions,
            bound: ExportBoundKind::MaxPartBytes,
            limit: bounds.max_part_bytes,
            observed: total_part_bytes,
        });
    }
    budget.charge(repo_id, ExportPartKind::Discussions, manifest_len)?;

    let (archive_sha256, archive_len) =
        write_new_private_file(&part_dir.join("archive.json"), &manifest_bytes)?;
    let root_rel = format!("{part_rel}/archive.json");
    files.push(ExportedFileEntry {
        path: root_rel.clone(),
        byte_length: archive_len,
        sha256: archive_sha256,
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(ExportPartManifest {
        part: ExportPartKind::Discussions,
        schema: DISCUSSION_ARCHIVE_SCHEMA.to_owned(),
        snapshot: head.to_string(),
        snapshot_token,
        records: discussion_count,
        bytes_out: total_part_bytes,
        root_file: Some(root_rel),
        root_sha256: Some(archive_sha256),
        files,
    })
}

/// Export live release and attachment records plus verified payload custody
/// (`frankengit.forge-records-sidecar.v1`) at ONE single authenticated
/// `RepositoryAuthorityHead`.
pub async fn export_releases_attachments_part_in(
    node: &OneNode,
    request: &NodeRequestContext,
    repo_dir: &Path,
    repo_rel: &str,
    bounds: &AccountExportBounds,
    budget: &mut ExportByteBudget,
    timeout: Duration,
) -> Result<ExportPartManifest, AccountExportRefusal> {
    let repo_id = node.repository_id;
    admits_read(node.cell_state(), ReadMode::Current).map_err(AccountExportRefusal::Cell)?;
    let selected = node
        .materialize_admission_in(request)
        .await
        .map_err(|err| AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            detail: err.to_string(),
        })?;
    let basis = selected.basis();
    let hidden_refs = &selected.snapshot().hidden_refs;
    let head = basis.id();
    let all_releases: Vec<_> =
        releases::read_all_at(&node.authority, request.authority(), basis, &|| {
            !request.is_live()
        })
        .await
        .map_err(|err| AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            detail: err.to_string(),
        })?
        .into_iter()
        .filter(|rel| !hidden_refs.hides(rel.tag_name.as_bytes()))
        .collect();
    let raw_attachments =
        attachments::read_all_at(&node.authority, request.authority(), basis, &|| {
            !request.is_live()
        })
        .await
        .map_err(|err| AccountExportRefusal::Source {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            detail: err.to_string(),
        })?;
    let mut pr_visibility_cache = BTreeMap::new();
    let mut all_attachments = Vec::with_capacity(raw_attachments.len());
    for att in raw_attachments {
        if node
            .is_attachment_visible_at_in(
                request,
                basis,
                hidden_refs,
                &att,
                &mut pr_visibility_cache,
            )
            .await
            .map_err(|err| AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::ReleasesAttachments,
                detail: err.to_string(),
            })?
        {
            all_attachments.push(att);
        }
    }
    let totals = compute_custody_totals(&all_releases, &all_attachments);

    if totals.live_releases > bounds.max_releases {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            bound: ExportBoundKind::MaxReleases,
            limit: bounds.max_releases,
            observed: totals.live_releases,
        });
    }
    if totals.live_attachments > bounds.max_attachments {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            bound: ExportBoundKind::MaxAttachments,
            limit: bounds.max_attachments,
            observed: totals.live_attachments,
        });
    }

    let part_dir = repo_dir.join("releases_attachments");
    let assets_dir = part_dir.join("assets");
    let rel_assets_dir = assets_dir.join("releases");
    let att_assets_dir = assets_dir.join("attachments");
    create_private_subdir(&part_dir)?;
    create_private_subdir(&assets_dir)?;
    create_private_subdir(&rel_assets_dir)?;
    create_private_subdir(&att_assets_dir)?;
    let part_rel = format!("{repo_rel}/releases_attachments");

    let live_check = || request.is_live();
    let mut part_bytes: u64 = 0;
    let mut files: Vec<ExportedFileEntry> = Vec::new();

    #[cfg(unix)]
    let release_store = ForgeCustodyStore::open_if_present(
        node.storage_root(),
        node.tenant_id,
        repo_id,
        node.repository_incarnation_id(),
        CustodyDomain::ReleaseAsset,
        HARD_MAX_CUSTODY_BYTES,
    )
    .map_err(|err| AccountExportRefusal::Source {
        repository_id: repo_id,
        part: ExportPartKind::ReleasesAttachments,
        detail: err.to_string(),
    })?;

    let mut seen_release_digests = BTreeSet::new();
    for rel in all_releases.iter().filter(|r| r.is_live()) {
        for asset in &rel.assets {
            if !seen_release_digests.insert(asset.sha256) {
                continue;
            }
            let next_part_bytes = part_bytes.saturating_add(asset.byte_length);
            if next_part_bytes > bounds.max_part_bytes {
                return Err(AccountExportRefusal::BoundExceeded {
                    repository_id: repo_id,
                    part: ExportPartKind::ReleasesAttachments,
                    bound: ExportBoundKind::MaxPartBytes,
                    limit: bounds.max_part_bytes,
                    observed: next_part_bytes,
                });
            }
            budget.charge(
                repo_id,
                ExportPartKind::ReleasesAttachments,
                asset.byte_length,
            )?;
            let digest_hex = hex_32(&asset.sha256);
            let dest = rel_assets_dir.join(&digest_hex);
            #[cfg(unix)]
            {
                let store = release_store
                    .as_ref()
                    .ok_or_else(|| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::ReleasesAttachments,
                        detail: format!("missing release custody store for asset {digest_hex}"),
                    })?;
                store
                    .export_verified_to_file(
                        asset.sha256,
                        asset.byte_length,
                        &dest,
                        false,
                        timeout,
                        &live_check,
                    )
                    .map_err(|err| AccountExportRefusal::Source {
                        repository_id: repo_id,
                        part: ExportPartKind::ReleasesAttachments,
                        detail: err.to_string(),
                    })?;
            }
            #[cfg(not(unix))]
            {
                let _ = (dest, timeout, &live_check);
                return Err(AccountExportRefusal::Source {
                    repository_id: repo_id,
                    part: ExportPartKind::ReleasesAttachments,
                    detail: "release asset custody requires Unix".to_owned(),
                });
            }
            part_bytes = next_part_bytes;
            files.push(ExportedFileEntry {
                path: format!("{part_rel}/assets/releases/{digest_hex}"),
                byte_length: asset.byte_length,
                sha256: asset.sha256,
            });
        }
    }

    #[cfg(unix)]
    let attachment_store = ForgeCustodyStore::open_if_present(
        node.storage_root(),
        node.tenant_id,
        repo_id,
        node.repository_incarnation_id(),
        CustodyDomain::Attachment,
        HARD_MAX_CUSTODY_BYTES,
    )
    .map_err(|err| AccountExportRefusal::Source {
        repository_id: repo_id,
        part: ExportPartKind::ReleasesAttachments,
        detail: err.to_string(),
    })?;

    let mut seen_att_digests = BTreeSet::new();
    for att in all_attachments.iter().filter(|a| a.is_live()) {
        if !seen_att_digests.insert(att.sha256) {
            continue;
        }
        let next_part_bytes = part_bytes.saturating_add(att.byte_length);
        if next_part_bytes > bounds.max_part_bytes {
            return Err(AccountExportRefusal::BoundExceeded {
                repository_id: repo_id,
                part: ExportPartKind::ReleasesAttachments,
                bound: ExportBoundKind::MaxPartBytes,
                limit: bounds.max_part_bytes,
                observed: next_part_bytes,
            });
        }
        budget.charge(
            repo_id,
            ExportPartKind::ReleasesAttachments,
            att.byte_length,
        )?;
        let digest_hex = hex_32(&att.sha256);
        let dest = att_assets_dir.join(&digest_hex);
        #[cfg(unix)]
        {
            let store = attachment_store
                .as_ref()
                .ok_or_else(|| AccountExportRefusal::Source {
                    repository_id: repo_id,
                    part: ExportPartKind::ReleasesAttachments,
                    detail: format!("missing attachment custody store for attachment {digest_hex}"),
                })?;
            store
                .export_verified_to_file(
                    att.sha256,
                    att.byte_length,
                    &dest,
                    false,
                    timeout,
                    &live_check,
                )
                .map_err(|err| AccountExportRefusal::Source {
                    repository_id: repo_id,
                    part: ExportPartKind::ReleasesAttachments,
                    detail: err.to_string(),
                })?;
        }
        #[cfg(not(unix))]
        {
            let _ = (dest, timeout, &live_check);
            return Err(AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::ReleasesAttachments,
                detail: "attachment custody requires Unix".to_owned(),
            });
        }
        part_bytes = next_part_bytes;
        files.push(ExportedFileEntry {
            path: format!("{part_rel}/assets/attachments/{digest_hex}"),
            byte_length: att.byte_length,
            sha256: att.sha256,
        });
    }

    let sidecar_raw = render_sidecar_json(
        &sidecar_hex_16(node.tenant_id.as_bytes()),
        &sidecar_hex_16(repo_id.as_bytes()),
        &all_releases,
        &all_attachments,
        &totals,
    );
    let sidecar_bytes = sidecar_raw.into_bytes();
    let sidecar_len = sidecar_bytes.len() as u64;
    let total_part_bytes = part_bytes.saturating_add(sidecar_len);
    if total_part_bytes > bounds.max_part_bytes {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: repo_id,
            part: ExportPartKind::ReleasesAttachments,
            bound: ExportBoundKind::MaxPartBytes,
            limit: bounds.max_part_bytes,
            observed: total_part_bytes,
        });
    }
    budget.charge(repo_id, ExportPartKind::ReleasesAttachments, sidecar_len)?;

    let (sidecar_sha256, written_len) =
        write_new_private_file(&part_dir.join("sidecar.json"), &sidecar_bytes)?;
    let root_rel = format!("{part_rel}/sidecar.json");
    files.push(ExportedFileEntry {
        path: root_rel.clone(),
        byte_length: written_len,
        sha256: sidecar_sha256,
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(ExportPartManifest {
        part: ExportPartKind::ReleasesAttachments,
        schema: crate::releases_attachments::RECORDS_SIDECAR_SCHEMA.to_owned(),
        snapshot: head.to_string(),
        snapshot_token: format_snapshot_token(head),
        records: totals.live_releases.saturating_add(totals.live_attachments),
        bytes_out: total_part_bytes,
        root_file: Some(root_rel),
        root_sha256: Some(sidecar_sha256),
        files,
    })
}

fn map_page_encode_error(
    repository_id: RepositoryId,
    part: ExportPartKind,
    bounds: &AccountExportBounds,
    err: archive_encoders::ApiError,
) -> AccountExportRefusal {
    let msg = format!("{err:?}");
    if msg.contains("too_large") || msg.contains("PayloadTooLarge") {
        AccountExportRefusal::BoundExceeded {
            repository_id,
            part,
            bound: ExportBoundKind::MaxPageBytes,
            limit: bounds.max_page_bytes as u64,
            observed: (bounds.max_page_bytes as u64).saturating_add(1),
        }
    } else if msg.contains("snapshot_moved") {
        AccountExportRefusal::SnapshotMoved {
            repository_id,
            part,
        }
    } else {
        AccountExportRefusal::Source {
            repository_id,
            part,
            detail: msg,
        }
    }
}
