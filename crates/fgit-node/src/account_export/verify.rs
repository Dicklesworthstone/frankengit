//! Fresh-node re-import verifier for account exports (`frankengit-epic-zy8q.41`).
//!
//! Imports an exported directory into freshly initialized `OneNode` instance(s)
//! and verifies:
//! - offline manifest custody, file set completeness, byte lengths, and SHA-256s;
//! - Git refs byte-for-byte against the exported Git bundle header;
//! - milestones, issues (with labels, assignees, milestone membership, locked,
//!   state, and ordered comments), pull requests (with exact refs/tips, labels,
//!   state, ordered comments, and archived review observations), discussions
//!   (with state, locked, and ordered comments), and releases + release assets +
//!   attachments (including verified custody payload SHA-256s) field-by-field.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::sha256_digest;
use fgit_forge::event::discussion::{
    DiscussionAction, DiscussionCommand, DiscussionEdit, DiscussionState,
};
use fgit_forge::event::issue::{IssueAction, IssueCommand, IssueEdit, IssueState};
use fgit_forge::event::milestone::{
    MilestoneAction, MilestoneCommand, MilestoneEdit, MilestoneState,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::pull_request_comment::PullRequestCommentCommand;
use fgit_forge::event::pull_request_labels::PullRequestLabelsCommand;
use fgit_forge::{
    AggregateVersion, DiscussionNumber, ExpectedVersion, ForgeEventPayload, IssueNumber,
    MilestoneNumber, PullRequestNumber,
};
use fgit_pack::full_bundle::{FullBundleHeader, FullBundleLimits};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId};
use fgit_wire::visibility::RefVisibility;

use crate::releases_attachments::sidecar::parse_sidecar_json;
use crate::{
    AuthenticatedReceiveSession, GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig,
    NodeRequestContext, OneNode, StreamBundleImportQuery,
};

use super::format::{
    JsonValue, archive_page_filename, hex_32, parse_json, verify_manifest_files_offline,
};
use super::{
    AccountExportBounds, AccountExportVerifyRefusal, DISCUSSION_ARCHIVE_SCHEMA,
    ExportRepositoryManifest, ISSUE_ARCHIVE_SCHEMA_V2, PULL_ARCHIVE_SCHEMA, git_limits,
};

/// Per-repository verification summary returned by [`verify_account_export_by_reimport_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRepositoryReimport {
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub refs_verified: u64,
    pub milestones_verified: u64,
    pub issues_verified: u64,
    pub issue_comments_verified: u64,
    pub pull_requests_verified: u64,
    pub pull_reviews_observed: u64,
    pub pull_comments_verified: u64,
    pub discussions_verified: u64,
    pub discussion_comments_verified: u64,
    pub releases_verified: u64,
    pub release_assets_verified: u64,
    pub attachments_verified: u64,
}

/// Complete verification summary returned by [`verify_account_export_by_reimport_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountExportVerificationReceipt {
    pub manifest_sha256: [u8; 32],
    pub account_number: u64,
    pub total_files_verified: u64,
    pub total_bytes_verified: u64,
    pub repositories: Vec<VerifiedRepositoryReimport>,
}

/// Verify an exported account directory offline AND by re-importing every
/// repository into a fresh `OneNode` under `fresh_storage_root`, comparing refs
/// byte-for-byte and every forge record field-by-field.
pub fn verify_account_export_by_reimport(
    export_dir: &Path,
    expected_manifest_sha256: Option<[u8; 32]>,
    fresh_storage_root: &Path,
    import_principal: PrincipalId,
    idempotency_prefix: &str,
    limits: AdmissionLimits,
    repository_timeout: Option<GitDaemonSessionTimeout>,
) -> Result<AccountExportVerificationReceipt, AccountExportVerifyRefusal> {
    if idempotency_prefix.is_empty() || idempotency_prefix.len() > 64 {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "idempotency_prefix must be 1..=64 bytes".to_owned(),
        ));
    }
    let (manifest, manifest_sha256) =
        verify_manifest_files_offline(export_dir, expected_manifest_sha256)?;

    let mut verified_repos = Vec::with_capacity(manifest.repositories.len());
    for repo in &manifest.repositories {
        let repo_storage = fresh_storage_root.join(repo.repository_id.to_string());
        if let Err(err) = fs::create_dir_all(&repo_storage) {
            return Err(AccountExportVerifyRefusal::Io {
                operation: "create_fresh_repo_storage",
                detail: err.to_string(),
            });
        }
        let cfg = NodeConfig::new(repo_storage, manifest.tenant_id, repo.repository_id)
            .with_object_format(repo.object_format)
            .with_bundle_import_blob_limit(git_limits::size(
                AccountExportBounds::default().max_git_content_bytes,
            ));
        let (mut fresh_node, _) =
            OneNode::init(cfg).map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "init",
                detail: err.to_string(),
            })?;
        fresh_node
            .bring_into_service_at_current_head()
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "bring_into_service",
                detail: err.to_string(),
            })?;

        let result = verify_single_repository_in_node(
            &fresh_node,
            export_dir,
            repo,
            import_principal,
            idempotency_prefix,
            limits,
            repository_timeout,
        );
        let close_res = fresh_node.shutdown();
        let verified = result?;
        close_res.map_err(|err| AccountExportVerifyRefusal::ImportFailed {
            repository_id: repo.repository_id,
            part: "shutdown",
            detail: err.to_string(),
        })?;
        verified_repos.push(verified);
    }

    Ok(AccountExportVerificationReceipt {
        manifest_sha256,
        account_number: manifest.account_number,
        total_files_verified: manifest.total_files,
        total_bytes_verified: manifest.total_bytes,
        repositories: verified_repos,
    })
}

fn verify_single_repository_in_node(
    node: &OneNode,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
    repository_timeout: Option<GitDaemonSessionTimeout>,
) -> Result<VerifiedRepositoryReimport, AccountExportVerifyRefusal> {
    // As in the export: one allowance for all parts of this repository.
    let allowed = repository_timeout
        .unwrap_or(node.git_daemon_session_timeout)
        .duration();
    let started = Instant::now();
    let request = node.command_request_context(repository_timeout);
    let verified = node.runtime().block_on(async {
        let refs_verified = verify_and_reimport_git(
            node,
            &request,
            export_dir,
            repo,
            principal,
            idem_prefix,
            limits,
            allowed,
        )
        .await?;
        let (milestones_verified, issues_verified, issue_comments_verified) =
            verify_and_reimport_issues_v2(
                node,
                &request,
                export_dir,
                repo,
                principal,
                idem_prefix,
                limits,
            )
            .await?;
        let (pull_requests_verified, pull_reviews_observed, pull_comments_verified) =
            verify_and_reimport_pulls(
                node,
                &request,
                export_dir,
                repo,
                principal,
                idem_prefix,
                limits,
            )
            .await?;
        let (discussions_verified, discussion_comments_verified) = verify_and_reimport_discussions(
            node,
            &request,
            export_dir,
            repo,
            principal,
            idem_prefix,
            limits,
        )
        .await?;
        let (releases_verified, release_assets_verified, attachments_verified) =
            verify_and_reimport_releases_attachments(
                node,
                &request,
                export_dir,
                repo,
                principal,
                idem_prefix,
                limits,
            )
            .await?;

        Ok(VerifiedRepositoryReimport {
            repository_id: repo.repository_id,
            object_format: repo.object_format,
            refs_verified,
            milestones_verified,
            issues_verified,
            issue_comments_verified,
            pull_requests_verified,
            pull_reviews_observed,
            pull_comments_verified,
            discussions_verified,
            discussion_comments_verified,
            releases_verified,
            release_assets_verified,
            attachments_verified,
        })
    });
    verified.map_err(|error| match error {
        AccountExportVerifyRefusal::ImportFailed {
            repository_id,
            part,
            ..
        } if started.elapsed() >= allowed => AccountExportVerifyRefusal::TimeExpired {
            repository_id,
            part,
            allowed,
        },
        other => other,
    })
}

fn make_session(
    principal: PrincipalId,
    idem: &str,
) -> Result<LoopbackReceiveSession, AccountExportVerifyRefusal> {
    let key = IdempotencyKey::new(idem.as_bytes().to_vec()).map_err(|_| {
        AccountExportVerifyRefusal::InvalidManifest(format!("invalid idempotency key {idem:?}"))
    })?;
    Ok(LoopbackReceiveSession::Authenticated(
        AuthenticatedReceiveSession::new(principal, key),
    ))
}

async fn verify_and_reimport_git(
    node: &OneNode,
    request: &NodeRequestContext,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
    allowed: Duration,
) -> Result<u64, AccountExportVerifyRefusal> {
    let visibility = RefVisibility::new();
    let Some(rel_bundle) = &repo.git.root_file else {
        if repo.git.records != 0 {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "git",
                detail: format!(
                    "empty git part declared {} records without git.bundle",
                    repo.git.records
                ),
            });
        }
        let imported = read_all_refs(node, request, &visibility, repo.repository_id).await?;
        if !imported.is_empty() {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "git",
                detail: format!("expected 0 refs, observed {}", imported.len()),
            });
        }
        return Ok(0);
    };

    let bundle_path = export_dir.join(rel_bundle);
    let mut expected_refs: BTreeMap<RefName, GitOid> = BTreeMap::new();
    {
        let file = File::open(&bundle_path).map_err(|err| AccountExportVerifyRefusal::Io {
            operation: "open_git_bundle_header",
            detail: err.to_string(),
        })?;
        let mut reader = BufReader::new(file);
        let mut bundle_limits = FullBundleLimits::default();
        let file_len = fs::metadata(&bundle_path)
            .map(|m| usize::try_from(m.len()).unwrap_or(usize::MAX))
            .unwrap_or(bundle_limits.max_bundle_bytes);
        bundle_limits.max_bundle_bytes = bundle_limits
            .max_bundle_bytes
            .max(file_len.saturating_add(1));
        // The manifest says how many refs there are; HEAD is one more record.
        bundle_limits.max_references = git_limits::size(repo.git.records).saturating_add(1);
        bundle_limits.max_header_bytes = git_limits::header_bytes(repo.git.records);
        let mut live = || request.is_live();
        let header =
            FullBundleHeader::read(&mut reader, bundle_limits, &mut live).map_err(|err| {
                AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "git",
                    detail: format!("parse git.bundle header: {err}"),
                }
            })?;
        for r in header.references() {
            expected_refs.insert(r.name().clone(), *r.target());
        }
    }

    let mut import_file =
        File::open(&bundle_path).map_err(|err| AccountExportVerifyRefusal::Io {
            operation: "open_git_bundle_import",
            detail: err.to_string(),
        })?;
    let session = make_session(principal, &format!("{idem_prefix}:git-bundle"))?;
    // What the export writes with its own default bounds can be imported here.
    let bounds = AccountExportBounds::default();
    let mut query = StreamBundleImportQuery {
        timeout: allowed.min(git_limits::LONGEST_STREAM),
        ..StreamBundleImportQuery::default()
    };
    query.limits.pack.max_total_expanded_bytes = git_limits::size(bounds.max_git_content_bytes);
    query.limits.max_streamed_blob_bytes = git_limits::size(bounds.max_git_content_bytes);
    query.limits.graph.max_payload_bytes = bounds.max_git_content_bytes;
    query.limits.pack.max_index_entries = git_limits::size(bounds.max_git_objects);
    query.limits.pack.max_entries = git_limits::count(bounds.max_git_objects);
    query.limits.pack.max_delta_work = query.limits.pack.ample_delta_work();
    query.limits.graph.max_objects = git_limits::size(bounds.max_git_objects);
    query.limits.graph.max_edges = git_limits::size(bounds.max_git_links);
    // The import itself refuses more refs than one transaction can create.
    query.limits.envelope.max_references = git_limits::size(repo.git.records).saturating_add(1);
    query.limits.envelope.max_header_bytes = git_limits::header_bytes(repo.git.records);
    let file_len = fs::metadata(&bundle_path)
        .map(|m| usize::try_from(m.len()).unwrap_or(usize::MAX))
        .unwrap_or(0);
    if file_len > query.limits.envelope.max_bundle_bytes {
        query.limits.envelope.max_bundle_bytes = file_len.saturating_add(1);
    }
    if file_len > query.limits.pack.max_input_bytes {
        query.limits.pack.max_input_bytes = file_len.saturating_add(1);
    }
    let admitted = node
        .import_full_git_bundle_reader_durable_in(
            request,
            &session,
            &mut import_file,
            query,
            limits,
        )
        .await
        .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
            repository_id: repo.repository_id,
            part: "git",
            detail: err.to_string(),
        })?;
    for cmd in &admitted.commands {
        match cmd.terminal.outcome {
            DecisionOutcome::Committed { .. } => {}
            DecisionOutcome::Refused { code, .. } => {
                return Err(AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "git",
                    detail: format!("git bundle import refused: {code:?}"),
                });
            }
        }
    }

    let imported_refs = read_all_refs(node, request, &visibility, repo.repository_id).await?;
    if imported_refs != expected_refs {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "git",
            detail: format!(
                "ref map mismatch after re-import: expected {} refs, got {} refs",
                expected_refs.len(),
                imported_refs.len()
            ),
        });
    }
    if imported_refs.len() as u64 != repo.git.records {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "git",
            detail: format!(
                "manifest git record count {} != verified refs {}",
                repo.git.records,
                imported_refs.len()
            ),
        });
    }
    Ok(imported_refs.len() as u64)
}

async fn read_all_refs(
    node: &OneNode,
    request: &NodeRequestContext,
    visibility: &RefVisibility,
    repository_id: RepositoryId,
) -> Result<BTreeMap<RefName, GitOid>, AccountExportVerifyRefusal> {
    let mut out = BTreeMap::new();
    let mut pinned = None;
    let mut after = None;
    loop {
        let (head, page, next) = node
            .list_refs_in(request, visibility, after.as_ref(), 100, pinned)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id,
                part: "git",
                detail: err.to_string(),
            })?;
        pinned = Some(head);
        for (name, oid) in page {
            out.insert(name, oid);
        }
        match next {
            Some(cursor) => after = Some(cursor),
            None => return Ok(out),
        }
    }
}

struct ArchivedMilestone {
    title: String,
    body: String,
    due_at: Option<u64>,
    state: String,
    open_issues: u64,
    closed_issues: u64,
    events: Vec<JsonValue>,
}

struct ArchivedIssue {
    title: String,
    body: String,
    labels: Vec<String>,
    assignees: Vec<PrincipalId>,
    state: String,
    locked: bool,
    milestone: Option<u64>,
    comments_count: u64,
    events: Vec<JsonValue>,
}

async fn verify_and_reimport_issues_v2(
    node: &OneNode,
    request: &NodeRequestContext,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
) -> Result<(u64, u64, u64), AccountExportVerifyRefusal> {
    let root_rel = repo.issues.root_file.as_deref().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("issues part missing root_file".into())
    })?;
    let archive_path = export_dir.join(root_rel);
    let archive_dir = archive_path.parent().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("invalid issues archive path".into())
    })?;
    let archive_json = read_json_file(&archive_path)?;
    let archive_obj = archive_json.as_object().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("issues archive.json must be object".into())
    })?;
    if archive_obj.get("schema").and_then(JsonValue::as_str) != Some(ISSUE_ARCHIVE_SCHEMA_V2) {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "issues archive.json schema must be frankengit-issue-read-archive-v2".into(),
        ));
    }
    let pages = archive_obj
        .get("pages")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("issues archive missing pages".into())
        })?;

    let mut milestones: BTreeMap<u64, ArchivedMilestone> = BTreeMap::new();
    let mut issues: BTreeMap<u64, ArchivedIssue> = BTreeMap::new();

    for idx in 0..pages.len() {
        let page = read_json_file(&archive_dir.join(archive_page_filename(idx)))?;
        let obj = page.as_object().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("issue archive page must be object".into())
        })?;
        match obj.get("type").and_then(JsonValue::as_str) {
            Some("milestone_page") => {
                let rows = obj
                    .get("milestones")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "missing milestones array".into(),
                        )
                    })?;
                for row in rows {
                    let r = row.as_object().ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "milestone row must be object".into(),
                        )
                    })?;
                    let number = get_u64(r, "number")?;
                    milestones.insert(
                        number,
                        ArchivedMilestone {
                            title: get_str(r, "title")?.to_owned(),
                            body: get_str(r, "body")?.to_owned(),
                            due_at: get_opt_u64(r, "due_at")?,
                            state: get_str(r, "state")?.to_owned(),
                            open_issues: get_u64(r, "open_issues")?,
                            closed_issues: get_u64(r, "closed_issues")?,
                            events: Vec::new(),
                        },
                    );
                }
            }
            Some("milestone_history") => {
                let ms_obj = obj
                    .get("milestone")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "milestone_history missing milestone".into(),
                        )
                    })?;
                let num = get_u64(ms_obj, "number")?;
                let evs = obj
                    .get("events")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "milestone_history missing events".into(),
                        )
                    })?;
                if let Some(m) = milestones.get_mut(&num) {
                    m.events.extend(evs.iter().cloned());
                }
            }
            Some("issue_page") => {
                let rows = obj
                    .get("issues")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest("missing issues array".into())
                    })?;
                for row in rows {
                    let r = row.as_object().ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "issue row must be object".into(),
                        )
                    })?;
                    let number = get_u64(r, "number")?;
                    let labels = get_str_vec(r, "labels")?;
                    let assignees_raw = get_str_vec(r, "assignees")?;
                    let mut assignees = Vec::with_capacity(assignees_raw.len());
                    for a in assignees_raw {
                        assignees.push(PrincipalId::from_hex(&a).map_err(|_| {
                            AccountExportVerifyRefusal::InvalidManifest(format!(
                                "invalid assignee principal {a:?}"
                            ))
                        })?);
                    }
                    issues.insert(
                        number,
                        ArchivedIssue {
                            title: get_str(r, "title")?.to_owned(),
                            body: get_str(r, "body")?.to_owned(),
                            labels,
                            assignees,
                            state: get_str(r, "state")?.to_owned(),
                            locked: get_bool(r, "locked")?,
                            milestone: get_opt_u64(r, "milestone")?,
                            comments_count: get_u64(r, "comments")?,
                            events: Vec::new(),
                        },
                    );
                }
            }
            Some("issue_history") => {
                let is_obj = obj
                    .get("issue")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "issue_history missing issue".into(),
                        )
                    })?;
                let num = get_u64(is_obj, "number")?;
                let evs = obj
                    .get("events")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "issue_history missing events".into(),
                        )
                    })?;
                if let Some(i) = issues.get_mut(&num) {
                    i.events.extend(evs.iter().cloned());
                }
            }
            other => {
                return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                    "unexpected issue archive page type {other:?}"
                )));
            }
        }
    }

    // 1. Open all milestones (keeping them open while issue memberships replay).
    let mut milestone_versions: BTreeMap<u64, AggregateVersion> = BTreeMap::new();
    for (num, ms) in &milestones {
        let m_num = MilestoneNumber::try_new(*num).ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("milestone number must be >= 1".into())
        })?;
        let mut current_ver: u64 = 0;
        let mut is_open = false;
        for (step, ev) in ms.events.iter().enumerate() {
            let ev_obj = ev.as_object().ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest("milestone event must be object".into())
            })?;
            let action_obj = ev_obj
                .get("action")
                .and_then(JsonValue::as_object)
                .ok_or_else(|| {
                    AccountExportVerifyRefusal::InvalidManifest(
                        "milestone event missing action".into(),
                    )
                })?;
            let name = get_str(action_obj, "name")?;
            let action = match name {
                "open" => {
                    is_open = true;
                    MilestoneAction::Open {
                        title: get_str(action_obj, "title")?.to_owned(),
                        body: get_str(action_obj, "body")?.to_owned(),
                        due_at: get_opt_u64(action_obj, "due_at")?,
                    }
                }
                "edit" => {
                    let title = action_obj
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned);
                    let body = action_obj
                        .get("body")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned);
                    let due_at = action_obj
                        .get("due_at")
                        .map(|v| if v.is_null() { None } else { v.as_u64() });
                    MilestoneAction::Edit(MilestoneEdit {
                        title,
                        body,
                        due_at,
                    })
                }
                "close" | "reopen" => {
                    // Final open/closed state is applied after issue milestone membership.
                    continue;
                }
                other => {
                    return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                        "unsupported milestone action {other:?}"
                    )));
                }
            };
            let expected_version = if current_ver == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(current_ver).ok_or_else(
                    || {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "invalid milestone version".into(),
                        )
                    },
                )?)
            };
            let cmd = MilestoneCommand {
                number: m_num,
                expected_version,
                action,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:ms:{num}:{step}"))?;
            let (_, term) = node
                .admit_milestone_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "issues",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "issues", &term.outcome)?;
            current_ver = current_ver.saturating_add(1);
        }
        if !is_open || current_ver == 0 {
            return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "milestone {num} missing open event"
            )));
        }
        milestone_versions.insert(
            *num,
            AggregateVersion::try_new(current_ver).ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest("invalid milestone version".into())
            })?,
        );
    }

    // 2. Replay all issues and their complete histories.
    let mut expected_issue_comments: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut total_issue_comments: u64 = 0;
    for (num, issue) in &issues {
        let i_num = IssueNumber::try_new(*num).ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("issue number must be >= 1".into())
        })?;
        let mut current_ver: u64 = 0;
        let mut comment_bodies = Vec::new();
        for (step, ev) in issue.events.iter().enumerate() {
            let ev_obj = ev.as_object().ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest("issue event must be object".into())
            })?;
            let action_obj = ev_obj
                .get("action")
                .and_then(JsonValue::as_object)
                .ok_or_else(|| {
                    AccountExportVerifyRefusal::InvalidManifest("issue event missing action".into())
                })?;
            let name = get_str(action_obj, "name")?;
            let action = match name {
                "open" => IssueAction::Open {
                    title: get_str(action_obj, "title")?.to_owned(),
                    body: get_str(action_obj, "body")?.to_owned(),
                    labels: get_str_vec(action_obj, "labels")?,
                },
                "edit" => IssueAction::Edit(IssueEdit {
                    title: action_obj
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned),
                    body: action_obj
                        .get("body")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned),
                    labels: if action_obj.contains_key("labels") {
                        Some(get_str_vec(action_obj, "labels")?)
                    } else {
                        None
                    },
                }),
                "add-labels" => {
                    let current = node
                        .read_issue_history_in(request, i_num, 0, 1, None)
                        .await
                        .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                            repository_id: repo.repository_id,
                            part: "issues",
                            detail: err.to_string(),
                        })?;
                    let mut merged = current.issue.map(|i| i.labels).unwrap_or_default();
                    for label in get_str_vec(action_obj, "labels")? {
                        if !merged.contains(&label) {
                            merged.push(label);
                        }
                    }
                    merged.sort();
                    IssueAction::Edit(IssueEdit {
                        title: None,
                        body: None,
                        labels: Some(merged),
                    })
                }
                "comment" => {
                    let body = get_str(action_obj, "body")?.to_owned();
                    comment_bodies.push(body.clone());
                    total_issue_comments = total_issue_comments.saturating_add(1);
                    IssueAction::Comment { body }
                }
                "close" => IssueAction::Close,
                "reopen" => IssueAction::Reopen,
                "lock" => IssueAction::Lock,
                "unlock" => IssueAction::Unlock,
                "assign" => {
                    let mut list = Vec::new();
                    for a in get_str_vec(action_obj, "assignees")? {
                        list.push(PrincipalId::from_hex(&a).map_err(|_| {
                            AccountExportVerifyRefusal::InvalidManifest("invalid assignee".into())
                        })?);
                    }
                    IssueAction::Assign { assignees: list }
                }
                "unassign" => {
                    let mut list = Vec::new();
                    for a in get_str_vec(action_obj, "assignees")? {
                        list.push(PrincipalId::from_hex(&a).map_err(|_| {
                            AccountExportVerifyRefusal::InvalidManifest("invalid assignee".into())
                        })?);
                    }
                    IssueAction::Unassign { assignees: list }
                }
                "set-milestone" => {
                    let target_ms = get_u64(action_obj, "milestone")?;
                    let m_num = MilestoneNumber::try_new(target_ms).ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest("invalid milestone ref".into())
                    })?;
                    let dest_ver = *milestone_versions.get(&target_ms).ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(format!(
                            "issue {num} references unknown milestone {target_ms}"
                        ))
                    })?;
                    IssueAction::SetMilestone {
                        milestone: m_num,
                        expected_milestone_version: dest_ver,
                    }
                }
                "clear-milestone" => IssueAction::ClearMilestone,
                other => {
                    return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                        "unsupported issue action {other:?}"
                    )));
                }
            };
            let expected_version = if current_ver == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(current_ver).ok_or_else(
                    || AccountExportVerifyRefusal::InvalidManifest("invalid issue version".into()),
                )?)
            };
            let cmd = IssueCommand {
                number: i_num,
                expected_version,
                action,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:iss:{num}:{step}"))?;
            let (_, term) = node
                .admit_issue_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "issues",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "issues", &term.outcome)?;
            current_ver = current_ver.saturating_add(1);
        }
        expected_issue_comments.insert(*num, comment_bodies);
    }

    // 3. Apply final closed state to source-closed milestones.
    for (num, ms) in &milestones {
        if ms.state == "closed" {
            let m_num = MilestoneNumber::try_new(*num).ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest("invalid milestone number".into())
            })?;
            let ver = milestone_versions[num];
            let cmd = MilestoneCommand {
                number: m_num,
                expected_version: ExpectedVersion::Exactly(ver),
                action: MilestoneAction::Close,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:ms-close:{num}"))?;
            let (_, term) = node
                .admit_milestone_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "issues",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "issues", &term.outcome)?;
        }
    }

    // 4. Read back milestones & issues from fresh node and verify FIELD-BY-FIELD.
    let mut imported_milestones = BTreeMap::new();
    let mut ms_after = 0;
    let mut pinned = None;
    loop {
        let page = node
            .read_milestones_in(request, ms_after, 100, pinned)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "issues",
                detail: err.to_string(),
            })?;
        pinned = Some(page.source_head);
        for row in page.milestones {
            imported_milestones.insert(row.milestone.number.get(), row);
        }
        match page.next_after {
            Some(next) => ms_after = next,
            None => break,
        }
    }
    if imported_milestones.len() != milestones.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "issues",
            detail: format!(
                "milestone count mismatch: expected {}, got {}",
                milestones.len(),
                imported_milestones.len()
            ),
        });
    }
    for (num, exp) in &milestones {
        let got = imported_milestones.get(num).ok_or_else(|| {
            AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "issues",
                detail: format!("missing re-imported milestone #{num}"),
            }
        })?;
        let got_state = match got.milestone.state {
            MilestoneState::Open => "open",
            MilestoneState::Closed => "closed",
        };
        if got.milestone.title != exp.title
            || got.milestone.body != exp.body
            || got.milestone.due_at != exp.due_at
            || got_state != exp.state
            || got.open_issues != exp.open_issues
            || got.closed_issues != exp.closed_issues
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "issues",
                detail: format!("milestone #{num} field mismatch after re-import"),
            });
        }
    }

    let mut imported_issues = BTreeMap::new();
    let mut is_after = 0;
    let mut is_pinned = None;
    loop {
        let page = node
            .read_issues_in(request, is_after, 100, is_pinned)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "issues",
                detail: err.to_string(),
            })?;
        is_pinned = Some(page.source_head);
        for row in page.issues {
            imported_issues.insert(row.number.get(), row);
        }
        match page.next_after {
            Some(next) => is_after = next,
            None => break,
        }
    }
    if imported_issues.len() != issues.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "issues",
            detail: format!(
                "issue count mismatch: expected {}, got {}",
                issues.len(),
                imported_issues.len()
            ),
        });
    }
    for (num, exp) in &issues {
        let got = imported_issues.get(num).ok_or_else(|| {
            AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "issues",
                detail: format!("missing re-imported issue #{num}"),
            }
        })?;
        let got_state = match got.state {
            IssueState::Open => "open",
            IssueState::Closed => "closed",
        };
        let got_milestone = got.milestone.map(|m| m.get());
        if got.title != exp.title
            || got.body != exp.body
            || got.labels != exp.labels
            || got.assignees != exp.assignees
            || got_state != exp.state
            || got.locked != exp.locked
            || got_milestone != exp.milestone
            || got.comments != exp.comments_count
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "issues",
                detail: format!("issue #{num} field mismatch after re-import"),
            });
        }
        // Verify ordered comment bodies match byte-for-byte.
        let i_num = IssueNumber::try_new(*num).expect("validated");
        let mut got_comments = Vec::new();
        let mut after_v = 0;
        let mut h_pin = None;
        loop {
            let hp = node
                .read_issue_history_in(request, i_num, after_v, 100, h_pin)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "issues",
                    detail: err.to_string(),
                })?;
            h_pin = Some(hp.source_head);
            for ev in hp.events {
                if let ForgeEventPayload::IssueChangedNative(change) = ev.payload
                    && let IssueAction::Comment { body } = change.action
                {
                    got_comments.push(body);
                }
            }
            match hp.next_after {
                Some(next) => after_v = next,
                None => break,
            }
        }
        if got_comments != expected_issue_comments[num] {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "issues",
                detail: format!("issue #{num} comments mismatch after re-import"),
            });
        }
    }

    Ok((
        milestones.len() as u64,
        issues.len() as u64,
        total_issue_comments,
    ))
}

struct ArchivedPull {
    state: String,
    source_ref: RefName,
    target_ref: RefName,
    source_tip: GitOid,
    target_tip: GitOid,
    title: String,
    body: String,
    labels: Vec<String>,
    reviews: Vec<ArchivedReview>,
    comments: Vec<String>,
}

struct ArchivedReview {
    reviewer: String,
    decision: String,
    version: u64,
    reason: String,
}

async fn verify_and_reimport_pulls(
    node: &OneNode,
    request: &NodeRequestContext,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
) -> Result<(u64, u64, u64), AccountExportVerifyRefusal> {
    let root_rel = repo.pulls.root_file.as_deref().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("pulls part missing root_file".into())
    })?;
    let archive_path = export_dir.join(root_rel);
    let archive_dir = archive_path.parent().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("invalid pulls archive path".into())
    })?;
    let archive_json = read_json_file(&archive_path)?;
    let archive_obj = archive_json.as_object().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("pulls archive.json must be object".into())
    })?;
    if archive_obj.get("schema").and_then(JsonValue::as_str) != Some(PULL_ARCHIVE_SCHEMA) {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "pulls archive.json schema must be frankengit-pull-read-archive-v1".into(),
        ));
    }
    let pages = archive_obj
        .get("pages")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("pulls archive missing pages".into())
        })?;

    let mut pulls: BTreeMap<u64, ArchivedPull> = BTreeMap::new();
    let mut reviews_total: u64 = 0;
    let mut comments_total: u64 = 0;

    for idx in 0..pages.len() {
        let page = read_json_file(&archive_dir.join(archive_page_filename(idx)))?;
        let obj = page.as_object().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("pull archive page must be object".into())
        })?;
        match obj.get("type").and_then(JsonValue::as_str) {
            Some("pull_request_page") => {
                let rows = obj
                    .get("pull_requests")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "missing pull_requests array".into(),
                        )
                    })?;
                for row in rows {
                    let r = row.as_object().ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "pull row must be object".into(),
                        )
                    })?;
                    let number = get_u64(r, "number")?;
                    let state = get_str(r, "state")?.to_owned();
                    let labels = get_str_vec(r, "labels")?;
                    if let Some(data_obj) = r.get("data").and_then(JsonValue::as_object) {
                        let source_ref = parse_hex_ref(get_str(data_obj, "source_ref_hex")?)?;
                        let target_ref = parse_hex_ref(get_str(data_obj, "target_ref_hex")?)?;
                        let source_tip =
                            parse_git_oid(get_str(data_obj, "source_tip")?, repo.object_format)?;
                        let target_tip =
                            parse_git_oid(get_str(data_obj, "target_tip")?, repo.object_format)?;
                        pulls.insert(
                            number,
                            ArchivedPull {
                                state,
                                source_ref,
                                target_ref,
                                source_tip,
                                target_tip,
                                title: get_str(data_obj, "title")?.to_owned(),
                                body: get_str(data_obj, "body")?.to_owned(),
                                labels,
                                reviews: Vec::new(),
                                comments: Vec::new(),
                            },
                        );
                    }
                }
            }
            Some("pull_request") => {}
            Some("review_page") => {
                let num = get_u64(obj, "number")?;
                let rows = obj
                    .get("reviews")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "review_page missing reviews".into(),
                        )
                    })?;
                if let Some(pr) = pulls.get_mut(&num) {
                    for row in rows {
                        let r = row.as_object().ok_or_else(|| {
                            AccountExportVerifyRefusal::InvalidManifest(
                                "review row must be object".into(),
                            )
                        })?;
                        pr.reviews.push(ArchivedReview {
                            reviewer: get_str(r, "reviewer")?.to_owned(),
                            decision: get_str(r, "decision")?.to_owned(),
                            version: get_u64(r, "version")?,
                            reason: get_str(r, "reason")?.to_owned(),
                        });
                        reviews_total = reviews_total.saturating_add(1);
                    }
                }
            }
            Some("pull_request_comments") => {
                let num = get_u64(obj, "number")?;
                let rows = obj
                    .get("comments")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "comments page missing comments".into(),
                        )
                    })?;
                if let Some(pr) = pulls.get_mut(&num) {
                    for row in rows {
                        let r = row.as_object().ok_or_else(|| {
                            AccountExportVerifyRefusal::InvalidManifest(
                                "comment row must be object".into(),
                            )
                        })?;
                        pr.comments.push(get_str(r, "body")?.to_owned());
                        comments_total = comments_total.saturating_add(1);
                    }
                }
            }
            other => {
                return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                    "unexpected pull archive page type {other:?}"
                )));
            }
        }
    }

    // Re-import every PR, its labels, its comments, and attributed review
    // observations (without fabricating destination merge approvals).
    let mut expected_all_comments: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (num, pr) in &pulls {
        let p_num = PullRequestNumber::try_new(*num).ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("PR number must be >= 1".into())
        })?;
        let data = PullRequestData {
            source_ref: pr.source_ref.clone(),
            target_ref: pr.target_ref.clone(),
            source_tip: pr.source_tip,
            target_tip: pr.target_tip,
            title: pr.title.clone(),
            body: pr.body.clone(),
        };
        let open_cmd = PullRequestCommand {
            number: p_num,
            expected_version: ExpectedVersion::NewStream,
            action: PullRequestAction::Open,
            data: data.clone(),
        };
        let sess = make_session(principal, &format!("{idem_prefix}:pr-open:{num}"))?;
        let (_, term) = node
            .admit_pull_request_durable_in(request, &sess, &open_cmd, limits)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: err.to_string(),
            })?;
        require_committed(repo.repository_id, "pulls", &term.outcome)?;

        if !pr.labels.is_empty() {
            let lbl_cmd = PullRequestLabelsCommand {
                number: p_num,
                expected_version: ExpectedVersion::NewStream,
                labels: pr.labels.clone(),
            };
            let sess = make_session(principal, &format!("{idem_prefix}:pr-labels:{num}"))?;
            let (_, term) = node
                .admit_pull_request_labels_durable_in(request, &sess, &lbl_cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "pulls",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "pulls", &term.outcome)?;
        }

        let mut all_comments = Vec::with_capacity(pr.comments.len() + pr.reviews.len());
        let mut comment_ver: u64 = 0;
        for (idx, body) in pr.comments.iter().enumerate() {
            let expected_version = if comment_ver == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(comment_ver).expect("nonzero"))
            };
            let cmd = PullRequestCommentCommand {
                number: p_num,
                expected_version,
                body: body.clone(),
                anchor: None,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:pr-c:{num}:{idx}"))?;
            let (_, term) = node
                .admit_pull_request_comment_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "pulls",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "pulls", &term.outcome)?;
            comment_ver = comment_ver.saturating_add(1);
            all_comments.push(body.clone());
        }
        // Preserve archived review observations as labelled provenance comments
        // so review history is retained while never granting destination merge approval.
        for (idx, rev) in pr.reviews.iter().enumerate() {
            let expected_version = if comment_ver == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(comment_ver).expect("nonzero"))
            };
            let note = format!(
                "[archived-review reviewer={} decision={} version={}] {}",
                rev.reviewer, rev.decision, rev.version, rev.reason
            );
            let cmd = PullRequestCommentCommand {
                number: p_num,
                expected_version,
                body: note.clone(),
                anchor: None,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:pr-rev:{num}:{idx}"))?;
            let (_, term) = node
                .admit_pull_request_comment_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "pulls",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "pulls", &term.outcome)?;
            comment_ver = comment_ver.saturating_add(1);
            all_comments.push(note);
        }
        expected_all_comments.insert(*num, all_comments);

        if pr.state == "closed" || pr.state == "merged" {
            let close_cmd = PullRequestCommand {
                number: p_num,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: PullRequestAction::Close,
                data,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:pr-close:{num}"))?;
            let (_, term) = node
                .admit_pull_request_durable_in(request, &sess, &close_cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "pulls",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "pulls", &term.outcome)?;
        }
    }

    // Read back PRs and comments from fresh node and compare FIELD-BY-FIELD.
    let visibility = RefVisibility::new();
    let mut imported_pulls = BTreeMap::new();
    let mut after = 0;
    let mut pinned = None;
    loop {
        let page = node
            .read_pull_requests_in(request, &visibility, after, 100, pinned)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: err.to_string(),
            })?;
        pinned = Some(page.source_head);
        for row in page.pull_requests {
            imported_pulls.insert(row.number.get(), row);
        }
        match page.next_after {
            Some(next) => after = next,
            None => break,
        }
    }
    if imported_pulls.len() != pulls.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "pulls",
            detail: format!(
                "pull request count mismatch: expected {}, got {}",
                pulls.len(),
                imported_pulls.len()
            ),
        });
    }
    for (num, exp) in &pulls {
        let got = imported_pulls.get(num).ok_or_else(|| {
            AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: format!("missing re-imported PR #{num}"),
            }
        })?;
        let Some(got_data) = &got.data else {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: format!("re-imported PR #{num} missing metadata"),
            });
        };
        let got_closed = matches!(
            &got.event.payload,
            ForgeEventPayload::PullRequestChangedNative(c) if c.action == PullRequestAction::Close
        );
        let exp_closed = exp.state == "closed" || exp.state == "merged";
        if got_data.source_ref != exp.source_ref
            || got_data.target_ref != exp.target_ref
            || got_data.source_tip != exp.source_tip
            || got_data.target_tip != exp.target_tip
            || got_data.title != exp.title
            || got_data.body != exp.body
            || got.labels != exp.labels
            || got_closed != exp_closed
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: format!("PR #{num} field mismatch after re-import"),
            });
        }
        let p_num = PullRequestNumber::try_new(*num).expect("validated");
        let mut got_comments = Vec::new();
        let mut c_after = 0;
        let mut c_pin = None;
        loop {
            let cp = node
                .read_pull_request_comments_in(request, &visibility, p_num, c_after, 100, c_pin)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "pulls",
                    detail: err.to_string(),
                })?;
            let Some(cp) = cp else { break };
            c_pin = Some(cp.source_head);
            for row in cp.comments {
                got_comments.push(row.body);
            }
            match cp.next_after {
                Some(next) => c_after = next,
                None => break,
            }
        }
        if got_comments != expected_all_comments[num] {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: format!("PR #{num} comments/review observations mismatch after re-import"),
            });
        }
        // Verify no fabricated destination merge approvals exist.
        let revs = node
            .read_reviews_in(request, &visibility, p_num, None, 100, None)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: err.to_string(),
            })?;
        if revs.is_some_and(|rp| !rp.reviews.is_empty()) {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "pulls",
                detail: format!("PR #{num} unexpectedly synthesized destination review approvals"),
            });
        }
    }

    Ok((pulls.len() as u64, reviews_total, comments_total))
}

struct ArchivedDiscussion {
    title: String,
    body: String,
    state: String,
    locked: bool,
    comments_count: u64,
    events: Vec<JsonValue>,
}

async fn verify_and_reimport_discussions(
    node: &OneNode,
    request: &NodeRequestContext,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
) -> Result<(u64, u64), AccountExportVerifyRefusal> {
    let root_rel = repo.discussions.root_file.as_deref().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("discussions part missing root_file".into())
    })?;
    let archive_path = export_dir.join(root_rel);
    let archive_dir = archive_path.parent().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("invalid discussions archive path".into())
    })?;
    let archive_json = read_json_file(&archive_path)?;
    let archive_obj = archive_json.as_object().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(
            "discussions archive.json must be object".into(),
        )
    })?;
    if archive_obj.get("schema").and_then(JsonValue::as_str) != Some(DISCUSSION_ARCHIVE_SCHEMA) {
        return Err(AccountExportVerifyRefusal::InvalidManifest(
            "discussions archive.json schema must be frankengit-discussion-read-archive-v1".into(),
        ));
    }
    let pages = archive_obj
        .get("pages")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("discussions archive missing pages".into())
        })?;

    let mut discussions: BTreeMap<u64, ArchivedDiscussion> = BTreeMap::new();
    for idx in 0..pages.len() {
        let page = read_json_file(&archive_dir.join(archive_page_filename(idx)))?;
        let obj = page.as_object().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("discussion page must be object".into())
        })?;
        match obj.get("type").and_then(JsonValue::as_str) {
            Some("discussion_page") => {
                let rows = obj
                    .get("discussions")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "missing discussions array".into(),
                        )
                    })?;
                for row in rows {
                    let r = row.as_object().ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "discussion row must be object".into(),
                        )
                    })?;
                    let number = get_u64(r, "number")?;
                    discussions.insert(
                        number,
                        ArchivedDiscussion {
                            title: get_str(r, "title")?.to_owned(),
                            body: get_str(r, "body")?.to_owned(),
                            state: get_str(r, "state")?.to_owned(),
                            locked: get_bool(r, "locked")?,
                            comments_count: get_u64(r, "comments")?,
                            events: Vec::new(),
                        },
                    );
                }
            }
            Some("discussion_history") => {
                let d_obj = obj
                    .get("discussion")
                    .and_then(JsonValue::as_object)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "discussion_history missing discussion".into(),
                        )
                    })?;
                let num = get_u64(d_obj, "number")?;
                let evs = obj
                    .get("events")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        AccountExportVerifyRefusal::InvalidManifest(
                            "discussion_history missing events".into(),
                        )
                    })?;
                if let Some(d) = discussions.get_mut(&num) {
                    d.events.extend(evs.iter().cloned());
                }
            }
            other => {
                return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                    "unexpected discussion archive page type {other:?}"
                )));
            }
        }
    }

    let mut expected_comments: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut total_comments: u64 = 0;
    for (num, disc) in &discussions {
        let d_num = DiscussionNumber::try_new(*num).ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest("discussion number must be >= 1".into())
        })?;
        let mut current_ver: u64 = 0;
        let mut comment_bodies = Vec::new();
        for (step, ev) in disc.events.iter().enumerate() {
            let ev_obj = ev.as_object().ok_or_else(|| {
                AccountExportVerifyRefusal::InvalidManifest(
                    "discussion event must be object".into(),
                )
            })?;
            let action_obj = ev_obj
                .get("action")
                .and_then(JsonValue::as_object)
                .ok_or_else(|| {
                    AccountExportVerifyRefusal::InvalidManifest(
                        "discussion event missing action".into(),
                    )
                })?;
            let name = get_str(action_obj, "name")?;
            let action = match name {
                "open" => DiscussionAction::Open {
                    title: get_str(action_obj, "title")?.to_owned(),
                    body: get_str(action_obj, "body")?.to_owned(),
                },
                "edit" => DiscussionAction::Edit(DiscussionEdit {
                    title: action_obj
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned),
                    body: action_obj
                        .get("body")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned),
                }),
                "comment" => {
                    let body = get_str(action_obj, "body")?.to_owned();
                    comment_bodies.push(body.clone());
                    total_comments = total_comments.saturating_add(1);
                    DiscussionAction::Comment { body }
                }
                "close" => DiscussionAction::Close,
                "reopen" => DiscussionAction::Reopen,
                "lock" => DiscussionAction::Lock,
                "unlock" => DiscussionAction::Unlock,
                other => {
                    return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                        "unsupported discussion action {other:?}"
                    )));
                }
            };
            let expected_version = if current_ver == 0 {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::try_new(current_ver).expect("nonzero"))
            };
            let cmd = DiscussionCommand {
                number: d_num,
                expected_version,
                action,
            };
            let sess = make_session(principal, &format!("{idem_prefix}:disc:{num}:{step}"))?;
            let (_, term) = node
                .admit_discussion_durable_in(request, &sess, &cmd, limits)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "discussions",
                    detail: err.to_string(),
                })?;
            require_committed(repo.repository_id, "discussions", &term.outcome)?;
            current_ver = current_ver.saturating_add(1);
        }
        expected_comments.insert(*num, comment_bodies);
    }

    let mut imported_discussions = BTreeMap::new();
    let mut after = 0;
    let mut pinned = None;
    loop {
        let page = node
            .read_discussions_in(request, after, 100, pinned)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                repository_id: repo.repository_id,
                part: "discussions",
                detail: err.to_string(),
            })?;
        pinned = Some(page.source_head);
        for row in page.discussions {
            imported_discussions.insert(row.number.get(), row);
        }
        match page.next_after {
            Some(next) => after = next,
            None => break,
        }
    }
    if imported_discussions.len() != discussions.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "discussions",
            detail: format!(
                "discussion count mismatch: expected {}, got {}",
                discussions.len(),
                imported_discussions.len()
            ),
        });
    }
    for (num, exp) in &discussions {
        let got = imported_discussions.get(num).ok_or_else(|| {
            AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "discussions",
                detail: format!("missing re-imported discussion #{num}"),
            }
        })?;
        let got_state = match got.state {
            DiscussionState::Open => "open",
            DiscussionState::Closed => "closed",
        };
        if got.title != exp.title
            || got.body != exp.body
            || got_state != exp.state
            || got.locked != exp.locked
            || got.comments != exp.comments_count
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "discussions",
                detail: format!("discussion #{num} field mismatch after re-import"),
            });
        }
        let d_num = DiscussionNumber::try_new(*num).expect("validated");
        let mut got_comments = Vec::new();
        let mut after_v = 0;
        let mut h_pin = None;
        loop {
            let hp = node
                .read_discussion_history_in(request, d_num, after_v, 100, h_pin)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
                    repository_id: repo.repository_id,
                    part: "discussions",
                    detail: err.to_string(),
                })?;
            h_pin = Some(hp.source_head);
            for ev in hp.events {
                if let ForgeEventPayload::DiscussionChangedNative(change) = ev.payload
                    && let DiscussionAction::Comment { body } = change.action
                {
                    got_comments.push(body);
                }
            }
            match hp.next_after {
                Some(next) => after_v = next,
                None => break,
            }
        }
        if got_comments != expected_comments[num] {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "discussions",
                detail: format!("discussion #{num} comments mismatch after re-import"),
            });
        }
    }

    Ok((discussions.len() as u64, total_comments))
}

async fn verify_and_reimport_releases_attachments(
    node: &OneNode,
    request: &NodeRequestContext,
    export_dir: &Path,
    repo: &ExportRepositoryManifest,
    principal: PrincipalId,
    idem_prefix: &str,
    limits: AdmissionLimits,
) -> Result<(u64, u64, u64), AccountExportVerifyRefusal> {
    let root_rel = repo
        .releases_attachments
        .root_file
        .as_deref()
        .ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest(
                "releases_attachments part missing root_file".into(),
            )
        })?;
    let sidecar_path = export_dir.join(root_rel);
    let sidecar_dir = sidecar_path.parent().ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest("invalid sidecar path".into())
    })?;
    let sidecar_bytes = fs::read(&sidecar_path).map_err(|err| AccountExportVerifyRefusal::Io {
        operation: "read_sidecar_json",
        detail: err.to_string(),
    })?;
    let expected = parse_sidecar_json(&sidecar_bytes).map_err(|err| {
        AccountExportVerifyRefusal::InvalidManifest(format!("parse sidecar.json: {err}"))
    })?;

    node.import_records_sidecar_in(
        request,
        principal,
        &format!("{idem_prefix}:sidecar"),
        sidecar_dir,
        limits,
    )
    .await
    .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
        repository_id: repo.repository_id,
        part: "releases_attachments",
        detail: err.to_string(),
    })?;

    let got_releases = node.list_releases_in(request, false).await.map_err(|err| {
        AccountExportVerifyRefusal::ImportFailed {
            repository_id: repo.repository_id,
            part: "releases_attachments",
            detail: err.to_string(),
        }
    })?;
    if got_releases.len() != expected.releases.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "releases_attachments",
            detail: format!(
                "release count mismatch: expected {}, got {}",
                expected.releases.len(),
                got_releases.len()
            ),
        });
    }
    let mut assets_verified: u64 = 0;
    for exp in &expected.releases {
        let got = got_releases
            .iter()
            .find(|r| r.number == exp.number)
            .ok_or_else(|| AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!("missing re-imported release #{}", exp.number.get()),
            })?;
        let mut exp_assets = exp.assets.clone();
        exp_assets.sort_by(|a, b| a.name.cmp(&b.name));
        let mut got_assets = got.assets.clone();
        got_assets.sort_by(|a, b| a.name.cmp(&b.name));
        if got.tag_name != exp.tag_name
            || got.name != exp.name
            || got.body != exp.body
            || got.draft != exp.draft
            || got.prerelease != exp.prerelease
            || got_assets != exp_assets
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!(
                    "release #{} field mismatch after re-import",
                    exp.number.get()
                ),
            });
        }
        for asset in &exp_assets {
            let (meta, bytes) = node
                .read_release_asset_bytes_in(request, exp.number, &asset.name)
                .await
                .map_err(|err| AccountExportVerifyRefusal::ComparisonMismatch {
                    repository_id: repo.repository_id,
                    part: "releases_attachments",
                    detail: format!(
                        "release #{} asset {:?} custody readback failed: {err}",
                        exp.number.get(),
                        asset.name
                    ),
                })?;
            if meta != *asset
                || bytes.len() as u64 != asset.byte_length
                || sha256_digest(&bytes) != asset.sha256
            {
                return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                    repository_id: repo.repository_id,
                    part: "releases_attachments",
                    detail: format!(
                        "release #{} asset {:?} payload mismatch (expected sha256 {})",
                        exp.number.get(),
                        asset.name,
                        hex_32(&asset.sha256)
                    ),
                });
            }
            assets_verified = assets_verified.saturating_add(1);
        }
    }

    let got_attachments = node
        .list_attachments_in(request, false)
        .await
        .map_err(|err| AccountExportVerifyRefusal::ImportFailed {
            repository_id: repo.repository_id,
            part: "releases_attachments",
            detail: err.to_string(),
        })?;
    if got_attachments.len() != expected.attachments.len() {
        return Err(AccountExportVerifyRefusal::ComparisonMismatch {
            repository_id: repo.repository_id,
            part: "releases_attachments",
            detail: format!(
                "attachment count mismatch: expected {}, got {}",
                expected.attachments.len(),
                got_attachments.len()
            ),
        });
    }
    for exp in &expected.attachments {
        let got = got_attachments
            .iter()
            .find(|a| a.number == exp.number)
            .ok_or_else(|| AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!("missing re-imported attachment #{}", exp.number.get()),
            })?;
        if got.target != exp.target
            || got.filename != exp.filename
            || got.media_type != exp.media_type
            || got.byte_length != exp.byte_length
            || got.sha256 != exp.sha256
        {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!(
                    "attachment #{} field mismatch after re-import",
                    exp.number.get()
                ),
            });
        }
        let (_, bytes) = node
            .read_attachment_bytes_in(request, exp.number)
            .await
            .map_err(|err| AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!(
                    "attachment #{} custody readback failed: {err}",
                    exp.number.get()
                ),
            })?;
        if bytes.len() as u64 != exp.byte_length || sha256_digest(&bytes) != exp.sha256 {
            return Err(AccountExportVerifyRefusal::ComparisonMismatch {
                repository_id: repo.repository_id,
                part: "releases_attachments",
                detail: format!(
                    "attachment #{} payload mismatch (expected sha256 {})",
                    exp.number.get(),
                    hex_32(&exp.sha256)
                ),
            });
        }
    }

    Ok((
        expected.releases.len() as u64,
        assets_verified,
        expected.attachments.len() as u64,
    ))
}

fn require_committed(
    repository_id: RepositoryId,
    part: &'static str,
    outcome: &DecisionOutcome,
) -> Result<(), AccountExportVerifyRefusal> {
    match outcome {
        DecisionOutcome::Committed { .. } => Ok(()),
        DecisionOutcome::Refused { code, .. } => Err(AccountExportVerifyRefusal::ImportFailed {
            repository_id,
            part,
            detail: format!("canonical admission refused re-import step: {code:?}"),
        }),
    }
}

fn read_json_file(path: &Path) -> Result<JsonValue, AccountExportVerifyRefusal> {
    let bytes = fs::read(path).map_err(|err| AccountExportVerifyRefusal::Io {
        operation: "read_archive_json",
        detail: err.to_string(),
    })?;
    parse_json(&bytes).map_err(AccountExportVerifyRefusal::InvalidManifest)
}

fn get_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, AccountExportVerifyRefusal> {
    obj.get(key).and_then(JsonValue::as_str).ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(format!("missing string {key:?}"))
    })
}

fn get_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<u64, AccountExportVerifyRefusal> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| AccountExportVerifyRefusal::InvalidManifest(format!("missing u64 {key:?}")))
}

fn get_opt_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<u64>, AccountExportVerifyRefusal> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Uint(n)) => Ok(Some(*n)),
        _ => Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "invalid optional u64 {key:?}"
        ))),
    }
}

fn get_bool(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<bool, AccountExportVerifyRefusal> {
    obj.get(key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| AccountExportVerifyRefusal::InvalidManifest(format!("missing bool {key:?}")))
}

fn get_str_vec(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, AccountExportVerifyRefusal> {
    let arr = obj.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
        AccountExportVerifyRefusal::InvalidManifest(format!("missing array {key:?}"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            AccountExportVerifyRefusal::InvalidManifest(format!("non-string item in {key:?}"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_hex_ref(hex: &str) -> Result<RefName, AccountExportVerifyRefusal> {
    let raw = hex.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(AccountExportVerifyRefusal::InvalidManifest(format!(
            "invalid ref_hex {hex:?}"
        )));
    }
    let decode_nibble = |byte: u8| -> Result<u8, AccountExportVerifyRefusal> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(AccountExportVerifyRefusal::InvalidManifest(format!(
                "invalid hex in ref_hex {hex:?}"
            ))),
        }
    };
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.as_chunks::<2>().0 {
        let hi = decode_nibble(chunk[0])?;
        let lo = decode_nibble(chunk[1])?;
        bytes.push((hi << 4) | lo);
    }
    RefName::try_new(&bytes).map_err(|_| {
        AccountExportVerifyRefusal::InvalidManifest("ref_hex did not form a valid RefName".into())
    })
}

fn parse_git_oid(
    hex: &str,
    format: GitHashAlgorithm,
) -> Result<GitOid, AccountExportVerifyRefusal> {
    GitOid::from_hex(format, hex).map_err(|_| {
        AccountExportVerifyRefusal::InvalidManifest(format!("invalid {format:?} git OID {hex:?}"))
    })
}

#[cfg(test)]
mod parse_hex_ref_tests {
    use super::{AccountExportVerifyRefusal, parse_hex_ref};

    #[test]
    fn parse_hex_ref_rejects_multibyte_utf8_and_signed_hex_with_permitted_twin() {
        for bad in ["a€", "éé", "+0+0", "616", ""] {
            assert!(
                matches!(
                    parse_hex_ref(bad),
                    Err(AccountExportVerifyRefusal::InvalidManifest(_))
                ),
                "expected InvalidManifest for {bad:?}"
            );
        }
        // Permitted twin: hex for "refs/heads/main".
        let main_hex = "726566732f68656164732f6d61696e";
        let parsed = parse_hex_ref(main_hex).expect("valid ref_hex must decode");
        assert_eq!(parsed.as_bytes(), b"refs/heads/main");
    }
}
