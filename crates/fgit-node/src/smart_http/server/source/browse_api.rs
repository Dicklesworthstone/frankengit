//! Scalable read-only Forge Source HTTP endpoints (`frankengit-sbmj`):
//! - `POST {repo}/api/v1/source/commit-diff`: bounded first-parent commit diff
//!   with explicit per-file and total line ceilings plus `paths_only=true` mode;
//! - `POST {repo}/api/v1/source/commit-diffs`: bounded batch first-parent commit
//!   diffs (up to 256 commits per request, shared authority + tree cache,
//!   in-batch `paths_only` fallback on oversized commits, commit-boundary pagination);
//! - `POST {repo}/api/v1/source/whole-tree`: bounded, cursor-paginated recursive
//!   whole-tree listing with blob sizes;
//! - `POST {repo}/api/v1/source/blobs`: bounded batch blob reader at a visible
//!   ref's tip (up to 256 paths per request, shared authority + tree cache,
//!   base64 payloads, blob-boundary byte-budget pagination);
//! - `POST {repo}/api/v1/source/last-changes`: bounded, window-paginated
//!   last-change-per-path calculation;
//! - `POST {repo}/api/v1/source/commit-range`: O(page) first-parent commit-range
//!   listing with authenticated continuations and optional exclusive stop commit.
//!
//! Every route is read-only (`is_mutation = false`), rejects transaction keys,
//! binds one visible ref and authority head, and never discloses hidden-ref or
//! arbitrary repository objects.

use std::collections::BTreeMap;
use std::io::Read;

use fgit_forge::history::HistoryError;
use fgit_forge::history::commit_range::{
    CommitRangeOptions, CommitRangeReport, DEFAULT_COMMIT_RANGE_LIMIT,
    DEFAULT_COMMIT_RANGE_METADATA_BYTES, MAX_COMMIT_RANGE_LIMIT, MAX_COMMIT_RANGE_METADATA_BYTES,
};
use fgit_forge::history::last_changes::{
    DEFAULT_LAST_CHANGES_LIMIT, DEFAULT_LAST_CHANGES_MAX_COMMITS,
    DEFAULT_LAST_CHANGES_MAX_RESOLVED, DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES, LastChangesOptions,
    LastChangesReport, MAX_LAST_CHANGES_LIMIT, MAX_LAST_CHANGES_MAX_COMMITS,
    MAX_LAST_CHANGES_MAX_RESOLVED, MAX_LAST_CHANGES_MAX_TREE_ENTRIES,
};
use fgit_forge::preparation::MergeSourceError;
use fgit_forge::review::{
    ChangeKind, CommitDiffLimits, CommitDiffOptions, CommitDiffReport,
    DEFAULT_COMMIT_DIFF_MAX_CHANGES, DEFAULT_COMMIT_DIFF_MAX_TEXT_FILES,
    DEFAULT_COMMIT_DIFF_MAX_TREE_ENTRIES, DEFAULT_MAX_FILE_LINES, DEFAULT_MAX_TOTAL_LINES,
    EntryIdentity, MAX_COMMIT_DIFF_CHANGES_CEILING, MAX_COMMIT_DIFF_TEXT_FILES_CEILING,
    MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING, MAX_FILE_LINES_CEILING, MAX_TOTAL_LINES_CEILING,
    ReviewContent, ReviewError, ReviewLimits, ReviewSpan, ReviewedEntry,
};
use fgit_forge::source_browse::{
    DEFAULT_WHOLE_TREE_LIMIT, DEFAULT_WHOLE_TREE_MAX_DEPTH, DEFAULT_WHOLE_TREE_MAX_ENTRIES,
    MAX_WHOLE_TREE_LIMIT, MAX_WHOLE_TREE_MAX_DEPTH, MAX_WHOLE_TREE_MAX_ENTRIES, WholeTreeError,
    WholeTreeOptions, WholeTreeReport,
};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId};
use fgit_wire::smart_http::{BodyFraming, HttpLimits, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::Status;
use super::super::issues::{
    ApiError, MAX_FORM_BYTES, Reply as JsonReply, parse_decimal, parse_form, parse_snapshot, quote,
    read_form, ref_fields,
};
use super::super::ref_field::required_reference;
use crate::smart_http::drive_request_while;
use crate::treefs_workspace::{
    BatchBlobOutcome, BatchCommitDiffEntry, CommitDiffsBatchOptions, CommitDiffsBatchReport,
    DEFAULT_BATCH_BLOB_MAX_BYTES, DEFAULT_BATCH_BLOBS_MAX_TOTAL_BYTES,
    DEFAULT_BATCH_COMMIT_DIFF_LINES, DEFAULT_BATCH_COMMIT_DIFF_OUTPUT_BYTES,
    MAX_BATCH_BLOB_BYTES_CEILING, MAX_BATCH_BLOBS, MAX_BATCH_BLOBS_TOTAL_BYTES_CEILING,
    MAX_BATCH_COMMIT_DIFF_LINES_CEILING, MAX_BATCH_COMMIT_DIFF_OUTPUT_BYTES_CEILING,
    MAX_BATCH_COMMIT_DIFFS, NodeBrowseApiRefusal, SourceBlobsOptions, SourceBlobsReport,
    SourceBrowseAnchor,
};
use crate::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, LoopbackReceiveSession, OneNode,
};

const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    CommitDiff,
    CommitDiffs,
    WholeTree,
    Blobs,
    LastChanges,
    CommitRange,
}

#[derive(Debug)]
pub(super) struct Request<'a> {
    pub(super) repository_route: &'a str,
    action: Action,
}

impl<'a> Request<'a> {
    pub(super) const fn requires_history_read(&self) -> bool {
        !matches!(self.action, Action::Blobs)
    }

    pub(super) fn parse(head: &Envelope<'a>) -> Result<Option<Self>, ApiError> {
        let (path, query) = head
            .target
            .split_once('?')
            .map_or((head.target, None), |(p, q)| (p, Some(q)));
        let Some((repository_route, action)) = path.split_once("/api/v1/source/") else {
            return Ok(None);
        };
        let action = match action {
            "commit-diff" => Action::CommitDiff,
            "commit-diffs" => Action::CommitDiffs,
            "whole-tree" => Action::WholeTree,
            "blobs" => Action::Blobs,
            "last-changes" => Action::LastChanges,
            "commit-range" => Action::CommitRange,
            _ => return Ok(None),
        };
        if repository_route.len() < 2
            || !repository_route.starts_with('/')
            || repository_route[1..].split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
        {
            return Err(ApiError::not_found());
        }
        if head.method != "POST" {
            return Err(ApiError::method());
        }
        if query.is_some() || head.body == BodyFraming::Empty || head.git_protocol.is_some() {
            return Err(ApiError::bad("invalid_source_browse_envelope"));
        }
        if !head.content_type.is_some_and(|media| {
            media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                || media.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=utf-8")
        }) {
            return Err(ApiError::media());
        }
        if matches!(head.body, BodyFraming::ContentLength(n) if n > MAX_FORM_BYTES as u64) {
            return Err(ApiError::too_large());
        }
        Ok(Some(Self {
            repository_route,
            action,
        }))
    }
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    framing: BodyFraming,
    reader: &mut impl Read,
    http: HttpLimits,
    maximum_response: u64,
) -> Result<JsonReply, ApiError> {
    if session.authenticated_session().is_none() {
        return Err(ApiError::new(Status::Unauthorized, "unauthorized"));
    }
    let raw = read_form(reader, framing, http)?;
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(MAX_REPLY_BYTES);
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = node.authenticated_session_request_context(&deadline, session);
    let mut live = || !deadline.expired() && context.is_live();
    let visibility = RefVisibility::new();

    let body = match request.action {
        Action::CommitDiff => {
            let cmd = parse_commit_diff(&raw, node.object_format)?;
            let report = drive_request_while(
                node,
                &context,
                node.read_commit_diff_in(
                    &context,
                    &cmd.anchor,
                    &visibility,
                    cmd.at_commit,
                    cmd.before_commit,
                    &cmd.options,
                ),
                &mut live,
            )
            .map_err(|error| {
                commit_diff_error(
                    error.is_snapshot_moved(),
                    error.is_version_moved(),
                    error.is_unavailable(),
                    error.review_error(),
                )
            })?;
            render_commit_diff(node, &report, maximum, &mut live)?
        }
        Action::CommitDiffs => {
            let cmd = parse_commit_diffs_batch(&raw, node.object_format)?;
            let report = drive_request_while(
                node,
                &context,
                node.read_commit_diffs_batch_in(&context, &cmd.anchor, &visibility, &cmd.options),
                &mut live,
            )
            .map_err(|error| {
                commit_diff_error(
                    error.is_snapshot_moved(),
                    error.is_version_moved(),
                    error.is_unavailable(),
                    error.review_error(),
                )
            })?;
            render_commit_diffs_batch(node, &report, maximum, &mut live)?
        }
        Action::WholeTree => {
            let cmd = parse_whole_tree(&raw, node.object_format)?;
            let report = drive_request_while(
                node,
                &context,
                node.read_whole_tree_in(
                    &context,
                    &cmd.anchor,
                    &visibility,
                    cmd.at_commit,
                    &cmd.options,
                ),
                &mut live,
            )
            .map_err(whole_tree_error)?;
            render_whole_tree(node, &report, maximum, &mut live)?
        }
        Action::Blobs => {
            let cmd = parse_blobs(&raw, node.object_format)?;
            let report = drive_request_while(
                node,
                &context,
                node.read_source_blobs_in(&context, &cmd.anchor, &visibility, &cmd.options),
                &mut live,
            )
            .map_err(whole_tree_error)?;
            render_source_blobs(node, &report, maximum, &mut live)?
        }
        Action::LastChanges => {
            let cmd = parse_last_changes(&raw, node.object_format)?;
            let (report, next_cursor) = drive_request_while(
                node,
                &context,
                node.read_last_changes_in(
                    &context,
                    &cmd.anchor,
                    &visibility,
                    cmd.start_commit,
                    cmd.cursor.as_deref(),
                    &cmd.options,
                ),
                &mut live,
            )
            .map_err(|error| {
                history_error(
                    error.is_snapshot_moved(),
                    error.is_unpinned_continuation(),
                    error.is_unavailable(),
                    error.history_error(),
                )
            })?;
            render_last_changes(node, &report, next_cursor.as_deref(), maximum, &mut live)?
        }
        Action::CommitRange => {
            let cmd = parse_commit_range(&raw, node.object_format)?;
            let (report, next_cursor) = drive_request_while(
                node,
                &context,
                node.read_commit_range_in(
                    &context,
                    &cmd.anchor,
                    &visibility,
                    cmd.start_commit,
                    cmd.cursor.as_deref(),
                    cmd.stop_commit,
                    cmd.options,
                ),
                &mut live,
            )
            .map_err(|error| {
                history_error(
                    error.is_snapshot_moved(),
                    error.is_unpinned_continuation(),
                    error.is_unavailable(),
                    error.history_error(),
                )
            })?;
            render_commit_range(node, &report, next_cursor.as_deref(), maximum, &mut live)?
        }
    };
    Ok(JsonReply {
        status: Status::Success,
        body,
        terminal: None,
    })
}

/* ---------------------------------------------------------------- form parsers */

struct CommitDiffCommand {
    anchor: SourceBrowseAnchor,
    at_commit: Option<GitOid>,
    before_commit: Option<GitOid>,
    options: CommitDiffOptions,
}

struct CommitDiffsBatchCommand {
    anchor: SourceBrowseAnchor,
    options: CommitDiffsBatchOptions,
}

struct WholeTreeCommand {
    anchor: SourceBrowseAnchor,
    at_commit: Option<GitOid>,
    options: WholeTreeOptions,
}

struct BlobsCommand {
    anchor: SourceBrowseAnchor,
    options: SourceBlobsOptions,
}

struct LastChangesCommand {
    anchor: SourceBrowseAnchor,
    start_commit: Option<GitOid>,
    cursor: Option<String>,
    options: LastChangesOptions,
}

struct CommitRangeCommand {
    anchor: SourceBrowseAnchor,
    start_commit: Option<GitOid>,
    cursor: Option<String>,
    stop_commit: Option<GitOid>,
    options: CommitRangeOptions,
}

fn parse_anchor(
    fields: &mut BTreeMap<String, String>,
    format: GitHashAlgorithm,
) -> Result<SourceBrowseAnchor, ApiError> {
    let fmt = fields
        .remove("object_format")
        .ok_or_else(|| ApiError::bad("object_format_required"))?;
    if fmt != format.as_str() {
        return Err(ApiError::bad("object_format_mismatch"));
    }
    let reference = required_reference(fields, "ref", "ref_hex", "source_ref_required")?;
    let expected_head = fields
        .remove("expected_head")
        .map(|value| parse_snapshot(&value))
        .transpose()?;
    let expected_ref_tip = fields
        .remove("expected_ref_tip")
        .or_else(|| fields.remove("expected_commit"))
        .map(|value| parse_oid(&value, format))
        .transpose()?;
    Ok(SourceBrowseAnchor {
        reference,
        expected_head,
        expected_ref_tip,
    })
}

fn parse_commit_diff(
    bytes: &[u8],
    format: GitHashAlgorithm,
) -> Result<CommitDiffCommand, ApiError> {
    let mut fields = BTreeMap::new();
    let mut paths = Vec::new();
    for (name, value) in parse_form(bytes, 96)? {
        if name == "path_prefix_hex" {
            if paths.len() == 64 {
                return Err(ApiError::too_large());
            }
            paths.push(unhex(&value, 4096)?);
            continue;
        }
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "at_commit"
                | "before_commit"
                | "paths_only"
                | "context_lines"
                | "max_file_lines"
                | "max_total_lines"
                | "max_tree_entries"
                | "max_changes"
                | "max_text_files"
                | "max_blob_bytes"
                | "max_output_bytes"
                | "max_hunks"
                | "max_diff_work"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let at_commit = fields
        .remove("at_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let before_commit = fields
        .remove("before_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let paths_only = parse_bool(&mut fields, "paths_only", false)?;
    let defaults = ReviewLimits::default();
    let limits = CommitDiffLimits {
        review: ReviewLimits {
            max_tree_entries: parse_usize(
                &mut fields,
                "max_tree_entries",
                DEFAULT_COMMIT_DIFF_MAX_TREE_ENTRIES,
                MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING,
            )?,
            max_changes: parse_usize(
                &mut fields,
                "max_changes",
                DEFAULT_COMMIT_DIFF_MAX_CHANGES,
                MAX_COMMIT_DIFF_CHANGES_CEILING,
            )?,
            max_text_files: parse_usize(
                &mut fields,
                "max_text_files",
                DEFAULT_COMMIT_DIFF_MAX_TEXT_FILES,
                MAX_COMMIT_DIFF_TEXT_FILES_CEILING,
            )?,
            max_blob_bytes: parse_usize(
                &mut fields,
                "max_blob_bytes",
                defaults.max_blob_bytes,
                defaults.max_blob_bytes,
            )?,
            max_output_bytes: parse_usize(
                &mut fields,
                "max_output_bytes",
                defaults.max_output_bytes,
                defaults.max_output_bytes,
            )?,
            max_hunks: parse_usize(
                &mut fields,
                "max_hunks",
                defaults.max_hunks,
                defaults.max_hunks,
            )?,
            max_diff_work: parse_usize(
                &mut fields,
                "max_diff_work",
                defaults.max_diff_work,
                defaults.max_diff_work,
            )?,
        },
        max_file_lines: parse_usize(
            &mut fields,
            "max_file_lines",
            DEFAULT_MAX_FILE_LINES,
            MAX_FILE_LINES_CEILING,
        )?,
        max_total_lines: parse_usize(
            &mut fields,
            "max_total_lines",
            DEFAULT_MAX_TOTAL_LINES,
            MAX_TOTAL_LINES_CEILING,
        )?,
    };
    let context_lines = match fields.remove("context_lines") {
        Some(v) => usize::try_from(parse_decimal(&v)?)
            .map_err(|_| ApiError::bad("invalid_diff_options"))?,
        None => 3,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    let options = CommitDiffOptions {
        paths,
        context_lines,
        paths_only,
        limits,
    };
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_diff_options"))?;
    Ok(CommitDiffCommand {
        anchor,
        at_commit,
        before_commit,
        options,
    })
}

fn parse_whole_tree(bytes: &[u8], format: GitHashAlgorithm) -> Result<WholeTreeCommand, ApiError> {
    let mut fields = BTreeMap::new();
    for (name, value) in parse_form(bytes, 16)? {
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "at_commit"
                | "path_prefix_hex"
                | "after_path_hex"
                | "limit"
                | "include_blob_sizes"
                | "max_tree_entries"
                | "max_depth"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let at_commit = fields
        .remove("at_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let path_prefix = fields
        .remove("path_prefix_hex")
        .map(|v| unhex(&v, 4096))
        .transpose()?;
    let after_path = fields
        .remove("after_path_hex")
        .map(|v| unhex(&v, 4096))
        .transpose()?;
    let options = WholeTreeOptions {
        path_prefix,
        after_path,
        limit: parse_usize(
            &mut fields,
            "limit",
            DEFAULT_WHOLE_TREE_LIMIT,
            MAX_WHOLE_TREE_LIMIT,
        )?,
        include_blob_sizes: parse_bool(&mut fields, "include_blob_sizes", true)?,
        max_tree_entries: parse_usize(
            &mut fields,
            "max_tree_entries",
            DEFAULT_WHOLE_TREE_MAX_ENTRIES,
            MAX_WHOLE_TREE_MAX_ENTRIES,
        )?,
        max_depth: parse_usize(
            &mut fields,
            "max_depth",
            DEFAULT_WHOLE_TREE_MAX_DEPTH,
            MAX_WHOLE_TREE_MAX_DEPTH,
        )?,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_whole_tree_options"))?;
    Ok(WholeTreeCommand {
        anchor,
        at_commit,
        options,
    })
}

fn parse_blobs(bytes: &[u8], format: GitHashAlgorithm) -> Result<BlobsCommand, ApiError> {
    let mut fields = BTreeMap::new();
    let mut paths = Vec::new();
    for (name, value) in parse_form(bytes, MAX_BATCH_BLOBS + 16)? {
        if name == "path_hex" {
            if paths.len() == MAX_BATCH_BLOBS {
                return Err(ApiError::too_large());
            }
            paths.push(unhex(&value, 4096)?);
            continue;
        }
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "max_total_bytes"
                | "max_blob_bytes"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let options = SourceBlobsOptions {
        paths,
        max_total_bytes: parse_usize(
            &mut fields,
            "max_total_bytes",
            DEFAULT_BATCH_BLOBS_MAX_TOTAL_BYTES,
            MAX_BATCH_BLOBS_TOTAL_BYTES_CEILING,
        )?,
        max_blob_bytes: parse_usize(
            &mut fields,
            "max_blob_bytes",
            DEFAULT_BATCH_BLOB_MAX_BYTES,
            MAX_BATCH_BLOB_BYTES_CEILING,
        )?,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_blobs_options"))?;
    Ok(BlobsCommand { anchor, options })
}

fn parse_commit_diffs_batch(
    bytes: &[u8],
    format: GitHashAlgorithm,
) -> Result<CommitDiffsBatchCommand, ApiError> {
    let mut fields = BTreeMap::new();
    let mut commits = Vec::new();
    for (name, value) in parse_form(bytes, MAX_BATCH_COMMIT_DIFFS + 32)? {
        if name == "commit" {
            if commits.len() == MAX_BATCH_COMMIT_DIFFS {
                return Err(ApiError::too_large());
            }
            commits.push(parse_oid(&value, format)?);
            continue;
        }
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "paths_only"
                | "context_lines"
                | "max_file_lines"
                | "max_total_lines"
                | "max_tree_entries"
                | "max_changes"
                | "max_text_files"
                | "max_blob_bytes"
                | "max_output_bytes"
                | "max_hunks"
                | "max_diff_work"
                | "fallback_paths_only"
                | "fallback_max_changes"
                | "max_batch_output_bytes"
                | "max_batch_diff_lines"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let paths_only = parse_bool(&mut fields, "paths_only", false)?;
    let fallback_paths_only = parse_bool(&mut fields, "fallback_paths_only", true)?;
    let fallback_max_changes = parse_usize(
        &mut fields,
        "fallback_max_changes",
        MAX_COMMIT_DIFF_CHANGES_CEILING,
        MAX_COMMIT_DIFF_CHANGES_CEILING,
    )?;
    let max_batch_output_bytes = parse_usize(
        &mut fields,
        "max_batch_output_bytes",
        DEFAULT_BATCH_COMMIT_DIFF_OUTPUT_BYTES,
        MAX_BATCH_COMMIT_DIFF_OUTPUT_BYTES_CEILING,
    )?;
    let max_batch_diff_lines = parse_usize(
        &mut fields,
        "max_batch_diff_lines",
        DEFAULT_BATCH_COMMIT_DIFF_LINES,
        MAX_BATCH_COMMIT_DIFF_LINES_CEILING,
    )?;
    let defaults = ReviewLimits::default();
    let limits = CommitDiffLimits {
        review: ReviewLimits {
            max_tree_entries: parse_usize(
                &mut fields,
                "max_tree_entries",
                DEFAULT_COMMIT_DIFF_MAX_TREE_ENTRIES,
                MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING,
            )?,
            max_changes: parse_usize(
                &mut fields,
                "max_changes",
                DEFAULT_COMMIT_DIFF_MAX_CHANGES,
                MAX_COMMIT_DIFF_CHANGES_CEILING,
            )?,
            max_text_files: parse_usize(
                &mut fields,
                "max_text_files",
                DEFAULT_COMMIT_DIFF_MAX_TEXT_FILES,
                MAX_COMMIT_DIFF_TEXT_FILES_CEILING,
            )?,
            max_blob_bytes: parse_usize(
                &mut fields,
                "max_blob_bytes",
                defaults.max_blob_bytes,
                defaults.max_blob_bytes,
            )?,
            max_output_bytes: parse_usize(
                &mut fields,
                "max_output_bytes",
                defaults.max_output_bytes,
                defaults.max_output_bytes,
            )?,
            max_hunks: parse_usize(
                &mut fields,
                "max_hunks",
                defaults.max_hunks,
                defaults.max_hunks,
            )?,
            max_diff_work: parse_usize(
                &mut fields,
                "max_diff_work",
                defaults.max_diff_work,
                defaults.max_diff_work,
            )?,
        },
        max_file_lines: parse_usize(
            &mut fields,
            "max_file_lines",
            DEFAULT_MAX_FILE_LINES,
            MAX_FILE_LINES_CEILING,
        )?,
        max_total_lines: parse_usize(
            &mut fields,
            "max_total_lines",
            DEFAULT_MAX_TOTAL_LINES,
            MAX_TOTAL_LINES_CEILING,
        )?,
    };
    let context_lines = match fields.remove("context_lines") {
        Some(v) => usize::try_from(parse_decimal(&v)?)
            .map_err(|_| ApiError::bad("invalid_diff_options"))?,
        None => 3,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    let options = CommitDiffsBatchOptions {
        commits,
        per_commit: CommitDiffOptions {
            paths: Vec::new(),
            context_lines,
            paths_only,
            limits,
        },
        fallback_paths_only,
        fallback_max_changes,
        max_batch_output_bytes,
        max_batch_diff_lines,
    };
    options
        .validate(format)
        .map_err(|_| ApiError::bad("invalid_diff_options"))?;
    Ok(CommitDiffsBatchCommand { anchor, options })
}

fn parse_last_changes(
    bytes: &[u8],
    format: GitHashAlgorithm,
) -> Result<LastChangesCommand, ApiError> {
    let mut fields = BTreeMap::new();
    for (name, value) in parse_form(bytes, 18)? {
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "start_commit"
                | "cursor"
                | "path_prefix_hex"
                | "after_path_hex"
                | "limit"
                | "max_commits"
                | "max_tree_entries"
                | "max_resolved_entries"
                | "skip_merges"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let start_commit = fields
        .remove("start_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let cursor = fields.remove("cursor");
    if cursor
        .as_ref()
        .is_some_and(|c| c.is_empty() || c.len() > 256)
    {
        return Err(ApiError::bad("invalid_source_cursor"));
    }
    let path_prefix = fields
        .remove("path_prefix_hex")
        .map(|v| unhex(&v, 4096))
        .transpose()?;
    let after_path = fields
        .remove("after_path_hex")
        .map(|v| unhex(&v, 4096))
        .transpose()?;
    let options = LastChangesOptions {
        path_prefix,
        after_path,
        limit: parse_usize(
            &mut fields,
            "limit",
            DEFAULT_LAST_CHANGES_LIMIT,
            MAX_LAST_CHANGES_LIMIT,
        )?,
        max_commits: parse_usize(
            &mut fields,
            "max_commits",
            DEFAULT_LAST_CHANGES_MAX_COMMITS,
            MAX_LAST_CHANGES_MAX_COMMITS,
        )?,
        max_tree_entries: parse_usize(
            &mut fields,
            "max_tree_entries",
            DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES,
            MAX_LAST_CHANGES_MAX_TREE_ENTRIES,
        )?,
        max_resolved_entries: parse_usize(
            &mut fields,
            "max_resolved_entries",
            DEFAULT_LAST_CHANGES_MAX_RESOLVED,
            MAX_LAST_CHANGES_MAX_RESOLVED,
        )?,
        skip_merges: parse_bool(&mut fields, "skip_merges", false)?,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_last_changes_options"))?;
    Ok(LastChangesCommand {
        anchor,
        start_commit,
        cursor,
        options,
    })
}

fn parse_commit_range(
    bytes: &[u8],
    format: GitHashAlgorithm,
) -> Result<CommitRangeCommand, ApiError> {
    let mut fields = BTreeMap::new();
    for (name, value) in parse_form(bytes, 14)? {
        if !matches!(
            name.as_str(),
            "ref"
                | "ref_hex"
                | "object_format"
                | "expected_head"
                | "expected_ref_tip"
                | "expected_commit"
                | "start_commit"
                | "cursor"
                | "stop_commit"
                | "limit"
                | "max_metadata_bytes"
        ) {
            return Err(ApiError::bad("unknown_or_inapplicable_field"));
        }
        if fields.insert(name, value).is_some() {
            return Err(ApiError::bad("duplicate_field"));
        }
    }
    let anchor = parse_anchor(&mut fields, format)?;
    let start_commit = fields
        .remove("start_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let stop_commit = fields
        .remove("stop_commit")
        .map(|v| parse_oid(&v, format))
        .transpose()?;
    let cursor = fields.remove("cursor");
    if cursor
        .as_ref()
        .is_some_and(|c| c.is_empty() || c.len() > 256)
    {
        return Err(ApiError::bad("invalid_source_cursor"));
    }
    let options = CommitRangeOptions {
        limit: parse_usize(
            &mut fields,
            "limit",
            DEFAULT_COMMIT_RANGE_LIMIT,
            MAX_COMMIT_RANGE_LIMIT,
        )?,
        max_metadata_bytes: parse_usize(
            &mut fields,
            "max_metadata_bytes",
            DEFAULT_COMMIT_RANGE_METADATA_BYTES,
            MAX_COMMIT_RANGE_METADATA_BYTES,
        )?,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_commit_range_options"))?;
    Ok(CommitRangeCommand {
        anchor,
        start_commit,
        cursor,
        stop_commit,
        options,
    })
}

fn parse_bool(
    fields: &mut BTreeMap<String, String>,
    name: &str,
    default: bool,
) -> Result<bool, ApiError> {
    match fields.remove(name).as_deref() {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(ApiError::bad("invalid_boolean_field")),
    }
}

fn parse_usize(
    fields: &mut BTreeMap<String, String>,
    name: &str,
    default: usize,
    maximum: usize,
) -> Result<usize, ApiError> {
    let value = match fields.remove(name) {
        Some(text) => usize::try_from(parse_decimal(&text)?)
            .map_err(|_| ApiError::bad("invalid_source_limit"))?,
        None => default,
    };
    if value == 0 || value > maximum {
        return Err(ApiError::bad("invalid_source_limit"));
    }
    Ok(value)
}

fn unhex(text: &str, maximum: usize) -> Result<Vec<u8>, ApiError> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::bad("invalid_hex_bytes"));
    }
    let digit = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect())
}

fn parse_oid(text: &str, format: GitHashAlgorithm) -> Result<GitOid, ApiError> {
    if unhex(text, format.digest_len())?.len() != format.digest_len() {
        return Err(ApiError::bad("invalid_object_id"));
    }
    let id = GitOid::from_hex(format, text).map_err(|_| ApiError::bad("invalid_object_id"))?;
    if id.is_zero() {
        return Err(ApiError::bad("invalid_object_id"));
    }
    Ok(id)
}

/* ---------------------------------------------------------------- error mappers */

fn budget_code(label: &'static str) -> &'static str {
    match label {
        "file lines" => "diff_file_lines_limit_exceeded",
        "total lines" => "diff_total_lines_limit_exceeded",
        "changed entries" => "diff_changes_limit_exceeded",
        "text files" => "diff_text_files_limit_exceeded",
        "blob bytes" => "diff_blob_bytes_limit_exceeded",
        "output bytes" => "diff_output_bytes_limit_exceeded",
        "hunks" => "diff_hunks_limit_exceeded",
        "tree entries" => "tree_entries_limit_exceeded",
        "tree depth" => "tree_depth_limit_exceeded",
        "path bytes" => "path_bytes_limit_exceeded",
        "ancestry commits" => "ancestry_commits_limit_exceeded",
        "last-changes entries" => "last_changes_entries_limit_exceeded",
        "commit metadata bytes" => "commit_metadata_bytes_limit_exceeded",
        _ => "source_budget_exceeded",
    }
}

fn commit_diff_error(
    snapshot_moved: bool,
    version_moved: bool,
    unavailable: bool,
    cause: Option<&ReviewError>,
) -> ApiError {
    if snapshot_moved {
        return ApiError::new(Status::Conflict, "source_snapshot_moved");
    }
    if version_moved {
        return ApiError::new(Status::Conflict, "source_commit_moved");
    }
    if unavailable {
        return ApiError::not_found();
    }
    match cause {
        Some(ReviewError::InvalidOptions | ReviewError::InvalidObject(_)) => {
            ApiError::bad("invalid_diff_options")
        }
        Some(ReviewError::Budget(label)) => ApiError::new(Status::TooLarge, budget_code(label)),
        Some(ReviewError::Source(MergeSourceError::BudgetExceeded)) => {
            ApiError::new(Status::TooLarge, "source_budget_exceeded")
        }
        Some(ReviewError::Source(MergeSourceError::Cancelled)) => {
            ApiError::from_status(Status::Timeout, false)
        }
        Some(ReviewError::Diff(_)) => ApiError::new(Status::TooLarge, "diff_work_exceeded"),
        _ => ApiError::unavailable(),
    }
}

fn whole_tree_error(error: NodeBrowseApiRefusal) -> ApiError {
    if error.is_snapshot_moved() {
        return ApiError::new(Status::Conflict, "source_snapshot_moved");
    }
    if error.is_commit_moved() {
        return ApiError::new(Status::Conflict, "source_commit_moved");
    }
    if error.is_unpinned_continuation() {
        return ApiError::bad("continuation_requires_expected_head");
    }
    if error.is_unavailable() {
        return ApiError::not_found();
    }
    match error.whole_tree_error() {
        Some(WholeTreeError::InvalidOptions | WholeTreeError::InvalidObject(_)) => {
            ApiError::bad("invalid_whole_tree_options")
        }
        Some(WholeTreeError::Budget(label)) => ApiError::new(Status::TooLarge, budget_code(label)),
        Some(WholeTreeError::Source(MergeSourceError::BudgetExceeded)) => {
            ApiError::new(Status::TooLarge, "source_budget_exceeded")
        }
        Some(WholeTreeError::Source(MergeSourceError::Cancelled)) => {
            ApiError::from_status(Status::Timeout, false)
        }
        _ => ApiError::unavailable(),
    }
}

fn history_error(
    snapshot_moved: bool,
    unpinned: bool,
    unavailable: bool,
    cause: Option<&HistoryError>,
) -> ApiError {
    if snapshot_moved {
        return ApiError::new(Status::Conflict, "source_snapshot_moved");
    }
    if unpinned {
        return ApiError::bad("continuation_requires_expected_head");
    }
    if unavailable {
        return ApiError::not_found();
    }
    match cause {
        Some(HistoryError::InvalidOptions | HistoryError::InvalidObject(_)) => {
            ApiError::bad("invalid_source_cursor_or_options")
        }
        Some(HistoryError::Budget(label)) => ApiError::new(Status::TooLarge, budget_code(label)),
        Some(HistoryError::Source(MergeSourceError::BudgetExceeded)) => {
            ApiError::new(Status::TooLarge, "source_budget_exceeded")
        }
        Some(HistoryError::Source(MergeSourceError::Cancelled)) => {
            ApiError::from_status(Status::Timeout, false)
        }
        _ => ApiError::unavailable(),
    }
}

/* ---------------------------------------------------------------- JSON output */

struct Output {
    body: String,
    maximum: usize,
}

impl Output {
    fn new(maximum: usize) -> Self {
        Self {
            body: String::new(),
            maximum: maximum.min(MAX_REPLY_BYTES),
        }
    }

    fn reserve(&mut self, amount: usize) -> Result<(), ApiError> {
        if self
            .body
            .len()
            .checked_add(amount)
            .is_none_or(|n| n > self.maximum)
        {
            return Err(ApiError::too_large());
        }
        self.body
            .try_reserve(amount)
            .map_err(|_| ApiError::unavailable())
    }

    fn append(&mut self, text: &str) -> Result<(), ApiError> {
        self.reserve(text.len())?;
        self.body.push_str(text);
        Ok(())
    }

    fn hex(&mut self, bytes: &[u8], live: &mut impl FnMut() -> bool) -> Result<(), ApiError> {
        checkpoint(live)?;
        let expanded = bytes
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(ApiError::too_large)?;
        self.reserve(expanded)?;
        self.body.push('"');
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for chunk in bytes.chunks(4096) {
            checkpoint(live)?;
            for byte in chunk {
                self.body.push(char::from(HEX[usize::from(*byte >> 4)]));
                self.body.push(char::from(HEX[usize::from(*byte & 15)]));
            }
        }
        self.body.push('"');
        Ok(())
    }

    fn base64(&mut self, bytes: &[u8], live: &mut impl FnMut() -> bool) -> Result<(), ApiError> {
        checkpoint(live)?;
        let encoded_len = bytes
            .len()
            .div_ceil(3)
            .checked_mul(4)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(ApiError::too_large)?;
        self.reserve(encoded_len)?;
        self.body.push('"');
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for chunk in bytes.chunks(3072) {
            checkpoint(live)?;
            let mut idx = 0;
            while idx + 3 <= chunk.len() {
                let n = (u32::from(chunk[idx]) << 16)
                    | (u32::from(chunk[idx + 1]) << 8)
                    | u32::from(chunk[idx + 2]);
                self.body
                    .push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
                self.body
                    .push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
                self.body
                    .push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
                self.body.push(char::from(TABLE[(n & 0x3f) as usize]));
                idx += 3;
            }
            match chunk.len() - idx {
                1 => {
                    let n = u32::from(chunk[idx]) << 16;
                    self.body
                        .push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
                    self.body
                        .push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
                    self.body.push('=');
                    self.body.push('=');
                }
                2 => {
                    let n = (u32::from(chunk[idx]) << 16) | (u32::from(chunk[idx + 1]) << 8);
                    self.body
                        .push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
                    self.body
                        .push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
                    self.body
                        .push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
                    self.body.push('=');
                }
                _ => {}
            }
        }
        self.body.push('"');
        Ok(())
    }
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), ApiError> {
    if live() {
        Ok(())
    } else {
        Err(ApiError::from_status(Status::Timeout, false))
    }
}

fn snapshot_token(head: RepositoryAuthorityHeadId) -> String {
    let internal = head.as_internal_object_id();
    let hex: String = internal
        .digest()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("alg:{}:{hex}", internal.algorithm().code_point())
}

fn append_common_header(
    out: &mut Output,
    kind: &str,
    node: &OneNode,
    head: RepositoryAuthorityHeadId,
    reference: &fgit_types::RefName,
    source_ref_tip: GitOid,
) -> Result<(), ApiError> {
    out.append(&format!(
        concat!(
            "{{\"type\":{},\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},",
            "\"repository_incarnation\":{},\"object_format\":{},{},\"source_head\":{},",
            "\"snapshot_token\":{},\"source_ref_tip\":{},",
            "\"read_only\":true,\"transaction_created\":false,\"published\":false"
        ),
        quote(kind),
        quote(&node.tenant_id.to_string()),
        quote(&node.repository_id.to_string()),
        quote(&node.repository_incarnation_id().to_string()),
        quote(node.object_format.as_str()),
        ref_fields("ref", reference),
        quote(&head.to_string()),
        quote(&snapshot_token(head)),
        quote(&source_ref_tip.to_string()),
    ))
}

fn opt_oid(id: Option<GitOid>) -> String {
    match id {
        Some(value) => quote(&value.to_string()),
        None => "null".into(),
    }
}

fn entry_identity(out: &mut Output, value: Option<EntryIdentity>) -> Result<(), ApiError> {
    match value {
        None => out.append("null"),
        Some(value) => out.append(&format!(
            "{{\"object_id\":{},\"mode\":{}}}",
            quote(&value.oid.to_string()),
            quote(&format!("{:06o}", value.mode))
        )),
    }
}

fn span_json(out: &mut Output, value: ReviewSpan) -> Result<(), ApiError> {
    out.append(&format!(
        "{{\"byte_start\":{},\"byte_end\":{},\"line_start\":{},\"line_count\":{}}}",
        value.byte_start, value.byte_end, value.line_start, value.line_count
    ))
}

fn render_reviewed_entry(
    out: &mut Output,
    entry: &ReviewedEntry,
    live: &mut impl FnMut() -> bool,
) -> Result<(), ApiError> {
    checkpoint(live)?;
    let kind = match entry.kind {
        ChangeKind::Added => "added",
        ChangeKind::Deleted => "deleted",
        ChangeKind::Modified => "modified",
        ChangeKind::ModeChanged => "mode_changed",
        ChangeKind::TypeChanged => "type_changed",
        ChangeKind::Renamed => "renamed",
    };
    out.append("{\"path_hex\":")?;
    out.hex(&entry.path, live)?;
    out.append(&format!(",\"kind\":{}", quote(kind)))?;
    if entry.kind == ChangeKind::Renamed {
        let prev = entry
            .previous_path
            .as_deref()
            .ok_or_else(ApiError::unavailable)?;
        let score = entry
            .similarity_percent
            .filter(|score| (1..=100).contains(score))
            .ok_or_else(ApiError::unavailable)?;
        out.append(",\"previous_path_hex\":")?;
        out.hex(prev, live)?;
        out.append(&format!(",\"similarity_percent\":{score}"))?;
    }
    out.append(",\"before\":")?;
    entry_identity(out, entry.before)?;
    out.append(",\"after\":")?;
    entry_identity(out, entry.after)?;
    out.append(",\"content\":{")?;
    match &entry.content {
        ReviewContent::Identical => out.append("\"kind\":\"identical\"")?,
        ReviewContent::ObjectOnly => out.append("\"kind\":\"object_only\"")?,
        ReviewContent::Binary {
            before_bytes,
            after_bytes,
        } => out.append(&format!(
            "\"kind\":\"binary\",\"before_bytes\":{before_bytes},\"after_bytes\":{after_bytes}"
        ))?,
        ReviewContent::Text {
            algorithm,
            additions,
            deletions,
            before_bytes,
            after_bytes,
            hunks,
        } => {
            out.append(&format!(
                concat!(
                    "\"kind\":\"text\",\"algorithm\":{},\"additions\":{},\"deletions\":{},",
                    "\"before_bytes\":{},\"after_bytes\":{},\"hunks\":["
                ),
                quote(&format!("{algorithm:?}")),
                additions,
                deletions,
                before_bytes,
                after_bytes,
            ))?;
            for (index, hunk) in hunks.iter().enumerate() {
                checkpoint(live)?;
                if index != 0 {
                    out.append(",")?;
                }
                out.append("{\"old\":")?;
                span_json(out, hunk.old)?;
                out.append(",\"new\":")?;
                span_json(out, hunk.new)?;
                out.append(",\"before_hex\":")?;
                out.hex(&hunk.before, live)?;
                out.append(",\"after_hex\":")?;
                out.hex(&hunk.after, live)?;
                out.append("}")?;
            }
            out.append("]")?;
        }
    }
    out.append("}}")
}

fn render_commit_diff(
    node: &OneNode,
    report: &CommitDiffReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let cmp = &report.comparison;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_commit_diff",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    out.append(&format!(
        concat!(
            ",\"commit\":{},\"first_parent\":{},\"before_tree\":{},\"after_tree\":{},",
            "\"paths_only\":{},\"total_diff_lines\":{},\"entries\":["
        ),
        quote(&cmp.commit.to_string()),
        opt_oid(cmp.first_parent),
        opt_oid(cmp.before_tree),
        quote(&cmp.after_tree.to_string()),
        cmp.paths_only,
        cmp.total_diff_lines,
    ))?;
    for (index, entry) in cmp.entries.iter().enumerate() {
        if index != 0 {
            out.append(",")?;
        }
        render_reviewed_entry(&mut out, entry, live)?;
    }
    out.append("]}")?;
    checkpoint(live)?;
    Ok(out.body)
}

fn render_whole_tree(
    node: &OneNode,
    report: &WholeTreeReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let page = &report.page;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_whole_tree",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    out.append(&format!(
        ",\"commit\":{},\"root_tree\":{},\"visited_tree_entries\":{},\"entries\":[",
        quote(&report.commit.to_string()),
        quote(&page.root_tree.to_string()),
        page.visited_tree_entries,
    ))?;
    for (index, entry) in page.entries.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        out.append("{\"path_hex\":")?;
        out.hex(&entry.path, live)?;
        let size = entry
            .size
            .map_or_else(|| "null".to_owned(), |v| v.to_string());
        out.append(&format!(
            ",\"mode\":{},\"kind\":{},\"object_id\":{},\"size\":{}}}",
            quote(&format!("{:06o}", entry.mode)),
            quote(entry.kind.as_str()),
            quote(&entry.oid.to_string()),
            size,
        ))?;
    }
    out.append("],\"next_after_path_hex\":")?;
    match &page.next_after_path {
        Some(next) => out.hex(next, live)?,
        None => out.append("null")?,
    }
    out.append("}")?;
    checkpoint(live)?;
    Ok(out.body)
}

fn render_last_changes(
    node: &OneNode,
    report: &LastChangesReport,
    next_cursor: Option<&str>,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let page = &report.page;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_last_changes",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    out.append(&format!(
        ",\"start_commit\":{},\"root_reached\":{},\"commits_scanned\":{},\"tree_entries_visited\":{},\"entries\":[",
        quote(&page.start_commit.to_string()),
        page.root_reached,
        page.commits_scanned,
        page.tree_entries_visited,
    ))?;
    for (index, entry) in page.entries.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        out.append("{\"path_hex\":")?;
        out.hex(&entry.path, live)?;
        out.append(&format!(
            ",\"commit_id\":{}}}",
            quote(&entry.commit_id.to_string()),
        ))?;
    }
    out.append("],\"next_after_path_hex\":")?;
    match &page.next_after_path {
        Some(next) => out.hex(next, live)?,
        None => out.append("null")?,
    }
    out.append(&format!(
        ",\"next_commit\":{},\"next_cursor\":{}}}",
        opt_oid(page.next_commit),
        next_cursor.map_or_else(|| "null".to_owned(), quote),
    ))?;
    checkpoint(live)?;
    Ok(out.body)
}

fn render_commit_range(
    node: &OneNode,
    report: &CommitRangeReport,
    next_cursor: Option<&str>,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let page = &report.page;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_commit_range",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    out.append(&format!(
        ",\"start_commit\":{},\"stop_commit\":{},\"root_reached\":{},\"stop_reached\":{},\"metadata_bytes\":{},\"commits\":[",
        quote(&page.start_commit.to_string()),
        opt_oid(page.stop_commit),
        page.root_reached,
        page.stop_reached,
        page.metadata_bytes,
    ))?;
    for (index, commit) in page.commits.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        out.append(&format!(
            "{{\"object_id\":{},\"tree_id\":{},\"parents\":[",
            quote(&commit.id.to_string()),
            quote(&commit.tree.to_string()),
        ))?;
        for (p_idx, parent) in commit.parents.iter().enumerate() {
            if p_idx != 0 {
                out.append(",")?;
            }
            out.append(&quote(&parent.to_string()))?;
        }
        out.append("],\"body_hex\":")?;
        out.hex(&commit.body, live)?;
        out.append("}")?;
    }
    out.append(&format!(
        "],\"next_commit\":{},\"next_cursor\":{}}}",
        opt_oid(page.next_commit),
        next_cursor.map_or_else(|| "null".to_owned(), quote),
    ))?;
    checkpoint(live)?;
    Ok(out.body)
}

fn render_source_blobs(
    node: &OneNode,
    report: &SourceBlobsReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_blobs",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    let next_index = report
        .next_index
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    out.append(&format!(
        ",\"commit\":{},\"total_bytes\":{},\"next_index\":{},\"blobs\":[",
        quote(&report.commit.to_string()),
        report.total_bytes,
        next_index,
    ))?;
    for (index, item) in report.blobs.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        out.append("{\"path_hex\":")?;
        out.hex(&item.path, live)?;
        match &item.outcome {
            BatchBlobOutcome::Ok {
                object_id,
                mode,
                size,
                bytes,
            } => {
                out.append(&format!(
                    ",\"status\":\"ok\",\"object_id\":{},\"mode\":{},\"size\":{},\"content_base64\":",
                    quote(&object_id.to_string()),
                    quote(&format!("{mode:06o}")),
                    size,
                ))?;
                out.base64(bytes, live)?;
                out.append("}")?;
            }
            BatchBlobOutcome::NotFound => {
                out.append(",\"status\":\"not_found\"}")?;
            }
            BatchBlobOutcome::NotABlob { object_id, mode } => {
                out.append(&format!(
                    ",\"status\":\"not_a_blob\",\"object_id\":{},\"mode\":{}}}",
                    quote(&object_id.to_string()),
                    quote(&format!("{mode:06o}")),
                ))?;
            }
            BatchBlobOutcome::TooLarge {
                object_id,
                mode,
                size,
            } => {
                out.append(&format!(
                    ",\"status\":\"too_large\",\"object_id\":{},\"mode\":{},\"size\":{}}}",
                    quote(&object_id.to_string()),
                    quote(&format!("{mode:06o}")),
                    size,
                ))?;
            }
        }
    }
    out.append("]}")?;
    checkpoint(live)?;
    Ok(out.body)
}

fn render_commit_diffs_batch(
    node: &OneNode,
    report: &CommitDiffsBatchReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let mut out = Output::new(maximum);
    append_common_header(
        &mut out,
        "source_commit_diffs",
        node,
        report.source_head,
        &report.reference,
        report.source_ref_tip,
    )?;
    let next_index = report
        .next_index
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    out.append(&format!(",\"next_index\":{next_index},\"commits\":["))?;
    for (index, item) in report.commits.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        match item {
            BatchCommitDiffEntry::Full(cmp) | BatchCommitDiffEntry::ListedOnly(cmp) => {
                let listed_only = matches!(item, BatchCommitDiffEntry::ListedOnly(_));
                out.append(&format!(
                    concat!(
                        "{{\"commit\":{},\"first_parent\":{},\"before_tree\":{},\"after_tree\":{},",
                        "\"paths_only\":{},\"listed_only\":{},\"too_many_paths\":false,",
                        "\"total_diff_lines\":{},\"entries\":["
                    ),
                    quote(&cmp.commit.to_string()),
                    opt_oid(cmp.first_parent),
                    opt_oid(cmp.before_tree),
                    quote(&cmp.after_tree.to_string()),
                    cmp.paths_only,
                    listed_only,
                    cmp.total_diff_lines,
                ))?;
                for (entry_idx, entry) in cmp.entries.iter().enumerate() {
                    if entry_idx != 0 {
                        out.append(",")?;
                    }
                    render_reviewed_entry(&mut out, entry, live)?;
                }
                out.append("]}")?;
            }
            BatchCommitDiffEntry::TooManyPaths {
                commit,
                first_parent,
            } => {
                out.append(&format!(
                    concat!(
                        "{{\"commit\":{},\"first_parent\":{},\"before_tree\":null,\"after_tree\":null,",
                        "\"paths_only\":true,\"listed_only\":true,\"too_many_paths\":true,",
                        "\"total_diff_lines\":0,\"entries\":[]}}"
                    ),
                    quote(&commit.to_string()),
                    opt_oid(*first_parent),
                ))?;
            }
        }
    }
    out.append("]}")?;
    checkpoint(live)?;
    Ok(out.body)
}
