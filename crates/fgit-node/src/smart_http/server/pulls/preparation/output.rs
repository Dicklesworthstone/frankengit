//! Bounded read-only artifacts. Clean/resolved results carry JSON metadata and
//! a binary Git bundle without a second bundle-sized response copy. Conflict
//! and resolution paths are exact hex bytes, never lossy filesystem strings.

use super::super::super::{
    Status,
    issues::{ApiError, quote, ref_fields},
};
use crate::{OneNode, PreparedQueueHeadBundle};
use fgit_crypto::sha256_digest;
use fgit_forge::event::review::ReviewSubject;
use fgit_forge::preparation::resolution::{ResolutionKind, ResolvedMerge, ResolvedPath};
use fgit_forge::preparation::{
    ConflictKind, MergeCommitStyle, MergeEntry, MergePreparation, MergeProfile, PreparationLimits,
    RecursiveMergeBase,
};
use fgit_forge::{AggregateVersion, QueueNumber};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};
use fgit_wire::smart_http::HttpVersion;
use std::io::{self, Write};

const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_REPLY_BYTES: usize = MAX_METADATA_BYTES + MAX_BUNDLE_BYTES + 16 * 1024;

pub struct Reply(Body);
enum Body {
    Json {
        status: Status,
        body: String,
    },
    Bundle {
        content_type: String,
        prefix: String,
        bundle: Vec<u8>,
        suffix: String,
        length: usize,
    },
}
impl Reply {
    /// Shared bounded framing for read-only native candidate artifacts. The
    /// caller has already derived the metadata and artifact digest; moving the
    /// bundle here avoids a second bundle-sized response allocation.
    pub(in crate::smart_http::server) fn artifact(
        status: Status,
        metadata: String,
        bundle: Option<Vec<u8>>,
        digest: Option<&str>,
        maximum: usize,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, ApiError> {
        checkpoint(live)?;
        if metadata.len() > MAX_METADATA_BYTES
            || bundle
                .as_ref()
                .is_some_and(|bytes| bytes.len() > MAX_BUNDLE_BYTES)
        {
            return Err(ApiError::too_large());
        }
        let maximum = maximum.min(MAX_REPLY_BYTES);
        match bundle {
            None => {
                if digest.is_some() {
                    return Err(ApiError::unavailable());
                }
                if metadata.len() > maximum {
                    return Err(ApiError::too_large());
                }
                Ok(Self(Body::Json {
                    status,
                    body: metadata,
                }))
            }
            Some(bundle) => {
                if status != Status::Success || bundle.is_empty() {
                    return Err(ApiError::unavailable());
                }
                mixed(
                    metadata,
                    bundle,
                    digest.ok_or_else(ApiError::unavailable)?,
                    maximum,
                    live,
                )
            }
        }
    }

    pub(crate) fn send(&self, writer: &mut impl Write, version: HttpVersion) -> io::Result<()> {
        let (status, content_type, length) = match &self.0 {
            Body::Json { status, body } => (*status, "application/json; charset=utf-8", body.len()),
            Body::Bundle {
                content_type,
                length,
                ..
            } => (Status::Success, content_type.as_str(), *length),
        };
        let version = match version {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
        };
        write!(
            writer,
            "{version} {}\r\nContent-Type: {content_type}\r\nContent-Length: {length}\r\nCache-Control: no-store\r\nVary: Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            status.line()
        )?;
        match &self.0 {
            Body::Json { body, .. } => writer.write_all(body.as_bytes())?,
            Body::Bundle {
                prefix,
                bundle,
                suffix,
                ..
            } => {
                writer.write_all(prefix.as_bytes())?;
                writer.write_all(bundle)?;
                writer.write_all(suffix.as_bytes())?;
            }
        }
        writer.flush()
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), ApiError> {
    if live() {
        Ok(())
    } else {
        Err(ApiError::from_status(Status::Timeout, false))
    }
}
pub(super) fn append(out: &mut String, part: &str) -> Result<(), ApiError> {
    if out
        .len()
        .checked_add(part.len())
        .is_none_or(|n| n > MAX_METADATA_BYTES)
    {
        return Err(ApiError::too_large());
    }
    out.try_reserve(part.len())
        .map_err(|_| ApiError::unavailable())?;
    out.push_str(part);
    Ok(())
}
pub(super) fn entry(value: Option<&MergeEntry>) -> String {
    value.map_or_else(
        || "null".to_owned(),
        |value| {
            format!(
                "{{\"mode\":{},\"oid\":{}}}",
                value.mode,
                quote(&value.oid.to_string())
            )
        },
    )
}
pub(super) const fn kind(value: ConflictKind) -> &'static str {
    match value {
        ConflictKind::Content => "content",
        ConflictKind::Binary => "binary",
        ConflictKind::ModifyDelete => "modify_delete",
        ConflictKind::TypeChange => "type_change",
        ConflictKind::Mode => "mode",
        ConflictKind::Opaque => "opaque",
        ConflictKind::AttributesRequireDriver => "attributes_require_driver",
    }
}
fn resolution_metadata(
    out: &mut String,
    paths: &[ResolvedPath],
    live: &mut impl FnMut() -> bool,
) -> Result<(), ApiError> {
    if paths.is_empty()
        || paths.len() > 128
        || paths
            .windows(2)
            .any(|pair| pair[0].conflict.path >= pair[1].conflict.path)
    {
        return Err(ApiError::unavailable());
    }
    append(
        out,
        "\"resolution_profile\":\"exact-path-resolutions-v1\",\"resolutions\":[",
    )?;
    for (index, path) in paths.iter().enumerate() {
        checkpoint(live)?;
        let conflict = &path.conflict;
        if conflict.path.is_empty() || conflict.path.len() > 4096 {
            return Err(ApiError::too_large());
        }
        let choice = match path.choice {
            ResolutionKind::Base => "base",
            ResolutionKind::Ours => "ours",
            ResolutionKind::Theirs => "theirs",
            ResolutionKind::Delete => "delete",
            ResolutionKind::File => "file",
        };
        if (path.choice == ResolutionKind::Delete) != path.result.is_none() {
            return Err(ApiError::unavailable());
        }
        append(
            out,
            &format!(
                concat!(
                    "{}{{\"path_hex\":{},\"kind\":{},\"base\":{},\"ours\":{},",
                    "\"theirs\":{},\"choice\":{},\"result\":{}}}"
                ),
                if index == 0 { "" } else { "," },
                quote(&hex(&conflict.path)),
                quote(kind(conflict.kind)),
                entry(conflict.base.as_ref()),
                entry(conflict.ours.as_ref()),
                entry(conflict.theirs.as_ref()),
                quote(choice),
                entry(path.result.as_ref())
            ),
        )?;
    }
    append(out, "],")
}

pub(super) fn build(
    node: &OneNode,
    head: RepositoryAuthorityHeadId,
    subject: &ReviewSubject,
    outcome: &MergePreparation,
    bundle: Option<Vec<u8>>,
    profile: MergeProfile,
    style: MergeCommitStyle,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Reply, ApiError> {
    build_inner(
        node, head, subject, outcome, bundle, None, None, profile, style, maximum, live,
    )
}

#[derive(Clone, Copy)]
struct QueueContext {
    number: QueueNumber,
    expected_version: AggregateVersion,
}

pub(in crate::smart_http::server) fn build_queue(
    node: &OneNode,
    prepared: PreparedQueueHeadBundle,
    profile: MergeProfile,
    style: MergeCommitStyle,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Reply, ApiError> {
    let PreparedQueueHeadBundle {
        number,
        expected_version,
        source_head,
        subject,
        outcome,
        bundle,
    } = prepared;
    build_inner(
        node,
        source_head,
        &subject,
        &outcome,
        bundle,
        None,
        Some(QueueContext {
            number,
            expected_version,
        }),
        profile,
        style,
        maximum,
        live,
    )
}

pub(super) fn build_resolved(
    node: &OneNode,
    head: RepositoryAuthorityHeadId,
    subject: &ReviewSubject,
    resolved: ResolvedMerge,
    bundle: Vec<u8>,
    style: MergeCommitStyle,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Reply, ApiError> {
    let ResolvedMerge { plan, resolutions } = resolved;
    build_inner(
        node,
        head,
        subject,
        &MergePreparation::Clean(plan),
        Some(bundle),
        Some(&resolutions),
        None,
        MergeProfile::PathMergeV1,
        style,
        maximum,
        live,
    )
}

fn build_inner(
    node: &OneNode,
    head: RepositoryAuthorityHeadId,
    subject: &ReviewSubject,
    outcome: &MergePreparation,
    bundle: Option<Vec<u8>>,
    resolutions: Option<&[ResolvedPath]>,
    queue: Option<QueueContext>,
    profile: MergeProfile,
    style: MergeCommitStyle,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Reply, ApiError> {
    checkpoint(live)?;
    if bundle
        .as_ref()
        .is_some_and(|bytes| bytes.len() > MAX_BUNDLE_BYTES)
    {
        return Err(ApiError::too_large());
    }
    if resolutions.is_some()
        && (profile != MergeProfile::PathMergeV1 || !matches!(outcome, MergePreparation::Clean(_)))
    {
        return Err(ApiError::unavailable());
    }
    if queue.is_some() && resolutions.is_some() {
        return Err(ApiError::unavailable());
    }
    let bundle_digest = bundle.as_ref().map(|bytes| hex(&sha256_digest(bytes)));
    checkpoint(live)?;
    let id = head.as_internal_object_id();
    let token = format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    );
    let mut metadata = format!(
        concat!(
            "{{\"type\":{},\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},",
            "\"repository_incarnation\":{},\"object_format\":{},\"source_head\":{},\"snapshot_token\":{},",
            "\"profile\":{},\"method\":{},\"read_only\":true,\"objects_staged\":false,",
            "\"transaction_created\":false,\"published\":false,\"merge_authorized\":false,",
            "\"subject\":{{\"pull_request\":{},\"pull_request_version\":{},\"policy_epoch\":{},",
            "{},{},\"source_tip\":{},\"target_tip\":{}}},"
        ),
        quote(if queue.is_some() {
            "queue_merge_preparation"
        } else {
            "merge_preparation"
        }),
        quote(&node.tenant_id.to_string()),
        quote(&node.repository_id.to_string()),
        quote(&node.repository_incarnation_id().to_string()),
        quote(node.object_format.as_str()),
        quote(&head.to_string()),
        quote(&token),
        quote(match profile {
            MergeProfile::PathMergeV1 => "path-merge-v1",
            MergeProfile::ExactRenamesV1 => "exact-renames-v1",
            MergeProfile::BuiltinAttributesV1 => "builtin-attributes-v1",
            MergeProfile::RecursivePathMergeV1 => "recursive-path-merge-v1",
            MergeProfile::CompactPathMergeV1 => "compact-path-merge-v1",
        }),
        quote(match style {
            MergeCommitStyle::TwoParent => "merge-commit",
            MergeCommitStyle::Squash => "squash",
        }),
        subject.pull_request.get(),
        subject.pull_request_version.get(),
        subject.policy_epoch.get(),
        ref_fields("source_ref", &subject.source_ref),
        ref_fields("target_ref", &subject.target_ref),
        quote(&subject.source_tip.to_string()),
        quote(&subject.target_tip.to_string())
    );
    if let Some(queue) = queue {
        append(
            &mut metadata,
            &format!(
                "\"queue\":{{\"number\":{},\"expected_version\":{}}},",
                queue.number.get(),
                queue.expected_version.get()
            ),
        )?;
        let landing = match outcome {
            MergePreparation::Clean(plan) => format!(
                "{{\"api_path\":{},\"command_form\":{}}}",
                quote(&format!(
                    "/api/v1/queues/{}/{}",
                    queue.number.get(),
                    match style {
                        MergeCommitStyle::TwoParent => "land-candidate",
                        MergeCommitStyle::Squash => "land-squash",
                    }
                )),
                quote(&queue_landing_form(
                    node.repository_incarnation_id(),
                    node.object_format,
                    queue,
                    subject,
                    plan.base,
                    plan.commit,
                ))
            ),
            _ => "null".to_owned(),
        };
        append(&mut metadata, &format!("\"landing\":{landing},"))?;
    }
    if let Some(paths) = resolutions {
        resolution_metadata(&mut metadata, paths, live)?;
    }
    let status = match outcome {
        MergePreparation::Clean(plan) => {
            let bytes = bundle
                .as_ref()
                .filter(|bytes| !bytes.is_empty())
                .ok_or_else(ApiError::unavailable)?;
            if plan.source != subject.source_tip
                || plan.target != subject.target_tip
                || plan.style != style
            {
                return Err(ApiError::unavailable());
            }
            append_recursive_base(
                &mut metadata,
                profile,
                plan.base,
                plan.recursive_base.as_ref(),
                live,
            )?;
            append(
                &mut metadata,
                &format!(
                    concat!(
                        "\"state\":{},\"candidate\":{{\"merge_base\":{},\"commit\":{},\"tree\":{},\"new_object_count\":{}}},",
                        "\"bundle\":{{\"bytes\":{},\"sha256\":{}}},\"conflicts\":[]}}"
                    ),
                    quote(if resolutions.is_some() {
                        "resolved"
                    } else {
                        "clean"
                    }),
                    quote(&plan.base.to_string()),
                    quote(&plan.commit.to_string()),
                    quote(&plan.tree.to_string()),
                    plan.objects.len(),
                    bytes.len(),
                    quote(bundle_digest.as_deref().ok_or_else(ApiError::unavailable)?)
                ),
            )?;
            Status::Success
        }
        MergePreparation::Conflicted {
            base,
            recursive_base,
            conflicts,
        } => {
            if bundle.is_some() || conflicts.is_empty() || conflicts.len() > 128 {
                return Err(ApiError::unavailable());
            }
            append_recursive_base(&mut metadata, profile, *base, recursive_base.as_ref(), live)?;
            append(
                &mut metadata,
                &format!(
                    "\"state\":\"conflicted\",\"merge_base\":{},\"candidate\":null,\"bundle\":null,\"conflicts\":[",
                    quote(&base.to_string())
                ),
            )?;
            for (index, conflict) in conflicts.iter().enumerate() {
                checkpoint(live)?;
                if conflict.path.len() > 4096 {
                    return Err(ApiError::too_large());
                }
                append(
                    &mut metadata,
                    &format!(
                        "{}{{\"path_hex\":{},\"kind\":{},\"base\":{},\"ours\":{},\"theirs\":{}}}",
                        if index == 0 { "" } else { "," },
                        quote(&hex(&conflict.path)),
                        quote(kind(conflict.kind)),
                        entry(conflict.base.as_ref()),
                        entry(conflict.ours.as_ref()),
                        entry(conflict.theirs.as_ref())
                    ),
                )?;
            }
            append(&mut metadata, "]}")?;
            Status::Conflict
        }
        MergePreparation::AlreadyUpToDate { target } => {
            if bundle.is_some() || *target != subject.target_tip {
                return Err(ApiError::unavailable());
            }
            append(
                &mut metadata,
                "\"state\":\"already_up_to_date\",\"candidate\":null,\"bundle\":null,\"conflicts\":[]}",
            )?;
            Status::Success
        }
    };
    Reply::artifact(
        status,
        metadata,
        bundle,
        bundle_digest.as_deref(),
        maximum,
        live,
    )
}

/// Additional construction evidence for the opt-in recursive profile. The
/// ordinary merge-base coordinate remains a real ancestor used by admission;
/// the virtual tree is never represented as a commit or an ancestor. Keep the
/// legacy wire bytes unchanged by omitting the field for every older profile.
pub(in crate::smart_http::server) fn append_recursive_base(
    metadata: &mut String,
    profile: MergeProfile,
    base: GitOid,
    recursive: Option<&RecursiveMergeBase>,
    live: &mut impl FnMut() -> bool,
) -> Result<(), ApiError> {
    let recursive = match (profile, recursive) {
        (MergeProfile::RecursivePathMergeV1, Some(recursive)) => recursive,
        (MergeProfile::RecursivePathMergeV1, None) | (_, Some(_)) => {
            return Err(ApiError::unavailable());
        }
        (_, None) => return Ok(()),
    };
    if recursive.bases.is_empty()
        || recursive.bases.len() > PreparationLimits::default().max_commits
        || recursive.bases.first() != Some(&base)
        || recursive.tree.is_zero()
        || recursive.tree.algorithm() != base.algorithm()
        || recursive.bases.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(ApiError::unavailable());
    }
    append(metadata, "\"recursive_base\":{\"bases\":[")?;
    for (index, id) in recursive.bases.iter().enumerate() {
        checkpoint(live)?;
        if id.is_zero() || id.algorithm() != base.algorithm() {
            return Err(ApiError::unavailable());
        }
        append(
            metadata,
            &format!(
                "{}{}",
                if index == 0 { "" } else { "," },
                quote(&id.to_string())
            ),
        )?;
    }
    append(
        metadata,
        &format!("],\"tree\":{}}},", quote(&recursive.tree.to_string())),
    )
}

/// Only coordinates are returned. A fresh landing credential and key, current
/// queue/PR/policy validation and independent evidence still own publication.
/// Hex references make the exact form reusable without lossy UTF-8 conversion
/// or ambiguous escaping, including non-UTF-8 branches.
fn queue_landing_form(
    incarnation: fgit_types::RepositoryIncarnationId,
    format: fgit_types::GitHashAlgorithm,
    queue: QueueContext,
    subject: &ReviewSubject,
    base: fgit_types::GitOid,
    commit: fgit_types::GitOid,
) -> String {
    format!(
        concat!(
            "expected_incarnation={}&object_format={}&expected_version={}",
            "&pull_request={}&expected_pull_request_version={}&expected_policy_epoch={}",
            "&source_ref_hex={}&target_ref_hex={}&expected_source_tip={}&expected_target_tip={}",
            "&merge_base={}&expected_commit={}"
        ),
        incarnation,
        format.as_str(),
        queue.expected_version.get(),
        subject.pull_request.get(),
        subject.pull_request_version.get(),
        subject.policy_epoch.get(),
        hex(subject.source_ref.as_bytes()),
        hex(subject.target_ref.as_bytes()),
        subject.source_tip,
        subject.target_tip,
        base,
        commit,
    )
}

fn contains(
    bytes: &[u8],
    pattern: &[u8],
    live: &mut impl FnMut() -> bool,
) -> Result<bool, ApiError> {
    let mut offset = 0;
    while offset < bytes.len() {
        checkpoint(live)?;
        let end = offset
            .saturating_add(64 * 1024 + pattern.len() - 1)
            .min(bytes.len());
        if bytes[offset..end]
            .windows(pattern.len())
            .any(|window| window == pattern)
        {
            return Ok(true);
        }
        offset = offset.saturating_add(64 * 1024);
    }
    Ok(false)
}
fn mixed(
    metadata: String,
    bundle: Vec<u8>,
    digest: &str,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<Reply, ApiError> {
    let digest = digest.get(..48).ok_or_else(ApiError::unavailable)?;
    let mut selected = None;
    for attempt in 0..16 {
        let boundary = format!("fg-prepare-{digest}-{attempt:x}");
        let marker = format!("--{boundary}");
        if !contains(metadata.as_bytes(), marker.as_bytes(), live)?
            && !contains(&bundle, marker.as_bytes(), live)?
        {
            selected = Some(boundary);
            break;
        }
    }
    let boundary = selected.ok_or_else(ApiError::too_large)?;
    let prefix = format!(
        concat!(
            "--{}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Disposition: inline; name=\"metadata\"\r\n\r\n{}",
            "\r\n--{}\r\nContent-Type: application/x-git-bundle\r\nContent-Disposition: attachment; name=\"bundle\"; filename=\"candidate.bundle\"\r\n\r\n"
        ),
        boundary, metadata, boundary
    );
    let suffix = format!("\r\n--{boundary}--\r\n");
    let length = prefix
        .len()
        .checked_add(bundle.len())
        .and_then(|n| n.checked_add(suffix.len()))
        .filter(|n| *n <= maximum)
        .ok_or_else(ApiError::too_large)?;
    checkpoint(live)?;
    Ok(Reply(Body::Bundle {
        content_type: format!("multipart/mixed; boundary={boundary}"),
        prefix,
        bundle,
        suffix,
        length,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recursive_base_receipts_keep_real_witness_separate_and_preserve_legacy_bytes() {
        use fgit_types::GitHashAlgorithm;
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let oid = |byte: u8| {
                GitOid::from_hex(format, &format!("{byte:02x}").repeat(format.digest_len()))
                    .unwrap()
            };
            let base = oid(1);
            let receipt = RecursiveMergeBase {
                bases: vec![base, oid(2)],
                tree: oid(3),
            };
            let mut out = String::from("{");
            append_recursive_base(
                &mut out,
                MergeProfile::RecursivePathMergeV1,
                base,
                Some(&receipt),
                &mut || true,
            )
            .unwrap();
            assert_eq!(
                out,
                format!(
                    "{{\"recursive_base\":{{\"bases\":[\"{}\",\"{}\"],\"tree\":\"{}\"}},",
                    base,
                    oid(2),
                    oid(3),
                )
            );
            for profile in [
                MergeProfile::PathMergeV1,
                MergeProfile::ExactRenamesV1,
                MergeProfile::BuiltinAttributesV1,
                MergeProfile::CompactPathMergeV1,
            ] {
                let mut legacy = String::from("original prefix");
                append_recursive_base(&mut legacy, profile, base, None, &mut || true).unwrap();
                assert_eq!(legacy, "original prefix");
                assert!(
                    append_recursive_base(
                        &mut String::new(),
                        profile,
                        base,
                        Some(&receipt),
                        &mut || true,
                    )
                    .is_err()
                );
            }
            assert!(
                append_recursive_base(
                    &mut String::new(),
                    MergeProfile::RecursivePathMergeV1,
                    base,
                    None,
                    &mut || true,
                )
                .is_err()
            );
            assert!(
                append_recursive_base(
                    &mut String::new(),
                    MergeProfile::RecursivePathMergeV1,
                    base,
                    Some(&receipt),
                    &mut || false,
                )
                .is_err()
            );
            for bases in [
                vec![],
                vec![oid(2)],
                vec![oid(2), base],
                vec![base, base],
                vec![base; PreparationLimits::default().max_commits + 1],
            ] {
                let malformed = RecursiveMergeBase {
                    bases,
                    tree: receipt.tree,
                };
                assert!(
                    append_recursive_base(
                        &mut String::new(),
                        MergeProfile::RecursivePathMergeV1,
                        base,
                        Some(&malformed),
                        &mut || true,
                    )
                    .is_err()
                );
            }
            let other_format = if format == GitHashAlgorithm::Sha1 {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            };
            let wrong_tree = RecursiveMergeBase {
                bases: receipt.bases.clone(),
                tree: GitOid::from_hex(other_format, &"01".repeat(other_format.digest_len()))
                    .unwrap(),
            };
            assert!(
                append_recursive_base(
                    &mut String::new(),
                    MergeProfile::RecursivePathMergeV1,
                    base,
                    Some(&wrong_tree),
                    &mut || true,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn binary_transport_is_exact_self_delimited_and_not_base64_or_utf8_converted() {
        let bundle = b"# v2 git bundle\n\nPACK\0\xff\r\n".to_vec();
        let digest = hex(&sha256_digest(&bundle));
        let reply = mixed(
            "{\"read_only\":true}".into(),
            bundle.clone(),
            &digest,
            4096,
            &mut || true,
        )
        .unwrap();
        let mut out = Vec::new();
        reply.send(&mut out, HttpVersion::Http11).unwrap();
        let split = out.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
        let header = std::str::from_utf8(&out[..split]).unwrap();
        assert!(header.contains(&format!("Content-Length: {}\r\n", out.len() - split)));
        let boundary = header
            .split_once("boundary=")
            .unwrap()
            .1
            .split("\r\n")
            .next()
            .unwrap();
        assert!(boundary.len() <= 70);
        assert!(out.windows(bundle.len()).any(|x| x == bundle.as_slice()));
        assert!(header.contains("Cache-Control: no-store"));
        assert!(mixed("{}".into(), bundle, &digest, 1, &mut || true).is_err());
    }
    #[test]
    fn boundary_collision_scanning_covers_chunk_edges_and_cancellation() {
        let pattern = b"--edge-marker";
        let mut bytes = vec![b'x'; 64 * 1024 - 3];
        bytes.extend_from_slice(pattern);
        assert!(contains(&bytes, pattern, &mut || true).unwrap());
        assert!(contains(&bytes, pattern, &mut || false).is_err());
        let digest = "a".repeat(48);
        let bundle = format!("--fg-prepare-{digest}-0").into_bytes();
        let reply = mixed("{}".into(), bundle, &digest, 4096, &mut || true).unwrap();
        let Body::Bundle { content_type, .. } = reply.0 else {
            panic!("binary")
        };
        assert!(content_type.ends_with("-1"));
    }
    #[test]
    fn resolution_receipts_are_byte_exact_non_authorizing_and_complete() {
        let path = ResolvedPath {
            conflict: fgit_forge::preparation::MergeConflict {
                path: vec![255],
                kind: ConflictKind::Binary,
                base: None,
                ours: None,
                theirs: None,
            },
            choice: ResolutionKind::Delete,
            result: None,
        };
        let mut json = String::new();
        resolution_metadata(&mut json, std::slice::from_ref(&path), &mut || true).unwrap();
        assert!(json.contains("\"path_hex\":\"ff\""));
        assert!(json.contains("\"choice\":\"delete\",\"result\":null"));
        assert!(!json.contains("approved"));
        assert!(
            resolution_metadata(&mut String::new(), &[path.clone(), path], &mut || true).is_err()
        );
        assert!(resolution_metadata(&mut String::new(), &[], &mut || true).is_err());
    }
}
