//! Preparation and resolution are body-bearing reads. Client-selected PR
//! coordinates and commit metadata are explicit; file parts are bytes only.

use super::super::super::issues::{ApiError, MAX_FORM_BYTES, parse_decimal, parse_form};
use super::super::collaboration::resolution_upload::{self, FileParts};
use super::super::subject::reference;
use fgit_forge::event::review::ReviewSubject;
use fgit_forge::preparation::resolution::{
    ConflictResolution, ResolutionChoice, ResolutionError, validate_resolutions,
};
use fgit_forge::preparation::{MergeCommitStyle, MergeMetadata, MergeProfile, PreparationLimits};
use fgit_forge::{AggregateVersion, PullRequestNumber};
use fgit_types::{GitHashAlgorithm, GitOid, PolicyEpoch};
use fgit_wire::smart_http::{BodyFraming, head::Envelope};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct Request<'a> {
    pub repository_route: &'a str,
    pub number: PullRequestNumber,
    pub resolution: bool,
    pub rebase: bool,
    pub boundary: Option<&'a str>,
}

/// Closed, typed construction semantics. No caller text is used as a driver,
/// path, executable, review grant or publication command.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct PreparationCommand {
    pub subject: ReviewSubject,
    pub metadata: MergeMetadata,
    pub profile: MergeProfile,
    pub style: MergeCommitStyle,
}

#[derive(Debug)]
pub(super) struct ResolutionCommand {
    pub subject: ReviewSubject,
    pub metadata: MergeMetadata,
    pub style: MergeCommitStyle,
    pub profile: MergeProfile,
    pub base: GitOid,
    pub choices: Vec<ConflictResolution>,
}

impl<'a> Request<'a> {
    pub(crate) fn parse(head: &Envelope<'a>) -> Result<Option<Self>, ApiError> {
        let (path, query) = head
            .target
            .split_once('?')
            .map_or((head.target, None), |(p, q)| (p, Some(q)));
        let Some((repository_route, suffix)) = path.split_once("/api/v1/pulls/") else {
            return Ok(None);
        };
        let Some((number, action)) = suffix.split_once('/') else {
            return Ok(None);
        };
        if !matches!(
            action,
            "prepare" | "resolve" | "prepare-rebase" | "resolve-rebase"
        ) && !action.starts_with("prepare/")
            && !action.starts_with("resolve/")
            && !action.starts_with("prepare-rebase/")
            && !action.starts_with("resolve-rebase/")
        {
            return Ok(None);
        }
        if !matches!(
            action,
            "prepare" | "resolve" | "prepare-rebase" | "resolve-rebase"
        ) || repository_route.len() < 2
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
        if query.is_some() || head.body == BodyFraming::Empty {
            return Err(ApiError::bad("invalid_preparation_envelope"));
        }
        if head.git_protocol.is_some() {
            return Err(ApiError::bad("git_protocol_not_applicable"));
        }
        let resolution = matches!(action, "resolve" | "resolve-rebase");
        let content = head.content_type.ok_or_else(ApiError::media)?;
        let boundary = if content.eq_ignore_ascii_case("application/x-www-form-urlencoded")
            || content.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=utf-8")
        {
            None
        } else if resolution {
            Some(resolution_upload::boundary(content)?)
        } else {
            return Err(ApiError::media());
        };
        let maximum = if boundary.is_some() {
            resolution_upload::MAX_UPLOAD_BYTES
        } else {
            MAX_FORM_BYTES
        };
        if matches!(head.body, BodyFraming::ContentLength(n) if n > maximum as u64) {
            return Err(ApiError::too_large());
        }
        let number = PullRequestNumber::try_new(parse_decimal(number)?)
            .ok_or_else(|| ApiError::bad("invalid_pull_request_number"))?;
        Ok(Some(Self {
            repository_route,
            number,
            resolution,
            rebase: matches!(action, "prepare-rebase" | "resolve-rebase"),
            boundary,
        }))
    }

    pub(super) fn command(
        &self,
        bytes: &[u8],
        format: GitHashAlgorithm,
    ) -> Result<PreparationCommand, ApiError> {
        // A resolution can never fall back to automatic construction.
        if self.resolution || self.rebase {
            return Err(ApiError::bad("resolution_choices_required"));
        }
        let (mut fields, _) = self.fields(bytes)?;
        let profile = MergeProfile::from_wire(fields.remove("profile").as_deref())
            .ok_or_else(|| ApiError::bad("unsupported_merge_profile"))?;
        let style = match fields.remove("method").as_deref() {
            None | Some("merge-commit") => MergeCommitStyle::TwoParent,
            Some("squash") => MergeCommitStyle::Squash,
            Some(_) => return Err(ApiError::bad("unsupported_merge_method")),
        };
        let (subject, metadata) = self.subject_and_metadata(fields, format)?;
        Ok(PreparationCommand {
            subject,
            metadata,
            profile,
            style,
        })
    }

    pub(super) fn resolved_command(
        &self,
        bytes: &[u8],
        mut files: FileParts<'_>,
        format: GitHashAlgorithm,
    ) -> Result<ResolutionCommand, ApiError> {
        if !self.resolution || self.rebase {
            return Err(ApiError::bad("not_a_resolution_request"));
        }
        let (mut fields, descriptors) = self.fields(bytes)?;
        let profile = MergeProfile::from_wire(fields.remove("profile").as_deref())
            .filter(|profile| profile.supports_resolution())
            .ok_or_else(|| ApiError::bad("unsupported_merge_profile"))?;
        let style = match fields.remove("method").as_deref() {
            None | Some("merge-commit") => MergeCommitStyle::TwoParent,
            Some("squash") => MergeCommitStyle::Squash,
            Some(_) => return Err(ApiError::bad("unsupported_merge_method")),
        };
        let base = oid(&take(&mut fields, "merge_base")?, format)?;
        let (subject, metadata) = self.subject_and_metadata(fields, format)?;
        let mut choices = Vec::new();
        let mut retained_bytes = 0usize;
        for descriptor in descriptors {
            let mut fields = descriptor.split(':');
            let path = path_bytes(
                fields
                    .next()
                    .ok_or_else(|| ApiError::bad("invalid_resolution"))?,
            )?;
            let action = fields
                .next()
                .ok_or_else(|| ApiError::bad("invalid_resolution"))?;
            retained_bytes = retained_bytes
                .checked_add(path.len())
                .ok_or_else(ApiError::too_large)?;
            let choice = match action {
                "base" => ResolutionChoice::Base,
                "ours" => ResolutionChoice::Ours,
                "theirs" => ResolutionChoice::Theirs,
                "delete" => ResolutionChoice::Delete,
                "file" => {
                    let mode = match fields.next() {
                        Some("100644") => 0o100644,
                        Some("100755") => 0o100755,
                        _ => return Err(ApiError::bad("invalid_resolution_mode")),
                    };
                    let name = fields
                        .next()
                        .ok_or_else(|| ApiError::bad("resolution_file_required"))?;
                    if !resolution_upload::file_name(name) {
                        return Err(ApiError::bad("invalid_resolution_file"));
                    }
                    let content = files
                        .remove(name)
                        .ok_or_else(|| ApiError::bad("missing_or_reused_resolution_file"))?;
                    retained_bytes = retained_bytes
                        .checked_add(content.len())
                        .ok_or_else(ApiError::too_large)?;
                    if content.len() > resolution_upload::MAX_FILE_BYTES
                        || retained_bytes > resolution_upload::MAX_CONTENT_BYTES
                    {
                        return Err(ApiError::too_large());
                    }
                    let mut bytes = Vec::new();
                    bytes
                        .try_reserve_exact(content.len())
                        .map_err(|_| ApiError::unavailable())?;
                    bytes.extend_from_slice(content);
                    ResolutionChoice::File { mode, bytes }
                }
                _ => return Err(ApiError::bad("invalid_resolution_choice")),
            };
            if fields.next().is_some() {
                return Err(ApiError::bad("invalid_resolution"));
            }
            if retained_bytes > resolution_upload::MAX_CONTENT_BYTES {
                return Err(ApiError::too_large());
            }
            choices
                .try_reserve(1)
                .map_err(|_| ApiError::unavailable())?;
            choices.push(ConflictResolution { path, choice });
        }
        if !files.is_empty() {
            return Err(ApiError::bad("unreferenced_resolution_file"));
        }
        choices.sort_by(|left, right| left.path.cmp(&right.path));
        validate_resolutions(&choices, PreparationLimits::default()).map_err(
            |error| match error {
                ResolutionError::Budget => ApiError::too_large(),
                _ => ApiError::bad("invalid_resolution_set"),
            },
        )?;
        Ok(ResolutionCommand {
            subject,
            metadata,
            style,
            profile,
            base,
            choices,
        })
    }

    fn fields(&self, bytes: &[u8]) -> Result<(BTreeMap<String, String>, Vec<String>), ApiError> {
        let mut fields = BTreeMap::new();
        let mut resolutions = Vec::new();
        let maximum = if self.resolution {
            14 + resolution_upload::MAX_FILES
        } else {
            13
        };
        for (name, value) in parse_form(bytes, maximum)? {
            if name == "resolution" && self.resolution {
                if resolutions.len() == resolution_upload::MAX_FILES {
                    return Err(ApiError::too_large());
                }
                resolutions.push(value);
                continue;
            }
            if !matches!(
                name.as_str(),
                "object_format"
                    | "pull_request_version"
                    | "policy_epoch"
                    | "source_ref"
                    | "source_ref_hex"
                    | "target_ref"
                    | "target_ref_hex"
                    | "source_tip"
                    | "target_tip"
                    | "author"
                    | "committer"
                    | "timestamp"
                    | "message"
                    | "method"
                    | "profile"
            ) && !(name == "merge_base" && self.resolution)
            {
                return Err(ApiError::bad("unknown_preparation_field"));
            }
            if fields.insert(name, value).is_some() {
                return Err(ApiError::bad("duplicate_field"));
            }
        }
        Ok((fields, resolutions))
    }

    fn subject_and_metadata(
        &self,
        mut fields: BTreeMap<String, String>,
        format: GitHashAlgorithm,
    ) -> Result<(ReviewSubject, MergeMetadata), ApiError> {
        if take(&mut fields, "object_format")? != format.as_str() {
            return Err(ApiError::bad("object_format_mismatch"));
        }
        let version =
            AggregateVersion::try_new(parse_decimal(&take(&mut fields, "pull_request_version")?)?)
                .ok_or_else(|| ApiError::bad("invalid_pull_request_version"))?;
        version
            .next()
            .map_err(|_| ApiError::bad("version_exhausted"))?;
        let subject = ReviewSubject {
            pull_request: self.number,
            pull_request_version: version,
            policy_epoch: PolicyEpoch::try_new(parse_decimal(&take(&mut fields, "policy_epoch")?)?)
                .map_err(|_| ApiError::bad("invalid_policy_epoch"))?,
            source_ref: reference(&mut fields, "source_ref", "source_ref_hex")?,
            target_ref: reference(&mut fields, "target_ref", "target_ref_hex")?,
            source_tip: oid(&take(&mut fields, "source_tip")?, format)?,
            target_tip: oid(&take(&mut fields, "target_tip")?, format)?,
        };
        subject
            .validate()
            .map_err(|_| ApiError::bad("invalid_preparation_subject"))?;
        let metadata = MergeMetadata {
            author: take(&mut fields, "author")?,
            committer: take(&mut fields, "committer")?,
            timestamp: parse_decimal(&take(&mut fields, "timestamp")?)?,
            message: take(&mut fields, "message")?.into_bytes(),
        };
        metadata
            .validate()
            .map_err(|_| ApiError::bad("invalid_commit_metadata"))?;
        if !fields.is_empty() {
            return Err(ApiError::bad("unknown_preparation_field"));
        }
        Ok((subject, metadata))
    }
}
fn take(fields: &mut BTreeMap<String, String>, name: &str) -> Result<String, ApiError> {
    fields
        .remove(name)
        .ok_or_else(|| ApiError::bad("missing_preparation_field"))
}
fn oid(text: &str, format: GitHashAlgorithm) -> Result<GitOid, ApiError> {
    if text.len() != format.digest_len() * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::bad("invalid_oid"));
    }
    let oid = GitOid::from_hex(format, text).map_err(|_| ApiError::bad("invalid_oid"))?;
    if oid.is_zero() {
        return Err(ApiError::bad("invalid_oid"));
    }
    Ok(oid)
}
fn path_bytes(text: &str) -> Result<Vec<u8>, ApiError> {
    if text.is_empty()
        || text.len() > 2 * PreparationLimits::default().max_path_bytes
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::bad("invalid_resolution_path"));
    }
    let digit = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(text.len() / 2)
        .map_err(|_| ApiError::unavailable())?;
    for pair in text.as_bytes().as_chunks::<2>().0 {
        bytes.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_wire::smart_http::{HttpLimits, head};
    fn request(resolution: bool) -> Request<'static> {
        Request {
            repository_route: "/r.git",
            number: PullRequestNumber::FIRST,
            resolution,
            rebase: false,
            boundary: None,
        }
    }
    fn form(format: GitHashAlgorithm) -> String {
        format!(
            "object_format={}&pull_request_version=1&policy_epoch=1&source_ref=refs/heads/topic&target_ref=refs/heads/main&source_tip={}&target_tip={}&author=Alice+%3Ca%40example.invalid%3E&committer=Bot+%3Cb%40example.invalid%3E&timestamp=1&message=Exact+%F0%9F%A6%80%0A%252f",
            format.as_str(),
            "a".repeat(format.digest_len() * 2),
            "b".repeat(format.digest_len() * 2)
        )
    }
    #[test]
    fn deterministic_metadata_and_hash_domains_are_explicit() {
        let request = request(false);
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let input = form(format);
            let command = request.command(input.as_bytes(), format).unwrap();
            assert_eq!(command.subject.source_tip.algorithm(), format);
            assert_eq!(command.metadata.author, "Alice <a@example.invalid>");
            assert_eq!(command.metadata.message, "Exact 🦀\n%2f".as_bytes());
            assert_eq!(command.profile, MergeProfile::BuiltinAttributesV1);
            assert_eq!(command.style, MergeCommitStyle::TwoParent);
            assert_eq!(request.command(input.as_bytes(), format).unwrap(), command);
        }
    }

    #[test]
    fn raw_reference_preparation_and_resolution_keep_identical_subjects_and_metadata() {
        let encode =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let text = form(format);
            let legacy = request(false).command(text.as_bytes(), format).unwrap();
            let equivalent = text
                .replace(
                    "source_ref=refs/heads/topic",
                    &format!("source_ref_hex={}", encode(b"refs/heads/topic")),
                )
                .replace(
                    "target_ref=refs/heads/main",
                    &format!("target_ref_hex={}", encode(b"refs/heads/main")),
                );
            assert_eq!(
                request(false)
                    .command(equivalent.as_bytes(), format)
                    .unwrap(),
                legacy
            );
            for (source, target) in [
                (
                    b"refs/heads/topic-\xff".as_slice(),
                    b"refs/heads/main".as_slice(),
                ),
                (
                    b"refs/heads/topic".as_slice(),
                    b"refs/heads/main-\xfe".as_slice(),
                ),
                (
                    b"refs/heads/topic-\xff".as_slice(),
                    b"refs/heads/main-\xfe".as_slice(),
                ),
            ] {
                let raw = text
                    .replace(
                        "source_ref=refs/heads/topic",
                        &format!("source_ref_hex={}", encode(source)),
                    )
                    .replace(
                        "target_ref=refs/heads/main",
                        &format!("target_ref_hex={}", encode(target)),
                    );
                for method in ["merge-commit", "squash"] {
                    let prepared = request(false)
                        .command(
                            (raw.clone() + &format!("&method={method}&profile=exact-renames-v1"))
                                .as_bytes(),
                            format,
                        )
                        .unwrap();
                    let resolved = request(true)
                        .resolved_command(
                            (raw.clone()
                                + &format!(
                                    "&method={method}&merge_base={}&resolution=ff:ours",
                                    "c".repeat(format.digest_len() * 2)
                                ))
                                .as_bytes(),
                            BTreeMap::new(),
                            format,
                        )
                        .unwrap();
                    assert_eq!(prepared.subject.source_ref.as_bytes(), source);
                    assert_eq!(prepared.subject.target_ref.as_bytes(), target);
                    assert_eq!(prepared.subject, resolved.subject);
                    assert_eq!(prepared.metadata, resolved.metadata);
                    assert_eq!(prepared.metadata, legacy.metadata);
                    assert_eq!(prepared.style, resolved.style);
                    assert_eq!(resolved.choices[0].path, [255]);
                }
                for ambiguous in [
                    raw.clone() + "&source_ref=refs/heads/topic",
                    raw.clone() + "&target_ref=refs/heads/main",
                ] {
                    assert!(
                        request(false)
                            .command(ambiguous.as_bytes(), format)
                            .is_err()
                    );
                    let resolution = ambiguous
                        + &format!(
                            "&merge_base={}&resolution=ff:ours",
                            "c".repeat(format.digest_len() * 2)
                        );
                    assert!(
                        request(true)
                            .resolved_command(resolution.as_bytes(), BTreeMap::new(), format)
                            .is_err()
                    );
                }
            }
        }
    }
    #[test]
    fn missing_fields_ambient_identity_and_header_injection_are_not_defaults() {
        let request = request(false);
        let valid = form(GitHashAlgorithm::Sha1);
        for invalid in [
            valid.replace("&timestamp=1", ""),
            valid.replace("timestamp=1", "timestamp=0"),
            valid.replace("timestamp=1", "timestamp=01"),
            valid.replace("message=Exact", "principal=Exact"),
            valid.replace("author=Alice", "author=Alice%0Aparent+fake"),
            valid.replace("message=Exact", "message=%00Exact"),
            valid.replace("message=Exact", "message=%FFExact"),
            valid.replace("policy_epoch=1", "policy_epoch=0"),
            valid.replace("source_ref=refs/heads/topic", "source_ref=refs/heads/main"),
            valid.replace("object_format=sha1", "object_format=sha256"),
            valid.clone() + "&timestamp=2",
        ] {
            assert!(
                request
                    .command(invalid.as_bytes(), GitHashAlgorithm::Sha1)
                    .is_err()
            );
        }
    }
    #[test]
    fn preparation_has_a_closed_body_bearing_route_not_a_mutation_fallback() {
        for (method, suffix, headers) in [
            ("GET", "/1/prepare", ""),
            ("POST", "/1/prepare?message=secret", "Content-Length: 1\r\n"),
            ("POST", "/01/prepare", "Content-Length: 1\r\n"),
            ("POST", "/1/prepare/merge", "Content-Length: 1\r\n"),
            ("POST", "/1/resolve/merge", "Content-Length: 1\r\n"),
            ("POST", "/1/prepare", "Content-Length: 262145\r\n"),
            (
                "POST",
                "/1/prepare",
                "Content-Length: 1\r\nGit-Protocol: version=2\r\n",
            ),
        ] {
            let bytes = format!(
                "{method} /r.git/api/v1/pulls{suffix} HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\n{headers}\r\n"
            );
            let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert!(Request::parse(&envelope).is_err());
        }
    }
    #[test]
    fn raw_paths_empty_files_and_binary_modes_survive_exactly() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let input = form(format)
                + &format!(
                    "&merge_base={}&resolution=ff:file:100755:file_7&resolution=61:delete",
                    "c".repeat(format.digest_len() * 2)
                );
            let files = BTreeMap::from([("file_7", b"\0\xff\r\nno-normalization".as_slice())]);
            let parsed = request(true)
                .resolved_command(input.as_bytes(), files, format)
                .unwrap();
            assert_eq!(parsed.choices[0].path, b"a");
            assert_eq!(
                parsed.choices[1],
                ConflictResolution {
                    path: vec![255],
                    choice: ResolutionChoice::File {
                        mode: 0o100755,
                        bytes: b"\0\xff\r\nno-normalization".to_vec()
                    }
                }
            );
            let empty = request(true)
                .resolved_command(
                    input.as_bytes(),
                    BTreeMap::from([("file_7", b"".as_slice())]),
                    format,
                )
                .unwrap();
            assert!(
                matches!(&empty.choices[1].choice, ResolutionChoice::File { bytes, .. } if bytes.is_empty())
            );
            assert!(request(false).command(input.as_bytes(), format).is_err());
            assert!(request(true).command(input.as_bytes(), format).is_err());
        }
    }
    #[test]
    fn ambiguous_paths_missing_unused_files_and_non_regular_modes_refuse() {
        let base = form(GitHashAlgorithm::Sha1) + &format!("&merge_base={}", "c".repeat(40));
        for suffix in [
            "&resolution=61:ours&resolution=61:theirs",
            "&resolution=61:ours&resolution=612f62:theirs",
            "&resolution=2e2e2f61:delete",
            "&resolution=2e6769742f61:delete",
            "&resolution=00:delete",
            "&resolution=FF:ours",
            "&resolution=61:ours:ignored",
            "&resolution=61:file:120000:file_0",
            "&resolution=61:file:100644:file_0",
            "&resolution=61:unknown",
        ] {
            assert!(
                request(true)
                    .resolved_command(
                        (base.clone() + suffix).as_bytes(),
                        BTreeMap::new(),
                        GitHashAlgorithm::Sha1
                    )
                    .is_err(),
                "{suffix}"
            );
        }
        let input = base.clone() + "&resolution=61:ours";
        assert!(
            request(true)
                .resolved_command(
                    input.as_bytes(),
                    BTreeMap::from([("file_0", b"unused".as_slice())]),
                    GitHashAlgorithm::Sha1
                )
                .is_err()
        );
        let input = base + "&resolution=61:file:100644:file_0&resolution=62:file:100644:file_0";
        assert!(
            request(true)
                .resolved_command(
                    input.as_bytes(),
                    BTreeMap::from([("file_0", b"once".as_slice())]),
                    GitHashAlgorithm::Sha1
                )
                .is_err()
        );
    }

    #[test]
    fn merge_profile_is_explicit_closed_and_does_not_change_subject_or_metadata() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let base = form(format);
            let default = request(false).command(base.as_bytes(), format).unwrap();
            let explicit = request(false)
                .command(
                    (base.clone() + "&profile=builtin-attributes-v1").as_bytes(),
                    format,
                )
                .unwrap();
            assert_eq!(default, explicit);
            let exact = request(false)
                .command(
                    (base.clone() + "&profile=exact-renames-v1").as_bytes(),
                    format,
                )
                .unwrap();
            assert_eq!(exact.profile, MergeProfile::ExactRenamesV1);
            assert_eq!(exact.subject, default.subject);
            assert_eq!(exact.metadata, default.metadata);
            for value in [
                "",
                "PathMergeV1",
                "EXACT-RENAMES-V1",
                "exact-renames-v2",
                "ort",
                "exact-renames-v1+",
                "exact-renames-v1%00",
                "exact-renames-v1%2Cpath-merge-v1",
                "compact-path-merge-v2",
                "compact-path-merge-v1+",
            ] {
                let invalid = base.clone() + "&profile=" + value;
                let error = request(false)
                    .command(invalid.as_bytes(), format)
                    .unwrap_err();
                assert!(!error.outcome_unknown);
                assert!(
                    matches!(error.code, "unsupported_merge_profile" | "nul_not_allowed"),
                    "{}",
                    error.code
                );
            }
        }
    }

    #[test]
    fn builtin_attributes_selection_preserves_subject_metadata_and_commit_style() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let baseline = request(false)
                .command(form(format).as_bytes(), format)
                .unwrap();
            for (method, style) in [
                ("merge-commit", MergeCommitStyle::TwoParent),
                ("squash", MergeCommitStyle::Squash),
            ] {
                let bytes =
                    form(format) + &format!("&profile=builtin-attributes-v1&method={method}");
                let selected = request(false).command(bytes.as_bytes(), format).unwrap();
                assert_eq!(selected.profile, MergeProfile::BuiltinAttributesV1);
                assert_eq!(selected.subject, baseline.subject);
                assert_eq!(selected.metadata, baseline.metadata);
                assert_eq!(selected.style, style);
                assert!(request(true).command(bytes.as_bytes(), format).is_err());
            }
        }
    }

    #[test]
    fn profile_duplicates_and_resolution_selection_cannot_be_silently_ignored() {
        let format = GitHashAlgorithm::Sha1;
        // A short envelope isolates duplicate detection from the aggregate
        // field-count ceiling. Percent decoding still precedes uniqueness.
        for duplicate in ["profile", "pr%6ffile"] {
            let bytes = format!("profile=path-merge-v1&{duplicate}=exact-renames-v1");
            assert_eq!(
                request(false)
                    .command(bytes.as_bytes(), format)
                    .unwrap_err()
                    .code,
                "duplicate_field"
            );
        }
        for (suffix, expected) in [
            ("", MergeProfile::BuiltinAttributesV1),
            (
                "&profile=builtin-attributes-compact-v2",
                MergeProfile::BuiltinAttributesCompactV2,
            ),
            (
                "&profile=builtin-attributes-v1",
                MergeProfile::BuiltinAttributesV1,
            ),
            ("&profile=path-merge-v1", MergeProfile::PathMergeV1),
        ] {
            let bytes = format!(
                "{}&method=squash&merge_base={}&resolution=61:ours{suffix}",
                form(format),
                "c".repeat(40)
            );
            let resolved = request(true)
                .resolved_command(bytes.as_bytes(), BTreeMap::new(), format)
                .unwrap();
            assert_eq!(resolved.profile, expected);
            assert_eq!(resolved.style, MergeCommitStyle::Squash);
        }
        for profile in [
            "",
            "exact-renames-v1",
            "recursive-path-merge-v1",
            "compact-path-merge-v1",
        ] {
            let bytes = form(format)
                + &format!(
                    "&merge_base={}&resolution=61:ours&profile={profile}",
                    "c".repeat(40)
                );
            let error = request(true)
                .resolved_command(bytes.as_bytes(), BTreeMap::new(), format)
                .unwrap_err();
            assert_eq!(error.code, "unsupported_merge_profile");
            assert!(!error.outcome_unknown);
        }
    }

    #[test]
    fn merge_method_and_tree_profile_are_independent_explicit_choices() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let baseline = request(false)
                .command(form(format).as_bytes(), format)
                .unwrap();
            for (method, style) in [
                ("merge-commit", MergeCommitStyle::TwoParent),
                ("squash", MergeCommitStyle::Squash),
            ] {
                for (profile, expected_profile) in [
                    ("path-merge-v1", MergeProfile::PathMergeV1),
                    ("exact-renames-v1", MergeProfile::ExactRenamesV1),
                    ("builtin-attributes-v1", MergeProfile::BuiltinAttributesV1),
                    (
                        "builtin-attributes-compact-v2",
                        MergeProfile::BuiltinAttributesCompactV2,
                    ),
                    (
                        "recursive-path-merge-v1",
                        MergeProfile::RecursivePathMergeV1,
                    ),
                    ("compact-path-merge-v1", MergeProfile::CompactPathMergeV1),
                ] {
                    let bytes = form(format) + &format!("&profile={profile}&method={method}");
                    let parsed = request(false).command(bytes.as_bytes(), format).unwrap();
                    assert_eq!(parsed.subject, baseline.subject);
                    assert_eq!(parsed.metadata, baseline.metadata);
                    assert_eq!(parsed.profile, expected_profile);
                    assert_eq!(parsed.style, style);
                }
            }
            let explicit = form(format) + "&method=merge-commit";
            assert_eq!(
                request(false).command(explicit.as_bytes(), format).unwrap(),
                baseline
            );
            for method in ["", "Squash", "fast-forward-only", "rebase", "merge-commit+"] {
                let bytes = form(format) + &format!("&method={method}");
                assert_eq!(
                    request(false)
                        .command(bytes.as_bytes(), format)
                        .unwrap_err()
                        .code,
                    "unsupported_merge_method"
                );
            }
        }
    }

    #[test]
    fn resolved_candidates_keep_a_closed_method_and_legacy_default() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let bytes = form(format)
                + &format!(
                    "&merge_base={}&resolution=61:ours",
                    "c".repeat(format.digest_len() * 2)
                );
            let baseline = request(true)
                .resolved_command(bytes.as_bytes(), BTreeMap::new(), format)
                .unwrap();
            assert_eq!(baseline.style, MergeCommitStyle::TwoParent);
            for (method, style) in [
                ("merge-commit", MergeCommitStyle::TwoParent),
                ("squash", MergeCommitStyle::Squash),
            ] {
                let explicit = bytes.clone() + &format!("&method={method}");
                let parsed = request(true)
                    .resolved_command(explicit.as_bytes(), BTreeMap::new(), format)
                    .unwrap();
                assert_eq!(parsed.style, style);
                assert_eq!(parsed.subject, baseline.subject);
                assert_eq!(parsed.metadata, baseline.metadata);
                assert_eq!(parsed.base, baseline.base);
                assert_eq!(parsed.choices, baseline.choices);
            }
            for method in ["", "Squash", "fast-forward-only", "rebase", "merge-commit+"] {
                let invalid = bytes.clone() + &format!("&method={method}");
                let error = request(true)
                    .resolved_command(invalid.as_bytes(), BTreeMap::new(), format)
                    .unwrap_err();
                assert_eq!(error.code, "unsupported_merge_method");
                assert!(!error.outcome_unknown);
            }
        }
    }

    #[test]
    fn duplicate_merge_methods_refuse_for_automatic_and_resolved_construction() {
        let format = GitHashAlgorithm::Sha1;
        for duplicate in ["method", "met%68od"] {
            let bytes = format!("method=merge-commit&{duplicate}=squash");
            assert_eq!(
                request(false)
                    .command(bytes.as_bytes(), format)
                    .unwrap_err()
                    .code,
                "duplicate_field"
            );
            assert_eq!(
                request(true)
                    .resolved_command(bytes.as_bytes(), BTreeMap::new(), format)
                    .unwrap_err()
                    .code,
                "duplicate_field"
            );
        }
    }
}
