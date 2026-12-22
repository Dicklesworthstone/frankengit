//! Exact client-selected review subjects and merge requirements. No current
//! version/tip refresh, caller-supplied actor identity or inferred hash domain.
//! Administrator dismissal separately names the original review stream owner.

use super::super::super::issues::{Rendering, parse_decimal, parse_form, parse_snapshot};
use super::super::subject::reference;
use super::{ApiError, multipart};
use fgit_admission::merge::native::NativeMergeMethod;
use fgit_admission::merge::native::pull_request::reviews::gate::ReviewRequirements;
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, DismissReviewCommand, ReviewCommand, ReviewDecision,
    ReviewSubject,
};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_types::{GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RepositoryAuthorityHeadId};
use fgit_wire::smart_http::{BodyFraming, head::Envelope};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub after: Option<PrincipalId>,
    pub limit: u16,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// `render=html_safe` or `render=api_json`: add a derived
    /// `reason_rendered` beside each review's canonical `reason`.
    pub render: Option<Rendering>,
}
#[derive(Clone, Copy, Debug)]
pub enum Operation {
    List(Page),
    Review(ReviewDecision),
    Dismiss,
    Merge,
}
#[derive(Clone, Copy, Debug)]
pub enum Encoding<'a> {
    Form,
    Multipart(&'a str),
}
#[derive(Debug)]
pub struct Request<'a> {
    pub repository_route: &'a str,
    pub number: PullRequestNumber,
    pub operation: Operation,
    pub encoding: Encoding<'a>,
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
        if action != "merge" && action != "reviews" && !action.starts_with("reviews/") {
            return Ok(None);
        }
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
        let number = PullRequestNumber::try_new(parse_decimal(number)?)
            .ok_or_else(|| ApiError::bad("invalid_pull_request_number"))?;
        if head.git_protocol.is_some() {
            return Err(ApiError::bad("git_protocol_not_applicable"));
        }
        let operation = match action {
            "reviews" => {
                if head.method != "GET" {
                    return Err(ApiError::method());
                }
                if !matches!(
                    head.body,
                    BodyFraming::Empty | BodyFraming::ContentLength(0)
                ) || head.expect_continue
                {
                    return Err(ApiError::bad("body_not_allowed"));
                }
                Operation::List(page(query)?)
            }
            action => {
                if head.method != "POST" {
                    return Err(ApiError::method());
                }
                if query.is_some() || head.body == BodyFraming::Empty {
                    return Err(ApiError::bad("invalid_mutation_envelope"));
                }
                match action {
                    "reviews/approve" => Operation::Review(ReviewDecision::Approve),
                    "reviews/request-changes" => Operation::Review(ReviewDecision::RequestChanges),
                    "reviews/withdraw" => Operation::Review(ReviewDecision::Withdraw),
                    "reviews/dismiss" => Operation::Dismiss,
                    "merge" => Operation::Merge,
                    _ => return Err(ApiError::not_found()),
                }
            }
        };
        let encoding = if matches!(operation, Operation::List(_)) {
            Encoding::Form
        } else {
            let content_type = head.content_type.ok_or_else(ApiError::media)?;
            let encoding = if content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                || content_type
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=utf-8")
            {
                Encoding::Form
            } else {
                if matches!(
                    operation,
                    Operation::Review(ReviewDecision::Withdraw) | Operation::Dismiss
                ) {
                    return Err(ApiError::media());
                }
                Encoding::Multipart(
                    multipart::boundary(content_type).map_err(|_| ApiError::media())?,
                )
            };
            let maximum = match encoding {
                Encoding::Form => multipart::MAX_COMMAND_BYTES,
                Encoding::Multipart(_) => multipart::MAX_UPLOAD_BYTES,
            };
            if matches!(head.body, BodyFraming::ContentLength(n) if n > maximum as u64) {
                return Err(ApiError::too_large());
            }
            encoding
        };
        Ok(Some(Self {
            repository_route,
            number,
            operation,
            encoding,
        }))
    }
    pub(crate) const fn is_mutation(&self) -> bool {
        !matches!(self.operation, Operation::List(_))
    }

    pub(super) fn command(
        &self,
        bytes: &[u8],
        format: GitHashAlgorithm,
        principal: PrincipalId,
    ) -> Result<Command, ApiError> {
        let mut fields = BTreeMap::new();
        let mut reviewers = Vec::new();
        for (name, value) in parse_form(bytes, 42)? {
            if name == "required_reviewer" && matches!(self.operation, Operation::Merge) {
                reviewers.push(principal_id(&value)?);
            } else {
                let common = matches!(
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
                        | "merge_base"
                        | "candidate_commit"
                );
                let review = matches!(self.operation, Operation::Review(_))
                    && matches!(name.as_str(), "expected_version" | "reason" | "method");
                let merge = matches!(self.operation, Operation::Merge) && name == "method";
                let dismiss = matches!(self.operation, Operation::Dismiss)
                    && matches!(
                        name.as_str(),
                        "reviewer" | "review_version" | "expected_policy_epoch" | "reason"
                    );
                if !common && !review && !merge && !dismiss {
                    return Err(ApiError::bad("unknown_or_inapplicable_field"));
                }
                if fields.insert(name, value).is_some() {
                    return Err(ApiError::bad("duplicate_field"));
                }
            }
        }
        if take(&mut fields, "object_format")? != format.as_str() {
            return Err(ApiError::bad("object_format_mismatch"));
        }
        let version =
            AggregateVersion::try_new(parse_decimal(&take(&mut fields, "pull_request_version")?)?)
                .ok_or_else(|| ApiError::bad("invalid_pull_request_version"))?;
        if !matches!(self.operation, Operation::Dismiss) {
            version
                .next()
                .map_err(|_| ApiError::bad("version_exhausted"))?;
        }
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
        if matches!(self.operation, Operation::Dismiss) {
            let candidate = match (
                fields.remove("merge_base"),
                fields.remove("candidate_commit"),
            ) {
                (None, None) => None,
                (Some(base), Some(commit)) => Some(CandidateBinding {
                    merge_base: oid(&base, format)?,
                    commit: oid(&commit, format)?,
                }),
                _ => return Err(ApiError::bad("complete_prior_candidate_required")),
            };
            let command = DismissReviewCommand {
                subject,
                candidate,
                expected_version: AggregateVersion::try_new(parse_decimal(&take(
                    &mut fields,
                    "review_version",
                )?)?)
                .ok_or_else(|| ApiError::bad("positive_review_version_required"))?,
                reviewer: principal_id(&take(&mut fields, "reviewer")?)?,
                policy_epoch: PolicyEpoch::try_new(parse_decimal(&take(
                    &mut fields,
                    "expected_policy_epoch",
                )?)?)
                .map_err(|_| ApiError::bad("invalid_expected_policy_epoch"))?,
                reason: take(&mut fields, "reason")?,
            };
            command
                .proposed_event(principal, format)
                .map_err(|_| ApiError::bad("invalid_review_dismissal"))?;
            return Ok(Command::Dismiss(command));
        }
        let candidate = CandidateBinding {
            merge_base: oid(&take(&mut fields, "merge_base")?, format)?,
            commit: oid(&take(&mut fields, "candidate_commit")?, format)?,
        };
        candidate
            .validate(&subject)
            .map_err(|_| ApiError::bad("invalid_candidate_subject"))?;
        match self.operation {
            Operation::Review(decision) => {
                let rebase = match fields.remove("method").as_deref() {
                    None => false,
                    Some("rebase") => true,
                    Some(_) => return Err(ApiError::bad("unsupported_review_method")),
                };
                let version = parse_decimal(&take(&mut fields, "expected_version")?)?;
                let expected_version = if version == 0 {
                    ExpectedVersion::NewStream
                } else {
                    let version = AggregateVersion::try_new(version)
                        .ok_or_else(|| ApiError::bad("invalid_expected_version"))?;
                    version
                        .next()
                        .map_err(|_| ApiError::bad("version_exhausted"))?;
                    ExpectedVersion::Exactly(version)
                };
                let command = CandidateReviewCommand {
                    candidate,
                    review: ReviewCommand {
                        expected_version,
                        subject,
                        decision,
                        reason: take(&mut fields, "reason")?,
                    },
                };
                command
                    .proposed_event(principal, format)
                    .map_err(|_| ApiError::bad("invalid_review_command"))?;
                Ok(if rebase {
                    Command::RebaseReview(command)
                } else {
                    Command::Review(command)
                })
            }
            Operation::Merge => {
                let method = match fields.remove("method").as_deref() {
                    None | Some("merge-commit") => NativeMergeMethod::MergeCommit,
                    Some("squash") => NativeMergeMethod::Squash,
                    Some("rebase") => NativeMergeMethod::Rebase,
                    Some(_) => return Err(ApiError::bad("unsupported_merge_method")),
                };
                if reviewers.contains(&principal) {
                    return Err(ApiError::bad("submitter_cannot_review_own_merge"));
                }
                if reviewers.len()
                    > fgit_admission::merge::native::pull_request::reviews::gate::MAX_REQUIRED_REVIEWERS
                {
                    return Err(ApiError::bad("invalid_required_reviewers"));
                }
                reviewers.sort();
                if reviewers.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(ApiError::bad("invalid_required_reviewers"));
                }
                if !reviewers.is_empty() {
                    ReviewRequirements::new(subject.policy_epoch, reviewers.clone())
                        .map_err(|_| ApiError::bad("invalid_required_reviewers"))?;
                }
                Ok(Command::Merge {
                    subject,
                    candidate,
                    required_reviewers: reviewers,
                    method,
                })
            }
            Operation::List(_) | Operation::Dismiss => Err(ApiError::bad("not_a_mutation")),
        }
    }
}

pub(super) enum Command {
    Dismiss(DismissReviewCommand),
    Review(CandidateReviewCommand),
    RebaseReview(CandidateReviewCommand),
    Merge {
        subject: ReviewSubject,
        candidate: CandidateBinding,
        required_reviewers: Vec<PrincipalId>,
        method: NativeMergeMethod,
    },
}
fn take(fields: &mut BTreeMap<String, String>, name: &'static str) -> Result<String, ApiError> {
    fields
        .remove(name)
        .ok_or_else(|| ApiError::bad("required_field_missing"))
}
fn oid(text: &str, format: GitHashAlgorithm) -> Result<GitOid, ApiError> {
    if text.len() != format.digest_len() * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::bad("invalid_object_id"));
    }
    let oid = GitOid::from_hex(format, text).map_err(|_| ApiError::bad("invalid_object_id"))?;
    if oid.is_zero() {
        return Err(ApiError::bad("invalid_object_id"));
    }
    Ok(oid)
}
fn principal_id(text: &str) -> Result<PrincipalId, ApiError> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::bad("invalid_reviewer"));
    }
    PrincipalId::from_hex(text).map_err(|_| ApiError::bad("invalid_reviewer"))
}
fn page(query: Option<&str>) -> Result<Page, ApiError> {
    let (mut after, mut limit, mut expected_head, mut render) = (None, None, None, None);
    for (name, value) in parse_form(query.unwrap_or("").as_bytes(), 4)? {
        match name.as_str() {
            "after" if after.is_none() => after = Some(principal_id(&value)?),
            "limit" if limit.is_none() => limit = Some(parse_decimal(&value)?),
            "expected_head" if expected_head.is_none() => {
                expected_head = Some(parse_snapshot(&value)?);
            }
            "render" if render.is_none() => {
                render = Some(
                    Rendering::from_query(&value)
                        .ok_or_else(|| ApiError::bad("unsupported_rendering"))?,
                );
            }
            _ => return Err(ApiError::bad("unknown_or_duplicate_query_field")),
        }
    }
    let limit = limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::bad("invalid_page_limit"));
    }
    if after.is_some() && expected_head.is_none() {
        return Err(ApiError::bad("snapshot_required"));
    }
    Ok(Page {
        after,
        limit: limit as u16,
        expected_head,
        render,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    #[test]
    fn dismissal_preserves_old_subject_and_requires_current_epoch_and_reviewer() {
        let actor = PrincipalId::from_bytes([3; 16]);
        let reviewer = PrincipalId::from_bytes([4; 16]);
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let body = format!(
                "{}&reviewer={reviewer}&review_version=2&expected_policy_epoch=4&reason=Superseded",
                hex_fields(format, b"refs/heads/topic-\xff", b"refs/heads/main")
            );
            let Command::Dismiss(command) = request(Operation::Dismiss)
                .command(body.as_bytes(), format, actor)
                .unwrap()
            else {
                panic!("dismissal")
            };
            assert_eq!(command.reviewer, reviewer);
            assert_eq!(command.expected_version.get(), 2);
            assert_eq!(command.subject.policy_epoch.get(), 1);
            assert_eq!(command.policy_epoch.get(), 4);
            assert!(command.candidate.is_some());
            let source_only = body
                .split('&')
                .filter(|part| {
                    !part.starts_with("merge_base=") && !part.starts_with("candidate_commit=")
                })
                .collect::<Vec<_>>()
                .join("&");
            let Command::Dismiss(command) = request(Operation::Dismiss)
                .command(source_only.as_bytes(), format, actor)
                .unwrap()
            else {
                panic!("dismissal")
            };
            assert!(command.candidate.is_none());
            for field in [
                "reviewer",
                "review_version",
                "expected_policy_epoch",
                "reason",
                "candidate_commit",
            ] {
                let bad = body
                    .split('&')
                    .filter(|part| !part.starts_with(&format!("{field}=")))
                    .collect::<Vec<_>>()
                    .join("&");
                assert!(
                    request(Operation::Dismiss)
                        .command(bad.as_bytes(), format, actor)
                        .is_err(),
                    "missing {field}"
                );
            }
            for suffix in [
                "&actor=injected",
                "&principal=injected",
                "&method=rebase",
                "&expected_version=2",
                "&bundle=bad",
                "&reviewer=duplicate",
            ] {
                assert!(
                    request(Operation::Dismiss)
                        .command((body.clone() + suffix).as_bytes(), format, actor)
                        .is_err()
                );
            }
            assert!(
                request(Operation::Dismiss)
                    .command(
                        body.replace("review_version=2", "review_version=0")
                            .as_bytes(),
                        format,
                        actor
                    )
                    .is_err()
            );
        }
    }
    #[test]
    fn dismissal_route_is_post_form_only_and_never_accepts_candidate_upload() {
        for (method, content_type, allowed) in [
            ("POST", "application/x-www-form-urlencoded", true),
            ("POST", "multipart/form-data; boundary=test", false),
            ("GET", "application/x-www-form-urlencoded", false),
        ] {
            let raw = format!(
                "{method} /repo.git/api/v1/pulls/1/reviews/dismiss HTTP/1.1\r\nHost: local\r\nContent-Length: 1\r\nContent-Type: {content_type}\r\n\r\n"
            );
            let envelope = fgit_wire::smart_http::head::parse(raw.as_bytes(), Default::default())
                .unwrap()
                .unwrap();
            let parsed = Request::parse(&envelope);
            assert_eq!(parsed.is_ok(), allowed);
            if allowed {
                assert!(matches!(
                    parsed.unwrap().unwrap().operation,
                    Operation::Dismiss
                ));
            }
        }
    }
    fn fields() -> String {
        format!(
            "object_format=sha1&pull_request_version=1&policy_epoch=1&source_ref=refs%2Fheads%2Ftopic&target_ref=refs%2Fheads%2Fmain&source_tip={}&target_tip={}&merge_base={}&candidate_commit={}",
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(40),
            "d".repeat(40)
        )
    }
    fn request(operation: Operation) -> Request<'static> {
        Request {
            repository_route: "/repo.git",
            number: PullRequestNumber::FIRST,
            operation,
            encoding: Encoding::Form,
        }
    }

    fn hex_fields(format: GitHashAlgorithm, source: &[u8], target: &[u8]) -> String {
        let encode =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        let width = format.digest_len() * 2;
        format!(
            "object_format={}&pull_request_version=1&policy_epoch=1&source_ref_hex={}&target_ref_hex={}&source_tip={}&target_tip={}&merge_base={}&candidate_commit={}",
            format.as_str(),
            encode(source),
            encode(target),
            "a".repeat(width),
            "b".repeat(width),
            "c".repeat(width),
            "d".repeat(width)
        )
    }

    #[test]
    fn raw_reference_subjects_survive_every_review_decision_and_merge_method() {
        let actor = PrincipalId::from_bytes([3; 16]);
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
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
                let body = hex_fields(format, source, target);
                for decision in [
                    ReviewDecision::Approve,
                    ReviewDecision::RequestChanges,
                    ReviewDecision::Withdraw,
                ] {
                    let command = body.clone() + "&expected_version=1&reason=exact+raw+candidate";
                    let Command::Review(parsed) = request(Operation::Review(decision))
                        .command(command.as_bytes(), format, actor)
                        .unwrap()
                    else {
                        panic!("review");
                    };
                    assert_eq!(parsed.review.subject.source_ref.as_bytes(), source);
                    assert_eq!(parsed.review.subject.target_ref.as_bytes(), target);
                    assert_eq!(parsed.review.decision, decision);
                    assert_eq!(
                        parsed.review.expected_version,
                        ExpectedVersion::Exactly(AggregateVersion::FIRST)
                    );
                    assert_eq!(parsed.candidate.commit.algorithm(), format);
                }
                for (method, expected) in [
                    ("merge-commit", NativeMergeMethod::MergeCommit),
                    ("squash", NativeMergeMethod::Squash),
                    ("rebase", NativeMergeMethod::Rebase),
                ] {
                    let command = body.clone()
                        + &format!("&method={method}&required_reviewer={}", "44".repeat(16));
                    let Command::Merge {
                        subject,
                        candidate,
                        method,
                        required_reviewers,
                    } = request(Operation::Merge)
                        .command(command.as_bytes(), format, actor)
                        .unwrap()
                    else {
                        panic!("merge");
                    };
                    assert_eq!(subject.source_ref.as_bytes(), source);
                    assert_eq!(subject.target_ref.as_bytes(), target);
                    assert_eq!(candidate.commit.algorithm(), format);
                    assert_eq!(method, expected);
                    assert_eq!(
                        required_reviewers,
                        vec![PrincipalId::from_bytes([0x44; 16])]
                    );
                }
            }
        }
    }

    #[test]
    fn raw_review_aliases_are_exclusive_without_changing_legacy_subjects() {
        let actor = PrincipalId::from_bytes([3; 16]);
        let format = GitHashAlgorithm::Sha1;
        let request = request(Operation::Review(ReviewDecision::Approve));
        let suffix = "&expected_version=0&reason=exact";
        let Command::Review(text) = request
            .command((fields() + suffix).as_bytes(), format, actor)
            .unwrap()
        else {
            panic!("review");
        };
        let encoded = hex_fields(format, b"refs/heads/topic", b"refs/heads/main");
        let Command::Review(raw) = request
            .command((encoded.clone() + suffix).as_bytes(), format, actor)
            .unwrap()
        else {
            panic!("review");
        };
        assert_eq!(raw, text);
        let source_hex = "726566732f68656164732f746f706963";
        let mixed = encoded.replace(
            &format!("source_ref_hex={source_hex}"),
            "source_ref=refs/heads/topic",
        );
        let Command::Review(mixed) = request
            .command((mixed + suffix).as_bytes(), format, actor)
            .unwrap()
        else {
            panic!("review");
        };
        assert_eq!(mixed, text);
        for body in [
            encoded.clone() + "&source_ref=refs/heads/topic",
            encoded.clone() + "&target_ref=refs/heads/main",
            encoded.replace(&format!("source_ref_hex={source_hex}"), "source_ref_hex=FF"),
            encoded.replace(&format!("source_ref_hex={source_hex}"), "source_ref_hex=0"),
            encoded.replace(&format!("&source_ref_hex={source_hex}"), ""),
            hex_fields(format, b"refs/heads/main", b"refs/heads/main"),
            hex_fields(format, b"refs/tags/topic", b"refs/heads/main"),
        ] {
            assert!(
                request
                    .command((body + suffix).as_bytes(), format, actor)
                    .is_err()
            );
        }
    }
    #[test]
    fn reviewer_identity_is_credential_owned_and_subject_is_not_refreshed() {
        let actor = PrincipalId::from_bytes([3; 16]);
        let request = request(Operation::Review(ReviewDecision::Approve));
        let body = fields() + "&expected_version=0&reason=exact%0Acandidate";
        let Command::Review(command) = request
            .command(body.as_bytes(), GitHashAlgorithm::Sha1, actor)
            .unwrap()
        else {
            panic!("review");
        };
        assert_eq!(command.review.reason, "exact\ncandidate");
        assert_eq!(
            command.review.subject.pull_request_version,
            AggregateVersion::FIRST
        );
        for extra in [
            "&reviewer=admin",
            "&force=true",
            "&expected_version=1",
            "&required_reviewer=admin",
            "&method=merge-commit",
            "&method=squash",
        ] {
            assert!(
                request
                    .command(
                        (body.clone() + extra).as_bytes(),
                        GitHashAlgorithm::Sha1,
                        actor
                    )
                    .is_err()
            );
        }
        assert!(
            request
                .command(body.as_bytes(), GitHashAlgorithm::Sha256, actor)
                .is_err()
        );
    }
    #[test]
    fn merge_accepts_optional_empty_or_distinct_non_submitter_reviewers() {
        let actor = PrincipalId::from_bytes([3; 16]);
        let request = request(Operation::Merge);
        let Command::Merge {
            required_reviewers, ..
        } = request
            .command(fields().as_bytes(), GitHashAlgorithm::Sha1, actor)
            .unwrap()
        else {
            panic!("merge");
        };
        assert!(required_reviewers.is_empty());
        for extra in [
            format!("&required_reviewer={actor}"),
            format!(
                "&required_reviewer={0}&required_reviewer={0}",
                "44".repeat(16)
            ),
        ] {
            assert!(
                request
                    .command(
                        (fields() + &extra).as_bytes(),
                        GitHashAlgorithm::Sha1,
                        actor
                    )
                    .is_err()
            );
        }
        let body = fields() + &format!("&required_reviewer={}", "44".repeat(16));
        assert!(matches!(
            request
                .command(body.as_bytes(), GitHashAlgorithm::Sha1, actor)
                .unwrap(),
            Command::Merge { .. }
        ));
    }
    #[test]
    fn withdrawal_version_and_review_pagination_are_explicit() {
        let request = request(Operation::Review(ReviewDecision::Withdraw));
        let actor = PrincipalId::from_bytes([3; 16]);
        assert!(
            request
                .command(
                    (fields() + "&expected_version=0&reason=withdraw").as_bytes(),
                    GitHashAlgorithm::Sha1,
                    actor
                )
                .is_err()
        );
        assert!(
            request
                .command(
                    (fields() + "&expected_version=1&reason=withdraw").as_bytes(),
                    GitHashAlgorithm::Sha1,
                    actor
                )
                .is_ok()
        );
        assert!(page(Some(&format!("after={actor}"))).is_err());
        assert!(page(Some("limit=0")).is_err());
        assert!(page(Some("limit=1&limit=2")).is_err());
        assert_eq!(page(None).unwrap().limit, 50);
    }

    #[test]
    fn review_pages_render_reasons_only_when_asked_and_only_as_safe_presentations() {
        assert_eq!(page(None).unwrap().render, None);
        assert_eq!(
            page(Some("render=html_safe")).unwrap().render,
            Some(Rendering::HtmlSafe)
        );
        assert_eq!(
            page(Some("limit=2&render=api_json")).unwrap().render,
            Some(Rendering::ApiJson)
        );
        for refused in [
            "render=html",
            "render=raw",
            "render=html_safe&render=html_safe",
            "render=html_safe&render=api_json",
        ] {
            assert!(page(Some(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn reviewed_publication_binds_a_closed_method_without_changing_the_review_subject() {
        let actor = PrincipalId::from_bytes([3; 16]);
        let format = GitHashAlgorithm::Sha1;
        let body = fields() + &format!("&required_reviewer={}", "44".repeat(16));
        let Command::Merge {
            subject: expected_subject,
            candidate: expected_candidate,
            method: default_method,
            ..
        } = request(Operation::Merge)
            .command(body.as_bytes(), format, actor)
            .unwrap()
        else {
            panic!("merge");
        };
        assert_eq!(default_method, NativeMergeMethod::MergeCommit);
        for (name, expected_method) in [
            ("merge-commit", NativeMergeMethod::MergeCommit),
            ("squash", NativeMergeMethod::Squash),
            ("rebase", NativeMergeMethod::Rebase),
        ] {
            let bytes = body.clone() + &format!("&method={name}");
            let Command::Merge {
                subject,
                candidate,
                required_reviewers,
                method,
            } = request(Operation::Merge)
                .command(bytes.as_bytes(), format, actor)
                .unwrap()
            else {
                panic!("merge");
            };
            assert_eq!(method, expected_method);
            assert_eq!(subject, expected_subject);
            assert_eq!(candidate, expected_candidate);
            assert_eq!(
                required_reviewers,
                vec![PrincipalId::from_bytes([0x44; 16])]
            );
        }
        for method in ["", "Squash", "fast-forward-only", "Rebase", "merge-commit+"] {
            let bytes = body.clone() + &format!("&method={method}");
            assert_eq!(
                request(Operation::Merge)
                    .command(bytes.as_bytes(), format, actor)
                    .err()
                    .unwrap()
                    .code,
                "unsupported_merge_method"
            );
        }
        for duplicate in ["method", "met%68od"] {
            let bytes = format!("method=merge-commit&{duplicate}=squash");
            assert_eq!(
                request(Operation::Merge)
                    .command(bytes.as_bytes(), format, actor)
                    .err()
                    .unwrap()
                    .code,
                "duplicate_field"
            );
        }
    }

    #[test]
    fn rebase_reviews_route_to_whole_series_validation_for_all_decisions() {
        let actor = PrincipalId::from_bytes([3; 16]);
        for decision in [
            ReviewDecision::Approve,
            ReviewDecision::RequestChanges,
            ReviewDecision::Withdraw,
        ] {
            let body = fields() + "&expected_version=1&reason=Review+every+commit&method=rebase";
            let Command::RebaseReview(command) = request(Operation::Review(decision))
                .command(body.as_bytes(), GitHashAlgorithm::Sha1, actor)
                .unwrap()
            else {
                panic!("dedicated rebase review required");
            };
            assert_eq!(command.review.decision, decision);
            assert_eq!(
                command.review.expected_version,
                ExpectedVersion::Exactly(AggregateVersion::FIRST)
            );
            assert_eq!(
                command.review.subject.pull_request,
                PullRequestNumber::FIRST
            );
            for invalid in [
                body.clone() + "&method=rebase",
                body.replace("method=rebase", "method=Rebase"),
                body.replace("method=rebase", "method=automatic"),
            ] {
                assert!(
                    request(Operation::Review(decision))
                        .command(invalid.as_bytes(), GitHashAlgorithm::Sha1, actor)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn explicit_squash_preserves_the_full_native_reviewer_limit() {
        let actor = PrincipalId::from_bytes([255; 16]);
        let mut body = fields() + "&method=squash";
        for byte in 1..=32 {
            write!(
                body,
                "&required_reviewer={}",
                PrincipalId::from_bytes([byte; 16])
            )
            .expect("writing to a String cannot fail");
        }
        let Command::Merge {
            required_reviewers,
            method,
            ..
        } = request(Operation::Merge)
            .command(body.as_bytes(), GitHashAlgorithm::Sha1, actor)
            .unwrap()
        else {
            panic!("merge");
        };
        assert_eq!(required_reviewers.len(), 32);
        assert_eq!(method, NativeMergeMethod::Squash);
        write!(
            body,
            "&required_reviewer={}",
            PrincipalId::from_bytes([33; 16])
        )
        .expect("writing to a String cannot fail");
        assert!(
            request(Operation::Merge)
                .command(body.as_bytes(), GitHashAlgorithm::Sha1, actor)
                .is_err()
        );
    }
}
