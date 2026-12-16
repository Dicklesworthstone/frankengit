//! Closed queue grammar: every write coordinate is supplied by the client.
use std::collections::{BTreeMap, BTreeSet};

use fgit_admission::merge::native::{NativeMergeIntent, queue::QueueLandingCommand};
use fgit_forge::event::queue::MAX_QUEUE_ENTRIES;
use fgit_forge::merge_queue::{DequeueReason, QueueCommand, QueueCommandAction};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber, QueueNumber};
use fgit_types::{
    GitHashAlgorithm, GitOid, PolicyEpoch, RefName, RepositoryAuthorityHeadId,
    RepositoryIncarnationId,
};
use fgit_wire::smart_http::{BodyFraming, head::Envelope};

use super::super::issues::{ApiError, Page, parse_decimal, parse_form, parse_page, parse_snapshot};
use super::{MAX_COMMAND_BYTES, ROUTE, Status};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Enqueue,
    Dequeue,
    Reorder,
}

#[derive(Debug)]
pub(super) enum Operation {
    List(Page),
    Show {
        number: QueueNumber,
        expected_head: Option<RepositoryAuthorityHeadId>,
    },
    Mutate {
        number: QueueNumber,
        action: Action,
    },
    Refresh {
        number: QueueNumber,
    },
    Land {
        number: QueueNumber,
    },
    LandCandidate {
        number: QueueNumber,
        boundary: String,
    },
    LandSquash {
        number: QueueNumber,
        boundary: String,
    },
    LandRebase {
        number: QueueNumber,
        boundary: String,
    },
    Prepare {
        number: QueueNumber,
    },
    PrepareRebase {
        number: QueueNumber,
    },
    PreparePrefix {
        number: QueueNumber,
    },
}

#[derive(Debug)]
pub(in crate::smart_http::server) struct Request<'a> {
    pub(super) repository_route: &'a str,
    pub(super) operation: Operation,
}

impl<'a> Request<'a> {
    pub(in crate::smart_http::server) fn parse(head: &Envelope<'a>) -> Result<Self, ApiError> {
        let (path, query) = head
            .target
            .split_once('?')
            .map_or((head.target, None), |(path, query)| (path, Some(query)));
        let (repository_route, suffix) = path.rsplit_once(ROUTE).ok_or_else(ApiError::not_found)?;
        if repository_route.len() < 2
            || !repository_route.starts_with('/')
            || repository_route[1..].split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
            })
        {
            return Err(ApiError::not_found());
        }
        if head.git_protocol.is_some() {
            return Err(ApiError::bad("git_protocol_not_applicable"));
        }
        let operation = match head.method {
            "GET" => {
                if !matches!(
                    head.body,
                    BodyFraming::Empty | BodyFraming::ContentLength(0)
                ) || head.expect_continue
                {
                    return Err(ApiError::bad("body_not_allowed"));
                }
                if suffix.is_empty() {
                    let page = parse_page(query, "after")?;
                    if page.render.is_some() {
                        return Err(ApiError::bad("unknown_query_field"));
                    }
                    Operation::List(page)
                } else {
                    let number = number(suffix.strip_prefix('/').ok_or_else(ApiError::not_found)?)?;
                    let mut expected_head = None;
                    for (key, value) in parse_form(query.unwrap_or("").as_bytes(), 1)? {
                        if key != "expected_head" {
                            return Err(ApiError::bad("unknown_query_field"));
                        }
                        expected_head = Some(parse_snapshot(&value)?);
                    }
                    Operation::Show {
                        number,
                        expected_head,
                    }
                }
            }
            "POST" => {
                if query.is_some()
                    || matches!(
                        head.body,
                        BodyFraming::Empty | BodyFraming::ContentLength(0)
                    )
                {
                    return Err(ApiError::bad("invalid_mutation_envelope"));
                }
                if let Some((number_text, method)) = suffix.strip_prefix('/').and_then(|text| {
                    text.strip_suffix("/land-candidate")
                        .map(|number| (number, "merge-commit"))
                        .or_else(|| {
                            text.strip_suffix("/land-squash")
                                .map(|number| (number, "squash"))
                        })
                        .or_else(|| {
                            text.strip_suffix("/land-rebase")
                                .map(|number| (number, "rebase"))
                        })
                }) {
                    let boundary = super::super::pulls::candidate_boundary(
                        head.content_type.ok_or_else(ApiError::media)?,
                    )?;
                    if matches!(head.body, BodyFraming::ContentLength(size)
                        if size > super::super::pulls::CANDIDATE_UPLOAD_BYTES as u64)
                    {
                        return Err(ApiError::too_large());
                    }
                    return Ok(Self {
                        repository_route,
                        operation: match method {
                            "squash" => Operation::LandSquash {
                                number: number(number_text)?,
                                boundary: boundary.to_owned(),
                            },
                            "rebase" => Operation::LandRebase {
                                number: number(number_text)?,
                                boundary: boundary.to_owned(),
                            },
                            _ => Operation::LandCandidate {
                                number: number(number_text)?,
                                boundary: boundary.to_owned(),
                            },
                        },
                    });
                }
                if !head.content_type.is_some_and(|media| {
                    media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                        || media.eq_ignore_ascii_case(
                            "application/x-www-form-urlencoded; charset=utf-8",
                        )
                }) {
                    return Err(ApiError::media());
                }
                if let Some((
                    number_text,
                    action @ ("prepare" | "prepare-rebase" | "prepare-prefix"),
                )) = suffix
                    .strip_prefix('/')
                    .and_then(|text| text.split_once('/'))
                {
                    if matches!(head.body, BodyFraming::ContentLength(size)
                        if size > super::preparation::MAX_COMMAND_BYTES as u64)
                    {
                        return Err(ApiError::too_large());
                    }
                    let number = number(number_text)?;
                    let operation = match action {
                        "prepare-rebase" => Operation::PrepareRebase { number },
                        "prepare-prefix" => Operation::PreparePrefix { number },
                        _ => Operation::Prepare { number },
                    };
                    return Ok(Self {
                        repository_route,
                        operation,
                    });
                }
                if let Some(number_text) = suffix
                    .strip_prefix('/')
                    .and_then(|text| text.strip_suffix("/refresh"))
                {
                    if matches!(head.body, BodyFraming::ContentLength(size)
                        if size > super::refresh::MAX_COMMAND_BYTES as u64)
                    {
                        return Err(ApiError::too_large());
                    }
                    return Ok(Self {
                        repository_route,
                        operation: Operation::Refresh {
                            number: number(number_text)?,
                        },
                    });
                }
                if matches!(head.body, BodyFraming::ContentLength(size) if size > MAX_COMMAND_BYTES as u64)
                {
                    return Err(ApiError::too_large());
                }
                let (number_text, action) = suffix
                    .strip_prefix('/')
                    .and_then(|text| text.split_once('/'))
                    .ok_or_else(ApiError::not_found)?;
                let action = match action {
                    "enqueue" => Action::Enqueue,
                    "dequeue" => Action::Dequeue,
                    "reorder" => Action::Reorder,
                    "land" => {
                        return Ok(Self {
                            repository_route,
                            operation: Operation::Land {
                                number: number(number_text)?,
                            },
                        });
                    }
                    _ => return Err(ApiError::not_found()),
                };
                Operation::Mutate {
                    number: number(number_text)?,
                    action,
                }
            }
            _ => return Err(ApiError::method()),
        };
        Ok(Self {
            repository_route,
            operation,
        })
    }

    pub(in crate::smart_http::server) const fn is_mutation(&self) -> bool {
        matches!(
            self.operation,
            Operation::Mutate { .. }
                | Operation::Land { .. }
                | Operation::LandCandidate { .. }
                | Operation::LandSquash { .. }
                | Operation::LandRebase { .. }
                | Operation::Refresh { .. }
        )
    }

    pub(in crate::smart_http::server) const fn accepts_body(&self) -> bool {
        self.is_mutation() || self.is_preparation()
    }

    pub(super) const fn is_preparation(&self) -> bool {
        matches!(
            self.operation,
            Operation::Prepare { .. }
                | Operation::PrepareRebase { .. }
                | Operation::PreparePrefix { .. }
        )
    }

    pub(super) const fn is_refresh(&self) -> bool {
        matches!(self.operation, Operation::Refresh { .. })
    }

    pub(super) const fn is_landing(&self) -> bool {
        matches!(
            self.operation,
            Operation::Land { .. }
                | Operation::LandCandidate { .. }
                | Operation::LandSquash { .. }
                | Operation::LandRebase { .. }
        )
    }

    pub(super) fn landing_command(
        &self,
        bytes: &[u8],
        format: GitHashAlgorithm,
        incarnation: RepositoryIncarnationId,
    ) -> Result<QueueLandingCommand, ApiError> {
        if bytes.len() > MAX_COMMAND_BYTES {
            return Err(ApiError::too_large());
        }
        let Operation::Land { number } = self.operation else {
            return Err(ApiError::bad("not_a_landing"));
        };
        let mut fields = BTreeMap::new();
        for (key, value) in parse_form(bytes, 13)? {
            if !matches!(
                key.as_str(),
                "expected_incarnation"
                    | "object_format"
                    | "expected_version"
                    | "expected_policy_epoch"
                    | "pull_request"
                    | "expected_pull_request_version"
                    | "source_ref"
                    | "source_ref_hex"
                    | "target_ref"
                    | "target_ref_hex"
                    | "expected_source_tip"
                    | "expected_target_tip"
            ) {
                return Err(ApiError::bad("unknown_or_inapplicable_field"));
            }
            if fields.insert(key, value).is_some() {
                return Err(ApiError::bad("duplicate_field"));
            }
        }
        binding(&mut fields, format, incarnation)?;
        let expected_version =
            AggregateVersion::try_new(parse_decimal(&take(&mut fields, "expected_version")?)?)
                .ok_or_else(|| ApiError::bad("invalid_expected_version"))?;
        expected_version
            .next()
            .and_then(AggregateVersion::next)
            .map_err(|_| ApiError::bad("version_exhausted"))?;
        let expected_pull_request_version = AggregateVersion::try_new(parse_decimal(&take(
            &mut fields,
            "expected_pull_request_version",
        )?)?)
        .ok_or_else(|| ApiError::bad("positive_pull_version_required"))?;
        expected_pull_request_version
            .next()
            .map_err(|_| ApiError::bad("version_exhausted"))?;
        let command = QueueLandingCommand {
            number,
            expected_version,
            expected_policy_epoch: PolicyEpoch::try_new(parse_decimal(&take(
                &mut fields,
                "expected_policy_epoch",
            )?)?)
            .map_err(|_| ApiError::bad("positive_policy_epoch_required"))?,
            pull_request: pull_number(&take(&mut fields, "pull_request")?)?,
            expected_pull_request_version,
            source_ref: branch(&mut fields, "source_ref", "source_ref_hex")?,
            head_tip: oid(&take(&mut fields, "expected_source_tip")?, format)?,
            target_ref: branch(&mut fields, "target_ref", "target_ref_hex")?,
            expected_target_tip: oid(&take(&mut fields, "expected_target_tip")?, format)?,
        };
        // Refuse deterministic malformed intent before entering admission; in
        // particular, an equal-tip candidate cannot look like a lost outcome.
        NativeMergeIntent::fast_forward_only(
            command.pull_request,
            command.expected_pull_request_version,
            command.source_ref.clone(),
            command.head_tip,
            command.target_ref.clone(),
            command.expected_target_tip,
        )
        .map_err(|_| ApiError::bad("invalid_queue_command"))?;
        Ok(command)
    }

    pub(super) fn command(
        &self,
        bytes: &[u8],
        format: GitHashAlgorithm,
        incarnation: RepositoryIncarnationId,
    ) -> Result<QueueCommand, ApiError> {
        if bytes.len() > MAX_COMMAND_BYTES {
            return Err(ApiError::too_large());
        }
        let Operation::Mutate { number, action } = self.operation else {
            return Err(ApiError::bad("not_a_mutation"));
        };
        let mut fields = BTreeMap::new();
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        for (key, value) in parse_form(bytes, MAX_QUEUE_ENTRIES + 12)? {
            let allowed = matches!(
                key.as_str(),
                "expected_version"
                    | "expected_incarnation"
                    | "object_format"
                    | "target_ref"
                    | "target_ref_hex"
            ) || match action {
                Action::Enqueue => matches!(
                    key.as_str(),
                    "pull_request"
                        | "expected_pull_request_version"
                        | "source_ref"
                        | "source_ref_hex"
                        | "expected_source_tip"
                        | "expected_target_tip"
                        | "priority"
                ),
                Action::Dequeue => matches!(key.as_str(), "pull_request" | "reason"),
                Action::Reorder => key == "entry",
            };
            if !allowed {
                return Err(ApiError::bad("unknown_or_inapplicable_field"));
            }
            if key == "entry" {
                if order.len() >= MAX_QUEUE_ENTRIES {
                    return Err(ApiError::too_large());
                }
                let entry = pull_number(&value)?;
                if !seen.insert(entry) {
                    return Err(ApiError::bad("duplicate_queue_entry"));
                }
                order.push(entry);
            } else if fields.insert(key, value).is_some() {
                return Err(ApiError::bad("duplicate_field"));
            }
        }
        binding(&mut fields, format, incarnation)?;
        let version = parse_decimal(&take(&mut fields, "expected_version")?)?;
        let expected_version = if version == 0 {
            if action != Action::Enqueue {
                return Err(ApiError::bad("invalid_expected_version"));
            }
            ExpectedVersion::NewStream
        } else {
            let version = AggregateVersion::try_new(version)
                .ok_or_else(|| ApiError::bad("invalid_expected_version"))?;
            version
                .next()
                .map_err(|_| ApiError::bad("version_exhausted"))?;
            ExpectedVersion::Exactly(version)
        };
        let target_ref = branch(&mut fields, "target_ref", "target_ref_hex")?;
        let action = match action {
            Action::Enqueue => QueueCommandAction::Enqueue {
                pull_request: pull_number(&take(&mut fields, "pull_request")?)?,
                expected_pull_request_version: AggregateVersion::try_new(parse_decimal(&take(
                    &mut fields,
                    "expected_pull_request_version",
                )?)?)
                .ok_or_else(|| ApiError::bad("positive_pull_version_required"))?,
                source_ref: branch(&mut fields, "source_ref", "source_ref_hex")?,
                head_tip: oid(&take(&mut fields, "expected_source_tip")?, format)?,
                expected_target_tip: oid(&take(&mut fields, "expected_target_tip")?, format)?,
                priority: u32::try_from(parse_decimal(
                    &fields.remove("priority").unwrap_or_else(|| "0".into()),
                )?)
                .map_err(|_| ApiError::bad("invalid_priority"))?,
            },
            Action::Dequeue => QueueCommandAction::Dequeue {
                pull_request: pull_number(&take(&mut fields, "pull_request")?)?,
                reason: match take(&mut fields, "reason")?.as_str() {
                    "withdrawn" => DequeueReason::Withdrawn,
                    "conflict" => DequeueReason::Conflict,
                    "check-failed" => DequeueReason::CheckFailed,
                    "base-moved" => DequeueReason::BaseMoved,
                    "evicted" => DequeueReason::Evicted,
                    "admin-override" => DequeueReason::AdminOverride,
                    _ => return Err(ApiError::bad("invalid_dequeue_reason")),
                },
            },
            Action::Reorder => {
                if order.is_empty() {
                    return Err(ApiError::bad("queue_order_required"));
                }
                QueueCommandAction::Reorder { order }
            }
        };
        Ok(QueueCommand {
            number,
            target_ref,
            expected_version,
            action,
        })
    }
}

pub(super) fn binding(
    fields: &mut BTreeMap<String, String>,
    format: GitHashAlgorithm,
    incarnation: RepositoryIncarnationId,
) -> Result<(), ApiError> {
    incarnation_binding(fields, incarnation)?;
    if take(fields, "object_format")? != format.as_str() {
        return Err(ApiError::bad("object_format_mismatch"));
    }
    Ok(())
}

pub(super) fn incarnation_binding(
    fields: &mut BTreeMap<String, String>,
    incarnation: RepositoryIncarnationId,
) -> Result<(), ApiError> {
    let pinned = take(fields, "expected_incarnation")?;
    let pinned_id = RepositoryIncarnationId::from_hex(&pinned)
        .map_err(|_| ApiError::bad("invalid_repository_incarnation"))?;
    if pinned_id.to_string() != pinned {
        return Err(ApiError::bad("invalid_repository_incarnation"));
    }
    if pinned_id != incarnation {
        return Err(ApiError::new(
            Status::Conflict,
            "repository_incarnation_mismatch",
        ));
    }
    Ok(())
}

pub(super) fn take(fields: &mut BTreeMap<String, String>, key: &str) -> Result<String, ApiError> {
    fields
        .remove(key)
        .ok_or_else(|| ApiError::bad("required_field_missing"))
}
fn number(text: &str) -> Result<QueueNumber, ApiError> {
    QueueNumber::try_new(parse_decimal(text)?).ok_or_else(|| ApiError::bad("invalid_queue_number"))
}
pub(super) fn pull_number(text: &str) -> Result<PullRequestNumber, ApiError> {
    PullRequestNumber::try_new(parse_decimal(text)?)
        .ok_or_else(|| ApiError::bad("invalid_pull_request_number"))
}
pub(super) fn branch(
    fields: &mut BTreeMap<String, String>,
    plain: &str,
    hex: &str,
) -> Result<RefName, ApiError> {
    let bytes = match (fields.remove(plain), fields.remove(hex)) {
        (Some(value), None) if value.len() <= 1024 => value.into_bytes(),
        (None, Some(value))
            if !value.is_empty()
                && value.len() <= 2048
                && value.len() % 2 == 0
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            value
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let digit = |byte: u8| {
                        if byte.is_ascii_digit() {
                            byte - b'0'
                        } else {
                            byte - b'a' + 10
                        }
                    };
                    (digit(pair[0]) << 4) | digit(pair[1])
                })
                .collect()
        }
        _ => return Err(ApiError::bad("exactly_one_branch_encoding_required")),
    };
    if !bytes.starts_with(b"refs/heads/") {
        return Err(ApiError::bad("full_branch_required"));
    }
    RefName::try_new(&bytes).map_err(|_| ApiError::bad("invalid_ref"))
}
pub(super) fn oid(value: &str, format: GitHashAlgorithm) -> Result<GitOid, ApiError> {
    if value.len() != format.digest_len() * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::bad("invalid_native_oid"));
    }
    GitOid::from_hex(format, value)
        .ok()
        .filter(|id| !id.is_zero())
        .ok_or_else(|| ApiError::bad("invalid_native_oid"))
}
