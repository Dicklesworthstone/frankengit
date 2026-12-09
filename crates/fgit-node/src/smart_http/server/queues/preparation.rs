//! Body-bearing, read-only construction of one exact canonical queue head.
//! The queue gateway has already required fetch, PR-read and queue-read on a
//! single credential. Native preparation owns selection, visibility and bytes.

pub(super) mod request;

use std::collections::BTreeMap;
use std::io::Read;

use fgit_forge::preparation::PreparationLimits;
use fgit_forge::{AggregateVersion, PullRequestNumber, QueueNumber};
use fgit_types::RepositoryIncarnationId;
use fgit_wire::smart_http::{BodyFraming, HttpLimits};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{ApiError, MAX_FORM_BYTES, parse_decimal, read_form};
use super::super::pulls::{
    PreparationReply, candidate_preparation_error, prepare_queue_rebase, queue_preparation_reply,
};
use crate::smart_http::drive_request_while;
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, OneNode};

// Shared form decoding enforces this bound before growth for both fixed and
// chunked requests. It also permits the native 64 KiB message as exact hex.
pub(super) const MAX_COMMAND_BYTES: usize = MAX_FORM_BYTES;

pub(super) fn execute(
    node: &OneNode,
    number: QueueNumber,
    rebase: bool,
    framing: BodyFraming,
    reader: &mut impl Read,
    limits: HttpLimits,
    maximum_response: u64,
) -> Result<PreparationReply, ApiError> {
    let bytes = read_form(reader, framing, limits)?;
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = node.session_request_context(&deadline);
    let mut live = || !deadline.expired();
    let maximum = usize::try_from(maximum_response).unwrap_or(usize::MAX);
    if rebase {
        return prepare_queue_rebase(node, number, bytes, &context, maximum, &mut live);
    }
    let command = request::parse(&bytes, node.object_format, node.repository_incarnation_id())?;
    drop(bytes);
    let visibility = RefVisibility::new();
    let prepared = drive_request_while(
        node,
        &context,
        node.prepare_queue_head_bundle_with_options_in(
            &context,
            number,
            command.expected_version,
            &command.subject,
            &visibility,
            &command.metadata,
            PreparationLimits::default(),
            command.profile,
            command.style,
        ),
        &mut live,
    )
    .map_err(|error| candidate_preparation_error(&error))?;
    queue_preparation_reply(
        node,
        prepared,
        command.profile,
        command.style,
        maximum,
        &mut live,
    )
}

pub(in crate::smart_http::server) fn take_rebase_guards(
    fields: &mut BTreeMap<String, String>,
    incarnation: RepositoryIncarnationId,
) -> Result<(PullRequestNumber, AggregateVersion), ApiError> {
    use super::request::{incarnation_binding, pull_number, take};
    incarnation_binding(fields, incarnation)?;
    let pull_request = pull_number(&take(fields, "pull_request")?)?;
    let version =
        AggregateVersion::try_new(parse_decimal(&take(fields, "expected_queue_version")?)?)
            .ok_or_else(|| ApiError::bad("invalid_expected_version"))?;
    version
        .next()
        .and_then(AggregateVersion::next)
        .map_err(|_| ApiError::bad("version_exhausted"))?;
    Ok((pull_request, version))
}
