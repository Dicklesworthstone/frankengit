//! Independently granted queue management and exact native head landing.
//! Membership grants never authorize the separate protected code publication.
mod candidate;
mod output;
mod prefix;
mod preparation;
mod refresh;
mod request;
#[cfg(test)]
mod tests;

use std::io::{self, Read, Write};

use fgit_authority::IdempotencyKey;
use fgit_types::DecisionOutcome;
use fgit_wire::smart_http::{BodyFraming, HttpLimits, HttpVersion, Service, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::drive_request_while;
use super::issues::{ApiError, Reply as JsonReply, admission_error, read_form};
use super::{Profile, Status, retry_key};
use crate::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, LoopbackReceiveSession,
    NodeWorkspaceRefusal, OneNode,
};
pub(super) use preparation::take_rebase_guards;
use request::Operation;
pub(super) use request::Request;

const ROUTE: &str = "/api/v1/queues";
const MAX_COMMAND_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

pub(super) enum Reply {
    Json(JsonReply),
    Preparation(super::pulls::PreparationReply),
}
impl Reply {
    pub(super) fn send(&self, writer: &mut impl Write, version: HttpVersion) -> io::Result<()> {
        match self {
            Self::Json(reply) => reply.send(writer, version),
            Self::Preparation(reply) => reply.send(writer, version),
        }
    }
}

pub(super) fn is_route(target: &str) -> bool {
    target
        .split('?')
        .next()
        .is_some_and(|path| path.contains(ROUTE))
}

pub(super) fn authenticate(
    request: &Request<'_>,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    profile: &Profile,
) -> Result<LoopbackReceiveSession, ApiError> {
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(ApiError::not_found());
    }
    let permitted = if request.is_preparation() {
        profile.config.http_queue_management_enabled()
            && profile.allow_pulls()
            && grant.permits(Service::UploadPack)
            && grant.permits_pulls(false)
            && grant.permits_queues(false)
    } else if request.is_refresh() {
        profile.config.http_queue_management_enabled()
            && profile.allow_pulls()
            && grant.permits_queues(true)
            && grant.permits_pulls(true)
    } else if request.is_landing() {
        profile.config.http_queue_landings_enabled() && grant.permits_queue_landing()
    } else {
        profile.config.http_queue_management_enabled()
            && grant.permits_queues(request.is_mutation())
    };
    if !permitted {
        return Err(ApiError::new(Status::Forbidden, "forbidden"));
    }
    let key = retry_key(raw_head).map_err(|_| ApiError::bad("invalid_idempotency_key"))?;
    let key = if request.is_mutation() {
        key.ok_or_else(|| ApiError::bad("idempotency_key_required"))?
    } else {
        if key.is_some() {
            return Err(ApiError::bad("idempotency_key_not_allowed"));
        }
        b"queue-read-no-publication".as_slice()
    };
    Ok(grant.session(
        IdempotencyKey::new(key.to_vec()).map_err(|_| ApiError::bad("invalid_idempotency_key"))?,
    ))
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    framing: BodyFraming,
    reader: &mut impl Read,
    limits: HttpLimits,
    maximum_response: u64,
) -> Result<Reply, ApiError> {
    let authenticated = session
        .authenticated_session()
        .ok_or_else(|| ApiError::new(Status::Unauthorized, "unauthorized"))?;
    if let Operation::Prepare { number } | Operation::PrepareRebase { number } = &request.operation
    {
        // The candidate encoder owns its binary response envelope. Queue
        // metadata's smaller JSON cap does not narrow the downloadable bundle.
        return preparation::execute(
            node,
            *number,
            matches!(request.operation, Operation::PrepareRebase { .. }),
            framing,
            reader,
            limits,
            maximum_response,
        )
        .map(Reply::Preparation);
    }
    if let Operation::PreparePrefix { number } = &request.operation {
        return prefix::execute(
            node,
            *number,
            session,
            framing,
            reader,
            limits,
            maximum_response,
        )
        .map(Reply::Preparation);
    }
    if let Operation::Refresh { number } = &request.operation {
        return refresh::execute(
            node,
            *number,
            session,
            framing,
            reader,
            limits,
            maximum_response,
        )
        .map(Reply::Json);
    }
    let principal = authenticated.principal_id();
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = node.session_request_context(&deadline);
    let mut live = || !deadline.expired();
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(MAX_RESPONSE_BYTES);
    let read_error = |error: crate::treefs_workspace::QueueReadRefusal| {
        if error.is_snapshot_unavailable() {
            ApiError::snapshot_moved()
        } else {
            ApiError::unavailable()
        }
    };
    match &request.operation {
        Operation::List(page) => {
            let selected = drive_request_while(
                node,
                &context,
                node.read_queues_in(
                    &context,
                    &RefVisibility::default(),
                    page.after,
                    page.limit,
                    page.expected_head,
                ),
                &mut live,
            )
            .map_err(read_error)?;
            Ok(Reply::Json(JsonReply {
                status: Status::Success,
                body: output::list(node, *page, &selected, maximum)?,
                terminal: None,
            }))
        }
        Operation::Show {
            number,
            expected_head,
        } => {
            let selected = drive_request_while(
                node,
                &context,
                node.read_queue_in(&context, &RefVisibility::default(), *number, *expected_head),
                &mut live,
            )
            .map_err(read_error)?;
            Ok(Reply::Json(JsonReply {
                status: if selected.queue.is_some() {
                    Status::Success
                } else {
                    Status::NotFound
                },
                body: output::show(node, *number, *expected_head, &selected, maximum)?,
                terminal: None,
            }))
        }
        Operation::LandCandidate { boundary, .. }
        | Operation::LandSquash { boundary, .. }
        | Operation::LandRebase { boundary, .. } => {
            let bytes = super::pulls::read_candidate_upload(reader, framing, limits)?;
            let (metadata, bundle) = super::pulls::candidate_upload(&bytes, boundary, &mut live)?;
            if !live() {
                return Err(ApiError::from_status(Status::Timeout, false));
            }
            let command = match &request.operation {
                Operation::LandCandidate { .. } => {
                    candidate::Command::TwoParent(request.candidate_landing_command(
                        metadata,
                        node.object_format,
                        node.repository_incarnation_id(),
                    )?)
                }
                Operation::LandSquash { .. } => {
                    candidate::Command::Squash(request.squash_landing_command(
                        metadata,
                        node.object_format,
                        node.repository_incarnation_id(),
                    )?)
                }
                Operation::LandRebase { .. } => {
                    candidate::Command::Rebase(request.rebase_landing_command(
                        metadata,
                        node.object_format,
                        node.repository_incarnation_id(),
                    )?)
                }
                _ => unreachable!(),
            };
            // This gateway ceiling applies even to known original outcomes;
            // narrowed credentials can instead use independent outcomes-read.
            super::require_ref_writes(authenticated, [&command.merge().target_ref])?;
            let (tx, terminal) = match &command {
                candidate::Command::TwoParent(command) => drive_request_while(
                    node,
                    &context,
                    node.land_queue_head_bundle_durable_in(
                        &context,
                        session,
                        command,
                        bundle.unwrap_or(&[]),
                        Default::default(),
                    ),
                    &mut live,
                ),
                candidate::Command::Squash(command) => drive_request_while(
                    node,
                    &context,
                    node.receive_queue_squash_bundle_in(
                        &context,
                        session,
                        command,
                        bundle.unwrap_or(&[]),
                        Default::default(),
                    ),
                    &mut live,
                ),
                candidate::Command::Rebase(command) => drive_request_while(
                    node,
                    &context,
                    node.receive_queue_rebase_bundle_in(
                        &context,
                        session,
                        command,
                        bundle.unwrap_or(&[]),
                        Default::default(),
                    ),
                    &mut live,
                ),
            }
            .map_err(|error| match error {
                NodeWorkspaceRefusal::WorkspacePublication(source) => admission_error(*source),
                _ => ApiError::unknown(),
            })?;
            // A canonical terminal wins over a late timeout. Never reread a
            // later queue, policy or PR to describe this historical decision.
            let body = output::candidate_landing(node, principal, &command, tx, terminal);
            if body.len() > maximum {
                eprintln!(
                    "Queue candidate HTTP response limit after canonical outcome for transaction {tx}; recover the original key"
                );
                return Err(ApiError::unknown());
            }
            Ok(Reply::Json(JsonReply {
                status: match terminal.outcome {
                    DecisionOutcome::Committed { .. } => Status::Success,
                    DecisionOutcome::Refused { .. } => Status::Conflict,
                },
                body,
                terminal: Some((tx, terminal)),
            }))
        }
        Operation::Mutate { .. } | Operation::Land { .. } => {
            let limits = HttpLimits {
                max_body_bytes: limits.max_body_bytes.min(MAX_COMMAND_BYTES as u64),
                max_body_wire_bytes: limits
                    .max_body_wire_bytes
                    .min((MAX_COMMAND_BYTES + 64 * 1024) as u64),
                max_chunks: limits.max_chunks.min(4096),
                ..limits
            };
            let bytes = read_form(reader, framing, limits)?;
            let (tx, terminal, body) = if request.is_landing() {
                let command = request.landing_command(
                    &bytes,
                    node.object_format,
                    node.repository_incarnation_id(),
                )?;
                // Match every HTTP code publisher: a narrowed credential may
                // recover through outcomes-read, but may not resubmit a target
                // write it no longer permits, even with a previously used key.
                super::require_ref_writes(authenticated, [&command.target_ref])?;
                let (tx, terminal) = drive_request_while(
                    node,
                    &context,
                    node.land_queue_head_durable_in(
                        &context,
                        session,
                        &command,
                        Default::default(),
                    ),
                    &mut live,
                )
                .map_err(admission_error)?;
                (
                    tx,
                    terminal,
                    output::landing(node, principal, &command, tx, terminal),
                )
            } else {
                let command = request.command(
                    &bytes,
                    node.object_format,
                    node.repository_incarnation_id(),
                )?;
                command
                    .proposed_event(principal, node.object_format)
                    .map_err(|_| ApiError::bad("invalid_queue_command"))?;
                let (tx, terminal) = drive_request_while(
                    node,
                    &context,
                    node.admit_queue_durable_in(&context, session, &command, Default::default()),
                    &mut live,
                )
                .map_err(admission_error)?;
                (
                    tx,
                    terminal,
                    output::mutation(node, principal, &command, tx, terminal),
                )
            };
            // Return the original terminal, without a latest-state read that
            // could change an identical retry's result or its disclosure.
            if body.len() > maximum {
                eprintln!(
                    "Queue HTTP response limit after canonical outcome for transaction {tx}; recover the original key"
                );
                return Err(ApiError::unknown());
            }
            Ok(Reply::Json(JsonReply {
                status: match terminal.outcome {
                    DecisionOutcome::Committed { .. } => Status::Success,
                    DecisionOutcome::Refused { .. } => Status::Conflict,
                },
                body,
                terminal: Some((tx, terminal)),
            }))
        }
        Operation::Prepare { .. }
        | Operation::PrepareRebase { .. }
        | Operation::PreparePrefix { .. }
        | Operation::Refresh { .. } => Err(ApiError::unavailable()),
    }
}
