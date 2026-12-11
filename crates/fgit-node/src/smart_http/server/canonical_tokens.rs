//! Live per-request authentication for canonical `fg_pat_` personal access
//! tokens over Smart HTTP and forge HTTP APIs.
//!
//! Every request carrying a `fg_pat_` bearer or Basic password leases a pooled
//! node, authenticates against the current canonical `RepositoryAuthorityHead`,
//! checks revocation and expiry live (never cached), and builds a one-request
//! `CredentialSource::CanonicalToken`. A revoked, rotated, or unknown `fg_pat_`
//! token immediately returns `401 Unauthorized` and never falls through to a
//! file-based credential table.

use fgit_forge::event::principal_token::PRINCIPAL_TOKEN_PREFIX;
use fgit_wire::smart_http::head::Envelope;

use super::{Profile, Status, credentials};
use crate::identity_records::valid_principal_token;
use crate::smart_http::drive_request_while;
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling};

pub(super) fn authenticate(
    profile: &Profile,
    envelope: &Envelope<'_>,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<Option<Profile>, Status> {
    let Some(raw_token) = credentials::extract_canonical_pat(envelope.authorization()) else {
        return Ok(None);
    };
    if !raw_token.starts_with(PRINCIPAL_TOKEN_PREFIX.as_bytes()) {
        return Ok(None);
    }
    if !valid_principal_token(&raw_token) {
        return Err(Status::Unauthorized);
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Status::Unavailable)?
        .as_secs();
    let deadline = GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let node = profile.nodes.lease().ok_or(Status::Unavailable)?;
    let context = node.session_request_context(&deadline);
    let authenticated = drive_request_while(
        &node,
        &context,
        node.authenticate_principal_token_in(&context, &raw_token, now_secs),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if authenticated.is_ok()
        || matches!(
            authenticated,
            Err(crate::NodeReceiveTransportRefusal::Unauthenticated)
        ) {
        profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    let authenticated = authenticated.map_err(|error| match error {
        crate::NodeReceiveTransportRefusal::Unauthenticated => Status::Unauthorized,
        _ => Status::Unavailable,
    })?;
    let grant = credentials::Grant::canonical_token(&authenticated)
        .map_err(Status::from)?;
    let mut selected = profile.clone();
    selected.credentials = credentials::CredentialSource::CanonicalToken {
        digest: authenticated.digest,
        grant,
    };
    Ok(Some(selected))
}
