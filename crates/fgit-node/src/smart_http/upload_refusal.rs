//! Bounded Git diagnostics for resource refusals raised before an HTTP pack.
//!
//! Only known public resource causes cross this boundary. Storage errors,
//! object identifiers, authority internals and caller-controlled text do not.

use super::NodeSmartHttpRefusal;
use crate::NodeGitDaemonServeRefusal;
use crate::upload_refusal::{pack_line, transport_line};

pub(super) fn line(refusal: &NodeSmartHttpRefusal) -> Option<Vec<u8>> {
    match refusal {
        NodeSmartHttpRefusal::Pack(refusal) => pack_line(refusal),
        NodeSmartHttpRefusal::Serve(refusal) => match refusal.as_ref() {
            NodeGitDaemonServeRefusal::Pack(refusal) => pack_line(refusal),
            NodeGitDaemonServeRefusal::Transport(refusal) => transport_line(refusal),
            _ => None,
        },
        _ => None,
    }
}

/// What Git may display when the selected pack is refused after its prefix
/// already went out early (frankengit-bqhn). The response is a 200 by then,
/// so the cause travels on band 3: the allowlisted line without its `ERR `
/// framing, or one fixed sentence when the cause stays local.
pub(super) fn sideband_message(refusal: &NodeSmartHttpRefusal) -> Vec<u8> {
    let Some(line) = line(refusal) else {
        return UNLISTED_SIDEBAND_MESSAGE.to_vec();
    };
    let text = line.strip_prefix(b"ERR ").unwrap_or(&line);
    text.strip_suffix(b"\n").unwrap_or(text).to_vec()
}

const UNLISTED_SIDEBAND_MESSAGE: &[u8] =
    b"upload-pack could not prepare the selected pack; the server log records the cause";

#[cfg(test)]
mod tests;
