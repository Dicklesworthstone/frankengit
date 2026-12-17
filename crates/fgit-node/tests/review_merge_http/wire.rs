//! Review HTTP form-encoding and mutation request helpers shared between
//! integration tests and focused lib tests without pulling in fixture builders.

use super::base::{Endpoint, Reply, encode, exchange, request, status};

use fgit_forge::event::pull_request::PullRequestData;
use fgit_forge::event::review::CandidateBinding;
use fgit_types::PolicyEpoch;

#[must_use]
pub fn common_parts(
    data: &PullRequestData,
    binding: CandidateBinding,
    epoch: PolicyEpoch,
) -> String {
    format!(
        "object_format={}&pull_request_version=1&policy_epoch={}&source_ref={}&target_ref={}&source_tip={}&target_tip={}&merge_base={}&candidate_commit={}",
        data.source_tip.algorithm().as_str(),
        epoch.get(),
        encode(data.source_ref.as_bytes()),
        encode(data.target_ref.as_bytes()),
        data.source_tip,
        data.target_tip,
        binding.merge_base,
        binding.commit
    )
}

#[must_use]
pub fn review_form_parts(
    data: &PullRequestData,
    binding: CandidateBinding,
    epoch: PolicyEpoch,
    version: u64,
) -> String {
    common_parts(data, binding, epoch)
        + &format!("&expected_version={version}&reason=Reviewed+exact+candidate")
}

#[must_use]
pub fn mutation_bytes(
    endpoint: &Endpoint,
    action: &str,
    token: char,
    key: &str,
    command: &str,
    bundle: Option<&[u8]>,
    chunked: bool,
) -> Vec<u8> {
    let (body, content_type) = if let Some(bundle) = bundle {
        let mut command_part = b"--review-boundary\r\nContent-Disposition: form-data; name=\"command\"\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n".to_vec();
        command_part.extend_from_slice(command.as_bytes());
        command_part.extend_from_slice(b"\r\n");
        let mut bundle_part = b"--review-boundary\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"candidate.bundle\"\r\nContent-Type: application/x-git-bundle\r\n\r\n".to_vec();
        bundle_part.extend_from_slice(bundle);
        bundle_part.extend_from_slice(b"\r\n");
        let mut body = if chunked {
            [bundle_part, command_part].concat()
        } else {
            [command_part, bundle_part].concat()
        };
        body.extend_from_slice(b"--review-boundary--\r\n");
        (body, "multipart/form-data; boundary=review-boundary")
    } else {
        (
            command.as_bytes().to_vec(),
            "application/x-www-form-urlencoded",
        )
    };
    let (wire, framing) = if chunked {
        let mut wire = Vec::new();
        for chunk in body.chunks(97) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        (wire, "Transfer-Encoding: chunked\r\n".to_owned())
    } else {
        (body.clone(), format!("Content-Length: {}\r\n", body.len()))
    };
    request(
        endpoint,
        "POST",
        &format!("/api/v1/pulls/1/{action}"),
        token,
        &format!("Content-Type: {content_type}\r\n{framing}Idempotency-Key: {key}\r\n"),
        &wire,
    )
}

#[must_use]
pub fn send(
    endpoint: &Endpoint,
    action: &str,
    token: char,
    key: &str,
    command: &str,
    bundle: Option<&[u8]>,
    chunked: bool,
) -> Reply {
    exchange(
        endpoint,
        &mutation_bytes(endpoint, action, token, key, command, bundle, chunked),
        true,
    )
}

pub fn accepted(reply: &Reply) {
    status(reply, 200);
    assert!(reply.body.contains("\"outcome\":\"committed\""));
    assert!(reply.body.contains("\"delivery_acknowledged\":null"));
}
