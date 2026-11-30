//! Offline object-membership verification under independent head and object
//! pins. An admitted object need not remain reachable from a current ref.

mod options;
#[cfg(test)]
mod tests;

use std::io::Write;
use std::time::Instant;

use fgit_verified_read::object::{
    MAX_VERIFIED_OBJECT_FRAME_BYTES, VerifiedObjectRefusal, decode_verified_object_envelope,
    verify_object_against_head_while,
};

use crate::verify_read::{head_token, hex, read_regular};
use options::Options;

const USAGE: &str = "usage: fg [--timeout-secs <seconds>] verify-object
  --input <canonical-proof-file>
  --trusted-head <alg:algorithm:lowercase-digest>
  --oid <sha1:lowercase-hex | sha256:lowercase-hex>

Verify membership or authorized absence in the cumulative admitted object
closure. The head commitment and exact typed object ID MUST come from the
caller independently of the response. The canonical V2 frame, configuration,
head-selected commit record, native object domain and Merkle proof all verify
before a result is printed. Only authority-object-merkle-v2 roots are supported.

Input is a bounded regular file containing the original binary HTTP envelope
or concatenated, hex-decoded MCP proof chunks. No network, repository storage,
credentials, current-head discovery or writes. Success establishes a fact under
the selected head; it does not verify object bytes, current reachability,
freshness, current authorization or permission to publish.

Success emits one JSON record naming the verified head, repository, object
format, exact object ID and exists=true/false in cumulative_admitted_closure.
Limits: 262144 proof bytes and 64 Merkle siblings per witness path.
Exit 0: verified JSON written; 2: typed refusal or output failure.";

#[derive(Debug)]
pub(super) struct Error {
    kind: &'static str,
    detail: String,
    verified: bool,
    output_state: &'static str,
}

impl Error {
    fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            verified: false,
            output_state: "none",
        }
    }

    fn after_verification(
        kind: &'static str,
        detail: impl Into<String>,
        state: &'static str,
    ) -> Self {
        Self {
            kind,
            detail: detail.into(),
            verified: true,
            output_state: state,
        }
    }
}

pub(super) fn error_json(error: &Error) -> String {
    format!(
        "{{\"type\":\"verified_object_error\",\"schema_version\":1,\"verified\":{},\"output_state\":{},\"code\":{},\"error\":{}}}",
        error.verified,
        crate::publication_support::quote(error.output_state),
        crate::publication_support::quote(error.kind),
        crate::publication_support::quote(&error.detail),
    )
}

pub(super) fn run(arguments: &[String]) -> Result<(), Error> {
    if arguments == ["--help"] {
        return writeln!(std::io::stdout().lock(), "{USAGE}")
            .map_err(|error| Error::new("output_failed", error.to_string()));
    }
    let options = options::parse(arguments)?;
    let deadline = Instant::now()
        .checked_add(fgit_cli::command_timeout_duration())
        .ok_or_else(|| Error::new("invalid_deadline", "command timeout is not representable"))?;
    // Share the existing symlink/identity/race checks and bounded read loop.
    let bytes = read_regular(
        &options.input,
        MAX_VERIFIED_OBJECT_FRAME_BYTES,
        "proof_file",
        false,
        deadline,
    )
    .map_err(|error| Error::new(error.kind, error.detail))?;
    publish_verified_while(
        &options,
        &bytes,
        &|| Instant::now() < deadline,
        &mut std::io::stdout().lock(),
    )
}

fn publish_verified_while(
    options: &Options,
    bytes: &[u8],
    live: &dyn Fn() -> bool,
    output: &mut impl Write,
) -> Result<(), Error> {
    if !live() {
        return Err(Error::new("deadline_exceeded", "proof deadline expired"));
    }
    let decoded = decode_verified_object_envelope(bytes);
    if !live() {
        return Err(Error::new(
            "deadline_exceeded",
            "proof deadline expired during decoding",
        ));
    }
    let envelope = decoded.map_err(|error| Error::new("invalid_envelope", error.to_string()))?;
    let verified =
        verify_object_against_head_while(options.head, options.object_id, &envelope, live)
            .map_err(|error| {
                let kind = if matches!(error, VerifiedObjectRefusal::Cancelled) {
                    "deadline_exceeded"
                } else {
                    "verification_refused"
                };
                Error::new(kind, error.to_string())
            })?;
    if !live() {
        return Err(Error::after_verification(
            "deadline_exceeded",
            "proof deadline expired before output",
            "not_written",
        ));
    }
    let receipt = format!(
        "{{\"type\":\"verified_object\",\"schema_version\":1,\"verified\":true,\"source_head\":{},\"repository_id\":{},\"object_format\":{},\"object_id\":{},\"exists\":{},\"membership_scope\":\"cumulative_admitted_closure\",\"read_only\":true,\"freshness_verified\":false,\"reachability_verified\":false}}\n",
        crate::publication_support::quote(&head_token(verified.source_head)),
        crate::publication_support::quote(&hex(verified.repository_id.as_bytes())),
        crate::publication_support::quote(verified.object_format.as_str()),
        crate::publication_support::quote(&verified.object_id.to_string()),
        verified.present,
    );
    if !live() {
        return Err(Error::after_verification(
            "deadline_exceeded",
            "proof deadline expired before output",
            "not_written",
        ));
    }
    output.write_all(receipt.as_bytes()).map_err(|error| {
        Error::after_verification("output_failed", error.to_string(), "partial_or_unwritten")
    })?;
    output_checkpoint(live)?;
    output.flush().map_err(|error| {
        Error::after_verification("output_failed", error.to_string(), "partial_or_unwritten")
    })?;
    output_checkpoint(live)
}

fn output_checkpoint(live: &dyn Fn() -> bool) -> Result<(), Error> {
    if live() {
        Ok(())
    } else {
        Err(Error::after_verification(
            "deadline_exceeded",
            "verified output exceeded the command deadline",
            "partial_or_unwritten",
        ))
    }
}
