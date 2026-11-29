//! Offline standalone ref verification. The retained frame cannot choose the
//! client's independently trusted head or exact queried ref.

mod options;
#[cfg(test)]
mod tests;

use std::io::Write;
use std::time::Instant;

use fgit_verified_read::reference::{
    MAX_VERIFIED_REF_FRAME_BYTES, VerifiedRefRefusal, decode_verified_ref_envelope,
    verify_ref_against_head_while,
};

use crate::verify_read::{head_token, hex, read_regular};
use options::Options;

const USAGE: &str = "usage: fg [--timeout-secs <seconds>] verify-ref
  --input <canonical-proof-file>
  --trusted-head <alg:algorithm:lowercase-digest>
  (--ref <full-ref> | --ref-hex <raw-ref-hex>)

Verify a standalone canonical ref inclusion or authorized absence envelope.
The head commitment MUST come from an independently trusted source. The proof
cannot choose that pin or the exact requested ref. All canonical framing,
configuration, head, query, Merkle and native object-domain checks precede output.

Input is a bounded regular file containing the original binary envelope from
the verified-ref HTTP endpoint or the concatenated, hex-decoded MCP proof chunks.
No network, repository storage, credentials, current-head discovery or writes.
Both SHA-1 and SHA-256 tips are preserved; annotated tags are not peeled.
Historical proofs verify under their exact original head and layout; success
does not establish freshness, current authorization or publication authority.

Success emits one JSON record with the verified head, raw ref, native object
format and tip (exists=true), or verified absence (exists=false, object_id=null).
Limits: 262144 proof bytes, 1024 ref bytes, 64 Merkle siblings per witness path.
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
        "{{\"type\":\"verified_ref_error\",\"schema_version\":1,\"verified\":{},\"output_state\":{},\"code\":{},\"error\":{}}}",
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
        MAX_VERIFIED_REF_FRAME_BYTES,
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
    let decoded = decode_verified_ref_envelope(bytes);
    if !live() {
        return Err(Error::new(
            "deadline_exceeded",
            "proof deadline expired during decoding",
        ));
    }
    let envelope = decoded.map_err(|error| Error::new("invalid_envelope", error.to_string()))?;
    let verified = verify_ref_against_head_while(options.head, &options.reference, &envelope, live)
        .map_err(|error| {
            let kind = if matches!(error, VerifiedRefRefusal::Cancelled) {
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
    let oid = verified.object_id.map_or_else(
        || "null".to_owned(),
        |oid| crate::publication_support::quote(&oid.to_string()),
    );
    // No ref bytes are interpreted as terminal instructions or a host path.
    let receipt = format!(
        "{{\"type\":\"verified_ref\",\"schema_version\":1,\"verified\":true,\"source_head\":{},\"repository_id\":{},\"object_format\":{},\"ref_hex\":{},\"exists\":{},\"object_id\":{},\"read_only\":true,\"freshness_verified\":false}}\n",
        crate::publication_support::quote(&head_token(verified.source_head)),
        crate::publication_support::quote(&hex(verified.repository_id.as_bytes())),
        crate::publication_support::quote(verified.object_format.as_str()),
        crate::publication_support::quote(&hex(verified.reference.as_bytes())),
        verified.object_id.is_some(),
        oid,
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
