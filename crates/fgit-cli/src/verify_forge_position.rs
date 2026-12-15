//! Offline forge-position verification under independent head and stream
//! pins.

mod options;

use std::io::Write;
use std::time::Instant;

use fgit_verified_read::forge_position::{
    MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES, VerifiedForgePositionRefusal,
    decode_verified_forge_position_envelope, verify_forge_position_against_head_while,
};

use crate::verify_read::{head_token, hex, read_regular};
use options::Options;

const USAGE: &str = "usage: fg [--timeout-secs <seconds>] verify-forge-position
  --input <canonical-proof-file>
  --trusted-head <alg:algorithm:lowercase-digest>
  --stream <canonical-forge-stream-slug>

Verify membership or authorized ordered absence of one canonical forge stream
directly under RepositoryAuthorityHeadBody::forge_position_root. Both the head
commitment and the exact stream label MUST come from the caller independently
of the response. The canonical V2 frame, configuration, and cardinality-wrapped
forge-position Merkle v2.0 proof all verify before a result is printed. Only
authority-forge-position-merkle-v2 roots (layout code 3) are supported.

Input is a bounded regular file containing the original binary HTTP envelope.
No network, repository storage, credentials, current-head discovery or writes.
Success establishes a fact under the selected head; it does not verify event
payload availability, freshness, current authorization or permission to publish.

Success emits one JSON record naming the verified head, repository, stream,
exists=true/false, and when present the predecessor_position, event_count,
successor_position, and event_batch_root.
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
        "{{\"type\":\"verified_forge_position_error\",\"schema_version\":1,\"verified\":{},\"output_state\":{},\"code\":{},\"error\":{}}}",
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
    let bytes = read_regular(
        &options.input,
        MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES,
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
    let decoded = decode_verified_forge_position_envelope(bytes);
    if !live() {
        return Err(Error::new(
            "deadline_exceeded",
            "proof deadline expired during decoding",
        ));
    }
    let envelope = decoded.map_err(|error| Error::new("invalid_envelope", error.to_string()))?;
    let verified =
        verify_forge_position_against_head_while(options.head, options.stream, &envelope, live)
            .map_err(|error| {
                let kind = if matches!(error, VerifiedForgePositionRefusal::Cancelled) {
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
    let details = match verified.entry {
        Some(entry) => {
            let batch_root = format!(
                "alg:{}:{}",
                entry.event_batch_root().algorithm().code_point(),
                hex(entry.event_batch_root().bytes().as_bytes())
            );
            format!(
                "\"exists\":true,\"predecessor_position\":{},\"event_count\":{},\"successor_position\":{},\"event_batch_root\":{}",
                entry.predecessor_position(),
                entry.event_count(),
                entry.successor_position(),
                crate::publication_support::quote(&batch_root),
            )
        }
        None => "\"exists\":false".to_owned(),
    };
    let receipt = format!(
        "{{\"type\":\"verified_forge_position\",\"schema_version\":1,\"verified\":true,\"source_head\":{},\"repository_id\":{},\"stream\":{},{details},\"read_only\":true,\"freshness_verified\":false}}\n",
        crate::publication_support::quote(&head_token(verified.source_head)),
        crate::publication_support::quote(&hex(verified.repository_id.as_bytes())),
        crate::publication_support::quote(verified.stream.as_str()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_authority::authority_head_identity;
    use fgit_codec::{
        CryptoBodyIdentity, RepositoryConfigurationBody, body_id,
        harness::{digest_of, genesis_head},
    };
    use fgit_crypto::{
        ForgePositionLeafV2, forge_position_membership_proof_v2, forge_position_merkle_root_v2,
        forge_position_non_membership_proof_v2,
    };
    use fgit_types::{
        AsciiSlug, Digest, GitHashAlgorithm, RepositoryAuthorityHeadId, RootLayoutVersion,
    };
    use fgit_verified_read::{
        ForgePositionDisclosurePolicy, VerifiedReadAnswerV2, VerifiedReadEnvelopeV2,
        authorize_forge_position_absence, encode_verified_read_envelope_v2,
    };

    struct Open;
    impl ForgePositionDisclosurePolicy for Open {
        fn permits_forge_position_disclosure(&self, _stream: &AsciiSlug) -> bool {
            true
        }
    }

    fn fixture_envelope(present: bool) -> (RepositoryAuthorityHeadId, AsciiSlug, Vec<u8>) {
        let leaf =
            ForgePositionLeafV2::try_new(AsciiSlug::from_static("issue/1"), 4, 2, digest_of(0x55))
                .expect("leaf");
        let entries = [leaf];
        let cfg = RepositoryConfigurationBody {
            root_layout: RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
            object_format: GitHashAlgorithm::Sha1,
            hidden_ref_rules: Vec::new(),
        };
        let cfg_id = body_id(&CryptoBodyIdentity, &cfg).expect("cfg id");
        let mut head = genesis_head();
        head.configuration_root = Digest::new(cfg_id.algorithm(), *cfg_id.digest());
        head.forge_position_root = forge_position_merkle_root_v2(&entries).expect("root");
        let head_id = authority_head_identity(&head).expect("head id");
        let (stream, answer) = if present {
            let (entry, proof) =
                forge_position_membership_proof_v2(&entries, &leaf.stream()).expect("proof");
            (
                leaf.stream(),
                VerifiedReadAnswerV2::ForgePositionMembership {
                    entry,
                    proof: Box::new(proof),
                },
            )
        } else {
            let missing = AsciiSlug::from_static("issue/2");
            let absence = authorize_forge_position_absence(&Open, missing, |candidate| {
                *candidate == leaf.stream()
            })
            .expect("absence");
            let proof =
                forge_position_non_membership_proof_v2(&entries, &missing).expect("absence proof");
            (
                missing,
                VerifiedReadAnswerV2::AuthorizedForgePositionAbsence {
                    absence,
                    proof: Box::new(proof),
                },
            )
        };
        let env = VerifiedReadEnvelopeV2::new(head, Some(cfg), answer);
        let wire = encode_verified_read_envelope_v2(&env).expect("encode");
        (head_id, stream, wire)
    }

    #[test]
    fn verify_forge_position_cli_emits_verified_json_for_membership_and_absence_and_refuses_tampering()
     {
        for (present, expected_substring) in [
            (
                true,
                "\"exists\":true,\"predecessor_position\":4,\"event_count\":2,\"successor_position\":6,",
            ),
            (false, "\"exists\":false,\"read_only\":true"),
        ] {
            let (head, stream, wire) = fixture_envelope(present);
            let options = Options {
                input: std::path::PathBuf::from("unused"),
                head,
                stream,
            };
            let mut out = Vec::new();
            publish_verified_while(&options, &wire, &|| true, &mut out)
                .expect("honest frame verifies");
            let json = String::from_utf8(out).expect("utf8 json");
            assert!(json.contains("\"type\":\"verified_forge_position\""));
            assert!(json.contains("\"verified\":true"));
            assert!(json.contains(expected_substring), "got: {json}");

            // Wrong stream pin refuses with zero output written.
            let wrong_stream = Options {
                input: std::path::PathBuf::from("unused"),
                head,
                stream: AsciiSlug::from_static("issue/99"),
            };
            let mut refused_out = Vec::new();
            let err = publish_verified_while(&wrong_stream, &wire, &|| true, &mut refused_out)
                .expect_err("wrong stream must refuse");
            assert_eq!(err.kind, "verification_refused");
            assert!(refused_out.is_empty());

            // Cancelled before verification refuses cleanly.
            let mut cancelled_out = Vec::new();
            let err = publish_verified_while(&options, &wire, &|| false, &mut cancelled_out)
                .expect_err("cancelled must refuse");
            assert_eq!(err.kind, "deadline_exceeded");
            assert!(cancelled_out.is_empty());
        }
    }

    #[test]
    fn verify_forge_position_cli_option_parser_rejects_invalid_streams_and_accepts_canonical_args()
    {
        let (head, stream, _) = fixture_envelope(true);
        let token = head_token(head);
        let args = vec![
            "--input".to_owned(),
            "proof.bin".to_owned(),
            "--trusted-head".to_owned(),
            token.clone(),
            "--stream".to_owned(),
            stream.as_str().to_owned(),
        ];
        let parsed = options::parse(&args).expect("canonical args parse");
        assert_eq!(parsed.head, head);
        assert_eq!(parsed.stream, stream);

        let bad_stream = vec![
            "--input".to_owned(),
            "proof.bin".to_owned(),
            "--trusted-head".to_owned(),
            token,
            "--stream".to_owned(),
            "ISSUE/1".to_owned(),
        ];
        let err = options::parse(&bad_stream).expect_err("uppercase stream must refuse");
        assert_eq!(err.kind, "invalid_stream");
    }
}
