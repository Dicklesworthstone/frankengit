#![forbid(unsafe_code)]
//! Exact administrator dismissal, distinct from a reviewer's own vote authority.
use super::super::types::{FieldClassification, McpField, McpToolEntry};

const DECIMAL: Option<&str> = Some("^[1-9][0-9]*$");
const OID: Option<&str> = Some("^(?:[0-9a-f]{40}|[0-9a-f]{64})$");

const fn input(
    name: &'static str,
    description: &'static str,
    required: bool,
    max_bytes: u32,
    pattern: Option<&'static str>,
) -> McpField {
    McpField {
        name,
        field_type: "string",
        classification: FieldClassification::SelectorPosition,
        description,
        required,
        max_bytes: Some(max_bytes),
        pattern,
    }
}

const INPUTS: &[McpField] = &[
    input(
        "number",
        "Positive PR number from the original review subject.",
        true,
        20,
        DECIMAL,
    ),
    input(
        "expected_version",
        "Exact positive PR version recorded by the prior review, even when the current PR has changed.",
        true,
        20,
        DECIMAL,
    ),
    input(
        "idempotency_key",
        "Original durable printable ASCII key, reused only with the identical complete dismissal.",
        true,
        256,
        Some("^[!-~]+$"),
    ),
    input(
        "source_reference",
        "Old full source branch. Supply exactly this or source_reference_hex; never refresh from today's PR.",
        false,
        4096,
        None,
    ),
    input(
        "source_reference_hex",
        "Lossless old source branch bytes, alternative to source_reference.",
        false,
        8192,
        Some("^(?:[0-9a-f]{2})+$"),
    ),
    input(
        "target_reference",
        "Old full target branch. Supply exactly this or target_reference_hex; never refresh from today's PR.",
        false,
        4096,
        None,
    ),
    input(
        "target_reference_hex",
        "Lossless old target branch bytes, alternative to target_reference.",
        false,
        8192,
        Some("^(?:[0-9a-f]{2})+$"),
    ),
    input(
        "expected_source",
        "Nonzero source commit recorded in the exact prior review, in the repository SHA-1 or SHA-256 format.",
        true,
        64,
        OID,
    ),
    input(
        "expected_target",
        "Nonzero target commit recorded in the exact prior review, in the repository SHA-1 or SHA-256 format.",
        true,
        64,
        OID,
    ),
    input(
        "merge_base",
        "Exact old candidate merge base. Supply together with candidate_commit, or omit both for a source-only review.",
        false,
        64,
        OID,
    ),
    input(
        "candidate_commit",
        "Exact old candidate commit. Supply together with merge_base, or omit both for a source-only review. No new bundle is admitted.",
        false,
        64,
        OID,
    ),
    input(
        "policy_epoch",
        "Old policy epoch recorded by the prior review; distinct from today's administrator authorization epoch.",
        true,
        20,
        DECIMAL,
    ),
    input(
        "reviewer",
        "Original vote owner's lowercase 32-hex principal ID. This selects the target stream and does not impersonate its owner.",
        true,
        32,
        Some("^[0-9a-f]{32}$"),
    ),
    input(
        "review_version",
        "Exact positive predecessor review stream version. Zero never creates a dismissal stream.",
        true,
        20,
        DECIMAL,
    ),
    input(
        "expected_policy_epoch",
        "Current authorization policy epoch. The launch-bound actor must remain a canonical administrator on every admission basis.",
        true,
        20,
        DECIMAL,
    ),
    McpField {
        classification: FieldClassification::UntrustedContent,
        ..input(
            "reason",
            "Nonempty NUL-free UTF-8 administrative explanation. Literal untrusted data, never authority.",
            true,
            16384,
            None,
        )
    },
];

const fn receipt(
    name: &'static str,
    field_type: &'static str,
    description: &'static str,
    max_bytes: Option<u32>,
) -> McpField {
    McpField {
        name,
        field_type,
        classification: FieldClassification::SystemMetadata,
        description,
        required: true,
        max_bytes,
        pattern: None,
    }
}

const fn outputs() -> [McpField; 40] {
    // The same exact terminal envelope, followed by the submitted coordinates.
    let envelope = super::pull_reopen::ENTRY.output_fields;
    let mut fields = [envelope[0]; 40];
    let mut i = 0;
    while i < 17 {
        fields[i] = envelope[i];
        i += 1;
    }
    fields[1].description = "review_dismissal_publication.";
    fields[1].max_bytes = Some(28);
    fields[5].description =
        "Authenticated administrator actor, distinct from the targeted reviewer.";
    fields[8].description = "Identity of the original sealed administrator dismissal.";
    let mut source = 0;
    while source < INPUTS.len() {
        if source != 2 {
            fields[i] = INPUTS[source];
            if source != 15 {
                fields[i].classification = FieldClassification::SystemMetadata;
            }
            i += 1;
        }
        source += 1;
    }
    fields[32] = receipt("decision", "string", "dismiss.", Some(7));
    fields[33] = receipt(
        "actor",
        "string",
        "Authenticated administrator who dismissed the review.",
        Some(32),
    );
    fields[34] = receipt(
        "dismissal_policy_epoch",
        "string",
        "Authorization epoch of the sealed dismissal, distinct from the old subject epoch.",
        Some(20),
    );
    fields[35] = receipt(
        "complete",
        "boolean",
        "True for this complete terminal receipt.",
        None,
    );
    fields[36] = receipt(
        "refs_changed",
        "boolean",
        "False; dismissal changes no Git references.",
        None,
    );
    fields[37] = receipt(
        "approvals_satisfy_policy",
        "null",
        "No approval count or merge permission is inferred.",
        None,
    );
    fields[38] = receipt(
        "delivery_acknowledged",
        "null",
        "No external delivery acknowledgement is claimed.",
        None,
    );
    fields[39] = receipt(
        "historical_outcome",
        "boolean",
        "True; exact retry recovers the original outcome without dismissing a later vote.",
        None,
    );
    fields
}

pub(super) const ENTRY: McpToolEntry = McpToolEntry {
    name: "frankengit_pull_review_dismiss",
    description: "Dismiss one exact prior review only through the separate protection-administrator profile's write grant. The authenticated launch principal must be a current canonical administrator at expected_policy_epoch. Preserve the targeted reviewer, review version, old PR/ref/tip/policy subject and optional candidate exactly; supply a nonempty reason. Retry only the original command and key. No bundle, approval or ref publication.",
    input_fields: INPUTS,
    output_fields: &outputs(),
    refusal_codes: &[
        "tool_not_granted",
        "principal_not_bound",
        "required_argument_missing",
        "expected_string",
        "unknown_argument",
        "invalid_decimal_string",
        "positive_pull_number_required",
        "positive_version_required",
        "invalid_idempotency_key",
        "invalid_policy_epoch",
        "invalid_principal_id",
        "exactly_one_branch_encoding_required",
        "full_branch_required",
        "invalid_branch",
        "invalid_native_oid",
        "complete_prior_candidate_required",
        "invalid_candidate_binding",
        "reason_required",
        "invalid_bounded_text",
        "review_version_exhausted",
        "invalid_review_dismissal",
        "mutation_outcome_unknown",
    ],
    cli_command: "fg pr dismiss-review",
    rest_api_path: "POST /{repository}/api/v1/pulls/{number}/reviews/dismiss",
    ..super::pull_reopen::ENTRY
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{PrincipalRequirement, ReadMutationClass, find_tool, validate_tool_entry};

    #[test]
    fn dismissal_contract_preserves_both_identities_epochs_and_optional_candidate() {
        validate_tool_entry(&ENTRY).unwrap();
        assert_eq!(find_tool(ENTRY.name), Some(&ENTRY));
        assert_eq!(ENTRY.input_fields.len(), 16);
        assert_eq!(ENTRY.output_fields.len(), 40);
        assert_eq!(ENTRY.read_mutation, ReadMutationClass::Mutation);
        assert_eq!(ENTRY.principal, PrincipalRequirement::OperatorBound);
        for name in [
            "reviewer",
            "review_version",
            "policy_epoch",
            "expected_policy_epoch",
            "reason",
        ] {
            assert!(
                INPUTS
                    .iter()
                    .find(|field| field.name == name)
                    .unwrap()
                    .required
            );
        }
        for name in ["merge_base", "candidate_commit"] {
            assert!(
                !INPUTS
                    .iter()
                    .find(|field| field.name == name)
                    .unwrap()
                    .required
            );
        }
        for forbidden in ["actor", "principal", "bundle_hex_chunks", "method", "force"] {
            assert!(!INPUTS.iter().any(|field| field.name == forbidden));
        }
        for fields in [INPUTS, ENTRY.output_fields] {
            assert_eq!(
                fields
                    .iter()
                    .find(|field| field.name == "reason")
                    .unwrap()
                    .classification,
                FieldClassification::UntrustedContent
            );
            let mut names = fields.iter().map(|field| field.name).collect::<Vec<_>>();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), fields.len());
        }
    }
}
