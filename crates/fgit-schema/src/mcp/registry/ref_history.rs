#![forbid(unsafe_code)]
//! Exact decision-derived safety history. No new sponsored authority is implied.

use super::super::types::{
    BudgetDimensions, CancellationBehavior, CapabilityRequirement, DisclosureClass,
    EvidenceReceiptClass, FieldClassification, IdempotencyRequirement,
    InputAuthorityRootRequirement, McpEntityKind, McpField, McpToolEntry, PaginationRules,
    PrincipalRequirement, ReadMutationClass, SupportProfile,
};

const fn input(
    name: &'static str,
    field_type: &'static str,
    description: &'static str,
    max_bytes: Option<u32>,
    pattern: Option<&'static str>,
) -> McpField {
    McpField {
        name,
        field_type,
        description,
        max_bytes,
        pattern,
        classification: FieldClassification::SelectorPosition,
        required: false,
    }
}
const fn output(
    name: &'static str,
    field_type: &'static str,
    description: &'static str,
    max_bytes: Option<u32>,
) -> McpField {
    McpField {
        name,
        field_type,
        description,
        max_bytes,
        pattern: None,
        classification: FieldClassification::SystemMetadata,
        required: true,
    }
}
const fn content(mut field: McpField) -> McpField {
    field.classification = FieldClassification::UntrustedContent;
    field
}
const INPUT: &[McpField] = &[
    input(
        "reference",
        "string",
        "Exact full UTF-8 refs/* name, at most 1024 encoded bytes. Supply exactly one of reference or ref_hex; the ref may be deleted.",
        Some(1024),
        None,
    ),
    input(
        "ref_hex",
        "string",
        "Exact raw refs/* name as lowercase hex, at most 1024 decoded bytes. No normalization, wildcard, HEAD or Git revision selector.",
        Some(2048),
        Some("^(?:[0-9a-f]{2})+$"),
    ),
    input(
        "object_format",
        "string",
        "Optional sha1 or sha256 expectation; mismatch with the launch-bound native repository refuses.",
        Some(6),
        Some("^(sha1|sha256)$"),
    ),
    input(
        "limit",
        "integer",
        "Returned-change bound 1..100; default 50.",
        None,
        None,
    ),
    input(
        "before_decision",
        "string",
        "Exclusive positive u64 decision position as a canonical decimal string. A continuation requires its original expected_head.",
        Some(20),
        Some("^[1-9][0-9]{0,19}$"),
    ),
    input(
        "expected_head",
        "string",
        "Algorithm-qualified current authority snapshot token. Optional initially, required with before_decision. Authority movement refuses the whole page.",
        Some(140),
        None,
    ),
    input(
        "max_history_edges",
        "integer",
        "Narrow the native predecessor-edge budget to 1..4096; includes checkpoints and skipped prefixes.",
        None,
        None,
    ),
    input(
        "max_decisions",
        "integer",
        "Narrow the terminal-decision budget to 1..65536; refusals and skipped prefixes still consume work.",
        None,
        None,
    ),
    input(
        "max_ref_state_bytes",
        "integer",
        "Narrow decoded historical ref-state bytes to 1..67108864. Does not replace current-authority materialization bounds.",
        None,
        None,
    ),
];
const OUTPUT: &[McpField] = &[
    output("type", "string", "reference_history_page.", Some(32)),
    output(
        "schema_version",
        "integer",
        "Result schema version 1.",
        None,
    ),
    output("tenant_id", "string", "Launch-bound tenant.", Some(32)),
    output(
        "repository_id",
        "string",
        "Launch-bound repository, checked against the native page.",
        Some(32),
    ),
    output(
        "repository_incarnation",
        "string",
        "Current authenticated incarnation; histories never cross delete/recreate.",
        Some(32),
    ),
    output(
        "object_format",
        "string",
        "Native sha1 or sha256 object domain.",
        Some(6),
    ),
    output(
        "source_head",
        "string",
        "Domain-qualified native authority-head identity selecting every row.",
        Some(180),
    ),
    output(
        "snapshot_token",
        "string",
        "Algorithm-qualified token for continuation against the same authority.",
        Some(140),
    ),
    output(
        "source_generation",
        "string",
        "Selected authority generation, encoded as exact canonical decimal u64.",
        Some(20),
    ),
    content(output(
        "reference_hex",
        "string",
        "Exact requested reference bytes as lowercase hex.",
        Some(2048),
    )),
    content(output(
        "entries",
        "array",
        "At most limit changes, newest canonical decision first. Each has decimal-string decision_sequence and repository_sequence, native repository_commit_id and tx_id, and old/new native OID or null. Creation has old:null; deletion has new:null. Rows retain individual RCR changes inside a batch.",
        Some(114688),
    )),
    output(
        "next_before_decision",
        "string|null",
        "Exclusive decimal-string decision cursor, or null when the selected visible history is exhausted. A cursor promises unexamined history, not another matching change.",
        Some(20),
    ),
    output(
        "history_complete",
        "boolean",
        "True only when the requested visible history is exhausted. Hidden and never-existing references both produce empty complete pages.",
        None,
    ),
    output(
        "read_only",
        "boolean",
        "Always true. No object retention, restoration or publication authority is granted.",
        None,
    ),
];

pub(super) const TOOL: McpToolEntry = McpToolEntry {
    name: "frankengit_source_ref_history",
    version: 1,
    entity_kind: McpEntityKind::Tool,
    owner_subsystem: "git-core",
    support_profile: SupportProfile::Active,
    description: "Read bounded canonical creation, movement and deletion of one exact direct ref, including deleted or unreachable former tips. Requires trusted-local source access; sponsored credentials and their source-history-read grant cannot discover or call this tool. Current hidden-ref policy and repeated snapshot checks apply before disclosure. Old OIDs grant no object access, retention or restoration. Not Git reflog compatibility.",
    read_mutation: ReadMutationClass::ReadOnly,
    capability: CapabilityRequirement::READ_CANONICAL_OBJECT,
    principal: PrincipalRequirement::None,
    idempotency: IdempotencyRequirement::NotApplicable,
    authority_root: InputAuthorityRootRequirement::ExactSnapshotToken,
    budget: BudgetDimensions {
        max_input_bytes: 16_384,
        max_output_bytes: 131_072,
        max_depth: 8,
        max_items: 1024,
        max_fan_out: 1,
        max_duration_ms: 30_000,
    },
    pagination: PaginationRules::SnapshotBoundCursor,
    disclosure: DisclosureClass::UntrustedContentData,
    receipt: EvidenceReceiptClass::None,
    cancellation: CancellationBehavior::ImmediateQuiescent,
    input_fields: INPUT,
    output_fields: OUTPUT,
    refusal_codes: &[
        "tool_not_granted",
        "unknown_argument",
        "expected_string",
        "exactly_one_ref_encoding_required",
        "invalid_hex_bytes",
        "full_reference_required",
        "invalid_reference",
        "object_format_mismatch",
        "invalid_ref_history_cursor",
        "invalid_ref_history_limit",
        "invalid_snapshot_token",
        "snapshot_required",
        "invalid_ref_history_query",
        "invalid_ref_history_page",
        "ref_history_limit_exceeded",
        "ref_history_result_limit",
        "ref_history_cancelled",
        "ref_history_unavailable",
        "source_snapshot_moved",
    ],
    cli_command: "fg reflog",
    rest_api_path: "POST /{repository}/api/v1/source/ref-history",
};
