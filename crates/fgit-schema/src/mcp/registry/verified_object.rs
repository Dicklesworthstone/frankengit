#![forbid(unsafe_code)]
//! Standalone admitted-object inclusion and absence under an exact independent pin.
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
    required: bool,
    max_bytes: Option<u32>,
    pattern: Option<&'static str>,
) -> McpField {
    McpField {
        name,
        field_type,
        classification: FieldClassification::SelectorPosition,
        description,
        required,
        max_bytes,
        pattern,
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
        classification: FieldClassification::SystemMetadata,
        description,
        required: true,
        max_bytes,
        pattern: None,
    }
}
const fn untrusted(mut field: McpField) -> McpField {
    field.classification = FieldClassification::UntrustedContent;
    field
}
const INPUT: &[McpField] = &[
    input(
        "object_format",
        "string",
        "Required native Git object domain, exactly sha1 or sha256.",
        true,
        Some(6),
        Some("^(?:sha1|sha256)$"),
    ),
    input(
        "object_id",
        "string",
        "Exact lowercase native Git object ID, 40 hex digits for sha1 or 64 for sha256. No abbreviation or normalization.",
        true,
        Some(64),
        Some("^(?:[0-9a-f]{40}|[0-9a-f]{64})$"),
    ),
    input(
        "expected_head",
        "string",
        "Required independently trusted algorithm-qualified repository authority head. The response cannot supply its own trust pin. Current-head movement refuses.",
        true,
        Some(140),
        None,
    ),
];
const OUTPUT: &[McpField] = &[
    output(
        "schema_version",
        "integer",
        "Result schema version 1.",
        None,
    ),
    output("type", "string", "source_verified_object.", Some(32)),
    output(
        "profile",
        "string",
        "mcp-verified-object-v1: complete-only native object-closure proof transport.",
        Some(32),
    ),
    output(
        "proof_format",
        "string",
        "frankengit/verified-read-envelope/v2; existing canonical object proof envelope.",
        Some(64),
    ),
    output("tenant_id", "string", "Launch-bound tenant.", Some(32)),
    output(
        "repository_id",
        "string",
        "Launch-bound repository, checked against the proof head.",
        Some(32),
    ),
    output(
        "repository_incarnation",
        "string",
        "Native repository incarnation authenticated when the launch-bound node opened and checked against the exact proof configuration when present.",
        Some(32),
    ),
    output(
        "object_format",
        "string",
        "Launch-bound SHA-1 or SHA-256 native object domain, checked against the verified configuration and membership identity.",
        Some(6),
    ),
    output(
        "snapshot_token",
        "string",
        "Verified exact selected authority head; equal to the independent expected_head. This response is not a new trust root.",
        Some(140),
    ),
    output(
        "source_head",
        "string",
        "The same exact verified authority head as snapshot_token.",
        Some(140),
    ),
    output(
        "object_id",
        "string",
        "Exact requested native object identity, preserved for both membership and non-membership.",
        Some(64),
    ),
    output(
        "present",
        "boolean",
        "True when the exact object belongs to the selected cumulative admitted closure; false for verified non-membership. This is not a current ref-reachability or content claim.",
        None,
    ),
    output(
        "counter_encoding",
        "string",
        "decimal-strings-v1 for exact byte counters.",
        Some(32),
    ),
    output(
        "proof_bytes",
        "string",
        "Complete canonical envelope size, at most 262144 bytes.",
        Some(20),
    ),
    output(
        "chunk_bytes",
        "string",
        "8192 decoded bytes per complete ordered hex chunk, except the last may be shorter.",
        Some(20),
    ),
    untrusted(output(
        "proof_hex_chunks",
        "array",
        "One complete original canonical envelope in 1..32 ordered lowercase-hex chunks, each at most 8192 decoded bytes. Cumulative closure and absence-neighbor proofs may reveal hidden object identities; any hidden-ref policy uniformly refuses. Independently verify against the retained head, native domain and exact object ID.",
        Some(524512),
    )),
    output(
        "proof_sha256",
        "string",
        "SHA-256 of the complete canonical frame; transport integrity metadata, never a substitute for independent verification or a trusted head.",
        Some(64),
    ),
    output("read_only", "boolean", "Always true.", None),
    output(
        "complete",
        "boolean",
        "Always true on success. Any bound or verification failure refuses the entire result.",
        None,
    ),
    output(
        "proof_complete",
        "boolean",
        "Always true: no omitted proof edges or unproven fallback.",
        None,
    ),
    output(
        "server_verification_performed",
        "boolean",
        "Always true: the strict native verifier accepted the exact supplied head, domain and requested object identity.",
        None,
    ),
    output(
        "independent_verification_required",
        "boolean",
        "Always true: server verification never performs the caller's independent trust decision.",
        None,
    ),
    output("repository_changed", "boolean", "Always false.", None),
    output("objects_staged", "boolean", "Always false.", None),
    output("transaction_created", "boolean", "Always false.", None),
    output("published", "boolean", "Always false.", None),
    output("approval_granted", "boolean", "Always false.", None),
];

pub(super) const TOOL: McpToolEntry = McpToolEntry {
    name: "frankengit_source_verified_object",
    version: 1,
    entity_kind: McpEntityKind::Tool,
    owner_subsystem: "git-core",
    support_profile: SupportProfile::Active,
    description: "Read a standalone object membership or non-membership proof in the cumulative admitted closure at an independently trusted exact authority head. Requires the source launch ceiling and, for sponsored agents, the independent source-verified-read scope. Exact native domain and object ID bind the answer. Requires authority-bound-object-closure-merkle-v2; any hidden-ref policy uniformly refuses because the cumulative closure and absence neighbors may reveal hidden object identities. Bounded complete chunks, no legacy fallback, content, current reachability, freshness, publication authority or server-selected trust root. Transport limits apply after finite native construction.",
    read_mutation: ReadMutationClass::ReadOnly,
    capability: CapabilityRequirement::READ_CANONICAL_OBJECT,
    principal: PrincipalRequirement::None,
    idempotency: IdempotencyRequirement::NotApplicable,
    authority_root: InputAuthorityRootRequirement::ExactSnapshotToken,
    budget: BudgetDimensions {
        max_input_bytes: 16_384,
        max_output_bytes: 1_048_576,
        max_depth: 8,
        max_items: 64,
        max_fan_out: 1,
        max_duration_ms: 30_000,
    },
    pagination: PaginationRules::Unpaginated,
    disclosure: DisclosureClass::UntrustedContentData,
    receipt: EvidenceReceiptClass::None,
    cancellation: CancellationBehavior::ImmediateQuiescent,
    input_fields: INPUT,
    output_fields: OUTPUT,
    refusal_codes: &[
        "tool_not_granted",
        "agent_operation_not_granted",
        "agent_credential_unavailable",
        "agent_authentication_unavailable",
        "agent_request_required",
        "agent_request_expired",
        "unknown_argument",
        "expected_string",
        "invalid_object_format",
        "object_id_required",
        "invalid_object_id",
        "invalid_hex_bytes",
        "snapshot_required",
        "invalid_snapshot_token",
        "invalid_verified_object_query",
        "source_unavailable",
        "source_snapshot_moved",
        "verified_object_layout_unavailable",
        "verified_object_unavailable",
        "verified_object_cancelled",
        "verified_object_proof_refused",
        "verified_object_namespace_mismatch",
        "verified_object_proof_limit",
        "verified_object_result_limit",
    ],
    cli_command: "fg-mcp (frankengit_source_verified_object)",
    rest_api_path: "/api/v1/source/verified-object",
};
