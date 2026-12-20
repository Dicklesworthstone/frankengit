#![forbid(unsafe_code)]
//! Bounded advisory cochange discovery retains the dedicated history grant.
use super::super::types::{
    BudgetDimensions, FieldClassification, McpField, McpToolEntry, PaginationRules,
};

const fn input(
    name: &'static str,
    kind: &'static str,
    description: &'static str,
    required: bool,
    max_bytes: Option<u32>,
    pattern: Option<&'static str>,
) -> McpField {
    McpField {
        name,
        field_type: kind,
        classification: FieldClassification::SelectorPosition,
        description,
        required,
        max_bytes,
        pattern,
    }
}

const fn output(
    name: &'static str,
    kind: &'static str,
    description: &'static str,
    max_bytes: Option<u32>,
) -> McpField {
    McpField {
        name,
        field_type: kind,
        classification: FieldClassification::SystemMetadata,
        description,
        required: true,
        max_bytes,
        pattern: None,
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
        "Full UTF-8 visible ref; supply exactly one reference encoding.",
        false,
        Some(4096),
        None,
    ),
    input(
        "reference_hex",
        "string",
        "Full raw visible ref in canonical lowercase hexadecimal, instead of reference.",
        false,
        Some(8192),
        Some("^(?:[0-9a-f]{2})+$"),
    ),
    input(
        "paths_hex",
        "array",
        "1..16 exact raw seed paths in lowercase hex, each at most 4096 decoded bytes and subject to the aggregate request bound. Deleted seeds are permitted; directories are not recursive prefixes.",
        true,
        Some(131072),
        None,
    ),
    input(
        "expected_head",
        "string",
        "Optional exact authority snapshot pin. A mismatch refuses; omitting it selects current authority.",
        false,
        Some(140),
        None,
    ),
    input(
        "expected_commit",
        "string",
        "Optional exact selected ref-tip comparison in the launch hash domain; never an arbitrary object selector.",
        false,
        Some(64),
        Some("^(?:[0-9a-f]{40}|[0-9a-f]{64})$"),
    ),
    input(
        "max_commits",
        "integer",
        "Recent first-parent change commits to analyze: 1..100, default 64. One extra predecessor may be read under the same budgets.",
        false,
        None,
        None,
    ),
    input(
        "limit",
        "integer",
        "Maximum current related files: 1..32, default 10.",
        false,
        None,
        None,
    ),
    input(
        "refine_mode",
        "string",
        "Optional live refinement mode: hybrid or lexical-only.",
        false,
        Some(16),
        Some("^(hybrid|lexical-only)$"),
    ),
    input(
        "refine_budget_ms",
        "integer",
        "Optional refinement wall/work budget in milliseconds (0..60000); 0 selects deterministic fallback.",
        false,
        None,
        None,
    ),
    input(
        "celf_token_budget",
        "integer",
        "Optional integer Knapsack-CELF context packet token budget (1..1048576).",
        false,
        None,
        None,
    ),
];

const OUTPUT: &[McpField] = &[
    output("type", "string", "source_related.", Some(32)),
    output(
        "profile",
        "string",
        "source-first-parent-cochange-v1.",
        Some(64),
    ),
    output(
        "advisory",
        "boolean",
        "Always true: evidence cannot authorize an operation.",
        None,
    ),
    output(
        "complete",
        "boolean",
        "The requested bounded window completed, independently of reaching the history root.",
        None,
    ),
    output("tenant_id", "string", "Launch-bound tenant.", Some(32)),
    output(
        "repository_id",
        "string",
        "Launch-bound repository.",
        Some(32),
    ),
    output(
        "repository_incarnation",
        "string",
        "Launch-verified incarnation.",
        Some(32),
    ),
    output(
        "object_format",
        "string",
        "Launch-bound sha1 or sha256 domain.",
        Some(6),
    ),
    output(
        "snapshot_token",
        "string",
        "Opaque authority pin for subsequent reads.",
        Some(140),
    ),
    output(
        "source_commit",
        "string",
        "Exact visible ref-selected native commit.",
        Some(64),
    ),
    output(
        "source_tree",
        "string",
        "Exact current source tree used to filter candidate files.",
        Some(64),
    ),
    content(output(
        "reference_hex",
        "string",
        "Exact raw selected reference.",
        Some(8192),
    )),
    output("read_only", "boolean", "Always true.", None),
    output(
        "order",
        "string",
        "shared-commits-descending-raw-path-ascending.",
        Some(64),
    ),
    output(
        "max_commits",
        "string",
        "Requested first-parent analysis bound.",
        Some(20),
    ),
    output("limit", "string", "Requested result bound.", Some(20)),
    output(
        "analyzed_commits",
        "string",
        "Number of compared commits in the selected window.",
        Some(20),
    ),
    output(
        "visited_commits",
        "string",
        "Compared commits plus the extra predecessor if history is incomplete.",
        Some(20),
    ),
    output(
        "visited_trees",
        "string",
        "Distinct tree metadata reads.",
        Some(20),
    ),
    output(
        "visited_tree_entries",
        "string",
        "Aggregate tree entries read within the original budget.",
        Some(20),
    ),
    output(
        "work_units",
        "string",
        "Bounded deterministic traversal and ranking work, not wall-clock time.",
        Some(20),
    ),
    output(
        "history_complete",
        "boolean",
        "Whether analysis reached the first-parent root; independent of result truncation.",
        None,
    ),
    output(
        "total_related_files",
        "string",
        "Qualifying current regular files before the result limit.",
        Some(20),
    ),
    output(
        "results_truncated",
        "boolean",
        "Whether only the bounded highest-ranked prefix is returned.",
        None,
    ),
    content(output(
        "seed_paths_hex",
        "array",
        "Sorted deduplicated raw seed paths.",
        Some(131072),
    )),
    content(output(
        "files",
        "array",
        "Ranked path_hex, current blob and octal mode, decimal-string shared_commits, and complete newest-first witness_commits. Regular/executable files only; seeds excluded.",
        Some(1048576),
    )),
    McpField {
        name: "semantic_refinement",
        field_type: "boolean",
        classification: FieldClassification::SystemMetadata,
        description: "Present when live refinement was requested; true iff offline hybrid graph+semantic refinement succeeded without fallback.",
        required: false,
        max_bytes: None,
        pattern: None,
    },
    McpField {
        name: "refinement",
        field_type: "object",
        classification: FieldClassification::SystemMetadata,
        description: "Present when live refinement was requested; advisory rank-change witnesses, generation vector digest, and integer Knapsack-CELF packet receipt.",
        required: false,
        max_bytes: Some(262144),
        pattern: None,
    },
];

const fn entry() -> McpToolEntry {
    let mut i = 0;
    while i < super::core::REGISTRY.len() {
        let mut row = super::core::REGISTRY[i];
        if !super::less(row.name, "frankengit_source_log")
            && !super::less("frankengit_source_log", row.name)
        {
            row.name = "frankengit_source_related";
            row.description = "Discover current regular files that changed alongside exact seed paths in bounded first-parent history. Requires SOURCE_HISTORY_READ; current-source and path-scoped publication grants do not confer history access. Snapshot-bound, deterministic-derived advisory evidence with exact witness commits; no blob contents, semantic inference, transaction or publication.";
            row.input_fields = INPUT;
            row.output_fields = OUTPUT;
            row.pagination = PaginationRules::Unpaginated;
            row.budget = BudgetDimensions {
                max_input_bytes: 65536,
                max_output_bytes: 1048576,
                max_depth: 16,
                max_items: 10000,
                max_fan_out: 1,
                max_duration_ms: 300000,
            };
            row.refusal_codes = &[
                "tool_not_granted",
                "unknown_argument",
                "expected_string",
                "expected_array",
                "invalid_related_limit",
                "invalid_related_paths",
                "related_paths_required",
                "exactly_one_reference_required",
                "invalid_reference",
                "invalid_commit_pin",
                "invalid_related_options",
                "invalid_hex_bytes",
                "invalid_snapshot_token",
                "snapshot_moved",
                "reference_unavailable",
                "resource_limit",
                "read_cancelled",
                "related_read_failed",
                "source_commit_moved",
                "invalid_related_report",
                "related_response_limit",
                "invalid_refine_mode",
                "invalid_refine_budget_ms",
                "invalid_celf_token_budget",
                "related_refinement_failed",
            ];
            row.cli_command = "fg related";
            row.rest_api_path = "POST /{repository}/api/v1/source/related";
            return row;
        }
        i += 1;
    }
    panic!("native history registry contract missing")
}

pub(super) const ENTRY: McpToolEntry = entry();
