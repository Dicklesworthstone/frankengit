#![forbid(unsafe_code)]
//! Comprehensive test suite for the MCP surface registry and capability contracts (FG-096a).

use fgit_schema::mcp::{
    BudgetDimensions, CancellationBehavior, CapabilityRequirement, DisclosureClass,
    EvidenceReceiptClass, FieldClassification, IdempotencyRequirement,
    InputAuthorityRootRequirement, McpEntityKind, McpField, McpRefusal, McpToolEntry,
    McpValidationError, PaginationRules, PrincipalRequirement, REGISTRY, ReadMutationClass,
    SupportProfile, admit_call, discover_tools, find_tool, validate_registry,
    validate_server_parity, validate_tool_entry,
};

#[test]
fn source_log_declares_both_first_parent_cursor_profiles_and_path_work() {
    let log = find_tool("frankengit_source_log").unwrap();
    let cursor = log
        .input_fields
        .iter()
        .find(|field| field.name == "cursor")
        .unwrap();
    assert_eq!(cursor.max_bytes, Some(12 * 1024));
    assert_eq!(cursor.pattern, Some("^(?:fgfp1|fgfpp1|fgfpm1)/"));
    assert!(cursor.description.contains("raw path_hex"));
    let next = log
        .output_fields
        .iter()
        .find(|field| field.name == "next_cursor")
        .unwrap();
    assert_eq!(next.max_bytes, cursor.max_bytes);
    assert!(next.description.contains("fgfpp1"));
    assert!(next.description.contains("fgfpm1"));
    assert!(
        log.refusal_codes
            .contains(&"invalid_first_parent_message_cursor")
    );
    assert!(
        log.refusal_codes
            .contains(&"scan_limit_requires_first_parent_message")
    );
    let scan = log
        .input_fields
        .iter()
        .find(|field| field.name == "scan_limit")
        .unwrap();
    assert_eq!(scan.field_type, "integer");
    assert!(!scan.required);
    assert!(
        log.refusal_codes
            .contains(&"invalid_first_parent_path_cursor")
    );
    for name in [
        "scanned_commits",
        "tree_entries",
        "cached_bytes",
        "scan_limit",
        "stop_reason",
    ] {
        let field = log
            .output_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.field_type, "string");
        assert_eq!(field.classification, FieldClassification::SystemMetadata);
        assert!(
            !field.required,
            "legacy profiles do not acquire new output requirements"
        );
    }
    let first_parent = log
        .input_fields
        .iter()
        .find(|field| field.name == "first_parent")
        .unwrap();
    assert!(first_parent.description.contains("With path_hex"));
    assert_eq!(log.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(log.pagination, PaginationRules::SnapshotBoundCursor);
    validate_tool_entry(log).unwrap();
}

const fn valid_prototype() -> McpToolEntry {
    McpToolEntry {
        name: "frankengit_prototype_tool",
        version: 1,
        entity_kind: McpEntityKind::Tool,
        owner_subsystem: "forge",
        support_profile: SupportProfile::Active,
        description: "Valid prototype tool for testing.",
        read_mutation: ReadMutationClass::ReadOnly,
        capability: CapabilityRequirement::READ_CANONICAL_OBJECT,
        principal: PrincipalRequirement::None,
        idempotency: IdempotencyRequirement::NotApplicable,
        authority_root: InputAuthorityRootRequirement::None,
        budget: BudgetDimensions::READ_STANDARD,
        pagination: PaginationRules::Unpaginated,
        disclosure: DisclosureClass::PublicRepositoryData,
        receipt: EvidenceReceiptClass::None,
        cancellation: CancellationBehavior::ImmediateQuiescent,
        input_fields: &[McpField {
            name: "id",
            field_type: "string",
            classification: FieldClassification::SelectorPosition,
            description: "Target identifier.",
            required: true,
            max_bytes: Some(64),
            pattern: None,
        }],
        output_fields: &[McpField {
            name: "status",
            field_type: "string",
            classification: FieldClassification::SystemMetadata,
            description: "Operation status.",
            required: true,
            max_bytes: Some(32),
            pattern: None,
        }],
        refusal_codes: &["id_not_found", "invalid_id"],
        cli_command: "fg prototype show",
        rest_api_path: "GET /prototype/{id}",
    }
}

#[test]
fn sponsored_branch_creation_declares_host_binding_without_broadening_other_mutations() {
    let creation = find_tool("frankengit_branch_create").unwrap();
    assert_eq!(creation.principal, PrincipalRequirement::HostBound);
    assert_eq!(creation.read_mutation, ReadMutationClass::Mutation);
    assert_eq!(
        creation.capability,
        CapabilityRequirement::PREPARE_PUBLICATION
    );
    assert_eq!(
        creation.idempotency,
        IdempotencyRequirement::RequiredDurableKey
    );
    assert_eq!(
        creation.receipt,
        EvidenceReceiptClass::CanonicalDecisionDigest
    );
    assert_eq!(
        creation.cancellation,
        CancellationBehavior::NonPreemptiveTerminalCommit
    );
    assert!(creation.description.contains("source-branch-create"));
    assert!(creation.description.contains("source-publish grant alone"));
    assert!(
        creation
            .description
            .contains("finite destination-ref scope")
    );
    assert!(
        creation
            .description
            .contains("historical decisions, not current refs")
    );
    let target = creation
        .input_fields
        .iter()
        .find(|field| field.name == "target")
        .unwrap();
    assert!(target.required);
    assert_eq!(target.classification, FieldClassification::SelectorPosition);
    assert!(
        target
            .description
            .contains("current tip of a visible branch")
    );
    assert!(
        creation
            .output_fields
            .iter()
            .any(|field| field.name == "tx_id" && field.required)
    );
    for field in [
        "principal",
        "sponsor",
        "credential",
        "force",
        "initial",
        "commands",
        "bundle_hex_chunks",
    ] {
        assert!(
            !creation
                .input_fields
                .iter()
                .any(|input| input.name == field)
        );
    }
    for code in [
        "agent_operation_not_granted",
        "agent_request_key_mismatch",
        "source_mutation_outcome_unknown",
    ] {
        assert!(creation.refusal_codes.contains(&code));
    }
    assert_eq!(
        creation.rest_api_path,
        "POST /{repository}/api/v1/source/branches/create"
    );

    // Catalog admission requires independent host attribution and the mutation
    // ceiling. Canonical token authentication still happens in the real host.
    assert!(matches!(
        admit_call(creation.name, 1, "{}", &["prepare_publication"], None),
        Err(McpRefusal::PrincipalRequired { .. })
    ));
    assert!(matches!(
        admit_call(
            creation.name,
            1,
            "{}",
            &["read_canonical_object"],
            Some("host-bound-agent")
        ),
        Err(McpRefusal::CapabilityDenied { .. })
    ));
    let admitted = admit_call(
        creation.name,
        1,
        "{}",
        &["prepare_publication"],
        Some("host-bound-agent"),
    )
    .unwrap();
    assert_eq!(admitted.principal, Some("host-bound-agent"));
    for name in [
        "frankengit_branch_update",
        "frankengit_branch_delete",
        "frankengit_branch_rename",
        "frankengit_branch_transaction",
        "frankengit_source_publish_rebase",
    ] {
        assert_eq!(
            find_tool(name).unwrap().principal,
            PrincipalRequirement::OperatorBound
        );
    }
    for artifact in fgit_schema::emit::artifacts()
        .into_iter()
        .filter(|artifact| matches!(artifact.name, "mcp-surface.schema.json" | "mcp_tools.json"))
    {
        assert!(artifact.contents.contains(creation.description));
    }
}

#[test]
fn current_native_index_reuse_is_explicit_and_retains_each_tools_read_grant() {
    for (name, capability, principal) in [
        (
            "frankengit_source_initial",
            CapabilityRequirement::READ_DERIVED_GENERATION,
            PrincipalRequirement::None,
        ),
        (
            "frankengit_source_context",
            CapabilityRequirement::READ_DERIVED_GENERATION,
            PrincipalRequirement::None,
        ),
        (
            "frankengit_agent_context",
            CapabilityRequirement::READ_AGENT_CONTEXT,
            PrincipalRequirement::HostBound,
        ),
    ] {
        let tool = find_tool(name).unwrap();
        assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
        assert_eq!(tool.capability, capability);
        assert_eq!(tool.principal, principal);
        let selectors: Vec<_> = tool
            .input_fields
            .iter()
            .filter(|field| field.name == "index_source")
            .collect();
        assert_eq!(selectors.len(), 1);
        let selector = selectors[0];
        assert!(!selector.required, "absence must retain the strict profile");
        assert_eq!(selector.field_type, "string");
        assert_eq!(
            selector.classification,
            FieldClassification::SelectorPosition
        );
        assert_eq!(selector.pattern, Some("^current-native-v1$"));
        assert!(selector.description.contains("original index provenance"));
        assert!(tool.refusal_codes.contains(&"unsupported_index_source"));
    }
}

#[test]
fn protection_registry_describes_optional_queue_requirement_without_new_authority() {
    let tool = find_tool("frankengit_protection_set").unwrap();
    let branches = tool
        .input_fields
        .iter()
        .find(|field| field.name == "branches")
        .unwrap();
    assert!(
        branches
            .description
            .contains("boolean require_merge_queue (default false)")
    );
    assert!(branches.description.contains("queue-only"));
    assert!(
        branches
            .description
            .contains("ordinary merges and direct writes do not qualify")
    );
    assert_eq!(tool.principal, PrincipalRequirement::OperatorBound);
    assert_eq!(tool.capability, CapabilityRequirement::MUTATE_FORGE_ENTITY);
    assert_eq!(tool.idempotency, IdempotencyRequirement::RequiredDurableKey);
}

#[test]
fn issue_search_registry_reuses_read_authority_with_bounded_candidate_continuation() {
    let search = find_tool("frankengit_issue_search").unwrap();
    let list = find_tool("frankengit_issue_list").unwrap();
    assert_eq!(search.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(search.capability, list.capability);
    assert_eq!(search.principal, list.principal);
    assert_eq!(search.idempotency, IdempotencyRequirement::NotApplicable);
    assert_eq!(search.pagination, list.pagination);
    assert_eq!(search.cli_command, "fg issue search");
    assert_eq!(search.rest_api_path, "POST /api/v1/issues/search");
    for name in [
        "assignee",
        "opened_by",
        "query",
        "labels",
        "milestone",
        "max_scan",
        "after",
        "expected_head",
    ] {
        let field = search
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert!(!field.required);
        assert_eq!(field.classification, FieldClassification::SelectorPosition);
    }
    for name in ["principal", "idempotency_key", "expected_version"] {
        assert!(!search.input_fields.iter().any(|field| field.name == name));
    }
    for name in ["filters", "issues"] {
        assert_eq!(
            search
                .output_fields
                .iter()
                .find(|field| field.name == name)
                .unwrap()
                .classification,
            FieldClassification::UntrustedContent
        );
    }
    assert!(search.refusal_codes.contains(&"snapshot_required"));
    assert!(search.refusal_codes.contains(&"snapshot_unavailable"));
}

#[test]
fn test_registry_is_valid_and_sorted() {
    validate_registry(REGISTRY).expect("the full registry must retain bounded valid contracts");
    assert_eq!(REGISTRY.len(), 120);
    for orch in [
        "frankengit_agent_execute_ecc",
        "frankengit_agent_recover_ecc",
        "frankengit_agent_situation",
    ] {
        assert_eq!(
            find_tool(orch).expect(orch).support_profile,
            SupportProfile::Active
        );
    }
    // Milestone edits expose an explicit null date clear as a real JSON Schema
    // union; a literal "string|null" type would not describe callable input.
    assert!(fgit_schema::emit::mcp_schema().contains("\"type\": [\"string\", \"null\"]"));
    assert!(find_tool("frankengit_pull_append_comment").is_some());
    assert!(find_tool("frankengit_discussion_append_comment").is_some());
    for name in [
        "frankengit_pull_reopen",
        "frankengit_pull_retarget",
        "frankengit_source_historical_blob",
        "frankengit_source_historical_tree",
    ] {
        assert_eq!(
            find_tool(name).unwrap().support_profile,
            SupportProfile::Active
        );
    }

    // Verify strict alphabetical ASCII sort order
    for pair in REGISTRY.windows(2) {
        assert!(
            (pair[0].name, pair[0].version) < (pair[1].name, pair[1].version),
            "Sort order violation: '{}' must precede '{}'",
            pair[0].name,
            pair[1].name
        );
    }
}

#[test]
fn test_planted_generic_admin_pass_through() {
    let mut planted = valid_prototype();
    planted.name = "frankengit_admin_exec_probe";
    assert_eq!(
        validate_tool_entry(&planted),
        Err(McpValidationError::GenericAdminPassThrough {
            tool: "frankengit_admin_exec_probe",
            matched_pattern: "admin_exec",
        })
    );

    let mut planted2 = valid_prototype();
    planted2.description = "Executes arbitrary_command in the worker";
    assert_eq!(
        validate_tool_entry(&planted2),
        Err(McpValidationError::GenericAdminPassThrough {
            tool: "frankengit_prototype_tool",
            matched_pattern: "arbitrary_command",
        })
    );
}

#[test]
fn test_planted_overbroad_capability() {
    let mut planted = valid_prototype();
    planted.capability = CapabilityRequirement("*");
    assert_eq!(
        validate_tool_entry(&planted),
        Err(McpValidationError::OverbroadCapability {
            tool: "frankengit_prototype_tool",
            capability: "*",
        })
    );

    let mut planted2 = valid_prototype();
    planted2.capability = CapabilityRequirement("repo_write");
    assert_eq!(
        validate_tool_entry(&planted2),
        Err(McpValidationError::OverbroadCapability {
            tool: "frankengit_prototype_tool",
            capability: "repo_write",
        })
    );
}

#[test]
fn test_planted_missing_budget_dimensions() {
    let mut planted = valid_prototype();
    planted.budget.max_input_bytes = 0;
    assert_eq!(
        validate_tool_entry(&planted),
        Err(McpValidationError::MissingBudgetDimension {
            tool: "frankengit_prototype_tool",
            dimension: "max_input_bytes",
        })
    );

    let mut planted2 = valid_prototype();
    planted2.budget.max_output_bytes = 10_000_000; // Exceeds 1 MiB
    assert_eq!(
        validate_tool_entry(&planted2),
        Err(McpValidationError::BudgetCeilingExceeded {
            tool: "frankengit_prototype_tool",
            dimension: "max_output_bytes",
            actual: 10_000_000,
            ceiling: 1_048_576,
        })
    );
}

#[test]
fn test_planted_missing_authority_position() {
    // 1. Paginated read without snapshot pin
    let mut planted_read = valid_prototype();
    planted_read.pagination = PaginationRules::SnapshotBoundCursor;
    planted_read.authority_root = InputAuthorityRootRequirement::None;
    assert_eq!(
        validate_tool_entry(&planted_read),
        Err(McpValidationError::MissingAuthorityPosition {
            tool: "frankengit_prototype_tool",
            requirement: "paginated reads must specify an authority root requirement",
        })
    );

    // 2. Mutation without idempotency key
    let mut planted_mutation = valid_prototype();
    planted_mutation.read_mutation = ReadMutationClass::Mutation;
    planted_mutation.idempotency = IdempotencyRequirement::NotApplicable;
    planted_mutation.authority_root = InputAuthorityRootRequirement::ExactPredecessorVersion;
    assert_eq!(
        validate_tool_entry(&planted_mutation),
        Err(McpValidationError::MissingAuthorityPosition {
            tool: "frankengit_prototype_tool",
            requirement: "mutations must require an idempotency key",
        })
    );

    // 3. Mutation without predecessor authority root
    let mut planted_mutation2 = valid_prototype();
    planted_mutation2.read_mutation = ReadMutationClass::Mutation;
    planted_mutation2.idempotency = IdempotencyRequirement::RequiredDurableKey;
    planted_mutation2.authority_root = InputAuthorityRootRequirement::None;
    assert_eq!(
        validate_tool_entry(&planted_mutation2),
        Err(McpValidationError::MissingAuthorityPosition {
            tool: "frankengit_prototype_tool",
            requirement: "mutations must require an exact predecessor authority root",
        })
    );
}

#[test]
fn test_planted_prose_only_errors() {
    let mut planted = valid_prototype();
    planted.refusal_codes = &["An unexpected internal error occurred"];
    assert_eq!(
        validate_tool_entry(&planted),
        Err(McpValidationError::ProseOnlyError {
            tool: "frankengit_prototype_tool",
            code: "An unexpected internal error occurred",
        })
    );

    let mut planted2 = valid_prototype();
    planted2.refusal_codes = &[];
    assert_eq!(
        validate_tool_entry(&planted2),
        Err(McpValidationError::EmptyRefusalCodes {
            tool: "frankengit_prototype_tool",
        })
    );
}

#[test]
fn test_planted_content_field_misclassification() {
    let mut planted = valid_prototype();
    planted.input_fields = &[McpField {
        name: "body",
        field_type: "string",
        classification: FieldClassification::SystemMetadata, // Must be UntrustedContent!
        description: "Body text",
        required: true,
        max_bytes: Some(1024),
        pattern: None,
    }];
    assert_eq!(
        validate_tool_entry(&planted),
        Err(McpValidationError::ContentFieldMisclassified {
            tool: "frankengit_prototype_tool",
            field: "body",
        })
    );
}

#[test]
fn test_every_tool_mapped_exactly_once_to_owner_and_public_operation() {
    let mut cli_commands = std::collections::BTreeSet::new();
    let mut rest_paths = std::collections::BTreeSet::new();

    for tool in REGISTRY {
        if tool.support_profile == SupportProfile::Active {
            assert!(
                !tool.owner_subsystem.is_empty(),
                "Tool {} must have non-empty owner",
                tool.name
            );
            assert!(
                !tool.cli_command.is_empty(),
                "Tool {} must have non-empty CLI command",
                tool.name
            );
            assert!(
                !tool.rest_api_path.is_empty(),
                "Tool {} must have non-empty REST API path",
                tool.name
            );

            assert!(
                cli_commands.insert(tool.cli_command),
                "Duplicate CLI command mapping: {}",
                tool.cli_command
            );
            assert!(
                rest_paths.insert(tool.rest_api_path),
                "Duplicate REST API path mapping: {}",
                tool.rest_api_path
            );
        }
    }
}

#[test]
fn test_unsupported_tools_discoverable_and_typed_refusal() {
    let tools = discover_tools();
    let unsupported_tools: Vec<_> = tools
        .iter()
        .filter(|t| t.support_profile == SupportProfile::Unsupported)
        .collect();

    assert_eq!(unsupported_tools.len(), 4);

    let names: Vec<_> = unsupported_tools.iter().map(|t| t.name).collect();
    assert!(names.contains(&"frankengit_admin_exec"));
    assert!(names.contains(&"frankengit_ambient_fs_read"));
    assert!(names.contains(&"frankengit_hidden_repair"));
    assert!(names.contains(&"frankengit_raw_sql_query"));

    // Verify typed refusal on admission
    for tool in unsupported_tools {
        let result = admit_call(
            tool.name,
            tool.version,
            "{}",
            &[tool.capability.as_str()],
            Some("operator"),
        );
        match result {
            Err(McpRefusal::UnsupportedTool {
                tool: refused_name,
                version,
                refusal_code,
                ..
            }) => {
                assert_eq!(refused_name, tool.name);
                assert_eq!(version, tool.version);
                assert_eq!(refusal_code, *tool.refusal_codes.first().unwrap());
            }
            other => panic!(
                "Expected typed refusal for unsupported tool {}, got {:?}",
                tool.name, other
            ),
        }
    }
}

#[test]
fn test_capability_lattice_and_attenuation() {
    // Calling a read tool with only mutation capability granted must be refused
    let result = admit_call(
        "frankengit_issue_list",
        1,
        "{}",
        &["mutate_forge_entity"],
        None,
    );
    assert_eq!(
        result,
        Err(McpRefusal::CapabilityDenied {
            tool: "frankengit_issue_list".into(),
            required: "read_canonical_object",
            provided: Some("mutate_forge_entity".into()),
        })
    );

    // Calling a read tool with the exact required capability succeeds
    let result2 = admit_call(
        "frankengit_issue_list",
        1,
        "{}",
        &["read_canonical_object"],
        None,
    );
    assert!(result2.is_ok());
}

#[test]
fn test_hostile_input_handling_and_bounds() {
    let tool = find_tool("frankengit_issue_list").expect("issue_list must exist");

    // Input exceeding max_input_bytes
    let oversized = "a".repeat(tool.budget.max_input_bytes as usize + 1);
    let result = admit_call(
        "frankengit_issue_list",
        1,
        &oversized,
        &["read_canonical_object"],
        None,
    );
    assert!(matches!(
        result,
        Err(McpRefusal::InputBudgetExceeded { .. })
    ));
}

#[test]
fn test_generated_artifacts_byte_stability() {
    let artifacts = fgit_schema::emit::artifacts();
    assert_eq!(artifacts.len(), 7);

    let mcp_schema = artifacts
        .iter()
        .find(|a| a.name == "mcp-surface.schema.json")
        .unwrap();
    assert!(
        mcp_schema
            .contents
            .contains("FrankenGit Model Context Protocol (MCP) surface schema")
    );

    let mcp_tools = artifacts
        .iter()
        .find(|a| a.name == "mcp_tools.json")
        .unwrap();
    assert!(mcp_tools.contents.contains("\"total_count\": 120"));
    assert!(mcp_tools.contents.contains("\"active_count\": 116"));
    assert!(mcp_tools.contents.contains("frankengit_graph_view"));
    assert!(
        mcp_tools
            .contents
            .contains("frankengit_issue_add_assignees")
    );
    assert!(mcp_tools.contents.contains("frankengit_issue_add_labels"));
    assert!(
        mcp_tools
            .contents
            .contains("frankengit_pull_append_comment")
    );
    assert!(
        mcp_tools
            .contents
            .contains("frankengit_discussion_append_comment")
    );
    assert!(mcp_tools.contents.contains("\"unsupported_count\": 4"));

    let mcp_parity = artifacts
        .iter()
        .find(|a| a.name == "mcp_parity_manifest.json")
        .unwrap();
    assert!(mcp_parity.contents.contains("\"total_tools\": 120"));
}

#[test]
fn test_server_parity_and_planted_drift() {
    let active_names: Vec<&'static str> = REGISTRY
        .iter()
        .filter(|entry| entry.support_profile == SupportProfile::Active)
        .map(|entry| entry.name)
        .collect();
    assert_eq!(active_names.len(), 116);
    assert!(active_names.contains(&"frankengit_graph_view"));
    assert!(active_names.contains(&"frankengit_issue_add_assignees"));
    assert!(active_names.contains(&"frankengit_issue_add_labels"));
    assert!(active_names.contains(&"frankengit_pull_append_comment"));
    assert!(active_names.contains(&"frankengit_discussion_append_comment"));
    assert!(active_names.contains(&"frankengit_source_ref_history"));

    // 1. Consistent twin passes.
    assert_eq!(validate_server_parity(&active_names, REGISTRY), Ok(()));

    // 2. Planted server tool missing from registry fails.
    let mut with_extra_server_tool = active_names.clone();
    with_extra_server_tool.push("frankengit_unregistered_server_tool");
    assert_eq!(
        validate_server_parity(&with_extra_server_tool, REGISTRY),
        Err(McpValidationError::ServerToolMissingFromRegistry {
            tool: "frankengit_unregistered_server_tool",
        })
    );

    // 3. Planted active registry tool missing from server fails.
    let missing_one_server_tool: Vec<&'static str> = active_names
        .iter()
        .copied()
        .filter(|&name| name != "frankengit_events")
        .collect();
    assert_eq!(
        validate_server_parity(&missing_one_server_tool, REGISTRY),
        Err(McpValidationError::RegistryToolMissingFromServer {
            tool: "frankengit_events",
        })
    );
}

#[test]
fn queue_registry_separates_read_management_and_landing_authority() {
    let queue_tools: Vec<_> = REGISTRY
        .iter()
        .filter(|tool| tool.name.starts_with("frankengit_queue_"))
        .collect();
    assert_eq!(queue_tools.len(), 10);
    for tool in queue_tools {
        assert_eq!(tool.support_profile, SupportProfile::Active);
        assert_eq!(tool.owner_subsystem, "forge");
        assert_eq!(tool.budget.max_input_bytes, 65_536);
        assert_eq!(tool.budget.max_output_bytes, 1_048_576);
        assert!(!tool.input_fields.iter().any(|field| matches!(
            field.name,
            "principal" | "principal_id" | "tenant_id" | "repository_id" | "storage_root"
        )));
        match tool.name {
            "frankengit_queue_list" | "frankengit_queue_show" => {
                assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
                assert_eq!(
                    tool.capability,
                    CapabilityRequirement::READ_CANONICAL_OBJECT
                );
                assert_eq!(tool.principal, PrincipalRequirement::None);
                assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
                assert!(tool.description.contains("--allow-queues"));
                assert!(admit_call(tool.name, 1, "{}", &["read_canonical_object"], None).is_ok());
            }
            _ => {
                assert_eq!(tool.read_mutation, ReadMutationClass::Mutation);
                assert_eq!(tool.principal, PrincipalRequirement::OperatorBound);
                assert_eq!(tool.idempotency, IdempotencyRequirement::RequiredDurableKey);
                assert_eq!(
                    tool.authority_root,
                    InputAuthorityRootRequirement::ExactPredecessorVersion
                );
                for field in [
                    "number",
                    "expected_version",
                    "idempotency_key",
                    "expected_incarnation",
                    "object_format",
                ] {
                    assert!(
                        tool.input_fields
                            .iter()
                            .any(|entry| entry.name == field && entry.required)
                    );
                }
                let is_landing = matches!(
                    tool.name,
                    "frankengit_queue_land"
                        | "frankengit_queue_land_candidate"
                        | "frankengit_queue_land_rebase"
                        | "frankengit_queue_land_squash"
                );
                let capability = if is_landing {
                    "prepare_publication"
                } else {
                    "mutate_forge_entity"
                };
                let opposite = if is_landing {
                    "mutate_forge_entity"
                } else {
                    "prepare_publication"
                };
                assert_eq!(tool.capability.as_str(), capability);
                assert!(tool.description.contains(if is_landing {
                    "--allow-queue-landings"
                } else {
                    "--allow-queue-writes"
                }));
                assert!(matches!(
                    admit_call(tool.name, 1, "{}", &[opposite], Some("operator")),
                    Err(McpRefusal::CapabilityDenied { .. })
                ));
                assert!(matches!(
                    admit_call(tool.name, 1, "{}", &[capability], None),
                    Err(McpRefusal::PrincipalRequired { .. })
                ));
            }
        }
    }
}

#[test]
fn queue_schemas_preserve_exact_versions_reference_aliases_and_complete_bounded_reorder() {
    let enqueue = find_tool("frankengit_queue_enqueue").unwrap();
    let landing = find_tool("frankengit_queue_land").unwrap();
    let candidate = find_tool("frankengit_queue_land_candidate").unwrap();
    let rebase = find_tool("frankengit_queue_land_rebase").unwrap();
    let squash = find_tool("frankengit_queue_land_squash").unwrap();
    for tool in [enqueue, landing, candidate, rebase, squash] {
        for name in [
            "pull_request",
            "expected_pull_request_version",
            "expected_source",
            "expected_target",
        ] {
            assert!(
                tool.input_fields
                    .iter()
                    .any(|field| field.name == name && field.required)
            );
        }
        for name in [
            "source_reference",
            "source_reference_hex",
            "target_reference",
            "target_reference_hex",
        ] {
            let field = tool
                .input_fields
                .iter()
                .find(|field| field.name == name)
                .unwrap();
            assert!(
                !field.required,
                "reference representations are an exclusive pair"
            );
            assert_eq!(field.classification, FieldClassification::SelectorPosition);
        }
    }
    assert!(
        landing
            .input_fields
            .iter()
            .any(|field| field.name == "expected_policy_epoch" && field.required)
    );
    assert!(
        !enqueue
            .input_fields
            .iter()
            .any(|field| field.name == "expected_policy_epoch")
    );
    assert_eq!(
        enqueue
            .input_fields
            .iter()
            .find(|field| field.name == "expected_version")
            .unwrap()
            .pattern,
        Some("^(0|[1-9][0-9]*)$")
    );
    assert_eq!(
        landing
            .input_fields
            .iter()
            .find(|field| field.name == "expected_version")
            .unwrap()
            .pattern,
        Some("^[1-9][0-9]*$")
    );
    let reorder = find_tool("frankengit_queue_reorder").unwrap();
    let order = reorder
        .input_fields
        .iter()
        .find(|field| field.name == "order")
        .unwrap();
    assert_eq!(order.field_type, "array");
    assert!(order.required);
    assert!(order.description.contains("1..256"));
    assert!(order.description.contains("Complete desired permutation"));
    assert_eq!(reorder.budget.max_items, 256);
    assert_eq!(
        find_tool("frankengit_queue_list").unwrap().pagination,
        PaginationRules::SnapshotBoundCursor
    );
}

#[test]
fn queue_landing_catalog_names_the_authenticated_http_counterpart_without_changing_mcp_authority() {
    let landing = find_tool("frankengit_queue_land").unwrap();
    assert_eq!(landing.cli_command, "fg queue land");
    assert_eq!(
        landing.rest_api_path,
        "POST /{repository}/api/v1/queues/{number}/land"
    );
    assert_eq!(landing.principal, PrincipalRequirement::OperatorBound);
    assert_eq!(
        landing.capability,
        CapabilityRequirement::PREPARE_PUBLICATION
    );
    assert_eq!(
        landing.idempotency,
        IdempotencyRequirement::RequiredDurableKey
    );
    assert!(
        landing
            .description
            .contains("MCP adapter remains trusted-local")
    );
    assert!(
        landing
            .description
            .contains("--allow-queue-landings, queues-land")
    );
    assert!(
        landing
            .description
            .contains("target-permitting reference-write ceiling")
    );
    assert!(
        landing
            .description
            .contains("remote requests cannot assert an actor")
    );
    let manifest = fgit_schema::emit::mcp_parity_manifest();
    assert!(
        manifest.contains("\"rest_api_path\": \"POST /{repository}/api/v1/queues/{number}/land\"")
    );
    assert!(!manifest.contains("local-only: fg queue land"));
}

#[test]
fn queue_candidate_landing_keeps_native_authority_and_bounded_retry_transport() {
    for (name, command, route, parent_shape) in [
        (
            "frankengit_queue_land_candidate",
            "fg queue land-candidate",
            "POST /{repository}/api/v1/queues/{number}/land-candidate",
            "two-parent",
        ),
        (
            "frankengit_queue_land_rebase",
            "fg queue land-rebase",
            "POST /{repository}/api/v1/queues/{number}/land-rebase",
            "linear rebase series",
        ),
        (
            "frankengit_queue_land_squash",
            "fg queue land-squash",
            "POST /{repository}/api/v1/queues/{number}/land-squash",
            "single-parent",
        ),
    ] {
        let tool = find_tool(name).unwrap();
        assert_eq!(tool.cli_command, command);
        assert_eq!(tool.rest_api_path, route);
        assert_eq!(tool.read_mutation, ReadMutationClass::Mutation);
        assert_eq!(tool.principal, PrincipalRequirement::OperatorBound);
        assert_eq!(tool.capability, CapabilityRequirement::PREPARE_PUBLICATION);
        assert_eq!(tool.idempotency, IdempotencyRequirement::RequiredDurableKey);
        assert_eq!(
            tool.cancellation,
            CancellationBehavior::NonPreemptiveTerminalCommit
        );
        assert_eq!(tool.receipt, EvidenceReceiptClass::CanonicalDecisionDigest);
        for name in ["merge_base", "candidate_commit", "expected_policy_epoch"] {
            assert!(
                tool.input_fields
                    .iter()
                    .any(|field| field.name == name && field.required)
            );
        }
        let bundle = tool
            .input_fields
            .iter()
            .find(|field| field.name == "bundle_hex_chunks")
            .unwrap();
        assert_eq!(bundle.field_type, "array");
        assert_eq!(bundle.classification, FieldClassification::UntrustedContent);
        assert!(
            !bundle.required,
            "known-terminal recovery must not require an upload"
        );
        assert!(bundle.description.contains("24576"));
        assert!(bundle.description.contains("8192"));
        for name in [
            "method",
            "principal",
            "approved",
            "required_reviewers",
            "bundle_path",
            "bundle_url",
        ] {
            assert!(!tool.input_fields.iter().any(|field| field.name == name));
        }
        assert!(tool.description.contains("--allow-queue-landings"));
        assert!(tool.description.contains("before intake"));
        assert!(tool.description.contains("No method fallback"));
        let candidate = tool
            .input_fields
            .iter()
            .find(|field| field.name == "candidate_commit")
            .unwrap();
        assert!(candidate.description.contains(parent_shape));
        assert!(fgit_schema::emit::mcp_parity_manifest().contains(route));
    }
}

#[test]
fn queue_rebase_landing_discovery_requires_complete_series_and_original_key_recovery() {
    let tool = find_tool("frankengit_queue_land_rebase").unwrap();
    assert!(discover_tools().iter().any(|entry| entry.name == tool.name));
    for protection in [
        "complete linear series",
        "paths changed in intermediate commits",
        "required-check evidence to the exact final candidate",
        "Rebase uses its own sealed request",
        "key sealed for another method cannot substitute",
        "omitted or empty chunks recover an already terminal outcome before intake",
    ] {
        assert!(tool.description.contains(protection));
    }
    let candidate = tool
        .input_fields
        .iter()
        .find(|field| field.name == "candidate_commit")
        .unwrap();
    assert!(candidate.description.contains("every rewritten commit"));
    assert!(
        candidate
            .description
            .contains("final-tree match alone is insufficient")
    );
    let bundle = tool
        .input_fields
        .iter()
        .find(|field| field.name == "bundle_hex_chunks")
        .unwrap();
    assert!(
        bundle
            .description
            .contains("original immutable coordinates and key")
    );
    assert!(
        bundle
            .description
            .contains("missing unknown-operation bytes cannot publish")
    );
    for artifact in fgit_schema::emit::artifacts().iter().filter(|artifact| {
        matches!(
            artifact.name,
            "mcp_tools.json" | "mcp_parity_manifest.json" | "mcp-surface.schema.json"
        )
    }) {
        assert!(artifact.contents.contains(tool.name));
    }
}

#[test]
fn exact_queue_preparation_is_read_only_and_keeps_queue_guards_distinct() {
    let tool = find_tool("frankengit_source_candidate").unwrap();
    assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(tool.principal, PrincipalRequirement::None);
    assert_eq!(
        tool.capability,
        CapabilityRequirement::READ_CANONICAL_OBJECT
    );
    assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
    assert!(
        tool.description
            .contains("source, PR and queue read grants")
    );
    let operation = tool
        .input_fields
        .iter()
        .find(|field| field.name == "operation")
        .unwrap();
    assert!(operation.description.contains("prepare_queue_merge"));
    for name in ["queue_number", "expected_queue_version"] {
        let field = tool
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.classification, FieldClassification::SelectorPosition);
        assert_eq!(field.pattern, Some("^[1-9][0-9]*$"));
        assert_eq!(field.max_bytes, Some(20));
        assert!(
            !field.required,
            "queue guards apply only to queue preparation"
        );
        assert!(field.description.contains("prepare_queue_merge"));
    }
    assert!(tool.refusal_codes.contains(&"queue_subject_moved"));
    assert!(tool.refusal_codes.contains(&"invalid_merge_method"));
    assert!(!tool.refusal_codes.contains(&"queue_requires_merge_commit"));
    let method = tool
        .input_fields
        .iter()
        .find(|field| field.name == "method")
        .unwrap();
    assert!(
        !method.required,
        "omitting method must preserve the two-parent default"
    );
    assert_eq!(method.pattern, Some("^(merge-commit|squash)$"));
    assert_eq!(method.classification, FieldClassification::SelectorPosition);
    let publication = tool
        .output_fields
        .iter()
        .find(|field| field.name == "publication_tool")
        .unwrap();
    assert!(
        publication
            .description
            .contains("frankengit_queue_land_candidate")
    );
    assert!(
        publication
            .description
            .contains("frankengit_queue_land_squash")
    );
    assert!(admit_call(tool.name, 1, "{}", &["read_canonical_object"], None).is_ok());
    let generated = fgit_schema::emit::artifacts();
    for name in ["mcp-surface.schema.json", "mcp_tools.json"] {
        let artifact = generated
            .iter()
            .find(|artifact| artifact.name == name)
            .unwrap();
        assert!(artifact.contents.contains("prepare_queue_merge"));
        // The tool catalog carries descriptions and counts; full input field
        // definitions belong to the generated surface schema.
        if name == "mcp-surface.schema.json" {
            assert!(artifact.contents.contains("expected_queue_version"));
            assert!(artifact.contents.contains("queue_number"));
        }
    }
}

#[test]
fn symlink_patch_profile_is_an_explicit_read_only_candidate_selector() {
    let tool = find_tool("frankengit_source_candidate").unwrap();
    assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(
        tool.capability,
        CapabilityRequirement::READ_CANONICAL_OBJECT
    );
    assert_eq!(tool.principal, PrincipalRequirement::None);
    assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
    let profile = tool
        .input_fields
        .iter()
        .find(|field| field.name == "profile")
        .unwrap();
    assert!(!profile.required);
    assert_eq!(
        profile.classification,
        FieldClassification::SelectorPosition
    );
    assert!(
        profile
            .description
            .contains("omission keeps the original profile")
    );
    let pattern = profile.pattern.unwrap();
    for existing in ["path-v1", "linear-v1", "exact-tree-v1", "exact-symlink-v1"] {
        assert!(pattern.contains(existing));
    }
    let output = tool
        .output_fields
        .iter()
        .find(|field| field.name == "profile")
        .unwrap();
    assert_eq!(output.classification, FieldClassification::SystemMetadata);
    assert!(tool.refusal_codes.contains(&"unsupported_patch_profile"));
    assert!(admit_call(tool.name, 1, "{}", &["read_canonical_object"], None).is_ok());
}

#[test]
fn queue_refresh_keeps_both_grants_and_the_complete_immutable_original_command() {
    let tool = find_tool("frankengit_queue_refresh").unwrap();
    assert_eq!(tool.cli_command, "fg queue refresh");
    assert_eq!(
        tool.rest_api_path,
        "POST /{repository}/api/v1/queues/{number}/refresh"
    );
    assert_eq!(tool.read_mutation, ReadMutationClass::Mutation);
    assert_eq!(tool.capability, CapabilityRequirement::MUTATE_FORGE_ENTITY);
    assert_eq!(tool.principal, PrincipalRequirement::OperatorBound);
    assert_eq!(tool.idempotency, IdempotencyRequirement::RequiredDurableKey);
    assert_eq!(
        tool.authority_root,
        InputAuthorityRootRequirement::ExactPredecessorVersion
    );
    for grant in ["--allow-queue-writes", "--allow-pull-writes"] {
        assert!(tool.description.contains(grant));
    }
    for name in [
        "number",
        "expected_version",
        "expected_pull_request_version",
        "expected_policy_epoch",
        "pull_request",
        "expected_source",
        "expected_target",
        "expected_recorded_target",
        "expected_incarnation",
        "object_format",
        "idempotency_key",
    ] {
        let field = tool
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert!(field.required, "{name}");
        assert_eq!(field.classification, FieldClassification::SelectorPosition);
    }
    for (name, limit) in [("title", 256), ("body", 16_384)] {
        let field = tool
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert!(field.required);
        assert_eq!(field.classification, FieldClassification::UntrustedContent);
        assert_eq!(field.max_bytes, Some(limit));
    }
    for name in [
        "principal",
        "force",
        "approved",
        "priority",
        "order",
        "bundle_hex_chunks",
    ] {
        assert!(!tool.input_fields.iter().any(|field| field.name == name));
    }
    assert!(tool.description.contains("moves no Git ref"));
    assert!(
        tool.description
            .contains("agent-token MCP profile remains ineligible")
    );
}

#[test]
fn default_branch_contract_reuses_native_read_and_operator_publication_boundaries() {
    let read = find_tool("frankengit_default_branch").unwrap();
    let write = find_tool("frankengit_default_branch_set").unwrap();
    for entry in [read, write] {
        validate_tool_entry(entry).unwrap();
        assert_eq!(entry.support_profile, SupportProfile::Active);
        assert_eq!(entry.pagination, PaginationRules::Unpaginated);
        assert_eq!(entry.budget.max_fan_out, 1);
        assert!(!entry.input_fields.iter().any(|field| {
            matches!(
                field.name,
                "principal" | "principal_id" | "sponsor" | "force" | "allow_write"
            )
        }));
    }
    assert_eq!(
        read.capability,
        CapabilityRequirement::READ_CANONICAL_OBJECT
    );
    assert_eq!(read.principal, PrincipalRequirement::None);
    assert_eq!(read.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(read.idempotency, IdempotencyRequirement::NotApplicable);
    assert_eq!(read.input_fields.len(), 1);
    assert_eq!(read.input_fields[0].name, "expected_head");
    assert!(!read.input_fields[0].required);
    assert_eq!(read.cli_command, "fg branch default");
    assert_eq!(
        read.rest_api_path,
        "GET /{repository}/api/v1/default-branch"
    );
    assert_eq!(write.capability, CapabilityRequirement::PREPARE_PUBLICATION);
    assert_eq!(write.principal, PrincipalRequirement::OperatorBound);
    assert_eq!(write.read_mutation, ReadMutationClass::Mutation);
    assert_eq!(
        write.idempotency,
        IdempotencyRequirement::RequiredDurableKey
    );
    assert_eq!(
        write.authority_root,
        InputAuthorityRootRequirement::ServerSelectedHead
    );
    assert_eq!(write.receipt, EvidenceReceiptClass::CanonicalDecisionDigest);
    assert_eq!(
        write.cancellation,
        CancellationBehavior::NonPreemptiveTerminalCommit
    );
    assert_eq!(write.cli_command, "fg branch set-default");
    assert_eq!(
        write.rest_api_path,
        "POST /{repository}/api/v1/default-branch"
    );
    assert!(write.description.contains("--allow-default-branch-writes"));
    assert!(write.description.contains("Current administrator policy"));
    assert!(
        write
            .description
            .contains("sponsored and declared agents are refused")
    );
    assert_eq!(
        write
            .input_fields
            .iter()
            .filter(|field| field.required)
            .map(|field| field.name)
            .collect::<Vec<_>>(),
        ["expected_tip", "idempotency_key"]
    );
    assert!(
        write
            .refusal_codes
            .contains(&"default_branch_mutation_outcome_unknown")
    );
    for name in [
        "historical_outcome",
        "current_default_asserted",
        "direct_refs_changed",
        "expected_default_reference_hex",
    ] {
        assert!(write.output_fields.iter().any(|field| field.name == name));
    }
}

#[test]
fn related_source_registry_requires_bounded_history_evidence_without_publication() {
    let tool = find_tool("frankengit_source_related").unwrap();
    validate_tool_entry(tool).unwrap();
    assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(
        tool.capability,
        CapabilityRequirement::READ_CANONICAL_OBJECT
    );
    assert_eq!(tool.principal, PrincipalRequirement::None);
    assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
    assert_eq!(tool.pagination, PaginationRules::Unpaginated);
    assert!(tool.description.contains("SOURCE_HISTORY_READ"));
    assert_eq!(tool.cli_command, "fg related");
    assert_eq!(
        tool.rest_api_path,
        "POST /{repository}/api/v1/source/related"
    );
    assert_eq!(tool.input_fields.len(), 10);
    assert_eq!(
        tool.input_fields
            .iter()
            .filter(|f| f.required)
            .map(|f| f.name)
            .collect::<Vec<_>>(),
        ["paths_hex"]
    );
    for field in ["files", "seed_paths_hex"] {
        assert_eq!(
            tool.output_fields
                .iter()
                .find(|f| f.name == field)
                .unwrap()
                .classification,
            FieldClassification::UntrustedContent
        );
    }
    for field in [
        "history_complete",
        "results_truncated",
        "total_related_files",
    ] {
        assert!(tool.output_fields.iter().any(|f| f.name == field));
    }
    assert!(
        !tool
            .input_fields
            .iter()
            .any(|f| matches!(f.name, "principal" | "force" | "idempotency_key"))
    );
}

#[test]
fn reference_safety_history_requires_bounded_pinned_reads_without_sponsored_authority() {
    let tool = find_tool("frankengit_source_ref_history").unwrap();
    validate_tool_entry(tool).unwrap();
    assert_eq!(tool.support_profile, SupportProfile::Active);
    assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
    assert_eq!(
        tool.capability,
        CapabilityRequirement::READ_CANONICAL_OBJECT
    );
    assert_eq!(tool.principal, PrincipalRequirement::None);
    assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
    assert_eq!(
        tool.authority_root,
        InputAuthorityRootRequirement::ExactSnapshotToken
    );
    assert_eq!(tool.pagination, PaginationRules::SnapshotBoundCursor);
    assert_eq!(tool.cancellation, CancellationBehavior::ImmediateQuiescent);
    assert_eq!(tool.receipt, EvidenceReceiptClass::None);
    assert_eq!(tool.budget.max_input_bytes, 16 * 1024);
    assert_eq!(tool.budget.max_output_bytes, 128 * 1024);
    assert_eq!(tool.budget.max_fan_out, 1);
    assert!(tool.description.contains("trusted-local source access"));
    assert!(tool.description.contains("sponsored credentials and their source-history-read grant cannot discover or call this tool"));
    assert!(
        tool.description
            .contains("Old OIDs grant no object access, retention or restoration")
    );
    assert_eq!(tool.cli_command, "fg reflog");
    assert_eq!(
        tool.rest_api_path,
        "POST /{repository}/api/v1/source/ref-history"
    );

    for (name, maximum) in [("reference", 1024), ("ref_hex", 2048)] {
        let field = tool
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.field_type, "string");
        assert_eq!(field.max_bytes, Some(maximum));
        assert_eq!(field.classification, FieldClassification::SelectorPosition);
        assert!(
            !field.required,
            "either exact reference encoding is accepted"
        );
    }
    let cursor = tool
        .input_fields
        .iter()
        .find(|field| field.name == "before_decision")
        .unwrap();
    assert_eq!(
        cursor.field_type, "string",
        "full u64 positions survive JSON transport"
    );
    assert_eq!(cursor.max_bytes, Some(20));
    assert_eq!(cursor.pattern, Some("^[1-9][0-9]{0,19}$"));
    assert!(
        cursor
            .description
            .contains("requires its original expected_head")
    );
    for name in [
        "limit",
        "max_history_edges",
        "max_decisions",
        "max_ref_state_bytes",
    ] {
        let field = tool
            .input_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.field_type, "integer");
        assert!(!field.required);
    }
    for name in [
        "principal",
        "principal_id",
        "sponsor",
        "tenant",
        "repository",
        "force",
        "idempotency_key",
        "at_commit",
        "expected_ref_tip",
    ] {
        assert!(
            !tool.input_fields.iter().any(|field| field.name == name),
            "history cannot mint authority or select a live ref tip through {name}"
        );
    }
    for (name, field_type) in [
        ("source_generation", "string"),
        ("next_before_decision", "string|null"),
    ] {
        let field = tool
            .output_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.field_type, field_type);
        assert_eq!(field.max_bytes, Some(20));
        assert_eq!(field.classification, FieldClassification::SystemMetadata);
        assert!(field.required);
    }
    for name in ["reference_hex", "entries"] {
        let field = tool
            .output_fields
            .iter()
            .find(|field| field.name == name)
            .unwrap();
        assert_eq!(field.classification, FieldClassification::UntrustedContent);
        assert!(field.required);
    }
    for code in [
        "tool_not_granted",
        "snapshot_required",
        "source_snapshot_moved",
        "exactly_one_ref_encoding_required",
        "ref_history_limit_exceeded",
        "ref_history_result_limit",
        "ref_history_cancelled",
    ] {
        assert!(tool.refusal_codes.contains(&code), "missing {code}");
    }
}

#[test]
fn initial_and_context_tools_accept_exactly_one_bounded_reference_encoding() {
    for name in [
        "frankengit_source_initial",
        "frankengit_source_context",
        "frankengit_agent_context",
    ] {
        let tool = find_tool(name).unwrap();
        for (field_name, maximum) in [("reference", 1024), ("reference_hex", 2048)] {
            let field = tool
                .input_fields
                .iter()
                .find(|field| field.name == field_name)
                .unwrap();
            assert!(!field.required, "{name} permits either reference encoding");
            assert_eq!(field.max_bytes, Some(maximum));
            assert_eq!(field.classification, FieldClassification::SelectorPosition);
        }
        assert!(
            tool.refusal_codes
                .contains(&"exactly_one_reference_required")
        );
        assert_eq!(tool.read_mutation, ReadMutationClass::ReadOnly);
        assert_eq!(tool.idempotency, IdempotencyRequirement::NotApplicable);
        assert_eq!(
            tool.capability,
            if name == "frankengit_agent_context" {
                CapabilityRequirement::READ_AGENT_CONTEXT
            } else {
                CapabilityRequirement::READ_DERIVED_GENERATION
            },
        );
    }
}
