#!/usr/bin/env bash
# FG-066b / frankengit-8agl: resource ceilings over every executable
# untrusted-input parser surface. The suite lives under `suites/` so
# `run_all.sh` discovers and executes it directly.
#
# The adjacent TSV is verifier metadata consumed by this suite, not a second
# policy authority. Production callers own every bound named here, and every
# implemented row maps to a real compiled paired trip/pass corpus below.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=/dev/null
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

readonly INVENTORY="$SCRIPT_DIR/resource_ceilings.tsv"
readonly SEED="${FGIT_RESOURCE_CEILINGS_SEED:-66021}"

require_inventory_surface() {
  local surface=$1 state=$2
  if grep -q "^${surface}"$'\t'"${state}"$'\t' "$INVENTORY"; then
    fge_pass "FG-066B-INVENTORY-${surface}" \
      "$surface is declared as $state in the ceiling inventory"
  else
    fge_fail "FG-066B-INVENTORY-${surface}" \
      "$surface is missing its $state declaration from the ceiling inventory"
  fi
}

require_implemented_ceiling() {
  local surface=$1 dimension=$2 bound=$3 corpus=$4
  local row
  row="${surface}"$'\t'implemented$'\t'"${dimension}"$'\t'"${bound}"$'\t'"${corpus}"
  if grep -Fqx "$row" "$INVENTORY"; then
    fge_pass "FG-066B-CEILING-${surface}-${dimension}" \
      "$surface/$dimension remains bound by $bound and exercised by $corpus"
  else
    fge_fail "FG-066B-CEILING-${surface}-${dimension}" \
      "$surface/$dimension is missing its exact production bound-to-corpus mapping"
  fi
}

validate_inventory() {
  local surface state dimension bound corpus extra
  local implemented=0 non_admitted=0 malformed=0

  while IFS=$'\t' read -r surface state dimension bound corpus extra; do
    case "$surface" in
      '' | \#*) continue ;;
    esac
    if [ -n "${extra:-}" ] || [ -z "$state" ] || [ -z "$dimension" ] || [ -z "$bound" ] || [ -z "$corpus" ]; then
      malformed=$((malformed + 1))
      continue
    fi
    case "$state" in
      implemented)
        implemented=$((implemented + 1))
        [ "$corpus" != '-' ] || malformed=$((malformed + 1))
        ;;
      non-admitted)
        non_admitted=$((non_admitted + 1))
        [ "$corpus" = '-' ] || malformed=$((malformed + 1))
        ;;
      *) malformed=$((malformed + 1)) ;;
    esac
  done < "$INVENTORY"

  fge_assert_eq FG-066B-INVENTORY-001 0 "$malformed" \
    'every inventory row has a surface, state, dimension, bound, and corpus classification'
  fge_assert_eq FG-066B-INVENTORY-002 32 "$implemented" \
    'all 32 implemented surface/dimension ceilings across all 12 untrusted-input surfaces remain mapped to concrete corpora'
  fge_assert_eq FG-066B-INVENTORY-003 0 "$non_admitted" \
    'zero live production parsers remain concealed under stale non-admitted exemptions'

  require_inventory_surface git-object-framing implemented
  require_inventory_surface pack-quarantine implemented
  require_inventory_surface wire-receive-pack implemented
  require_inventory_surface document-renderer implemented
  require_inventory_surface treefs-export implemented
  require_inventory_surface workflow-yaml implemented
  require_inventory_surface package-parser implemented
  require_inventory_surface webhook-payload implemented
  require_inventory_surface atp-transfer-block implemented
  require_inventory_surface lfs-pointer implemented
  require_inventory_surface policy-language implemented
  require_inventory_surface api-body implemented

  require_implemented_ceiling git-object-framing decompressed_object_bytes \
    ParseLimits::max_object_bytes fgit-git-object/adversarial_refusal
  require_implemented_ceiling git-object-framing loose_header_bytes \
    ParseLimits::max_loose_header_bytes fgit-git-object/adversarial_refusal
  require_implemented_ceiling pack-quarantine compressed_input_bytes \
    PackLimits::max_input_bytes fgit-pack/bombs_reader
  require_implemented_ceiling pack-quarantine entry_count \
    PackLimits::max_entries fgit-pack/bombs_reader
  require_implemented_ceiling pack-quarantine object_bytes \
    PackLimits::max_object_bytes fgit-pack/bombs_reader
  require_implemented_ceiling pack-quarantine aggregate_expanded_bytes \
    PackLimits::max_total_expanded_bytes fgit-pack/bombs_reader
  require_implemented_ceiling pack-quarantine inflate_expansion_ratio \
    PackLimits::max_expansion_ratio fgit-pack/bombs_reader
  require_implemented_ceiling wire-receive-pack command_count \
    ReceiveLimits::max_commands fgit-wire/receivepack_adversarial
  require_implemented_ceiling wire-receive-pack quarantine_bytes \
    ReceiveLimits::max_quarantine_bytes fgit-wire/receivepack_adversarial
  require_implemented_ceiling wire-receive-pack propagated_pack_limits \
    ReceiveLimits::pack fgit-wire/receivepack_limits_propagation
  require_implemented_ceiling document-renderer input_bytes \
    Limits::max_input_bytes fgit-doc/suite::adversarial
  require_implemented_ceiling document-renderer line_bytes \
    StructuralLimits::max_line_bytes fgit-doc/suite::adversarial
  require_implemented_ceiling document-renderer node_count \
    StructuralLimits::max_nodes fgit-doc/suite::adversarial
  require_implemented_ceiling document-renderer nesting_depth \
    StructuralLimits::max_depth fgit-doc/suite::adversarial
  require_implemented_ceiling document-renderer inline_delimiters \
    StructuralLimits::max_inline_delimiters fgit-doc/suite::adversarial
  require_implemented_ceiling treefs-export base_object_bytes \
    ParseLimits::max_object_bytes fgit-treefs/export_budgets
  require_implemented_ceiling treefs-export constructed_object_count \
    ExportLimits::max_objects fgit-treefs/resource_ceiling_inventory
  require_implemented_ceiling treefs-export constructed_total_bytes \
    ExportLimits::max_total_bytes fgit-treefs/export_budgets
  require_implemented_ceiling treefs-export tree_entry_count \
    ExportLimits::max_tree_entries fgit-treefs/export_budgets
  require_implemented_ceiling workflow-yaml source_bytes_nodes_depth \
    workflow::Limits::max_source_bytes fgit-schema/workflow_block_scalars
  require_implemented_ceiling workflow-yaml normalized_scalar_bytes \
    workflow::Limits::max_scalar_bytes fgit-schema/workflow_block_scalars
  require_implemented_ceiling workflow-yaml physical_line_count \
    workflow::Limits::max_lines fgit-schema/workflow_block_scalars
  require_implemented_ceiling package-parser media_type_bytes \
    artifact::MAX_MEDIA_TYPE_LEN fgit-object-fabric/artifact_planted_negatives
  require_implemented_ceiling package-parser logical_path_bytes \
    artifact::MAX_LOGICAL_PATH_LEN fgit-object-fabric/artifact_planted_negatives
  require_implemented_ceiling webhook-payload secret_bytes \
    WebhookSecret::MAX_SECRET_BYTES fgit-forge/webhook_ssrf_corpus
  require_implemented_ceiling atp-transfer-block namespace_bytes \
    SegmentLimits::max_namespace_bytes fgit-atp-git/bounded_limits_refusals
  require_implemented_ceiling atp-transfer-block payload_and_summary_bytes \
    TransferLimits::max_payload_bytes fgit-atp-git/payload_and_summary_refusals
  require_implemented_ceiling lfs-pointer pointer_bytes \
    'LfsObject::parse_pointer(1024)' fgit-object-fabric/lfs_storage
  require_implemented_ceiling lfs-pointer streamed_payload_bytes \
    LfsStore::max_payload_bytes fgit-object-fabric/lfs_storage
  require_implemented_ceiling policy-language policy_frame_bytes \
    reference_profile::MAX_REFERENCE_POLICY_BYTES fgit-policy/reference_profile
  require_implemented_ceiling policy-language rule_predicate_work \
    reference_profile::MAX_REFERENCE_POLICY_EVALUATION_WORK fgit-policy/reference_profile
  require_implemented_ceiling api-body json_input_depth_and_items \
    fgit_schema::json::Limits fgit-schema/lib::json::tests
}

run_corpus() {
  local id=$1 package=$2 target=$3 filter=$4 expected=$5 required_test=$6
  local status=0 output='' passed=0

  if [ -n "$filter" ]; then
    fge_capture "$id" env \
      FGIT_RESOURCE_CEILINGS_SEED="$SEED" \
      cargo test --locked -p "$package" --test "$target" -- "$filter" \
      || status=$?
  else
    fge_capture "$id" env \
      FGIT_RESOURCE_CEILINGS_SEED="$SEED" \
      cargo test --locked -p "$package" --test "$target" \
      || status=$?
  fi
  output="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"

  fge_assert_exit "${id}-exit" 0 "$status" \
    "$package/$target completes its resource-ceiling corpus"
  passed="$(printf '%s\n' "$output" | grep -c '^test .* ok$' || true)"
  fge_assert_eq "${id}-count" "$expected" "$passed" \
    "$package/$target ran exactly its pinned resource-ceiling probe count"
  fge_assert_contains "${id}-anchor" "$output" "$required_test" \
    "$package/$target retained its named paired trip/pass probe"
}

run_lib_corpus() {
  local id=$1 package=$2 filter=$3 expected=$4 required_test=$5
  local status=0 output='' passed=0

  fge_capture "$id" env \
    FGIT_RESOURCE_CEILINGS_SEED="$SEED" \
    cargo test --locked -p "$package" --lib -- "$filter" \
    || status=$?
  output="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"

  fge_assert_exit "${id}-exit" 0 "$status" \
    "$package/lib ($filter) completes its resource-ceiling corpus"
  passed="$(printf '%s\n' "$output" | grep -c '^test .* ok$' || true)"
  fge_assert_eq "${id}-count" "$expected" "$passed" \
    "$package/lib ($filter) ran exactly its pinned resource-ceiling probe count"
  fge_assert_contains "${id}-anchor" "$output" "$required_test" \
    "$package/lib ($filter) retained its named paired trip/pass probe"
}

fge_init fg066b-resource-ceilings
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg066b-resource-ceilings-n221
fge_context evidence_class E1+E4
fge_context registry scripts/e2e/suites/security/resource_ceilings.tsv
fge_context seed "$SEED"
fge_context seed_semantics 'all current boundary fixtures are deterministic; the settable seed is recorded as the campaign replay namespace rather than falsely described as an RNG input'
fge_context coverage 'Git object framing, pack quarantine, wire receive-pack, document rendering, TreeFS export, workflow YAML, artifact/package metadata, webhook payload/secret, ATP transfer blocks, LFS pointers, policy language, and JSON API body parsers'
fge_context non_claim 'Every listed boundary is proven in deterministic pure-Rust parser/engine corpora; does not claim live WAN transport throughput or OS kernel OOM-killer behavior.'
fge_context durability_authority 'Every refused input leaves zero quarantined or published authority mutation.'

fge_phase setup
fge_assert_file FG-066B-INVENTORY-000 "$INVENTORY" \
  'the machine-consumed ceiling inventory is committed beside this suite'
validate_inventory

fge_phase action
run_corpus FG-066B-OBJECT fgit-git-object adversarial_refusal '' 2 \
  refusal_corpus_is_stable_and_surfaces_the_epoch_zero_divergence
run_corpus FG-066B-PACK fgit-pack bombs_reader '' 4 \
  declared_size_and_aggregate_bombs_trip_before_entry_output_allocation
run_corpus FG-066B-WIRE fgit-wire receivepack_adversarial '' 9 \
  a_pack_past_the_quarantine_ceiling_is_refused_without_ever_exceeding_it
run_corpus FG-066B-WIRE-PROPAGATION fgit-wire receivepack_limits_propagation '' 3 \
  a_tightened_session_bound_refuses_the_very_pack_a_permissive_one_accepts
run_corpus FG-066B-DOC fgit-doc suite adversarial:: 11 \
  an_oversized_input_is_refused_and_the_largest_accepted_one_is_not
run_corpus FG-066B-TREEFS fgit-treefs export_budgets '' 10 \
  a_byte_budget_is_enforced_and_a_generous_one_proceeds
run_corpus FG-066B-TREEFS-OBJECTS fgit-treefs resource_ceiling_inventory '' 1 \
  object_budget_refuses_one_below_the_exact_constructed_count_and_accepts_at_it
run_corpus FG-066B-WORKFLOW fgit-schema workflow_block_scalars '' 29 \
  source_bytes_nodes_depth_and_collection_limits_still_bound_block_forms
run_corpus FG-066B-PACKAGE fgit-object-fabric artifact_planted_negatives '' 7 \
  planted_negative_artifact_package_resource_ceilings_paired
run_corpus FG-066B-WEBHOOK fgit-forge webhook_ssrf_corpus '' 10 \
  webhook_secret_resource_ceiling_refuses_over_limit_with_exact_permitted_twin
run_corpus FG-066B-ATP-LIMITS fgit-atp-git bounded_limits_refusals '' 10 \
  a_namespace_past_the_bound_is_refused
run_corpus FG-066B-ATP-PAYLOAD fgit-atp-git payload_and_summary_refusals '' 11 \
  a_payload_under_another_objects_identity_is_refused
run_corpus FG-066B-LFS fgit-object-fabric lfs_storage '' 9 \
  pointer_size_ceiling_refuses_oversized_pointer_with_exact_permitted_twin
run_corpus FG-066B-POLICY fgit-policy reference_profile '' 4 \
  rule_predicate_and_evaluation_work_are_bounded_before_engine_allocation
run_lib_corpus FG-066B-API-BODY fgit-schema json::tests:: 4 \
  preallocation_and_encoded_output_limits_have_exact_twins
