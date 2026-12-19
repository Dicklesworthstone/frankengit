#!/usr/bin/env bash
# =============================================================================
# e2e: Live generation-bound 10-component agent situation collectors
#      suites/agent/situation_collectors.sh
# Owner bead: frankengit-audit-agent-collectors-sjzo
#
# Executes the real OneNode integration test suite exercising all 10
# SituationComponentKind collectors (TaskProjection, ClaimRegistry,
# CompatibilityRegistry, SourceGraph, SymbolGraph, Ownership, Search,
# TestEvidence, ActivePeers, Obligations) across SHA-1 and SHA-256 repos,
# Authorized/Redacted/Denied disclosure twins, stale revisions, changed
# authority, source loss, exhausted budgets, cancellation, fresh-reopen
# determinism, and single-component continuation invalidation.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

readonly TEST_NAME='agent_situation_collectors'
readonly RUN_OBLIGATION='sjzo-agent-situation-collectors-runner'

main() {
  local test_exit=0
  local output=''

  fge_phase setup
  fge_context bead frankengit-audit-agent-collectors-sjzo
  fge_context suite agent-situation-collectors
  fge_context evidence_class local_exact
  fge_context non_claim 'Single-host persisted OneNode integration campaign exercising all 10 generation-bound SituationComponentKind collectors over SHA-1 and SHA-256 repositories, real NativeTaskStore journals, and real RecoveredEffectJournal custody; does not claim multi-region replication or hosted network latency.'

  fge_phase action
  fge_obligation_open "$RUN_OBLIGATION" RunnerSlot
  fge_capture agent-situation-collectors-tests \
    cargo test --locked -p fgit-node --test "$TEST_NAME" -- --nocapture || test_exit=$?
  fge_obligation_close "$RUN_OBLIGATION"
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDOUT_FILE" agent-situation-collectors-stdout
    output="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDERR_FILE" agent-situation-collectors-stderr
  fi

  fge_phase assert
  fge_assert_exit 'SJZO-E2E-001' 0 "$test_exit" \
    'agent_situation_collectors integration suite exits 0'
  fge_assert_contains 'SJZO-E2E-002' "$output" \
    'test ac1_all_ten_components_resolve_real_sources_and_drive_frontier_and_eligibility ... ok' \
    'AC1: all 10 live components resolve real sources and drive WorkFrontier and action eligibility'
  fge_assert_contains 'SJZO-E2E-003' "$output" \
    'test ac2_authorized_redacted_and_denied_twins_prevent_canary_disclosure ... ok' \
    'AC2: Authorized/Redacted/Denied twins and private/hidden-ref auth prevent canary disclosure'
  fge_assert_contains 'SJZO-E2E-004' "$output" \
    'test ac3_stale_revisions_changed_authority_source_loss_budgets_rollback_and_cancel ... ok' \
    'AC3: stale revisions, changed authority, source loss, budgets, rollback, and cancel produce exact refusals/omissions'
  fge_assert_contains 'SJZO-E2E-005' "$output" \
    'test ac4_fresh_process_reopen_determinism_and_single_component_invalidation ... ok' \
    'AC4: fresh reopen yields identical SituationId and single-component mutation yields minimal SituationDelta'
}

fge_init agent-situation-collectors
fge_cargo_target
fge_kind cargo-test-wrapper
main
