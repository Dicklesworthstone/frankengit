#!/usr/bin/env bash
# frankengit-t82l (Plan A6, §39.3; Goal 45):
# Serve an idle repository again from canonical storage with bounded resident
# cost, coalesced cold wake, idle eviction of disposable state only, and
# highest-acknowledged-root rollback refusal.
#
# Runs offloaded `cargo test --locked` (never sets RCH_CARGO_WRAPPER_BYPASS=1)
# across:
#   1. fgit-node::node_lanes::tests (racing last close, cancelled first opener,
#      two waiters, stale routing, unavailable highest acknowledged root, +5 pooling)
#   2. fgit-node --test cold_reopen_residency (real shared HTTP listener with
#      1 hot route, 3 cold SHA-1 & SHA-256 routes, 1 empty control, A/A warm
#      controls, cold wakes, eviction, mutation, restart, RSS/FD/durable-byte metering)
#   3. fgit-cli smart_http_server::repositories::tests (CLI residency bounds + reload)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

readonly NODE_LANES_EXPECTED=10
readonly COLD_REOPEN_EXPECTED=1
readonly RECEIPT_PREFIX='COLD_REOPEN_RECEIPT_NDJSON: '

capture_combined() {
  local out_file="${1:-}"
  local err_file="${2:-}"
  if [[ -n "${out_file}" && -f "${out_file}" ]]; then
    cat "${out_file}"
  fi
  if [[ -n "${err_file}" && -f "${err_file}" ]]; then
    cat "${err_file}"
  fi
}

main() {
  local lanes_exit=0
  local reopen_exit=0
  local cli_exit=0
  local lanes_output=''
  local reopen_output=''
  local cli_output=''
  local receipt_path=''
  local receipt_body=''
  local receipt_lines=0

  fge_phase setup
  fge_assert_file 'FG-T82L-E2E-001' \
    "${REPOSITORY_ROOT}/crates/fgit-node/src/node_lanes.rs" \
    'bounded residency, coalesced cold wake, and rollback guard implementation is checked in'
  fge_assert_file 'FG-T82L-E2E-002' \
    "${REPOSITORY_ROOT}/crates/fgit-node/tests/cold_reopen_residency.rs" \
    'real multi-route shared-listener cold reopen integration test is checked in'
  fge_assert_file 'FG-T82L-E2E-003' \
    "${REPOSITORY_ROOT}/crates/fgit-cli/src/smart_http_server/repositories.rs" \
    'catalog HTTP residency CLI entrypoint is checked in'

  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$(fge_tempdir cold-reopen-target)"
    export CARGO_TARGET_DIR
  fi

  receipt_path="${FGE_ARTIFACT_DIR}/cold-reopen-receipt.ndjson"
  : > "${receipt_path}"

  fge_phase action
  fge_capture 'node-lanes-unit-tests' \
    cargo test --locked -p fgit-node --lib node_lanes::tests -- --test-threads=1 \
    || lanes_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" node-lanes-unit-tests-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" node-lanes-unit-tests-stderr
  fi
  lanes_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"

  fge_capture 'cold-reopen-residency' \
    cargo test --locked -p fgit-node --test cold_reopen_residency -- --test-threads=1 --nocapture \
    || reopen_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" cold-reopen-residency-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" cold-reopen-residency-stderr
  fi
  reopen_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  printf '%s\n' "${reopen_output}" \
    | sed -n "s/.*${RECEIPT_PREFIX}//p" \
    | tr -d '\r' > "${receipt_path}"

  fge_capture 'cli-catalog-residency-flags' \
    cargo test --locked -p fgit-cli --bin fg smart_http_server::repositories::tests::residency_flags_parse_and_validate_bounds \
    || cli_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" cli-catalog-residency-flags-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" cli-catalog-residency-flags-stderr
  fi
  cli_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"

  fge_phase assert
  fge_assert_exit 'FG-T82L-E2E-010' 0 "${lanes_exit}" \
    'node_lanes unit tests pass (racing last close, cancelled opener, two waiters, stale routing, unavailable highest root)'
  fge_assert_contains 'FG-T82L-E2E-011' "${lanes_output}" "${NODE_LANES_EXPECTED} passed" \
    'all 10 node_lanes unit tests executed and passed'
  fge_assert_contains 'FG-T82L-E2E-012' "${lanes_output}" '0 ignored' \
    'no node_lanes unit test was skipped'
  fge_assert_contains 'FG-T82L-E2E-013' "${lanes_output}" 'racing_last_close_waits_for_eviction_and_reopens_cleanly_without_leak' \
    'racing last close unit test ran'
  fge_assert_contains 'FG-T82L-E2E-014' "${lanes_output}" 'cancelled_first_opener_releases_slot_and_promotes_waiting_caller' \
    'cancelled first opener unit test ran'
  fge_assert_contains 'FG-T82L-E2E-015' "${lanes_output}" 'two_waiters_coalesce_single_cold_wake_within_open_concurrency_bound' \
    'two waiters coalesced wake unit test ran'
  fge_assert_contains 'FG-T82L-E2E-016' "${lanes_output}" 'stale_routing_incarnation_mismatch_refuses_closed_without_serving' \
    'stale routing refusal unit test ran'
  fge_assert_contains 'FG-T82L-E2E-017' "${lanes_output}" 'unavailable_highest_acknowledged_root_refuses_silent_rollback_on_cold_wake' \
    'unavailable highest acknowledged root rollback guard ran across SHA-1 and SHA-256'

  fge_assert_exit 'FG-T82L-E2E-020' 0 "${reopen_exit}" \
    'shared HTTP listener hot/cold/empty control trial, mutation, and restart passed'
  fge_assert_contains 'FG-T82L-E2E-021' "${reopen_output}" "${COLD_REOPEN_EXPECTED} passed" \
    'multi-route cold reopen integration test passed'
  fge_assert_contains 'FG-T82L-E2E-022' "${reopen_output}" '0 ignored' \
    'no cold reopen test was skipped'

  fge_assert_exit 'FG-T82L-E2E-025' 0 "${cli_exit}" \
    'CLI residency flags parse and reject out-of-range bounds'
  fge_assert_contains 'FG-T82L-E2E-026' "${cli_output}" '1 passed' \
    'CLI residency unit test passed'

  fge_assert_file 'FG-T82L-E2E-030' "${receipt_path}" \
    'structured cold-reopen metering receipt was emitted'
  fge_assert_ndjson 'FG-T82L-E2E-031' "${receipt_path}" \
    'cold-reopen metering receipt is valid NDJSON'
  if [[ -f "${receipt_path}" ]]; then
    fge_artifact "${receipt_path}" cold-reopen-receipt
    receipt_body="$(<"${receipt_path}")"
    receipt_lines="$(wc -l < "${receipt_path}" | tr -d ' ')"
    fge_assert_eq 'FG-T82L-E2E-031B' '1' "${receipt_lines}" \
      'one complete structured metering receipt emitted'
    fge_assert_contains 'FG-T82L-E2E-032' "${receipt_body}" '"cold_sha1":1' \
      'SHA-1 cold route evidence recorded'
    fge_assert_contains 'FG-T82L-E2E-033' "${receipt_body}" '"cold_sha256":2' \
      'SHA-256 cold route evidence recorded'
    fge_assert_contains 'FG-T82L-E2E-034' "${receipt_body}" '"empty_control":1' \
      'empty control baseline recorded'
    fge_assert_contains 'FG-T82L-E2E-035' "${receipt_body}" '"permanent_repo_workers":0' \
      'zero permanent per-repository workers'
    fge_assert_contains 'FG-T82L-E2E-036' "${receipt_body}" '"worktrees_required":false' \
      'no worktree requirement'
    fge_assert_contains 'FG-T82L-E2E-037' "${receipt_body}" '"restart_state_identical":true' \
      'refs, issues, and outcomes verified identical across restart'
    fge_assert_contains 'FG-T82L-E2E-038' "${receipt_body}" '"storage_price_per_gb_month":"unknown"' \
      'unknown remote price inputs remain explicitly unknown'
    fge_assert_not_contains 'FG-T82L-E2E-039' "${receipt_body}" '/tmp/' \
      'receipt redacts private temporary paths'
    fge_assert_not_contains 'FG-T82L-E2E-040' "${receipt_body}" '/data/' \
      'receipt redacts private host storage paths'
  fi
}

fge_init fg-t82l-cold-reopen
fge_kind cargo-test-wrapper
fge_context bead frankengit-t82l
fge_context crates 'fgit-node,fgit-cli'
fge_context plan_refs 'A6,§39.3,Goal-45'
fge_context evidence_class bounded_cold_reopen_residency_and_metering
fge_context non_claim 'Local single-host shared-listener trial across SHA-1, SHA-256, hot/cold/empty routes; remote cloud storage/request unit prices remain explicitly unknown and no multi-region fleet SLO is claimed.'
main
