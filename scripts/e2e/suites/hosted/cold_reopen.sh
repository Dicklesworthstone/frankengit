#!/usr/bin/env bash
# frankengit-t82l (Plan A6, §39.3; Goal 45):
# Serve an idle repository again from canonical storage with bounded resident
# cost, true single-open coalesced cold wake, route-0 anchorless dormancy,
# idle eviction of disposable state only, persisted highest-acknowledged-root
# rollback refusal, and hosted supervisor residency wiring.
#
# Drives BOTH real compiled `fg serve-http` + `fg supervise run` binaries
# (honoring optional prebuilt `FG_BIN`) AND the full unit/integration matrix:
#   1. fgit-node::node_lanes::tests (13 tests: coalesced single-open wake
#      total_opens==1 & warm_reuses==2, long-hold concurrent lane, panic guard,
#      persisted restart rollback refusal, racing last close, cancelled opener,
#      stale routing, +5 pooling)
#   2. fgit-node --test cold_reopen_residency (anchorless shared HTTP listener,
#      route 0 cold & evicted to Dormant, live rollback guard, zero literals)
#   3. fgit-cli --test cold_reopen_cli (real `fg serve-http` with
#      --route-idle-timeout-secs 1 --max-resident-routes 1 --max-concurrent-opens 2
#      + real `fg supervise run` residency flag forwarding + live /proc RSS/FD
#      and child-worker measurement)
#   4. fgit-cli unit tests (repositories + supervisor residency flag validation)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

readonly NODE_LANES_EXPECTED=13
readonly COLD_REOPEN_EXPECTED=1
readonly CLI_RECEIPT_PREFIX='COLD_REOPEN_CLI_RECEIPT_NDJSON: '
readonly NODE_RECEIPT_PREFIX='COLD_REOPEN_RECEIPT_NDJSON: '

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
  local cli_bin_exit=0
  local cli_unit_exit=0
  local lanes_output=''
  local reopen_output=''
  local cli_bin_output=''
  local cli_unit_output=''
  local node_receipt_path=''
  local cli_receipt_path=''
  local cli_receipt_body=''
  local cli_receipt_lines=0

  fge_phase setup
  fge_assert_file 'FG-T82L-E2E-001' \
    "${REPOSITORY_ROOT}/crates/fgit-node/src/node_lanes.rs" \
    'bounded residency, coalesced cold wake, and persisted rollback guard implementation is checked in'
  fge_assert_file 'FG-T82L-E2E-002' \
    "${REPOSITORY_ROOT}/crates/fgit-node/tests/cold_reopen_residency.rs" \
    'anchorless multi-route shared-listener cold reopen integration test is checked in'
  fge_assert_file 'FG-T82L-E2E-003' \
    "${REPOSITORY_ROOT}/crates/fgit-cli/tests/cold_reopen_cli.rs" \
    'real-binary fg serve-http and fg supervise cold reopen integration test is checked in'
  fge_assert_file 'FG-T82L-E2E-004' \
    "${REPOSITORY_ROOT}/crates/fgit-cli/src/supervisor/runtime.rs" \
    'hosted supervisor residency forwarding is checked in'

  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$(fge_tempdir cold-reopen-target)"
    export CARGO_TARGET_DIR
  fi

  node_receipt_path="${FGE_ARTIFACT_DIR}/cold-reopen-node-receipt.ndjson"
  cli_receipt_path="${FGE_ARTIFACT_DIR}/cold-reopen-receipt.ndjson"
  : > "${node_receipt_path}"
  : > "${cli_receipt_path}"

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
    | sed -n "s/.*${NODE_RECEIPT_PREFIX}//p" \
    | tr -d '\r' > "${node_receipt_path}"

  fge_capture 'real-fg-binary-cold-reopen' \
    cargo test --locked -p fgit-cli --test cold_reopen_cli -- --test-threads=1 --nocapture \
    || cli_bin_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" real-fg-binary-cold-reopen-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" real-fg-binary-cold-reopen-stderr
  fi
  cli_bin_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  printf '%s\n' "${cli_bin_output}" \
    | sed -n "s/.*${CLI_RECEIPT_PREFIX}//p" \
    | tr -d '\r' > "${cli_receipt_path}"

  fge_capture 'cli-residency-and-supervisor-unit-tests' \
    cargo test --locked -p fgit-cli --bin fg residency \
    || cli_unit_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" cli-residency-unit-tests-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" cli-residency-unit-tests-stderr
  fi
  cli_unit_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"

  fge_phase assert
  fge_assert_exit 'FG-T82L-E2E-010' 0 "${lanes_exit}" \
    'node_lanes unit tests pass (coalesced single-open wake, panic guard, persisted restart rollback guard, racing close, cancel, stale routing)'
  fge_assert_contains 'FG-T82L-E2E-011' "${lanes_output}" "${NODE_LANES_EXPECTED} passed" \
    'all 13 node_lanes unit tests executed and passed'
  fge_assert_contains 'FG-T82L-E2E-012' "${lanes_output}" '0 ignored' \
    'no node_lanes unit test was skipped'
  fge_assert_contains 'FG-T82L-E2E-013' "${lanes_output}" 'two_waiters_coalesce_single_cold_wake_within_open_concurrency_bound' \
    'coalesced single-open wake test ran'
  fge_assert_contains 'FG-T82L-E2E-014' "${lanes_output}" 'panicking_waker_resets_waking_state_so_next_caller_succeeds' \
    'waker panic recovery test ran'
  fge_assert_contains 'FG-T82L-E2E-015' "${lanes_output}" 'persisted_watermark_survives_cold_restart_and_refuses_authority_rollback' \
    'persisted restart rollback guard unit test ran'

  fge_assert_exit 'FG-T82L-E2E-020' 0 "${reopen_exit}" \
    'anchorless shared HTTP listener hot/cold/empty control trial, route-0 dormancy, mutation, restart, and rollback guard passed'
  fge_assert_contains 'FG-T82L-E2E-021' "${reopen_output}" "${COLD_REOPEN_EXPECTED} passed" \
    'multi-route cold reopen integration test passed'

  fge_assert_exit 'FG-T82L-E2E-025' 0 "${cli_bin_exit}" \
    'real fg serve-http binary with residency flags and fg supervise run passed'
  fge_assert_contains 'FG-T82L-E2E-026' "${cli_bin_output}" '1 passed' \
    'real-binary cold reopen CLI test passed'

  fge_assert_exit 'FG-T82L-E2E-027' 0 "${cli_unit_exit}" \
    'CLI serve-http and supervisor residency flag unit tests passed'
  fge_assert_contains 'FG-T82L-E2E-028' "${cli_unit_output}" '2 passed' \
    'both repositories and supervisor residency unit tests passed'

  fge_assert_file 'FG-T82L-E2E-030' "${cli_receipt_path}" \
    'real-binary cold-reopen metering receipt was emitted'
  fge_assert_ndjson 'FG-T82L-E2E-031' "${cli_receipt_path}" \
    'real-binary cold-reopen metering receipt is valid NDJSON'
  if [[ -f "${cli_receipt_path}" ]]; then
    fge_artifact "${cli_receipt_path}" cold-reopen-receipt
    fge_artifact "${node_receipt_path}" cold-reopen-node-receipt
    cli_receipt_body="$(<"${cli_receipt_path}")"
    cli_receipt_lines="$(wc -l < "${cli_receipt_path}" | tr -d ' ')"
    fge_assert_eq 'FG-T82L-E2E-031B' '1' "${cli_receipt_lines}" \
      'one complete structured real-binary metering receipt emitted'
    fge_assert_contains 'FG-T82L-E2E-032' "${cli_receipt_body}" '"cold_sha1":1' \
      'SHA-1 cold route evidence recorded'
    fge_assert_contains 'FG-T82L-E2E-033' "${cli_receipt_body}" '"cold_sha256":2' \
      'SHA-256 cold route evidence recorded'
    fge_assert_contains 'FG-T82L-E2E-034' "${cli_receipt_body}" '"empty_control":1' \
      'empty control baseline recorded'
    fge_assert_contains 'FG-T82L-E2E-035' "${cli_receipt_body}" '"permanent_repo_workers":0' \
      'measured zero permanent per-repository child worker processes'
    fge_assert_contains 'FG-T82L-E2E-036' "${cli_receipt_body}" '"worktrees_required":false' \
      'measured zero worktree markers required'
    fge_assert_contains 'FG-T82L-E2E-037' "${cli_receipt_body}" '"restart_state_identical":true' \
      'measured refs, issues, and outcomes identical across real process restart'
    fge_assert_contains 'FG-T82L-E2E-038' "${cli_receipt_body}" '"acknowledged_rollback_refused":true' \
      'measured live cross-restart rollback refusal on real fg serve-http'
    fge_assert_contains 'FG-T82L-E2E-039' "${cli_receipt_body}" '"supervisor_residency_wired":true' \
      'measured hosted supervisor residency flag forwarding'
    fge_assert_contains 'FG-T82L-E2E-040' "${cli_receipt_body}" '"storage_price_per_gb_month":"unknown"' \
      'unknown remote price inputs remain explicitly unknown'
    fge_assert_not_contains 'FG-T82L-E2E-041' "${cli_receipt_body}" '/tmp/' \
      'receipt redacts private temporary paths'
    fge_assert_not_contains 'FG-T82L-E2E-042' "${cli_receipt_body}" '/data/' \
      'receipt redacts private host storage paths'
  fi
}

fge_init fg-t82l-cold-reopen
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-t82l
fge_context crates 'fgit-node,fgit-cli'
fge_context plan_refs 'A6,§39.3,Goal-45'
fge_context evidence_class bounded_cold_reopen_residency_and_metering
fge_context non_claim 'Local single-host shared-listener real-binary trial across SHA-1, SHA-256, hot/cold/empty routes and supervisor forwarding; remote cloud storage/request unit prices remain explicitly unknown and no multi-region fleet SLO is claimed.'
main
