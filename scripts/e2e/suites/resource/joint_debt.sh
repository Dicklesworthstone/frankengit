#!/usr/bin/env bash
# frankengit-6cyf (Plan A4, O2, O5; Goal 48):
# Joint foreground / repair / checkpoint / outbox finite-budget fairness,
# cross-process shared ledger arbitration, live /metrics & doctor observability,
# overload refusal, cancellation drain, recovery, and cold-restart E2E suite.
#
# Executes offloaded `cargo test --locked` (never sets RCH_CARGO_WRAPPER_BYPASS=1)
# across fgit-resource (conservative scalar oracle), fgit-node (real SHA-1 &
# SHA-256 OneNode repositories + cross-node/dead-PID ledger tests), and
# fgit-cli (`joint_debt_cli`: real multi-process `fg serve-http` + `fg repair`
# + `fg checkpoint` + `fg webhook dispatch` + `fg doctor --joint-budget` +
# `GET /metrics` using `$FG_BIN` when supplied or compiled `fg`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

readonly ORACLE_TEST='joint_budget_oracle'
readonly NODE_TEST='joint_debt_controller'
readonly CLI_E2E_TEST='joint_debt_cli'
readonly EXPECTED_ORACLE_TESTS=6
readonly EXPECTED_NODE_TESTS=5
readonly RECEIPT_PREFIX='JOINT_DEBT_RECEIPT_NDJSON: '
readonly CLI_RECEIPT_PREFIX='JOINT_DEBT_CLI_RECEIPT_NDJSON: '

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
  local oracle_exit=0
  local node_exit=0
  local cli_exit=0
  local cli_e2e_exit=0
  local oracle_output=''
  local node_output=''
  local cli_test_output=''
  local cli_e2e_output=''
  local receipt_path=''
  local cli_receipt_path=''
  local receipt_body=''
  local cli_receipt_body=''
  local receipt_lines=0
  local cli_receipt_lines=0
  local -a cargo_jobs_args=()
  if [[ -n "${CARGO_BUILD_JOBS:-}" ]]; then
    cargo_jobs_args=(-j "${CARGO_BUILD_JOBS}")
  fi

  fge_phase setup
  fge_assert_file 'FG-6CYF-E2E-001' \
    "${REPOSITORY_ROOT}/crates/fgit-resource/tests/${ORACLE_TEST}.rs" \
    'deterministic scalar-oracle joint budget tests are checked in'
  fge_assert_file 'FG-6CYF-E2E-002' \
    "${REPOSITORY_ROOT}/crates/fgit-node/tests/${NODE_TEST}.rs" \
    'real-repository multi-controller joint debt tests are checked in'
  fge_assert_file 'FG-6CYF-E2E-003' \
    "${REPOSITORY_ROOT}/crates/fgit-node/src/joint_budget.rs" \
    'cross-process shared joint budget coordination module is checked in'
  fge_assert_file 'FG-6CYF-E2E-004' \
    "${REPOSITORY_ROOT}/crates/fgit-cli/tests/${CLI_E2E_TEST}.rs" \
    'real-binary cross-process joint debt CLI E2E test is checked in'

  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$(fge_tempdir joint-debt-target)"
    export CARGO_TARGET_DIR
  fi

  receipt_path="${FGE_ARTIFACT_DIR}/joint-debt-receipt.ndjson"
  cli_receipt_path="${FGE_ARTIFACT_DIR}/joint-debt-cli-receipt.ndjson"
  : > "${receipt_path}"
  : > "${cli_receipt_path}"

  fge_phase action
  fge_capture 'joint-budget-oracle' \
    cargo test --locked "${cargo_jobs_args[@]}" -p fgit-resource --test "${ORACLE_TEST}" || oracle_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" joint-budget-oracle-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" joint-budget-oracle-stderr
  fi
  oracle_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"

  fge_capture 'joint-debt-controller' \
    cargo test --locked "${cargo_jobs_args[@]}" -p fgit-node --test "${NODE_TEST}" -- --test-threads=1 --nocapture \
    || node_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" joint-debt-controller-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" joint-debt-controller-stderr
  fi
  node_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  printf '%s\n' "${node_output}" \
    | sed -n "s/.*${RECEIPT_PREFIX}//p" \
    | tr -d '\r' > "${receipt_path}"

  fge_capture 'fgit-cli-doctor-joint-budget' \
    cargo test --locked "${cargo_jobs_args[@]}" -p fgit-cli --lib doctor_joint_budget_flag_reports_conserved_snapshot_and_rejects_duplicate_flag \
    || cli_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" fgit-cli-doctor-joint-budget-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" fgit-cli-doctor-joint-budget-stderr
  fi
  cli_test_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"

  fge_capture 'fgit-cli-joint-debt-e2e' \
    cargo test --locked "${cargo_jobs_args[@]}" -p fgit-cli --test "${CLI_E2E_TEST}" -- --nocapture \
    || cli_e2e_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" fgit-cli-joint-debt-e2e-stdout
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" fgit-cli-joint-debt-e2e-stderr
  fi
  cli_e2e_output="$(capture_combined "${FGE_LAST_STDOUT_FILE:-}" "${FGE_LAST_STDERR_FILE:-}")"
  printf '%s\n' "${cli_e2e_output}" \
    | sed -n "s/.*${CLI_RECEIPT_PREFIX}//p" \
    | tr -d '\r' > "${cli_receipt_path}"

  fge_phase assert
  fge_assert_exit 'FG-6CYF-E2E-010' 0 "${oracle_exit}" \
    'deterministic joint budget scheduler matches conservative scalar oracle across ties, saturation, cancellation, and exhaustion'
  fge_assert_contains 'FG-6CYF-E2E-011' "${oracle_output}" "${EXPECTED_ORACLE_TESTS} passed" \
    'all deterministic scalar-oracle cases executed and passed'
  fge_assert_contains 'FG-6CYF-E2E-012' "${oracle_output}" '0 ignored' \
    'no scalar-oracle case was skipped'

  fge_assert_exit 'FG-6CYF-E2E-020' 0 "${node_exit}" \
    'real SHA-1 and SHA-256 OneNode repositories satisfy feasible queueing fairness, overload protection, cancel drain, recovery, cold restart, and cross-node dead-PID reclamation'
  fge_assert_contains 'FG-6CYF-E2E-021' "${node_output}" "${EXPECTED_NODE_TESTS} passed" \
    'all five multi-controller, cross-node and ledger recovery real-repository tests passed'
  fge_assert_contains 'FG-6CYF-E2E-022' "${node_output}" '0 ignored' \
    'no real-repository multi-controller test was skipped'

  fge_assert_exit 'FG-6CYF-E2E-025' 0 "${cli_exit}" \
    'fg doctor --joint-budget surfaces conserved diagnostics and refuses duplicate flags'
  fge_assert_contains 'FG-6CYF-E2E-026' "${cli_test_output}" '1 passed' \
    'CLI doctor joint-budget unit test executed and passed'

  fge_assert_exit 'FG-6CYF-E2E-027' 0 "${cli_e2e_exit}" \
    'real multi-process fg serve-http + repair + checkpoint + webhook + doctor + /metrics E2E passed across SHA-1 and SHA-256'
  fge_assert_contains 'FG-6CYF-E2E-028' "${cli_e2e_output}" '1 passed' \
    'real-binary cross-process joint_debt_cli test executed and passed'

  fge_assert_file 'FG-6CYF-E2E-030' "${receipt_path}" \
    'joint-debt structured NDJSON receipt was emitted'
  fge_assert_ndjson 'FG-6CYF-E2E-031' "${receipt_path}" \
    'joint-debt receipt is valid NDJSON'
  if [[ -f "${receipt_path}" ]]; then
    fge_artifact "${receipt_path}" joint-debt-receipt
    receipt_body="$(<"${receipt_path}")"
    receipt_lines="$(wc -l < "${receipt_path}" | tr -d ' ')"
    fge_assert_eq 'FG-6CYF-E2E-031B' '4' "${receipt_lines}" \
      'four structured receipt records emitted (sha1/sha256 x feasible/overload)'
    fge_assert_contains 'FG-6CYF-E2E-032' "${receipt_body}" '"hash_domain":"sha1"' \
      'SHA-1 native Git hash domain evidence is recorded'
    fge_assert_contains 'FG-6CYF-E2E-033' "${receipt_body}" '"hash_domain":"sha256"' \
      'SHA-256 native Git hash domain evidence is recorded'
    fge_assert_contains 'FG-6CYF-E2E-034' "${receipt_body}" '"phase":"feasible_vs_control"' \
      'feasible mixed load vs single-controller control comparison is recorded'
    fge_assert_contains 'FG-6CYF-E2E-035' "${receipt_body}" '"phase":"overload_recover_interrupt_restart"' \
      'overload, cancellation drain, recovery, and cold restart evidence is recorded'
    fge_assert_contains 'FG-6CYF-E2E-036' "${receipt_body}" '"pool_conserved":true' \
      'conservation across all resource dimensions held on every run'
    fge_assert_contains 'FG-6CYF-E2E-037' "${receipt_body}" '"unsettled_drops":0' \
      'zero stranded permits or unsettled drops occurred'
    fge_assert_contains 'FG-6CYF-E2E-038' "${receipt_body}" '"outbox_false_acks":0' \
      'zero measured false outbox acknowledgements occurred under overload or cancellation'
    fge_assert_not_contains 'FG-6CYF-E2E-039' "${receipt_body}" '/tmp/' \
      'receipt redacts private temporary filesystem paths'
    fge_assert_not_contains 'FG-6CYF-E2E-040' "${receipt_body}" '/data/' \
      'receipt redacts private host storage paths'
  fi

  fge_assert_file 'FG-6CYF-E2E-045' "${cli_receipt_path}" \
    'cross-process real-binary CLI NDJSON receipt was emitted'
  fge_assert_ndjson 'FG-6CYF-E2E-046' "${cli_receipt_path}" \
    'cross-process CLI receipt is valid NDJSON'
  if [[ -f "${cli_receipt_path}" ]]; then
    fge_artifact "${cli_receipt_path}" joint-debt-cli-receipt
    cli_receipt_body="$(<"${cli_receipt_path}")"
    cli_receipt_lines="$(wc -l < "${cli_receipt_path}" | tr -d ' ')"
    fge_assert_eq 'FG-6CYF-E2E-047' '2' "${cli_receipt_lines}" \
      'two cross-process CLI receipt records emitted (sha1 and sha256)'
    fge_assert_contains 'FG-6CYF-E2E-048' "${cli_receipt_body}" '"live_doctor_observed_held":true' \
      'live fg doctor --joint-budget observed held cross-process permit'
    fge_assert_contains 'FG-6CYF-E2E-049' "${cli_receipt_body}" '"live_metrics_observed_held":true' \
      'live fg serve-http /metrics observed held cross-process permit'
    fge_assert_contains 'FG-6CYF-E2E-050' "${cli_receipt_body}" '"fg_protected_under_repair_sat":true' \
      'foreground HTTP service stayed protected while Repair slot saturated across processes'
    fge_assert_not_contains 'FG-6CYF-E2E-051' "${cli_receipt_body}" '/tmp/' \
      'cross-process CLI receipt redacts temporary paths'
    fge_assert_not_contains 'FG-6CYF-E2E-052' "${cli_receipt_body}" '/data/' \
      'cross-process CLI receipt redacts host storage paths'
  fi
}

fge_init fg-6cyf-joint-debt
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-6cyf
fge_context crates 'fgit-resource,fgit-repair,fgit-node,fgit-cli'
fge_context plan_refs 'A4,O2,O5,Goal-48'
fge_context evidence_class cross_process_joint_controller_fairness_and_overload
fge_context non_claim 'Single-host multi-process bounded joint budget trial across SHA-1 and SHA-256 (fg serve-http + repair + checkpoint + webhook + doctor + /metrics); does not claim hosted multi-tenant fleet SLOs or FG-065 multi-region evacuation drills.'
main
