#!/usr/bin/env bash
# =============================================================================
# frankengit-3a9ci: Live Dual-Hash Lyapunov Joint-Budget & fgit-witness E2E
# =============================================================================
# Drives real `fg serve-http` under simultaneous push bursts + auto-checkpoint
# maintenance across BOTH SHA-1 and SHA-256 against pinned `git-2.54.0`:
#   - proves foreground push floor preserved under `--budget-controller lyapunov`,
#   - proves `>= 10x` timescale-separation certificate & 50,000 ppm ECE ceiling,
#   - proves live `fgit-witness` CAS telemetry record emitted on shutdown,
#   - proves zero leaked permits via `fg doctor --joint-budget --json`,
#   - proves `--budget-controller static` rollback twin & invalid flag refusal.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/oracle/suite.sh
. "$REPOSITORY_ROOT/scripts/e2e/oracle/suite.sh"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init node-lyapunov-witness-activation-e2e
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-3a9ci
fge_context suite lyapunov-witness-activation-e2e
fge_context evidence_class local_exact
fge_context non_claim 'Verifies single-node live Lyapunov joint-budget governance, >=10x timescale guard, fgit-witness CAS telemetry, static rollback mode, and zero leaked permits across SHA-1 and SHA-256 against pinned git-2.54.0.'

main() {
  fge_phase setup
  fge_step setup 'locating prebuilt fg binary and pinned git-2.54.0 oracle'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  if [[ ! -x "$fg_bin" ]]; then
    fge_capture 'build-fg' cargo build --offline -p fgit-cli --bin fg
    fg_bin="${CARGO_TARGET_DIR}/debug/fg"
  fi
  fge_assert_eq '3A9CI-SETUP-FG' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'
  fge_context fg_sha256 "$(fge_digest_file "$fg_bin")"

  local git_bin="${GIT_ORACLE_BIN:-}"
  fge_assert_eq '3A9CI-SETUP-GIT' "1" "$([[ -x "$git_bin" ]] && echo 1 || echo 0)" \
    'pinned git oracle binary is executable'

  local work
  work="$(fge_tempdir fg-3a9ci)"
  chmod 700 "$work"
  local report="$work/lyapunov_witness_report.json"

  fge_phase action
  fge_step selftest 'running lyapunov_witness_activation_e2e unit tests'
  local unit_rc=0
  python3 -B -m unittest "$REPOSITORY_ROOT/scripts/e2e/helpers/test_lyapunov_witness_activation_e2e.py" >/dev/null 2>&1 || unit_rc=$?
  fge_assert_eq '3A9CI-DRIVER-SELFTEST' "0" "$unit_rc" \
    'lyapunov_witness_activation_e2e planted-regression unit tests pass'

  fge_step execute 'running live dual-hash concurrent push + maintenance + rollback campaign'
  local drv_rc=0
  python3 -B "$REPOSITORY_ROOT/scripts/e2e/helpers/lyapunov_witness_activation_e2e.py" \
    "$fg_bin" "$git_bin" "$work" "$report" >/dev/null || drv_rc=$?
  fge_assert_eq '3A9CI-CAMPAIGN-EXIT' "0" "$drv_rc" \
    'live dual-hash Lyapunov & fgit-witness activation campaign exited 0'

  fge_phase assert
  for fmt in sha1 sha256; do
    local summary
    summary="$(python3 - "$report" "$fmt" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
f = rep["formats"][sys.argv[2]]
lt = f["lyapunov_trial"]
lj = lt["joint_budget_lyapunov"]
cw = lt["cas_witness_telemetry"]
dj = lt["doctor_joint_budget"]
st = f["static_rollback_trial"]
sj = st["joint_budget_lyapunov"]
print(
    int(lt["disjoint_pushes_succeeded"] == lt["disjoint_pushes_total"] and lt["ls_remote_refs_exact"]),
    int(lj["configured_mode"] == "lyapunov" and lj["timescale_guard_ok"] and lj["min_timescale_ratio_milli"] >= 10_000 and lj["max_ece_ppm"] == 50_000 and lj["foreground_protected_count"] >= 1),
    int(cw["schema"] == "frankengit.cas_witness_telemetry.v1"),
    int(dj["pool_conserved"] and dj["outstanding_permits"] == 0 and lt["sigterm_clean"]),
    int(st["sigterm_clean"] and st["push_succeeded"] and sj["configured_mode"] == "static" and sj["fallback_active"] and sj["fallback_reason"] == "rollback_static" and f["invalid_mode_refused"]),
    lj["observations"],
    cw["cas_losses_observed"],
    cw["retry_decisions"],
)
PY
)"
    read -r fg_ok lyap_ok cas_ok drain_ok rb_ok obs cas_losses retries <<<"$summary"
    fge_note "metrics-${fmt}" "lyapunov_obs=${obs} cas_losses=${cas_losses} retry_decisions=${retries}"
    fge_assert_eq "3A9CI-${fmt^^}-FG-PUSH-FLOOR" "1" "$fg_ok" \
      "100% of concurrent foreground pushes committed with exact ls-remote OID parity (${fmt})"
    fge_assert_eq "3A9CI-${fmt^^}-LYAPUNOV-TIMESCALE" "1" "$lyap_ok" \
      "LyapunovGovernor active with >=10x timescale certificate and 50000 ppm ECE guard (${fmt})"
    fge_assert_eq "3A9CI-${fmt^^}-WITNESS-TELEMETRY" "1" "$cas_ok" \
      "live fgit-witness CAS telemetry emitted on serve-http shutdown (${fmt})"
    fge_assert_eq "3A9CI-${fmt^^}-ZERO-LEAKED-PERMITS" "1" "$drain_ok" \
      "SIGTERM drain clean with conserved joint-budget pool and 0 outstanding permits (${fmt})"
    fge_assert_eq "3A9CI-${fmt^^}-STATIC-ROLLBACK" "1" "$rb_ok" \
      "explicit --budget-controller static rollback twin and invalid flag refusal pass (${fmt})"
  done
}

main "$@"
