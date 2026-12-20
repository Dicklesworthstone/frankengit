#!/usr/bin/env bash
# =============================================================================
# frankengit-7mfqd: Live Dual-Hash CVaR_0.99 & 1-Wasserstein DRO Tail-Budget Gate
# =============================================================================
# Drives real `fg serve-http` clone & push traces via pinned `git-2.54.0` across
# BOTH SHA-1 and SHA-256, then executes the compiled Rust `fgit-benchmark
# tail-budget-gate` binary on:
#   - clean live traces (admitted, bit-exact replay, Python<->Rust parity),
#   - planted 1%-tail 8,000 ms cliff (CVaR-DRO fail-closed refusal vs fixed-p99 rollback),
#   - insufficient support (n < 20) deterministic conservative fallback (max + eps).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-cvar-dro-tail-gate
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-7mfqd
fge_context suite cvar-dro-tail-gate
fge_context evidence_class local_exact
fge_context non_claim 'Measures live single-node clone/push microsecond traces across SHA-1 and SHA-256 against pinned git-2.54.0 and validates fail-closed CVaR_0.99 + 1-Wasserstein DRO gating, fixed-p99 rollback comparison, and low-n conservative fallback. Does not establish hosted multi-region SLOs.'

main() {
  fge_phase setup
  fge_step setup 'verifying pinned git-2.54.0 oracle and prebuilt fg / fgit-benchmark binaries'

  local oracle_pin="${FGIT_ORACLE_PIN:-git-2.54.0}"
  local oracle_rc=0
  FGIT_ORACLE_PIN_MANIFEST="$REPOSITORY_ROOT/scripts/e2e/oracle/pins.tsv" \
    "$REPOSITORY_ROOT/scripts/e2e/oracle/oracle.sh" verify "$oracle_pin" >/dev/null || oracle_rc=$?
  fge_assert_eq '7MFQD-SETUP-ORACLE' "0" "$oracle_rc" \
    "pinned ${oracle_pin} oracle verified via oracle.sh"

  local oracle_root="${FGIT_ORACLE_ROOT:-${HOME}/.cache/frankengit/git-oracle}"
  local git_bin="${oracle_root}/installs/${oracle_pin}/bin/git"
  export GIT_EXEC_PATH="${oracle_root}/installs/${oracle_pin}/libexec/git-core"
  export GIT_TEMPLATE_DIR="${oracle_root}/installs/${oracle_pin}/share/git-core/templates"
  fge_assert_eq '7MFQD-SETUP-GIT' "1" "$([[ -x "$git_bin" ]] && echo 1 || echo 0)" \
    'pinned git oracle binary is executable'

  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  if [[ ! -x "$fg_bin" ]]; then
    fge_capture 'build-fg' cargo build --offline -p fgit-cli --bin fg
    fg_bin="${CARGO_TARGET_DIR}/debug/fg"
  fi
  local bench_bin="${FGIT_BENCHMARK_BIN:-${CARGO_TARGET_DIR}/debug/fgit-benchmark}"
  if [[ ! -x "$bench_bin" ]]; then
    fge_capture 'build-fgit-benchmark' cargo build --offline -p fgit-benchmark --bin fgit-benchmark
    bench_bin="${CARGO_TARGET_DIR}/debug/fgit-benchmark"
  fi

  fge_assert_eq '7MFQD-SETUP-FG' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'
  fge_assert_eq '7MFQD-SETUP-BENCH' "1" "$([[ -x "$bench_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fgit-benchmark binary is executable'
  fge_context fg_sha256 "$(fge_digest_file "$fg_bin")"
  fge_context fgit_benchmark_sha256 "$(fge_digest_file "$bench_bin")"

  local work
  work="$(fge_tempdir fg-7mfqd)"
  chmod 700 "$work"
  local report="$work/cvar_dro_report.json"

  fge_phase action
  fge_step selftest 'running CVaR-DRO helper unit tests'
  local unit_rc=0
  python3 -B -m unittest "$REPOSITORY_ROOT/scripts/e2e/helpers/test_cvar_dro_tail_gate_e2e.py" >/dev/null 2>&1 || unit_rc=$?
  fge_assert_eq '7MFQD-DRIVER-SELFTEST' "0" "$unit_rc" \
    'cvar_dro_tail_gate_e2e unit tests pass'

  fge_step execute 'running live dual-hash clone+push CVaR-DRO tail gate campaign'
  local drv_rc=0
  python3 -B "$REPOSITORY_ROOT/scripts/e2e/helpers/cvar_dro_tail_gate_e2e.py" \
    "$fg_bin" "$bench_bin" "$git_bin" "$REPOSITORY_ROOT" "$work" "$report" >/dev/null || drv_rc=$?
  fge_assert_eq '7MFQD-CAMPAIGN-EXIT' "0" "$drv_rc" \
    'live dual-hash CVaR-DRO tail gate campaign exited 0'

  fge_phase assert
  for fmt in sha1 sha256; do
    local summary
    summary="$(python3 - "$report" "$fmt" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
f = rep["formats"][sys.argv[2]]
c = f["clean_cvar_dro"]
cd = f["planted_cliff_cvar_dro"]
cp = f["planted_cliff_fixed_p99_rollback"]
la = f["low_n_fallback_admit"]
lr = f["low_n_fallback_refuse"]
print(
    int(c["exit_code"] == 0 and c["verdict"] == "admitted" and c["replay_identical"] and c["evidence_sha256_valid"] and c["galaxy_brain_card_sha256_valid"]),
    int(c["python_rust_parity"]),
    int(cd["exit_code"] == 1 and cd["verdict"] == "refused_tail_budget_exceeded" and (not cd["admitted"]) and cd["p99_us"] <= f["tail_budget_us"] and cd["cvar_99_us"] >= 8_000_000),
    int(cp["exit_code"] == 0 and cp["verdict"] == "fallback_admitted" and cp["admitted"] and cp["fallback_reason"] == "rollback_fixed_p99"),
    int(la["exit_code"] == 0 and la["verdict"] == "fallback_admitted" and lr["exit_code"] == 1 and lr["verdict"] == "fallback_refused_tail_budget_exceeded"),
    int(f["sigterm_drain_clean"]),
    c["cvar_99_us"],
    c["cvar_dro_us"],
    cd["cvar_dro_us"],
)
PY
)"
    read -r clean_ok parity_ok cliff_refuse_ok p99_rollback_ok fallback_ok sig_ok clean_cvar clean_dro cliff_dro <<<"$summary"
    fge_note "metrics-${fmt}" "clean_cvar_99_us=${clean_cvar} clean_cvar_dro_us=${clean_dro} cliff_cvar_dro_us=${cliff_dro}"
    fge_assert_eq "7MFQD-${fmt^^}-CLEAN-ADMIT" "1" "$clean_ok" \
      "live clone+push trace admitted under cvar-dro with bit-exact replay and SHA-256 commitments (${fmt})"
    fge_assert_eq "7MFQD-${fmt^^}-PY-RUST-PARITY" "1" "$parity_ok" \
      "exact integer parity between Python perf_targets mirror and compiled Rust fgit-benchmark (${fmt})"
    fge_assert_eq "7MFQD-${fmt^^}-CLIFF-REFUSE" "1" "$cliff_refuse_ok" \
      "planted 1%-tail 8000ms cliff fails closed under cvar-dro while p50/p95/p99 remain green (${fmt})"
    fge_assert_eq "7MFQD-${fmt^^}-FIXED-P99-ROLLBACK" "1" "$p99_rollback_ok" \
      "explicit --tail-gate fixed-p99 rollback admits same trace with rollback_fixed_p99 tag (${fmt})"
    fge_assert_eq "7MFQD-${fmt^^}-LOW-N-FALLBACK" "1" "$fallback_ok" \
      "insufficient support (n < 20) triggers deterministic max+eps fallback admit and refuse (${fmt})"
    fge_assert_eq "7MFQD-${fmt^^}-SIGTERM-DRAIN" "1" "$sig_ok" \
      "fg serve-http drains cleanly on SIGTERM with zero orphans (${fmt})"
  done
}

main "$@"
