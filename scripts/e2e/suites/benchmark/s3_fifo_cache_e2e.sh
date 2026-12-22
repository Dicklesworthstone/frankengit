#!/usr/bin/env bash
# =============================================================================
# frankengit-qi3s: Live S3-FIFO vs LRU Mixed Clone+Browse E2E & Benchmark Suite
# =============================================================================
# Companion E2E suite for frankengit-b74j. Runs real `fg serve-http` under
# `--eviction-policy lru-baseline` vs `--eviction-policy s3-fifo-adaptive`
# (plus A/A repeat and SIGTERM drain control) with concurrent pinned `git-2.54.0`
# cold clones + hot HTTP source blob reads across BOTH SHA-1 and SHA-256.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/oracle/suite.sh
. "$REPOSITORY_ROOT/scripts/e2e/oracle/suite.sh"
# shellcheck source=scripts/e2e/lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-s3-fifo-cache-e2e
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-qi3s
fge_context suite s3-fifo-cache-e2e
fge_context evidence_class local_exact
fge_context non_claim 'Measured on a deterministic synthetic mixed hot-fetch/browse + cold-clone corpus with a 256 KiB object-decode cache budget across SHA-1 and SHA-256 against pinned git-2.54.0; production hit-rate ratios depend on repository working-set skew.'

main() {
  fge_phase setup
  fge_step setup 'locating prebuilt fg binary, pinned git oracle, and private scratch root'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  [[ -f "$fg_bin" && -x "$fg_bin" ]] || fge_die "FG_BIN must name a prebuilt executable fg"
  fge_assert_eq 'QI3S-SETUP-001' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'
  fge_context fg_sha256 "$(fge_digest_file "$fg_bin")"

  local git_bin="${GIT_ORACLE_BIN:-}"
  fge_assert_eq 'QI3S-SETUP-002' "1" "$([[ -x "$git_bin" ]] && echo 1 || echo 0)" \
    'pinned git oracle binary is executable'

  local work
  work="$(fge_tempdir fg-qi3s)"
  chmod 700 "$work"
  local report
  report="$(fge_artifact_path evidence/s3_fifo_report.json)"
  mkdir -p "$(dirname "$report")"

  fge_phase action
  fge_step selftest 'running planted-regression comparator unit tests'
  fge_capture selftest python3 -IB "$REPOSITORY_ROOT/scripts/e2e/helpers/test_s3_fifo_cache_e2e.py" || true
  if [[ "$FGE_LAST_EXIT" -ne 0 ]]; then
    cat "$FGE_LAST_STDERR_FILE" >&2
  fi
  fge_assert_eq 'QI3S-DRIVER-SELFTEST' "0" "$FGE_LAST_EXIT" \
    's3_fifo_cache_e2e planted-regression unit tests pass'

  fge_step execute 'running live fg serve-http mixed clone+browse A/B + A/A benchmark (SHA-1 & SHA-256)'
  fge_capture benchmark python3 -IB "$REPOSITORY_ROOT/scripts/e2e/helpers/s3_fifo_cache_e2e.py" \
    "$fg_bin" "$git_bin" "$work" "$report" || true
  local drv_rc="$FGE_LAST_EXIT"
  if [[ "$drv_rc" -ne 0 ]]; then
    cat "$FGE_LAST_STDERR_FILE" >&2
  fi
  fge_assert_eq 'QI3S-BENCH-EXIT' "0" "$drv_rc" \
    'live mixed-workload S3-FIFO vs LRU benchmark exited 0'
  [[ -s "$report" ]] || fge_die "cache driver did not produce a report"

  fge_phase assert
  for fmt in sha1 sha256; do
    local summary
    summary="$(python3 -IB - "$report" "$fmt" "$REPOSITORY_ROOT/scripts/e2e/helpers" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[3])
from s3_fifo_cache_e2e import valid_byte_accounting
rep = json.load(open(sys.argv[1]))
f = rep["formats"][sys.argv[2]]
lru = f["lru_baseline"]
s3 = f["s3_fifo_adaptive"]
trials = [lru, s3, f["s3_fifo_adaptive_aa"], f["sigterm"]]
print(
    int(s3["golden_api_sha256"] == lru["golden_api_sha256"]),
    int(s3["oversized_api_sha256"] == lru["oversized_api_sha256"]),
    int(s3["clone_tree_sha256"] == lru["clone_tree_sha256"]),
    int(type(s3.get("hit_ppm")) is int and type(lru.get("hit_ppm")) is int and s3["hit_ppm"] > lru["hit_ppm"]),
    int(all(valid_byte_accounting(t) for t in trials)),
    int(f["sigterm_drain_clean"]),
    lru.get("hit_ppm"),
    s3.get("hit_ppm"),
    lru["p99_us"],
    s3["p99_us"],
    ",".join(str(t.get("peak_bytes_resident")) for t in trials),
)
PY
)"
    read -r api_eq ov_eq clone_eq beats_lru cap_ok sig_ok lru_ppm s3_ppm lru_p99 s3_p99 peaks <<<"$summary"
    fge_note "peak-bytes-${fmt}" "lru,s3,repeat,sigterm=${peaks}"
    fge_note "metrics-${fmt}" "lru_hit_ppm=${lru_ppm} s3_hit_ppm=${s3_ppm} lru_p99_us=${lru_p99} s3_p99_us=${s3_p99}"
    fge_assert_eq "QI3S-${fmt^^}-API-ISO" "1" "$api_eq" \
      "100% golden API JSON checksum equality between S3-FIFO and LRU (${fmt})"
    fge_assert_eq "QI3S-${fmt^^}-OVERSIZED" "1" "$ov_eq" \
      "oversized 320 KiB blob bypasses 256 KiB cache with exact golden checksum (${fmt})"
    fge_assert_eq "QI3S-${fmt^^}-CLONE-ISO" "1" "$clone_eq" \
      "100% cloned Git tree checksum equality between S3-FIFO and LRU (${fmt})"
    fge_assert_eq "QI3S-${fmt^^}-SCAN-IMMUNITY" "1" "$beats_lru" \
      "S3-FIFO achieves strictly higher hit_ppm (${s3_ppm}) than LRU (${lru_ppm}) under scan pollution (${fmt})"
    fge_assert_eq "QI3S-${fmt^^}-BYTE-CAP" "1" "$cap_ok" \
      "all four listeners report peak resident charges within the requested budget (${fmt})"
    fge_assert_eq "QI3S-${fmt^^}-SIGTERM-DRAIN" "1" "$sig_ok" \
      "mid-burst SIGTERM drains cleanly (${fmt})"
  done

  fge_phase teardown
  if [[ "$drv_rc" -eq 0 ]]; then
    fge_note summary 'Compared all three cache trials and checked peak charges and listener drain receipts for both formats.'
  fi
}

main "$@"
