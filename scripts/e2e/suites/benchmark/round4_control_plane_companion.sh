#!/usr/bin/env bash
# Round 4 Alien-Artifact Control-Plane & 6-Controller Interference Companion
# Campaign (`frankengit-l6r7w`).
#
# Composes and verifies ALL FIVE Round 4 control-plane stages on ONE immutable
# prebuilt candidate bundle (`fg`, `fgit-benchmark`, `fgit-registry-check`)
# across BOTH SHA-1 and SHA-256 against pinned `git-2.54.0`.
#
# Usage:
#   FG_BIN=/abs/path/to/fg FG_BENCH_BIN=/abs/path/to/fgit-benchmark \
#   FG_REGISTRY_CHECK_BIN=/abs/path/to/fgit-registry-check \
#   FGIT_ORACLE_ROOT=/abs/path/to/oracle-root \
#     bash scripts/e2e/suites/benchmark/round4_control_plane_companion.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-round4-control-plane-companion
fge_kind e2e-binary
fge_context bead frankengit-l6r7w
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_round4_control_plane_companion
fge_context non_claim 'Verifies single-node 6-controller anti-oscillation (>=10x timescale separation, LyapunovGovernor, Mondrian CRC/E-Process FlatCombiner, fgit-witness shedding), integer CVaR_0.99/DRO + EProcess gates, Submodular CELF + SuRF + info_budget, Sheaf H^1 obstruction kill + constitution gate, and 4-level Galaxy-Brain replay on ONE immutable bundle across SHA-1 and SHA-256; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
FG_BENCH_BIN="${FG_BENCH_BIN:-${FGIT_BENCHMARK_BIN:-}}"
FG_REGISTRY_CHECK_BIN="${FG_REGISTRY_CHECK_BIN:-}"
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-}"

if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [ -z "$FG_BENCH_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-benchmark" ]; then
  FG_BENCH_BIN="$(dirname "$FG_BIN")/fgit-benchmark"
fi
if [ -z "$FG_REGISTRY_CHECK_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-registry-check" ]; then
  FG_REGISTRY_CHECK_BIN="$(dirname "$FG_BIN")/fgit-registry-check"
fi

fge_assert_cmd R4-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd R4-002 'FG_BENCH_BIN names a prebuilt executable fgit-benchmark binary' test -n "$FG_BENCH_BIN" -a -x "$FG_BENCH_BIN"
fge_assert_cmd R4-003 'FG_REGISTRY_CHECK_BIN names a prebuilt executable fgit-registry-check binary' test -n "$FG_REGISTRY_CHECK_BIN" -a -x "$FG_REGISTRY_CHECK_BIN"
fge_assert_cmd R4-004 'python3 and pinned git-2.54.0 oracle verify cleanly' \
  bash -c 'command -v python3 >/dev/null && bash "$1" verify git-2.54.0 >/dev/null' \
  _ "$REPO_ROOT/scripts/e2e/oracle/oracle.sh"
fge_assert_cmd R4-005 'Round 4 companion driver fail-closed unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_round4_control_plane_companion.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fgit_benchmark_digest "$(fge_digest_file "$FG_BENCH_BIN")"
fge_context fgit_registry_check_digest "$(fge_digest_file "$FG_REGISTRY_CHECK_BIN")"

WORK="$(fge_tempdir benchmark-round4-control-plane-companion)"
SUMMARY_REL="round4_control_plane_companion_summary.json"
NDJSON_REL="round4_control_plane_companion_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

EXTRA_ARGS=()
if [ -n "$ORACLE_ROOT" ]; then
  EXTRA_ARGS+=(--oracle-root "$ORACLE_ROOT")
fi
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  EXTRA_ARGS+=(--cargo-target-dir "$CARGO_TARGET_DIR")
fi

fge_phase action
fge_run_timeout 900 round4-control-plane-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/round4_control_plane_companion.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --fgit-benchmark "$FG_BENCH_BIN" \
    --registry-check "$FG_REGISTRY_CHECK_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    "${EXTRA_ARGS[@]}" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" round4_control_plane_companion_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" round4_control_plane_companion_receipts
fi

fge_phase assert
fge_assert_exit R4-006 0 "$DRIVER_RC" \
  'Round 4 companion verified all 5 control-plane stages across SHA-1 & SHA-256 on one immutable bundle'
fge_assert_file R4-007 "$SUMMARY_JSON" 'round4_control_plane_companion_summary.json artifact emitted'
fge_assert_file R4-008 "$NDJSON_LOG" 'round4_control_plane_companion_receipts.ndjson artifact emitted'
fge_assert_cmd R4-009 'summary passes strict fail-closed Round 4 validator with zero orphans and zero binary drift' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import round4_control_plane_companion as drv
drv.validate_round4_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note round4-control-plane-complete 'Completed Round 4 Alien-Artifact Control-Plane & 6-Controller Interference Companion Campaign across SHA-1 and SHA-256.'
