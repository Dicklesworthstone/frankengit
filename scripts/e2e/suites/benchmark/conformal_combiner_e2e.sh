#!/usr/bin/env bash
# Companion E2E, Interference & Tail-Latency Suite for Mondrian CRC + Ramdas
# E-Process Bridged CUSUM FlatCombiner + `fgit-witness` (`frankengit-5a6t`).
#
# Drives ONE immutable prebuilt `fg` binary against pinned `git-2.54.0` across
# BOTH SHA-1 and SHA-256 verifying:
#   1. 32-writer concurrent stock HTTP pushes (disjoint + contending + idempotent
#      retries) with 100% serial equivalence and `git fsck --strict --full`.
#   2. Live stall/backpressure `ConservativeFallback` (`B=1, w=0`), `fgit-witness`
#      overload shedding, Galaxy-Brain `conformal_budget` & `regime_transition`
#      cards, and instant `--combiner-window-mode static` rollback.
#   3. Matched A/A (`static`) vs A/B (`adaptive`) concurrency sweeps (`c=4,8,16`
#      + `c=32`) strictly bounded below `NEG-051` (`7.67 s` p99).
#   4. Integer-only zero-float static audit + fail-closed driver unit tests
#      (including planted-fallback-bypass control).
#
# Usage:
#   FG_BIN=/abs/path/to/fg FGIT_ORACLE_ROOT=/abs/path/to/oracle \
#     bash scripts/e2e/suites/benchmark/conformal_combiner_e2e.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-conformal-combiner-e2e
fge_kind e2e-binary
fge_context bead frankengit-5a6t
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_conformal_combiner_aa_ab
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies single-node Mondrian CRC + Ramdas e-process + CUSUM FlatCombiner + fgit-witness overload shedding across 32 concurrent stock HTTP pushers, stall shedding, static rollback, and A/A vs A/B sweeps against pinned git-2.54.0 in SHA-1 and SHA-256; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd COMB-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd COMB-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_assert_cmd COMB-003 'adaptive_window.rs and fgit-txn forbid unsafe and contain zero float tokens' \
  bash -c '
    grep -q "^#!\[forbid(unsafe_code)\]" "$1" &&
    ! grep -E "\b(f32|f64)\b" "$2"
  ' _ \
    "$REPO_ROOT/crates/fgit-txn/src/lib.rs" \
    "$REPO_ROOT/crates/fgit-txn/src/adaptive_window.rs"
fge_assert_cmd COMB-004 'driver fail-closed unit tests and planted-fallback-bypass control pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_conformal_combiner_e2e.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir benchmark-conformal-combiner-e2e)"
SUMMARY_REL="conformal_combiner_e2e_summary.json"
NDJSON_REL="conformal_combiner_e2e_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 360 conformal-combiner-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/conformal_combiner_e2e.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" conformal_combiner_e2e_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" conformal_combiner_e2e_receipts
fi

fge_phase assert
fge_assert_exit COMB-005 0 "$DRIVER_RC" \
  'dual-hash (SHA-1 & SHA-256) 32-writer serial equivalence, stall shedding, static rollback, and A/A vs A/B sweeps passed'
fge_assert_file COMB-006 "$SUMMARY_JSON" 'conformal_combiner_e2e_summary.json artifact emitted'
fge_assert_file COMB-007 "$NDJSON_LOG" 'conformal_combiner_e2e_receipts.ndjson artifact emitted'
fge_assert_cmd COMB-008 'summary passes strict fail-closed validator with zero orphans and zero binary drift' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import conformal_combiner_e2e as drv
drv.validate_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note conformal-combiner-complete 'Completed Conformal + Ramdas E-Process + CUSUM FlatCombiner & fgit-witness live E2E campaign across SHA-1 and SHA-256.'
