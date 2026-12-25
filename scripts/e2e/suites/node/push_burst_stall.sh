#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-zr5py: when the log of the authority
# database starts again from its beginning, pushes must not stop.
#   - One `fg serve-http`, eight clients that push at the same time, each to its
#     own branch, until the log has restarted at least three times.
#   - No push may take 10 seconds or be refused.
#   - Stock SQLite's integrity check on a copy of the closed database, and every
#     acknowledged commit in a mirror clone from a fresh server.
# FG_BURST_ROUNDS (default 20) is the number of rounds in each object format.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-push-burst-stall
fge_kind e2e-binary
fge_context bead frankengit-zr5py
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Finds pushes that stall behind one server on one local file system. Does not measure throughput, and does not cover several servers on one store or network file systems.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd BURST-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd BURST-002 'python3 with sqlite3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import sqlite3" && test -x "$1"' _ "$GIT_ORACLE_BIN"
FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"
GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

WORK="$(fge_tempdir node-push-burst-stall)"
SUMMARY_REL="push_burst_stall_summary.json"
NDJSON_REL="push_burst_stall_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 1500 push-burst-stall-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/push_burst_stall.py" \
    --fg "$FG_BIN" \
    --fg-digest "$FG_DIGEST" \
    --git-sha "$GIT_SHA" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --rounds "${FG_BURST_ROUNDS:-20}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" push_burst_stall_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" push_burst_stall_receipts
fi

fge_phase assert
fge_assert_exit BURST-003 0 "$DRIVER_RC" \
  'no slow or refused push while the log restarted, stock SQLite accepts every store, every acknowledged push is served'
fge_assert_file BURST-004 "$SUMMARY_JSON" 'push_burst_stall_summary.json artifact emitted'
fge_assert_file BURST-005 "$NDJSON_LOG" 'push_burst_stall_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note push-burst-stall-complete 'Completed the push bursts in both object formats.'
