#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-rjvzc: a server that ends while it
# publishes a search index must bring that index up to date after the next start.
#   - Eight stores, each with one `fg serve-http` that maintains both indexes.
#   - Push, end the server at a random moment, start again, query the new commit.
#     SIGKILL and an ordinary stop take turns.
#   - No index stays behind, no generation is lost, and the cases must occur: a
#     published candidate is recovered after a kill, and an unpublished one is
#     cleared after a kill and after a stop.
# FG_INDEX_KILLS and FG_INDEX_STOPS (default 200 each) are the smallest numbers.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-index-kill-recovery
fge_kind e2e-binary
fge_context bead frankengit-rjvzc
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Covers a killed and a stopped server process on one local host. Does not cover a power cut: what the operating system had taken over by then stays.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd INDEX-KILL-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd INDEX-KILL-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir operator-index-kill-recovery)"
SUMMARY_REL="index_kill_recovery_summary.json"
NDJSON_REL="index_kill_recovery_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 2400 index-kill-recovery-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/index_kill_recovery.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --kills "${FG_INDEX_KILLS:-200}" \
    --stops "${FG_INDEX_STOPS:-200}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" index_kill_recovery_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" index_kill_recovery_receipts
fi

fge_phase assert
fge_assert_exit INDEX-KILL-003 0 "$DRIVER_RC" \
  'every index becomes current again after every end, and the cut-off candidates occurred'
fge_assert_file INDEX-KILL-004 "$SUMMARY_JSON" 'index_kill_recovery_summary.json artifact emitted'
fge_assert_file INDEX-KILL-005 "$NDJSON_LOG" 'index_kill_recovery_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note index-kill-recovery-complete 'Completed the index checks after killed and stopped servers in both object formats.'
