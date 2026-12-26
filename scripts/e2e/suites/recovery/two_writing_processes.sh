#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-fmpze: two processes that write to one
# store at the same time must not damage the authority database, and none of them
# may be refused for having lost the race for the head (frankengit-2i710,
# frankengit-dbez4).
#   - Two `fg serve-http` processes on one store, both taking pushes.
#   - One `fg serve-http` taking pushes beside `fg branch create` and
#     `fg tag create` commands.
#   - One `fg serve-http` taking pushes beside prepared changes: `fg bundle fetch`
#     (whole, and file-backed and incremental), `fg bundle sync-import`,
#     `fg patch apply` and `fg rebase apply`.
#   - Stock SQLite's integrity check on a copy of the closed database, a strict
#     fsck of a fresh mirror clone, and every acknowledged push, branch, tag and
#     change in it.
#   - Every writer gets something through, and the database holds no refusal for
#     a stale head. The receipts list every push and command with its exit code.
# FG_WRITERS_ROUNDS (default 3) repeats every shape in both object formats. The
# build before the writers' lock (5aabcaebd) damaged all 12 stores of one run.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-two-writing-processes
fge_kind e2e-binary
fge_context bead frankengit-fmpze
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies two processes of the same fg build on one local file system. Does not cover an older fg beside a newer one, network file systems, or the repair of a store that is already damaged.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd WRITERS-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd WRITERS-002 'python3 with sqlite3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import sqlite3" && test -x "$1"' _ "$GIT_ORACLE_BIN"
FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"
GIT_SHA="${FGE_REVISION:-unknown}"

WORK="$(fge_tempdir recovery-two-writing-processes)"
SUMMARY_REL="two_writing_processes_summary.json"
NDJSON_REL="two_writing_processes_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 600 two-writing-processes-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/two_writing_processes.py" \
    --fg "$FG_BIN" \
    --fg-digest "$FG_DIGEST" \
    --git-sha "$GIT_SHA" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --rounds "${FG_WRITERS_ROUNDS:-3}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" two_writing_processes_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" two_writing_processes_receipts
fi

fge_phase assert
fge_assert_exit WRITERS-003 0 "$DRIVER_RC" \
  'stock SQLite accepts every store, everything acknowledged is served, every writer gets through, and no refusal for a stale head is stored'
fge_assert_file WRITERS-004 "$SUMMARY_JSON" 'two_writing_processes_summary.json artifact emitted'
fge_assert_file WRITERS-005 "$NDJSON_LOG" 'two_writing_processes_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note two-writing-processes-complete 'Completed the concurrent-writer checks in both object formats.'
