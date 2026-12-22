#!/usr/bin/env bash
# Live E2E suite for frankengit-lone-push-refused-as-overload-ui81z:
#   - 30 serial pushes by stock Git under `--combiner-window-mode adaptive` with
#     `FGIT_COMBINER_SLO_P99_US=1000` (slow commits raising regime alarms)
#     succeed without a single 429 refusal in SHA-1 and SHA-256.
#   - Default `fg serve-http` without `--combiner-window-mode` uses `static`.
#   - Concurrent pushes exceeding `FGIT_COMBINER_HARD_QUEUE_CEILING=2` shed
#     surplus pushes with HTTP 429, leave refused refs untouched, and succeed
#     when repeated.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-lone-push-overload
fge_kind e2e-binary
fge_context bead frankengit-lone-push-refused-as-overload-ui81z
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies single-node HTTP push admission for lone sequential pushes under slow-commit regime alarms and concurrent overload shedding in SHA-1 and SHA-256; does not test cross-session microbatching.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd LONE-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd LONE-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir node-lone-push-overload)"
SUMMARY_REL="lone_push_overload_summary.json"
NDJSON_REL="lone_push_overload_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 240 lone-push-overload-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/lone_push_overload.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" lone_push_overload_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" lone_push_overload_receipts
fi

fge_phase assert
fge_assert_exit LONE-003 0 "$DRIVER_RC" \
  'dual-hash 30 serial adaptive pushes, default static mode, and concurrent ceiling refusal/retry passed'
fge_assert_file LONE-004 "$SUMMARY_JSON" 'lone_push_overload_summary.json artifact emitted'
fge_assert_file LONE-005 "$NDJSON_LOG" 'lone_push_overload_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note lone-push-overload-complete 'Completed dual-hash lone-push overload and concurrent-ceiling refusal E2E checks.'
