#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-one-command-start-m19d3:
#   - Empty directory -> `fg setup start <dir>` -> push & clone by copying the
#     exact printed `git` commands from stdout (SHA-1 and SHA-256).
#   - Verifies 0600/0700 file modes and samples `ps` while git commands run to
#     prove the operator token never appears in process arguments or logs.
#   - Verifies Ctrl-C (SIGINT) while idle, during startup, and during a real
#     multi-MB push (plus SIGTERM during push, second-signal immediate stop,
#     and stop-file shutdown).
#   - Verifies restart preserves exact repository, token, and history, and
#     verifies running-lock, foreign-directory, taken-port, and non-loopback
#     refusals leave existing data unchanged.
#   - Verifies `--json` output matches committed SHA-1 and SHA-256 goldens.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-one-command-start
fge_kind e2e-binary
fge_context bead frankengit-one-command-start-m19d3
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies single-node local loopback `fg setup start <dir>`, credential-helper push/clone, signal drain/double-Ctrl-C, stop-file, refusals, and JSON goldens in SHA-1 and SHA-256; does not test background services, TLS, or multi-user accounts.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd START-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd START-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"
GIT_SHA="${FGE_REVISION:-unknown}"

WORK="$(fge_tempdir node-one-command-start)"
SUMMARY_REL="one_command_start_summary.json"
NDJSON_REL="one_command_start_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout "${FGIT_ONE_COMMAND_START_TIMEOUT_SECS:-600}" one-command-start-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/one_command_start.py" \
    --fg "$FG_BIN" \
    --fg-digest "$FG_DIGEST" \
    --git-sha "$GIT_SHA" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --repo-root "$REPO_ROOT" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" one_command_start_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" one_command_start_receipts
fi

fge_phase assert
fge_assert_exit START-003 0 "$DRIVER_RC" \
  'dual-hash one-command start, printed git push/clone, ps leak check, signal drain/force-stop, refusals, and JSON goldens passed'
fge_assert_file START-004 "$SUMMARY_JSON" 'one_command_start_summary.json artifact emitted'
fge_assert_file START-005 "$NDJSON_LOG" 'one_command_start_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note one-command-start-complete 'Completed dual-hash one-command start and signal-drain E2E checks.'
