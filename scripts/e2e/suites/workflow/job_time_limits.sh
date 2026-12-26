#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-lv8ri: a local workflow or workspace
# job gets the time it was given, and the limit that ends one is named.
#   - A workflow and a workspace command whose own limit is longer than 300 s
#     finish a job of 330 s without the global `fg --timeout-secs`.
#   - The limit of a step, of the run, of a workspace command or batch and the
#     global limit each end a job in time; the error names the limit, its value
#     and its option. A global limit always wins, also when it is shorter.
#   - An ordinary failure names no limit, and SIGINT and SIGTERM still end a job
#     within seconds.
# OLD_FG_BIN names a release from before the fix: there the long jobs must be
# killed after 300 s. Without it that control is reported as not run.
# FG_JOB_LONG_SECONDS sets the length of the long jobs (at least 310).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init workflow-job-time-limits
fge_kind e2e-binary
fge_context bead frankengit-lv8ri
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Foreground commands with trusted local jobs on one Linux host. The attempt limits of workflow watch and of a server are not covered, and workspace bench-shared is not run here.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd JOB-TIME-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd JOB-TIME-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

LONG="${FG_JOB_LONG_SECONDS:-330}"
MORE=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
else
  fge_context older_release_control 'not run: OLD_FG_BIN is not set'
fi

WORK="$(fge_tempdir workflow-job-time-limits)"
SUMMARY_REL="workflow_job_time_limits_summary.json"
NDJSON_REL="workflow_job_time_limits_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout $((LONG + 400)) workflow-job-time-limits-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/job_time_limits.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --long-seconds "$LONG" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" workflow_job_time_limits_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" workflow_job_time_limits_receipts
fi

fge_phase assert
fge_assert_exit JOB-TIME-003 0 "$DRIVER_RC" \
  'A job gets the time of its own limit, every limit ends a job in time, and the limit that did is named'
fge_assert_file JOB-TIME-004 "$SUMMARY_JSON" 'workflow_job_time_limits_summary.json artifact emitted'
fge_assert_file JOB-TIME-005 "$NDJSON_LOG" 'workflow_job_time_limits_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note workflow-job-time-limits-complete 'Completed the checks of the time limits of local jobs in both object formats.'
