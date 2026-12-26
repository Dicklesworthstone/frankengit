#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-tynhx: a workflow job that takes too
# long, prints too much, crashes, leaves processes behind or is cut off by a
# stop or a kill of the server must not take Git serving down or keep the next
# start from serving.
#   - Git answers before, during and after the job; the server ends only when it
#     is stopped, and the next start serves from the same run folder.
#   - The commit gets one check that says how the job ended; a branch that
#     requires the check stays closed until a later commit is green.
#   - After a kill nobody knows the result: `fg workflow events` lists the event
#     and settles it as not successful, and later commits run again.
#   - No script runs twice, and the folder of the job is kept.
# OLD_FG_BIN names a release from before the fix (its unsettled event is then
# taken over); UNSEEN_END_FG_BIN names a build whose runner cannot see a forced
# end (one with a planted fault; if a variable such as FGIT_PLANT switches that
# fault on, export it). Without them these two cases are reported as not run.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init workflow-job-ends-service
fge_kind e2e-binary
fge_context bead frankengit-tynhx
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Trusted local jobs on one Linux host. A process that a job moves into a session of its own is not seen by the runner, and no claim is made about it. Not hostile isolation.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd JOB-ENDS-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd JOB-ENDS-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

MORE=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
fi
if [ -n "${UNSEEN_END_FG_BIN:-}" ]; then
  MORE+=(--unseen-end-fg "$UNSEEN_END_FG_BIN")
  fge_context unseen_end_fg_digest "$(fge_digest_file "$UNSEEN_END_FG_BIN")"
fi

WORK="$(fge_tempdir workflow-job-ends-service)"
SUMMARY_REL="workflow_job_ends_service_summary.json"
NDJSON_REL="workflow_job_ends_service_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 900 workflow-job-ends-service-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/workflow_job_ends_service.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" workflow_job_ends_service_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" workflow_job_ends_service_receipts
fi

fge_phase assert
fge_assert_exit JOB-ENDS-003 0 "$DRIVER_RC" \
  'Git serving outlives every kind of bad job, each job ends in one honest check, and an event without a result can be settled'
fge_assert_file JOB-ENDS-004 "$SUMMARY_JSON" 'workflow_job_ends_service_summary.json artifact emitted'
fge_assert_file JOB-ENDS-005 "$NDJSON_LOG" 'workflow_job_ends_service_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note workflow-job-ends-service-complete 'Completed the checks of jobs that end badly under a Git server in both object formats.'