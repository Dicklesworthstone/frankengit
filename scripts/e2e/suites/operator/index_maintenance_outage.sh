#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-90qpo: trouble with the small progress
# file of a derived index must not end the service that maintains the index.
#   - `fg serve-http` and `fg mcp`, each with a progress folder that loses its
#     write permission and with one on a file system that is really full.
#   - Pushes, clones, fetches and the other index go on; the refusal of the
#     index that stays behind and the metrics name the reason.
#   - After the repair the index catches up without a restart.
#   - A start with the remains of an unfinished save works; a wrong option, an
#     open folder and foreign or missing progress are still refused.
# FG_OUTAGE_SECONDS (default 60) is how long each trouble lasts.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-index-maintenance-outage
fge_kind e2e-binary
fge_context bead frankengit-90qpo
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Covers the progress folder of an index on one local host. Does not cover a full disk under the authority database or the object store, nor any alarm to an operator.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd OUTAGE-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
# The oracle container brings these file systems; bwrap cannot run inside it.
SMALL_ROOT=/run/small
fge_assert_cmd OUTAGE-002 'python3, the pinned git oracle and four file systems of 64 KiB are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1" &&
    test "$(df --output=size -B1 "$2"/{http,mcp}-{sha1,sha256} | tail -n +2 | sort -u | tr -d " ")" = 65536' \
  _ "$GIT_ORACLE_BIN" "$SMALL_ROOT"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir operator-index-maintenance-outage)"
SUMMARY_REL="index_maintenance_outage_summary.json"
NDJSON_REL="index_maintenance_outage_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 600 index-maintenance-outage-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/index_maintenance_outage.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --small-root "$SMALL_ROOT" \
    --hold-seconds "${FG_OUTAGE_SECONDS:-60}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" index_maintenance_outage_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" index_maintenance_outage_receipts
fi

fge_phase assert
fge_assert_exit OUTAGE-003 0 "$DRIVER_RC" \
  'the service outlives the trouble, the index catches up by itself, and real misconfiguration is refused'
fge_assert_file OUTAGE-004 "$SUMMARY_JSON" 'index_maintenance_outage_summary.json artifact emitted'
fge_assert_file OUTAGE-005 "$NDJSON_LOG" 'index_maintenance_outage_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note index-maintenance-outage-complete 'Completed the index maintenance outage checks in both object formats.'
