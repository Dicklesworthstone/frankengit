#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-d2czm: `fg account export` takes whole
# repositories, and a limit that stops it is named.
#   - A repository of 150 MiB of source text is exported with default options.
#     Stock Git clones the bundle, fsck is clean, all refs are there, and
#     `fg account verify-export` accepts it, offline and by a test import.
#   - The export stays under 128 MiB of memory.
#   - A file of 40 MiB is exported.
#   - Content, objects, links, refs and bundle size: the export needs exactly the
#     numbers that stock Git counts. One less is refused with the name of the
#     limit, its value and its option.
#   - A short `fg --timeout-secs` ends an export and a test import, and says so.
#     An export that takes longer than 15 s passes.
# OLD_FG_BIN names a release from before the fix: there the large repository, the
# large file and the long export must be refused, and a small export must have
# the very same bytes. Without it that control is reported as not run.
# A debug build compresses 150 MiB in about 300 s, the default time limit.
# FG_EXPORT_LARGE_SECONDS gives the large export more time; the receipt then says
# that it did not run with default options.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init forge-account-export-limits
fge_kind e2e-binary
fge_context bead frankengit-d2czm
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'One account with one repository each, exported by a local command. Several repositories, other parts than Git data, and exports that are continued after a stop are not covered here.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd EXPORT-LIMITS-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd EXPORT-LIMITS-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

MORE=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
else
  fge_context older_release_control 'not run: OLD_FG_BIN is not set'
fi

if [ -n "${FG_EXPORT_LARGE_SECONDS:-}" ]; then
  MORE+=(--large-seconds "$FG_EXPORT_LARGE_SECONDS")
fi

WORK="$(fge_tempdir forge-account-export-limits)"
SUMMARY_REL="account_export_limits_summary.json"
NDJSON_REL="account_export_limits_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 3600 account-export-limits-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/account_export_limits.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --git-sha "${FGE_REVISION:-unknown}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" account_export_limits_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" account_export_limits_receipts
fi

fge_phase assert
fge_assert_exit EXPORT-LIMITS-003 0 "$DRIVER_RC" \
  'Whole repositories are exported and read by stock Git, and every limit is exact and named'
fge_assert_file EXPORT-LIMITS-004 "$SUMMARY_JSON" 'account_export_limits_summary.json artifact emitted'
fge_assert_file EXPORT-LIMITS-005 "$NDJSON_LOG" 'account_export_limits_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note account-export-limits-complete 'Completed the checks of the limits of an account export in both object formats.'
