#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-p95tk and frankengit-48u0z: a long history
# goes into fg by every way and is checked, backed up and recovered.
#   - Each size, link and time option accepts its largest value and refuses one more.
#   - A repository with 4,200,000 links between its objects in SHA-1, and 1,050,000 in
#     SHA-256, passes `fg import`, a push over HTTP, `fg bundle import`, `fg fsck`,
#     `fg scrub --all`, backup, streaming and incremental export, `fg bundle verify` and
#     `recover`. No option is given for the links. Stock Git counts the same objects.
#   - Exactly the bytes and links of that repository are enough for `fg fsck`; one less
#     is refused, and the message names the option.
# OLD_FG_BIN names a release from before the fix: it must refuse. Without it that
# control is reported as not run.
# FG_HISTORY_LINKS sets the number of links in SHA-1; 0 leaves the repository out, and
# a debug build needs that or a small number.
# FG_LARGE_HISTORY=1 adds the history of this checkout: more than 17 GiB of
# uncompressed objects, about 70 GiB of disk and two hours with a release build. The
# checkout needs its own objects; a `git clone --shared` has none.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-large-history-checks
fge_kind e2e-binary
fge_context bead frankengit-p95tk
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'One shape of generated history over loopback HTTP and from local files. A clone of such a store needs --upload-max-graph-edges and is not run here.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd LARGE-HISTORY-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd LARGE-HISTORY-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

MORE=()
LIMIT=3600
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
else
  fge_context older_release_control 'not run: OLD_FG_BIN is not set'
fi
if [ -n "${FG_HISTORY_LINKS:-}" ]; then
  MORE+=(--links "$FG_HISTORY_LINKS")
fi
if [ "${FG_LARGE_HISTORY:-0}" = 1 ]; then
  MORE+=(--history "$(cd "$E2E_ROOT/../.." && pwd -P)")
  LIMIT=21600
else
  fge_context history_of_this_checkout 'not run: FG_LARGE_HISTORY is not 1'
fi

WORK="$(fge_tempdir operator-large-history-checks)"
SUMMARY_REL="large_history_checks_summary.json"
NDJSON_REL="large_history_checks_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout "$LIMIT" large-history-checks-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/large_history_checks.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --git-sha "${FGE_REVISION:-unknown}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" large_history_checks_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" large_history_checks_receipts
fi

fge_phase assert
fge_assert_exit LARGE-HISTORY-003 0 "$DRIVER_RC" \
  'A long history goes in by every way and is checked, backed up and recovered without an option for its links'
fge_assert_file LARGE-HISTORY-004 "$SUMMARY_JSON" 'large_history_checks_summary.json artifact emitted'
fge_assert_file LARGE-HISTORY-005 "$NDJSON_LOG" 'large_history_checks_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note large-history-checks-complete 'Completed the checks of long histories in both object formats.'
