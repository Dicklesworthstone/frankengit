#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-j0cs5: a size option admits every file of
# that size, whatever it holds.
#   - 90 MiB of base64 text and 600 MiB of random bytes, by a push over HTTP and by
#     `fg bundle import`. Without options both ways refuse and name an option.
#   - With options that allow exactly the size, both accept. Stock Git clones both
#     stores, and the files have the same SHA-256.
# OLD_FG_BIN names a release from before the fix: it must refuse with the same
# options. Without it that control is reported as not run.
# FG_TRANSFER_LARGE_MIB=0 leaves the random file out. A debug build needs that, and
# the run needs about 9 GiB of disk without it.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init transport-large-text-transfer
fge_kind e2e-binary
fge_context bead frankengit-j0cs5
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Two kinds of content, one file each, over loopback HTTP and from a local bundle. SSH and the Git daemon share the reader but are not run here.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd LARGE-TRANSFER-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd LARGE-TRANSFER-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

MORE=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
else
  fge_context older_release_control 'not run: OLD_FG_BIN is not set'
fi

if [ -n "${FG_TRANSFER_LARGE_MIB:-}" ]; then
  MORE+=(--large-mib "$FG_TRANSFER_LARGE_MIB")
fi

WORK="$(fge_tempdir transport-large-text-transfer)"
SUMMARY_REL="large_text_transfer_summary.json"
NDJSON_REL="large_text_transfer_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 3600 large-text-transfer-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/large_text_transfer.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --git-sha "${FGE_REVISION:-unknown}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" large_text_transfer_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" large_text_transfer_receipts
fi

fge_phase assert
fge_assert_exit LARGE-TRANSFER-003 0 "$DRIVER_RC" \
  'Files within the chosen size are accepted by push and by import, and come back unchanged'
fge_assert_file LARGE-TRANSFER-004 "$SUMMARY_JSON" 'large_text_transfer_summary.json artifact emitted'
fge_assert_file LARGE-TRANSFER-005 "$NDJSON_LOG" 'large_text_transfer_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note large-text-transfer-complete 'Completed the transfers of large files in both object formats.'
