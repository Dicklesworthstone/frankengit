#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-default-repair-protection-fkbd4:
# `fg repair protect` protects what the machine allows, and names what it leaves
# out. One repository with files of 300 bytes, 40 KiB, 178 KiB, 1 MiB, 5 MiB and 50 MiB.
#   - Without options, and with one --repair-store: every object up to 4.125 MiB
#     is covered, the two larger files are named, and the exit status is 5.
#   - With three and six --domain-store folders everything is covered. Any one of
#     three, any two of six may be lost together with the store. The size of 178 KiB
#     needs one symbol more than usual after one of these losses.
#   - A push after the protection does not hold up the repair of the rest.
#   - A conversion to pieces that is killed at many points keeps the old repair
#     data unchanged and usable.
#   - A file of 50 MiB does not stop `fg compact` and `fg gc`.
# The folders are tmpfs file systems that bwrap mounts for this run only, so this
# suite itself runs outside the Git container; Git commands run inside it.
# OLD_FG_BIN names an older release that writes the old repair data. Without it
# the tested fg writes them.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init repair-protection-default
fge_kind e2e-binary
fge_context bead frankengit-default-repair-protection-fkbd4
fge_context helper_runtime python3
fge_context mounts 'six tmpfs file systems, mounted by bwrap for this run'
fge_context non_claim 'The folders are separate file systems in the memory of one computer. Separate disks or computers are not tested. A loss is a folder without its files, not a disk that answers slowly or with errors.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd REPAIR-DEFAULT-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd REPAIR-DEFAULT-002 'python3 and bwrap with own mounts are available' \
  bash -c 'python3 -I -c "import json" && bwrap --dev-bind / / --size 65536 --tmpfs "$1" true' _ "$(fge_tempdir repair-protection-probe)"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

MORE=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  MORE+=(--old-fg "$OLD_FG_BIN")
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
else
  fge_context older_release 'not run: OLD_FG_BIN is not set'
fi

WORK="$(fge_tempdir repair-protection-default)"
SUMMARY_REL="repair_protection_default_summary.json"
NDJSON_REL="repair_protection_default_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 2400 repair-protection-default-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/repair_protection_default.py" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --git-sha "${FGE_REVISION:-unknown}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    ${MORE[@]+"${MORE[@]}"} || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" repair_protection_default_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" repair_protection_default_receipts
fi

fge_phase assert
fge_assert_exit REPAIR-DEFAULT-003 0 "$DRIVER_RC" \
  'Repair protection covers what the folders allow, names the rest, and restores every size of file'
fge_assert_file REPAIR-DEFAULT-004 "$SUMMARY_JSON" 'repair_protection_default_summary.json artifact emitted'
fge_assert_file REPAIR-DEFAULT-005 "$NDJSON_LOG" 'repair_protection_default_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note repair-protection-default-complete 'Completed the checks of the default repair protection in both object formats.'
