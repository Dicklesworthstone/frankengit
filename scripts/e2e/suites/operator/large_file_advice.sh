#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-tz9jl: a file above the size limit is not
# damage, and the commands that meet one say which option includes it.
#   - `fg fsck` and `fg backup export` refuse. The message names the object, its
#     size, the limit and the options; exactly these options are enough.
#   - `fg scrub`, `fg scrub --all` and `fg scrub lfs` list the file as not checked
#     and exit 5. One damaged byte in a small file is still damage: exit 3.
#   - A file of exactly the limit needs no option.
# The repository is written by the pinned Git, which runs in its own container; the
# commands of fg run outside it.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init operator-large-file-advice
fge_kind e2e-binary
fge_context bead frankengit-tz9jl
fge_context helper_runtime python3
fge_context non_claim 'Files of up to 50 MiB in one local store. Memory and time with files of many gigabytes are not measured here.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd LARGE-ADVICE-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd LARGE-ADVICE-002 'python3 and the pinned git oracle are available' \
  bash -c 'python3 -I -c "import json" && FGIT_ORACLE_PIN_MANIFEST="$1/pins.tsv" "$1/oracle.sh" verify git-2.54.0' _ "${REPOSITORY_ROOT}/scripts/e2e/oracle"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir large-file-advice)"
SUMMARY_REL="large_file_advice_summary.json"
NDJSON_REL="large_file_advice_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 1800 large-file-advice-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/large_file_advice.py" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --git-sha "${FGE_REVISION:-unknown}" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" large_file_advice_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" large_file_advice_receipts
fi

fge_phase assert
fge_assert_exit LARGE-ADVICE-003 0 "$DRIVER_RC" \
  'Every size refusal names options that are enough, and a large file is never reported as damage'
fge_assert_file LARGE-ADVICE-004 "$SUMMARY_JSON" 'large_file_advice_summary.json artifact emitted'
fge_assert_file LARGE-ADVICE-005 "$NDJSON_LOG" 'large_file_advice_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note large-file-advice-complete 'Completed the checks of the size messages in both object formats.'
