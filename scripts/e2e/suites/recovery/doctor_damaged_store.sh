#!/usr/bin/env bash
# Live E2E suite for frankengit-doctor-damaged-store-00ziy:
#   AC 1: For >= 20 damaged copies per format (SHA-1 & SHA-256), `fg doctor`
#         exit code agrees with whether stock `git clone` of the store works;
#         a copy that cannot be cloned never gives exit 0.
#   AC 2: Permitted twins — healthy store, new empty store, and post-`kill -9`
#         store give exit 0.
#   AC 3/4: Planted unreadable body behind a readable head is reported by kind,
#         impact, and next step in human output and with stable code in `--json`,
#         keeping existing JSON fields intact.
#   AC 5: Store with 10,000 refs completes under 2 seconds or prints the hit bound.
#   AC 6: Default `fg doctor` changes nothing on disk (byte-for-byte verified);
#         open-time repair only runs on explicit `--allow-open-repair`.
#   AC 7: Logs one NDJSON record per step with SHA, fg digest, object format,
#         input, expected, actual, exit code, and elapsed_ms; zero secrets or
#         repository IDs appear in logs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-doctor-damaged-store
fge_kind e2e-binary
fge_context bead frankengit-doctor-damaged-store-00ziy
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies bounded read-only fg doctor checks, 20 damaged copies per format vs stock git clone, 10,000-ref timing, post-SIGKILL twin, and zero-disk-mutation in SHA-1 and SHA-256; does not claim to detect a push that vanished without a trace.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd DOC-DMG-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd DOC-DMG-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir recovery-doctor-damaged-store)"
SUMMARY_REL="doctor_damaged_store_summary.json"
NDJSON_REL="doctor_damaged_store_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 600 doctor-damaged-store-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/doctor_damaged_store.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" doctor_damaged_store_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" doctor_damaged_store_receipts
fi

fge_phase assert
fge_assert_exit DOC-DMG-003 0 "$DRIVER_RC" \
  'dual-hash 20 damaged copies vs git clone, permitted twins, planted body damage, 10k-ref timing, zero disk mutation, and clean NDJSON logs passed'
fge_assert_file DOC-DMG-004 "$SUMMARY_JSON" 'doctor_damaged_store_summary.json artifact emitted'
fge_assert_file DOC-DMG-005 "$NDJSON_LOG" 'doctor_damaged_store_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note doctor-damaged-store-complete 'Completed dual-hash doctor damaged-store E2E checks.'
