#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-merge-size-limits-euhq1:
#   AC 1/2: Large files (up to ~16 MiB / 400k lines) merge cleanly under
#           `builtin-attributes-compact-v2` and match pinned stock Git byte-for-byte.
#           That profile is named in every command: it is not the default yet.
#   AC 3:   Large-file conflicts report the same conflicted path as stock Git
#           (not a limit refusal) and resolve cleanly with `fg merge resolve`.
#   AC 4/5: Oversized >16 MiB and >400,000-line inputs refuse with readable text
#           file paths (not byte arrays), limit, observed size, and
#           `merge locally and push`, each paired with a permitted twin;
#           400,000 repetitive lines merge cleanly. Versions with no line in
#           common stop at the work limit; time and peak memory are recorded.
#   AC 6:   One server prepares ten large merges at once, inside its one shared
#           memory budget, while stock Git clones from it.
#   AC 7:   `path-v1` / `builtin-attributes-v1` candidates still prepare and apply.
#           OLD_FG_BIN names an older release that makes them; without it the
#           same fg does, and the older release is a non-claim of the run.
#   AC 8:   SIGTERM and SIGINT end a merge within a second and leave no candidate.
#   AC 9:   One NDJSON record per step with SHA, fg digest, object format, input,
#           expected, actual, exit code, and elapsed_ms; no secrets or repo IDs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init forge-merge-size-limits
fge_kind e2e-binary
fge_context bead frankengit-merge-size-limits-euhq1
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies builtin-attributes-compact-v2 large-file clean merges against pinned Git, large-file conflicts and resolution, >16 MiB and >400k-line refusals with permitted twins, 400k repetitive lines, versions without a common line, ten merges in one server beside a stock clone, stopping by signal, and legacy profile apply in SHA-1 and SHA-256. Does not replay real histories.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd MRG-LIM-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd MRG-LIM-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

OLD_FG_ARGS=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  fge_assert_cmd MRG-LIM-006 'OLD_FG_BIN names an executable older release' test -x "$OLD_FG_BIN"
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
  OLD_FG_ARGS=(--old-fg "$OLD_FG_BIN")
else
  fge_context old_fg_non_claim 'OLD_FG_BIN not set: no candidate of an older release was applied.'
fi

WORK="$(fge_tempdir forge-merge-size-limits)"
SUMMARY_REL="merge_size_limits_summary.json"
NDJSON_REL="merge_size_limits_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 1800 merge-size-limits-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/merge_size_limits.py" \
    --fg "$FG_BIN" "${OLD_FG_ARGS[@]}" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --repo-root "$REPO_ROOT" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" merge_size_limits_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" merge_size_limits_receipts
fi

fge_phase assert
fge_assert_exit MRG-LIM-003 0 "$DRIVER_RC" \
  'dual-hash large-file merges vs pinned Git, conflicts, limit borders, 400k repetitive lines, nothing in common, ten merges in one server beside a clone, stopping, and legacy profile apply passed'
fge_assert_file MRG-LIM-004 "$SUMMARY_JSON" 'merge_size_limits_summary.json artifact emitted'
fge_assert_file MRG-LIM-005 "$NDJSON_LOG" 'merge_size_limits_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note merge-size-limits-complete 'Completed dual-hash merge size limits E2E suite.'
