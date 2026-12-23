#!/usr/bin/env bash
# =============================================================================
# frankengit-sha1-screening-all-admission-paths-k9a94:
# Real-binary E2E verifying SHA-1 collision screening across ALL 7 admission
# paths (push, packed import, loose import, bundle sync-import buffered &
# --file-backed, ATP fetch, backup restore), plus SHA-256 bypass, interruption
# cleanliness, and A/A + A/B import timing benchmark.
# =============================================================================
set -euo pipefail
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init crypto-sha1-collision-all-admission-paths
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-sha1-screening-all-admission-paths-k9a94
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    printf '%s\n' 'FG_BIN must name the prebuilt debug fg binary' >&2
    exit 2
fi
GIT_BIN="$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context non_claim 'Uses debug-only FGIT_TEST_SHA1_COLLISION_OID hook (#[cfg(debug_assertions)], unreachable in release builds) to drive real fg binaries across all 7 admission paths because no public Git-framed SHA-1 collision exists.'

WORK="$(fge_tempdir sha1-all-admission-paths)"
EXTRA_ARGS=()
if [[ -n "${OLD_FG_BIN:-}" && -x "$OLD_FG_BIN" ]]; then
    fge_context before_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
    EXTRA_ARGS=(--before-fg "$OLD_FG_BIN")
fi

fge_phase action
fge_run_timeout 360 K9A94-ALL-PATHS-RUN python3 \
    "$E2E_ROOT/helpers/sha1_collision_all_admission_paths.py" \
    "$FG_BIN" "$GIT_BIN" "$WORK" "${EXTRA_ARGS[@]}" || true
fge_assert_exit K9A94-ALL-PATHS-EXIT 0 "$FGE_LAST_EXIT"

fge_phase assert
fge_assert_file K9A94-SUMMARY "$WORK/summary.json"
if [[ -f "$WORK/summary.json" ]]; then
    fge_artifact "$WORK/summary.json" sha1_collision_all_admission_paths_summary
fi
