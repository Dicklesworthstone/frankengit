#!/usr/bin/env bash
# Dual-hash real-binary E2E for frankengit-merge-similarity-renames-pph1z (AC 1, 6, 7).
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init merge-similarity-renames
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-merge-similarity-renames-pph1z
fge_context evidence_class e2e_binary_merge_renames
fge_context acceptance 'AC1/6/7: similarity-renames-v1 merges rename+edit and binary renames across SHA-1/SHA-256, refuses directory-rename added-file conflict with permitted twin, and fg diff/pr diff report Renamed with similarity_percent'
fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd SIM-REN-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
WORK="$(fge_tempdir merge-similarity-renames)"
# The helper writes this commit into every step of its log.
export FGE_GIT_SHA="${FGE_REVISION:-unknown}"
fge_phase action
fge_capture sim-renames python3 "$E2E_ROOT/helpers/merge_similarity_renames.py" --fg "$FG_BIN" --work-dir "$WORK" || true
RC=$FGE_LAST_EXIT
OUTPUT=$FGE_LAST_STDOUT
fge_phase assert
fge_assert_eq SIM-REN-002 0 "$RC" 'merge similarity renames campaign passed across SHA-1 and SHA-256'
fge_assert_contains SIM-REN-003 "$OUTPUT" '"status": "ok"' 'summary reports ok'
if [[ -f "$WORK/steps.ndjson" ]]; then
  fge_artifact "$WORK/steps.ndjson" merge-similarity-renames-ndjson
fi
fge_phase teardown
