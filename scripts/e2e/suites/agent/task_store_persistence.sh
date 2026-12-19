#!/usr/bin/env bash
set -euo pipefail

# Discovered real-binary E2E suite for agent task store persistence and real
# Beads adapter (frankengit-audit-agent-task-store-xcu9):
# - AC1: Two real adapter clients contend for one unassigned ready task (both
#   real `br 0.7.6` Beads via `fg agent task claim` and native `task.journal`
#   via `fg agent task native claim`): at most one valid active claim emerges,
#   with exact generation and authority/run bindings.
# - AC2: Lost write response / crash before flush, duplicate request, expired
#   claim, stale generation, differing run body, and changed repository
#   authority head exercised through actual persistence and fresh-process
#   recovery.
# - AC3: Ambiguity never causes a blind repeated mutation; complete predecessor
#   history enables permitted recovery while missing history refuses; cross-head
#   transfer persists an assignment preference only and receiver activation
#   requires its own persisted plan/claim.
# - AC4: Bounded storage workers/children close explicitly, task writes never
#   publish repository authority, and real `br --no-db show` JSONL export agrees
#   with the receipted final task state.

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init task-store-persistence
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context suite task-store-persistence
fge_context bead frankengit-audit-agent-task-store-xcu9

[[ -n "${FG_BIN:-}" && -x "$FG_BIN" ]] || {
    echo 'native prebuilt FG_BIN required' >&2
    exit 2
}
BR_BIN="${BR_BIN:-$(command -v br || true)}"
[[ -n "$BR_BIN" && -x "$BR_BIN" ]] || {
    echo 'pinned br 0.7.6 executable required in PATH or BR_BIN' >&2
    exit 2
}
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context br_version "$("$BR_BIN" --version 2>&1)"
fge_context python "$(python3 --version 2>&1)"
fge_context evidence_class real_binary_beads_and_native_task_store
fge_context non_claim "Drives prebuilt fg binary and real br 0.7.6 executable against private temporary .beads trackers, task.journal files, and persisted SHA-1/SHA-256 OneNode repositories; host power-loss durability is not claimed."

WORK="$(fge_tempdir task-store-persistence)"
SUMMARY="$WORK/summary.json"

fge_phase action
campaign_exit=0
fge_run_timeout 480 TASK-STORE-001 \
    python3 "$E2E_ROOT/helpers/task_store_persistence.py" \
        --fg "$FG_BIN" \
        --br "$BR_BIN" \
        --work "$WORK/campaign" \
        --summary "$SUMMARY" || campaign_exit=$?

fge_phase assert
fge_assert_exit TASK-STORE-EXIT 0 "$campaign_exit"
if [[ "$campaign_exit" -eq 0 && -f "$SUMMARY" ]]; then
    fge_artifact "$SUMMARY" task_store_persistence_summary
    for fmt in sha1 sha256; do
        for ac in AC1 AC2 AC3 AC4; do
            status="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["formats"][sys.argv[2]][sys.argv[3]]["status"])' "$SUMMARY" "$fmt" "$ac")"
            fge_assert_eq "TASK-STORE-${fmt}-${ac}" "pass" "$status"
        done
    done
fi
