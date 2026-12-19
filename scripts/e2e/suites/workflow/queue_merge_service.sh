#!/usr/bin/env bash
# e2e: HTTP-owned canonical queue CI, changing heads and bounded restart/drain.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init workflow-queue-merge-service
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg083-merge-queue-3hz1
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    printf '%s\n' 'FG_BIN must name a prebuilt native fg' >&2
    exit 2
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context non_claim 'Real trusted-host queue CI owned by HTTP service, authenticated observations and native drain; not automatic landing, speculative multi-PR trains, hostile isolation, differential parity, or a workspace gate.'
WORK="$(fge_tempdir queue-merge-service)"
fge_phase action
fge_run_timeout 900 QUEUE-MERGE-SERVICE-001 python3 "$E2E_ROOT/helpers/workflow_queue_merge_service.py" "$FG_BIN" "$WORK" || true
fge_assert_exit QUEUE-MERGE-SERVICE-002 0 "$FGE_LAST_EXIT"
fge_phase assert
if [[ -f "$WORK/results.json" ]]; then
    fge_artifact "$WORK/results.json" native_queue_merge_service_results
else
    fge_fail QUEUE-MERGE-SERVICE-003 'native service campaign did not complete; transcripts and fixture state retained'
fi
