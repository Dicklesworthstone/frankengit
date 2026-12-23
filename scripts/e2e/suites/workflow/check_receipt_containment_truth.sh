#!/usr/bin/env bash
# =============================================================================
# frankengit-check-receipt-containment-truth-doa10:
# Honest Workflow CheckReceipt Containment & Resource Measurement E2E Suite
# =============================================================================
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init workflow-check-receipt-containment-truth
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-check-receipt-containment-truth-doa10
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    printf '%s\n' 'FG_BIN must name the prebuilt native fg' >&2
    exit 2
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context non_claim 'Drives the real local HTTP workflow service and fg artifact inspect across success, failure, timeout, and cancellation in SHA-1 and SHA-256; verifies honest unsandboxed-trusted-host receipts without claiming OS sandboxing.'

WORK="$(fge_tempdir workflow-check-receipt-truth)"
EXTRA_ARGS=()
if [[ -n "${OLD_FG_BIN:-}" && -x "$OLD_FG_BIN" ]]; then
    fge_context before_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
    EXTRA_ARGS=(--before-fg "$OLD_FG_BIN")
fi

fge_phase action
fge_run_timeout 300 DOA10-TRUTH-RUN python3 \
    "$E2E_ROOT/helpers/check_receipt_containment_truth.py" \
    "$FG_BIN" "$WORK" "${EXTRA_ARGS[@]}" || true
fge_assert_exit DOA10-TRUTH-EXIT 0 "$FGE_LAST_EXIT"

fge_phase assert
fge_assert_file DOA10-TRUTH-SUMMARY "$WORK/truth_summary.json"
if [[ -f "$WORK/truth_summary.json" ]]; then
    fge_artifact "$WORK/truth_summary.json" check_receipt_containment_truth_summary
fi
if [[ -f "$WORK/results.json" ]]; then
    fge_artifact "$WORK/results.json" check_receipt_containment_truth_results
fi
