#!/usr/bin/env bash
# Policy-gated autonomous merge E2E suite (Plan §25.9, frankengit-ckw6).
# Drives real prebuilt `fg` across SHA-1 & SHA-256 through ECC external
# Ed25519 attestation, native tree-diff sensitive-path refusal, mid-queue
# sponsor revocation, atomic single-RCR landing, cold reopen audit, and
# lost-response idempotent retry.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"

# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init agent-autonomous-merge
fge_kind e2e-binary
fge_context bead frankengit-ckw6
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_autonomous_merge
fge_context non_claim 'Verifies single-node Plan §25.9 policy-gated autonomous merge via real prebuilt fg across SHA-1 and SHA-256, including disabled-by-default, sensitive-path prompt-injection, self-verified ECC, stale check, model-score, target-advance, and live mid-queue revocation refusals, atomic single-RCR landing, cold reopen, and lost-response retry; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd CKW6-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd CKW6-002 'python3 stdlib runtime is available' \
  command -v python3
fge_assert_cmd CKW6-003 'autonomous_merge_e2e fail-closed unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_autonomous_merge_e2e.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir agent-autonomous-merge)"
SUMMARY_REL="autonomous_merge_summary.json"
NDJSON_REL="autonomous_merge_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 360 autonomous-merge-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/autonomous_merge_e2e.py" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" autonomous_merge_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" autonomous_merge_receipts
fi

fge_phase assert
fge_assert_exit CKW6-004 0 "$DRIVER_RC" \
  'Autonomous merge E2E driver verified clean landing, cold reopen, retry recovery, and all 8 refusal controls in SHA-1 & SHA-256'
fge_assert_file CKW6-005 "$SUMMARY_JSON" 'autonomous_merge_summary.json artifact emitted'
fge_assert_file CKW6-006 "$NDJSON_LOG" 'autonomous_merge_receipts.ndjson artifact emitted'
fge_assert_cmd CKW6-007 'summary passes strict fail-closed validator with zero binary drift and zero orphans' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import autonomous_merge_e2e as drv
drv.validate_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note autonomous-merge-complete 'Completed Plan §25.9 policy-gated autonomous merge E2E suite across SHA-1 and SHA-256.'
