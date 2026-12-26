#!/usr/bin/env bash
# Dual-hash real-binary E2E for frankengit-verified-read-default-honesty-wtnrm.
# Drives the real prebuilt fg binary across SHA-1 and SHA-256 and logs redacted
# NDJSON records per step (no secrets or repository IDs).
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init verified-read-honesty
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-verified-read-default-honesty-wtnrm
fge_context evidence_class e2e_binary_native_http
fge_context acceptance 'AC1-7: distinct legacy/stale/unknown 409 codes, doctor layout & capabilities, backup rollback & fork refusal via shared head-floor guard, corrupt floor refusal, dual-hash SHA-1/SHA-256'
fge_context non_claim 'Path absence proofs are not implemented yet (frankengit-prove-path-absence-1cjs4); verified-read floor guarantees monotonicity relative to heads seen by that client.'
fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd VR-HONESTY-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
WORK="$(fge_tempdir verified-read-honesty)"
NDJSON_REL="verified_read_honesty_steps.ndjson"
NDJSON="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"
GIT_SHA="${FGE_REVISION:-unknown}"
fge_phase action
fge_capture vr-honesty python3 "$E2E_ROOT/helpers/verified_read_honesty.py" \
  --fg "$FG_BIN" --work-dir "$WORK" --ndjson "$NDJSON" --git-sha "$GIT_SHA" || true
RC=$FGE_LAST_EXIT
OUTPUT=$FGE_LAST_STDOUT
if [ -f "$NDJSON" ]; then
  fge_artifact "$NDJSON_REL" verified_read_honesty_steps
fi
fge_phase assert
fge_assert_eq VR-HONESTY-002 0 "$RC" 'dual-hash verified-read honesty E2E campaign succeeded'
fge_assert_contains VR-HONESTY-003 "$OUTPUT" '"status": "ok"' 'summary reports ok across sha1 and sha256'
fge_assert_cmd VR-HONESTY-004 'redacted NDJSON step log created' test -s "$NDJSON"
fge_phase teardown
