#!/usr/bin/env bash
# Live E2E suite for frankengit-api-errors-say-hosted-cktaw:
#   - Embedded `fg serve-http` (no --serving-cell): `repository_unavailable`
#     emits `"deployment_profile":"embedded"` and `"allowed_operations":[]`.
#   - Hosted `fg serve-http` (--serving-cell <32-hex>): `repository_unavailable`
#     emits `"deployment_profile":"hosted"` and `"allowed_operations":[]`.
#   - `ProjectionGenerationLost` (`source_index_uninitialized`) lists only
#     operations that actually succeed in that state (with and without writes
#     enabled), and every listed operation is executed and proven to work.
#   - Runs in both SHA-1 and SHA-256 and logs full HTTP error bodies.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-api-error-deployment-profile
fge_kind e2e-binary
fge_context bead frankengit-api-errors-say-hosted-cktaw
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies HTTP API error deployment_profile and allowed_operations through real fg serve-http for embedded and hosted (--serving-cell) single-node listeners in SHA-1 and SHA-256; does not exercise multi-cell Raft/gossip failover.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd APIDEP-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd APIDEP-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir node-api-error-deployment-profile)"
SUMMARY_REL="api_error_deployment_profile_summary.json"
NDJSON_REL="api_error_deployment_profile_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 240 api-error-deployment-profile-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/api_error_deployment_profile.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" api_error_deployment_profile_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" api_error_deployment_profile_receipts
fi

fge_phase assert
fge_assert_exit APIDEP-003 0 "$DRIVER_RC" \
  'dual-hash embedded/hosted repository_unavailable profiles and allowed_operations checks passed'
fge_assert_file APIDEP-004 "$SUMMARY_JSON" 'api_error_deployment_profile_summary.json artifact emitted'
fge_assert_file APIDEP-005 "$NDJSON_LOG" 'api_error_deployment_profile_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note api-error-deployment-profile-complete 'Completed dual-hash API error deployment_profile and allowed_operations E2E checks.'
