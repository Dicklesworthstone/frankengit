#!/usr/bin/env bash
# e2e: Real-binary dual-hash (SHA-1 & SHA-256) proof for canonical agent
# verifier trust roots, node-produced check receipts, real-clock expiry,
# CLI/MCP verdict parity, and canonical autonomous merge enforcement
# (`frankengit-agent-verifier-trust-root-iwv2p`, AC 6).
#
# Drives ONLY the prebuilt `fg` ($FG_BIN) and `fg-mcp` ($FG_MCP_BIN) binaries.
# Logs one NDJSON record per step with sha, fg_digest, object_format,
# deciding_key, deciding_rule, input, expected, actual, exit_code, and
# elapsed_ms, with zero secrets or repository IDs in any log line.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init agent-verifier-trust-root
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-agent-verifier-trust-root-iwv2p
fge_context evidence_class e2e_security_agent_verifier_trust_root
fge_context non_claim 'Single-node loopback proof in SHA-1 and SHA-256 through prebuilt FG_BIN and FG_MCP_BIN. Proves canonical verifier key enrollment/revocation/scope, mandatory producer/sponsor keys, enrollment-derived independence facts, node-produced vs operator-asserted check receipts, real-clock expiry, CLI/MCP parity, branch-protection non-zero exit, and autonomous merge refusal of caller-supplied policy/checks/seeds; multi-host HSM custody is out of scope.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_fail AVTR-E2E-001 'FG_BIN must point to an executable prebuilt fg binary' "FG_BIN=${FG_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
FG_MCP_BIN="${FG_MCP_BIN:-$(dirname "$FG_BIN")/fg-mcp}"
if [[ ! -x "$FG_MCP_BIN" ]]; then
  fge_fail AVTR-E2E-001 'FG_MCP_BIN must point to an executable prebuilt fg-mcp binary' "FG_MCP_BIN=${FG_MCP_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
fge_pass AVTR-E2E-001 'FG_BIN and FG_MCP_BIN name executable prebuilt binaries'

if ! command -v python3 >/dev/null 2>&1; then
  fge_fail AVTR-E2E-002 'missing required tool: python3'
  fge_phase teardown
  exit 1
fi
fge_pass AVTR-E2E-002 'python3 is available'

WORK="$(fge_tempdir agent-verifier-trust-root)"
NDJSON_REL="agent_verifier_trust_root_steps.ndjson"
SUMMARY_REL="agent_verifier_trust_root_summary.json"
DRIVER_REL="agent_verifier_trust_root_driver.log"
NDJSON_LOG="$FGE_ARTIFACT_DIR/$NDJSON_REL"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/$SUMMARY_REL"
DRIVER_LOG="$FGE_ARTIFACT_DIR/$DRIVER_REL"
REPO_SHA="${FGE_REVISION:-unknown}"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
FG_MCP_BIN="$FG_MCP_BIN" \
WORK="$WORK" \
NDJSON_LOG="$NDJSON_LOG" \
SUMMARY_JSON="$SUMMARY_JSON" \
REPO_SHA="$REPO_SHA" \
python3 "$ROOT/scripts/e2e/helpers/agent_verifier_trust_root.py" >"$DRIVER_LOG" 2>&1
DRIVER_RC=$?
set -e

fge_phase assert
if [[ "$DRIVER_RC" -ne 0 ]]; then
  fge_fail AVTR-E2E-003 "agent_verifier_trust_root helper failed (exit $DRIVER_RC)" "$(tail -n 60 "$DRIVER_LOG")"
  fge_phase teardown
  exit 1
fi
fge_pass AVTR-E2E-003 'dual-hash agent_verifier_trust_root helper exited 0'

check_summary() {
  local id="$1" key="$2" desc="$3"
  fge_assert_cmd "$id" "$desc" python3 -c '
import json, sys
obj = json.load(open(sys.argv[1], "r", encoding="utf-8"))
if obj.get(sys.argv[2]) is not True:
    print("failed check:", sys.argv[2], "got:", obj.get(sys.argv[2]), file=sys.stderr)
    sys.exit(1)
' "$SUMMARY_JSON" "$key"
}

check_summary AVTR-E2E-004 ac1_attack_refused 'AC1 undeclared key + forged passing manifest for failing workflow refused in SHA-1 & SHA-256'
check_summary AVTR-E2E-005 ac2_enrolled_twin_publishes 'AC2 enrolled verifier key + node-produced check receipt publishes on CLI and MCP'
check_summary AVTR-E2E-006 ac3_individual_refusals 'AC3 unenrolled, revoked, producer, sponsor, missing-key, expired, and altered-manifest refusals verified'
check_summary AVTR-E2E-007 ac4_revoke_between_sign_and_publish 'AC4 revoking enrolled verifier key between signing and publication refused'
check_summary AVTR-E2E-008 ac5_cli_mcp_parity 'AC5 fg CLI and fg-mcp produce identical verdicts for every tested input'
check_summary AVTR-E2E-009 ac9_autonomous_and_protection_exit 'AC9 autonomous merge refuses caller policy/check/seed flags and branch protection exits non-zero'
check_summary AVTR-E2E-010 ndjson_log_redacted_and_complete 'NDJSON step log records deciding_key and deciding_rule with zero secrets or repository IDs'

[[ -f "$NDJSON_LOG" ]] && fge_artifact "$NDJSON_REL" agent-verifier-trust-root-steps-ndjson
[[ -f "$SUMMARY_JSON" ]] && fge_artifact "$SUMMARY_REL" agent-verifier-trust-root-summary
[[ -f "$DRIVER_LOG" ]] && fge_artifact "$DRIVER_REL" agent-verifier-trust-root-driver-log
fge_phase teardown
