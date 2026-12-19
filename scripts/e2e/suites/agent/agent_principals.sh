#!/usr/bin/env bash
set -euo pipefail

# Discovered real-binary E2E suite for first-class agent principals
# (frankengit-root-doctrine-x2mv.4.34):
# - AC1: Scoped agent credential (repo R, refs/heads/agent/*) creates/publishes
#   branches and opens PRs over both fg serve-http and fg mcp; refused on
#   refs/heads/main (publish + PR open) and on a second repository R2.
# - AC2: Protection policy requiring human approval on agent-authored PRs
#   refuses agent-only approvals and admits human approval; PrincipalKind::Agent
#   ref-policy (`actor.kind == agent`) admits refs/heads/agent/** and refuses main.
# - AC3: Revocation takes effect immediately on the next HTTP and MCP requests.
# - AC4: `fg outcome` CLI shows the agent principal and its sponsor for every
#   agent write (committed and refused).

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init agent-principals
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context suite agent-principals
fge_context bead frankengit-root-doctrine-x2mv.4.34

[[ -n "${FG_BIN:-}" && -x "$FG_BIN" ]] || {
    echo 'native prebuilt FG_BIN required' >&2
    exit 2
}
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context python "$(python3 --version 2>&1)"
fge_context evidence_class real_binary_http_mcp_cli
fge_context non_claim "Drives prebuilt fg binary across fg serve-http, fg mcp, fg agent-credential, fg protection, fg pr, fg merge, and fg outcome on persisted SHA-1 and SHA-256 nodes; concurrent multi-threaded revocation race is covered by crates/fgit-node/tests/agent_principals.rs."

WORK="$(fge_tempdir agent-principals)"
SUMMARY="$WORK/summary.json"

fge_phase action
campaign_exit=0
fge_run_timeout 480 AGENT-PRINCIPALS-001 \
    python3 "$E2E_ROOT/helpers/agent_principals.py" \
        --fg "$FG_BIN" \
        --work "$WORK/campaign" \
        --summary "$SUMMARY" || campaign_exit=$?

fge_phase assert
fge_assert_exit AGENT-PRINCIPALS-EXIT 0 "$campaign_exit"
if [[ "$campaign_exit" -eq 0 && -f "$SUMMARY" ]]; then
    fge_artifact "$SUMMARY" agent_principals_summary
    for fmt in sha1 sha256; do
        for ac in AC1 AC2 AC3 AC4; do
            status="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["formats"][sys.argv[2]][sys.argv[3]]["status"])' "$SUMMARY" "$fmt" "$ac")"
            fge_assert_eq "AGENT-PRINCIPALS-${fmt}-${ac}" "pass" "$status"
        done
    done
fi
