#!/usr/bin/env bash
# Live binary E2E suite for frankengit-rtqa / frankengit-audit-agent-execution-p7sa:
# Executes real prebuilt `fg` and `fg-mcp` binaries over JSON-RPC stdio across
# SHA-1 and SHA-256 (live 10-component situation, 2-stage external Ed25519
# verifier attestation, monotonic capability revocation refusal paired with
# permitted twin, fresh-process recovery without re-execution, and SIGTERM
# clean drain), plus runs the 6-stage crash-recovery and MCP contract suites.
# Zero source-file grep checks.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init suites-agent-execution_orchestrator
fge_cargo_target
fge_kind e2e-binary
fge_context bead "frankengit-rtqa"
fge_context helper_runtime "python3"
fge_context profile "frankengit-agent-execution-trusted-local-v1"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Trusted-local host execution profile; hostile-code sandboxing remains separate from this proof."

HELPER="$REPO_ROOT/scripts/e2e/helpers/execution_orchestrator_e2e.py"
WORK_DIR="$(fge_tempdir rtqa-exec)"
REPORT_JSON="$WORK_DIR/execution_orchestrator_report.json"

fge_phase setup
fge_assert_cmd RTQA-SETUP-001 "execution_orchestrator_e2e helper exists" \
  test -f "$HELPER"

FG_BIN="${FG_BIN:-}"
FG_MCP_BIN="${FG_MCP_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/debug/fg" ]]; then
  FG_BIN="$CARGO_TARGET_DIR/debug/fg"
fi
if [[ -z "$FG_MCP_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/debug/fg-mcp" ]]; then
  FG_MCP_BIN="$CARGO_TARGET_DIR/debug/fg-mcp"
fi

if [[ -z "$FG_BIN" || ! -x "$FG_BIN" || -z "$FG_MCP_BIN" || ! -x "$FG_MCP_BIN" ]]; then
  fge_assert_cmd RTQA-SETUP-002 "Build fg and fg-mcp binaries" \
    cargo build --offline --locked -p fgit-cli --bin fg --bin fg-mcp
  FG_BIN="${FG_BIN:-$CARGO_TARGET_DIR/debug/fg}"
  FG_MCP_BIN="${FG_MCP_BIN:-$CARGO_TARGET_DIR/debug/fg-mcp}"
fi

fge_assert_cmd RTQA-SETUP-003 "Prebuilt fg and fg-mcp binaries are executable" \
  bash -c 'test -x "$1" && test -x "$2"' _ "$FG_BIN" "$FG_MCP_BIN"

fge_phase action
fge_run_timeout 240 live-mcp-e2e \
  python3 "$HELPER" \
    --fg "$FG_BIN" \
    --fg-mcp "$FG_MCP_BIN" \
    --work-dir "$WORK_DIR/live" \
    --report-out "$REPORT_JSON" || true
fge_assert_exit RTQA-E2E-001 0 "$FGE_LAST_EXIT" \
  "Live fg + fg-mcp JSON-RPC stdio E2E (situation, 2-stage external Ed25519 execute-ecc, revocation refusal + permitted twin, fresh recover-ecc, SIGTERM drain in SHA-1 & SHA-256)"

fge_artifact "$REPORT_JSON" json

fge_run_timeout 300 crash-stages-suite \
  cargo test --offline --locked -p fgit-node --test agent_crash_stages -- --nocapture || true
fge_assert_exit RTQA-CRASH-001 0 "$FGE_LAST_EXIT" \
  "Complete 6-stage crash-recovery matrix in SHA-1 & SHA-256 (fgit-node --test agent_crash_stages)"

fge_run_timeout 300 mcp-orchestrator-suite \
  cargo test --offline --locked -p fgit-cli --test mcp_agent_orchestrator -- --nocapture || true
fge_assert_exit RTQA-MCP-001 0 "$FGE_LAST_EXIT" \
  "MCP agent orchestrator contract suite in SHA-1 & SHA-256 (fgit-cli --test mcp_agent_orchestrator)"

fge_phase assert
fge_assert_cmd RTQA-ASSERT-001 "Structured report confirms SHA-1 & SHA-256 pass with zero orphans and zero outstanding obligations" \
  python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
assert r["passed"] is True
assert r["orphans"] == []
assert r["obligations_outstanding"] == 0
fmts = {f["format"] for f in r["formats"]}
assert fmts == {"sha1", "sha256"}, fmts
for f in r["formats"]:
    assert f["obligations_outstanding"] == 0
    assert f["orphans"] == []
    assert f["published_commit"] != f["seed_commit"]
' "$REPORT_JSON"
