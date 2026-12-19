#!/usr/bin/env bash
# End-to-end verification suite for frankengit-audit-agent-execution-p7sa:
# Executes and recovers a real persisted trusted-local agent run through the
# live 10-component situation collector, capability/revocation checks, TreeFS
# workspace, durable broker journal, real bounded workflow runner, verifiable
# ECC assembly, and ordinary authority CAS publication, plus CLI/MCP consumers.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init suites-agent-execution_orchestrator
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead "frankengit-audit-agent-execution-p7sa"
fge_context profile "frankengit-agent-execution-trusted-local-v1"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Trusted-local host execution profile; hostile-code sandboxing remains separate from this proof."

fge_phase setup
fge_assert_cmd P7SA-SETUP-001 "agent_execution module exists in fgit-node" \
  test -f "$REPO_ROOT/crates/fgit-node/src/agent_execution.rs"
fge_assert_cmd P7SA-SETUP-002 "agent_execution_orchestrator integration suite exists" \
  test -f "$REPO_ROOT/crates/fgit-node/tests/agent_execution_orchestrator.rs"
fge_assert_cmd P7SA-SETUP-003 "public CLI execution consumer exists in fgit-cli" \
  test -f "$REPO_ROOT/crates/fgit-cli/src/agent_tasks/native/execution.rs"

fge_phase action
fge_assert_cmd P7SA-AC1-AC5 "Run fgit-node agent_execution_orchestrator integration suite (SHA-1 & SHA-256)" \
  env TMPDIR="${TMPDIR:-/data/tmp}" TEMP="${TEMP:-/data/tmp}" TMP="${TMP:-/data/tmp}" \
  cargo test --locked -p fgit-node --test agent_execution_orchestrator -- --nocapture

fge_phase assert
fge_assert_cmd P7SA-CLI-WIRE "Public CLI wires execute-ecc, recover-ecc, and live 10-component situation" \
  bash -c 'grep -q "execute_agent_run_trusted_local_in" "$1" && grep -q "recover_agent_execution_in" "$1" && grep -q "collect_agent_situation_in" "$2"' _ \
    "$REPO_ROOT/crates/fgit-cli/src/agent_tasks/native/execution.rs" \
    "$REPO_ROOT/crates/fgit-cli/src/agent_tasks/native/situation.rs"
