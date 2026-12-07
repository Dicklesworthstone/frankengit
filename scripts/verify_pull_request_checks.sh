#!/usr/bin/env bash
# Canonical workflow observations on pull requests (frankengit-root-doctrine-x2mv.4.12):
# selection, persistence, publication, and HTTP, CLI, MCP and browser reads.
# Repository-owned so a dispatch manifest delegates here (AGENTS.md section 12).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
run_cargo() {
  local subcommand="$1"
  shift
  if [[ -n "${CARGO_BUILD_JOBS:-}" ]]; then
    cargo "$subcommand" --jobs "$CARGO_BUILD_JOBS" "$@"
  else
    cargo "$subcommand" "$@"
  fi
}
git rev-parse HEAD
rustc -Vv
run_cargo check --locked -p fgit-cli --all-targets
run_cargo test --locked -p fgit-admission --lib workflow_checks::read::tests
run_cargo test --locked -p fgit-node --lib actual_publication_survives_reopen_with_exact_evidence_and_no_branch_or_policy_change
run_cargo test --locked -p fgit-node --lib pull_request_checks
run_cargo test --locked -p fgit-node --lib saved_check_record
run_cargo test --locked -p fgit-cli --bin fg workflow_command::publish::tests
run_cargo test --locked -p fgit-cli --test workflow_publication
run_cargo test --locked -p fgit-node --lib smart_http::server::pulls::checks
run_cargo test --locked -p fgit-node --test pull_request_checks_http
run_cargo test --locked -p fgit-cli --bin fg checks
run_cargo test --locked -p fgit-cli --lib mcp::backend::checks
run_cargo test --locked -p fgit-cli --lib mcp::backend::integration_tests
run_cargo test --locked -p fgit-cli --test native_pull_request_smoke
node --test tests/browser/pulls-checks*.test.mjs
