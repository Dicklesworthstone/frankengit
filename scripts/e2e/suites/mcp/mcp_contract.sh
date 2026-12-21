#!/usr/bin/env bash
# FG-096c (frankengit-fg096c-mcp-evidence-w2xl): Live MCP contract & parity suite.
#
# Drives the real `fg mcp` binary with two independent protocol clients
# (InteractiveStdioMcpClient + RawTranscriptOracle) across SHA-1 and SHA-256:
# - 1-for-1 registry parity across all Active + Unsupported tools
# - Handshake, version negotiation, batch/malformed/duplicate-ID/cursor refusals
# - Pagination, snapshot watermarks, core read/write/outcome tools
# - Observational equivalence against `fg outcome`
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init suites-mcp-mcp_contract
fge_context helper_runtime python3
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-fg096c-mcp-evidence-w2xl
fge_context gate g5
fge_context mcp_protocol_version 2025-06-18
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"

fge_phase setup
fg_target_dir="${CARGO_TARGET_DIR}"
if [ -n "${FG_BIN:-}" ] && [ -x "${FG_BIN}" ]; then
  fge_context fg_bin supplied
elif [ -x "$fg_target_dir/debug/fg" ]; then
  FG_BIN="$fg_target_dir/debug/fg"
  fge_context fg_bin target_cached
else
  fge_run_ok fg-build env TMPDIR="${TMPDIR:-/data/tmp}" CARGO_TARGET_DIR="$fg_target_dir" \
    cargo build --locked -p fgit-cli --bin fg
  FG_BIN="$fg_target_dir/debug/fg"
fi

work="$(fge_tempdir mcp_contract)"
ndjson_file="$work/mcp_contract.ndjson"
artifacts_dir="$work/artifacts"
mkdir -p "$artifacts_dir"
chmod 700 "$artifacts_dir"

fge_phase action
fge_capture mcp-contract-driver \
  python3 -B "$E2E_ROOT/helpers/mcp_campaign_driver.py" contract \
    --fg-bin "$FG_BIN" \
    --repo-root "$REPO_ROOT" \
    --ndjson "$ndjson_file" \
    --artifacts-dir "$artifacts_dir" || true
driver_exit=$FGE_LAST_EXIT
driver_stdout=$(<"$FGE_LAST_STDOUT_FILE")

if [ -f "$ndjson_file" ]; then
  cp "$ndjson_file" "$(fge_artifact_path mcp_contract.ndjson)"
  chmod 600 "$(fge_artifact_path mcp_contract.ndjson)"
  fge_artifact mcp_contract.ndjson ndjson
fi
for f in "$artifacts_dir"/*.ndjson; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  cp "$f" "$(fge_artifact_path "$base")"
  chmod 600 "$(fge_artifact_path "$base")"
  fge_artifact "$base" ndjson
done

fge_phase assert
fge_assert_eq "FG096C-CONTRACT-EXIT" "0" "$driver_exit" "mcp_contract live driver exited 0"
fge_assert_contains "FG096C-CONTRACT-OK" "$driver_stdout" '"ok":true' "mcp_contract summary ok:true"
fge_assert_contains "FG096C-CONTRACT-NO-FAIL" "$driver_stdout" '"failed":0' "mcp_contract failed:0"
fge_assert_contains "FG096C-CONTRACT-NO-UNSUP" "$driver_stdout" '"unsupported":0' "mcp_contract unsupported:0"
fge_assert_contains "FG096C-CONTRACT-NO-SKIP" "$driver_stdout" '"skipped":0' "mcp_contract skipped:0"
