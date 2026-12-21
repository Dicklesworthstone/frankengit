#!/usr/bin/env bash
# Root entrypoint for FG-096c (frankengit-fg096c-mcp-evidence-w2xl) MCP cancel/retry campaign.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "${SCRIPT_DIR}/suites/mcp/mcp_cancel_retry.sh" "$@"
