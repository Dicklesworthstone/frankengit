#!/usr/bin/env bash
# Root entrypoint for FG-096c (frankengit-fg096c-mcp-evidence-w2xl) MCP security campaign.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "${SCRIPT_DIR}/suites/mcp/mcp_security.sh" "$@"
