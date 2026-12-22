#!/usr/bin/env bash
set -euo pipefail

# Solo-maintainer and policy-governed merge E2E suite
# (`frankengit-solo-maintainer-merge-wupkt`):
# Drives real `fg`, `fg-mcp`, real Node browser client (`pulls.mjs`), and stock
# `git` across SHA-1 and SHA-256, logging redacted NDJSON.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init solo_maintainer_merge
fge_require_tool python3
fge_require_tool git
fge_require_tool node
fge_require_fg

FG_BIN_RESOLVED="${FG_BIN:-}"
if [ -z "$FG_BIN_RESOLVED" ] || [ ! -x "$FG_BIN_RESOLVED" ]; then
    fge_fail "FG_BIN must point to an executable fg binary"
fi
FG_MCP_RESOLVED="${FG_MCP_BIN:-$(dirname "$FG_BIN_RESOLVED")/fg-mcp}"
if [ ! -x "$FG_MCP_RESOLVED" ]; then
    fge_fail "FG_MCP_BIN ($FG_MCP_RESOLVED) must point to an executable fg-mcp binary"
fi

fge_context suite solo_maintainer_merge
fge_context bead frankengit-solo-maintainer-merge-wupkt
fge_context object_formats "sha1,sha256"
fge_context transports "http,browser,mcp"
fge_context non_claim "One single-node loopback instance; covers merge-commit, squash, and rebase under unprotected and protected branch rules with no hosted IdP claim."

WORK="$(fge_mktemp_dir solo_maintainer_merge)"
NDJSON_LOG="$FGE_ARTIFACT_DIR/solo_maintainer_merge.ndjson"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/solo_maintainer_merge.summary.json"
REPO_SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"

: >"$NDJSON_LOG"

FG_BIN="$FG_BIN_RESOLVED" \
FG_MCP_BIN="$FG_MCP_RESOLVED" \
GIT_BIN="$(command -v git)" \
NODE_BIN="$(command -v node)" \
WORK="$WORK" \
NDJSON_LOG="$NDJSON_LOG" \
SUMMARY_JSON="$SUMMARY_JSON" \
REPO_SHA="$REPO_SHA" \
fge_run solo_maintainer_merge_driver python3 "$ROOT/scripts/e2e/helpers/solo_maintainer_merge.py"

fge_artifact solo_maintainer_merge.ndjson
fge_artifact solo_maintainer_merge.summary.json

python3 - "$SUMMARY_JSON" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1], encoding="utf-8"))
failed = [k for k, v in summary.items() if not v]
if failed:
    raise SystemExit(f"solo_maintainer_merge checks failed: {failed}")
print("solo_maintainer_merge: ALL_PASS", json.dumps(summary, sort_keys=True))
PY

fge_finish
