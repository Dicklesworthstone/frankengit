#!/usr/bin/env bash
set -euo pipefail

# Solo-maintainer and policy-governed merge E2E suite
# (`frankengit-solo-maintainer-merge-wupkt`):
# Drives real `fg`, `fg-mcp`, real Node browser client (`pulls.mjs`), and pinned
# stock `git` across SHA-1 and SHA-256, logging redacted NDJSON.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init solo-maintainer-merge
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context suite solo_maintainer_merge
fge_context bead frankengit-solo-maintainer-merge-wupkt
fge_context object_formats "sha1,sha256"
fge_context transports "http,browser,mcp"
fge_context non_claim "One single-node loopback instance; covers merge-commit, squash, and rebase under unprotected and protected branch rules with no hosted IdP claim."

fge_phase setup
FG_BIN_RESOLVED="${FG_BIN:-}"
FG_MCP_RESOLVED="${FG_MCP_BIN:-$(dirname "${FG_BIN_RESOLVED:-/nonexistent}")/fg-mcp}"
NODE_BIN_RESOLVED="${FGE_NODE:-$(command -v node || true)}"

fge_assert_cmd SOLO-001 'FG_BIN names an executable fg binary' \
  test -n "$FG_BIN_RESOLVED" -a -x "$FG_BIN_RESOLVED"
fge_assert_cmd SOLO-002 'FG_MCP_BIN names an executable fg-mcp binary' \
  test -n "$FG_MCP_RESOLVED" -a -x "$FG_MCP_RESOLVED"
check_solo_tools() {
  command -v python3 >/dev/null &&
    test -x "$NODE_BIN_RESOLVED" &&
    test -x "$GIT_ORACLE_BIN"
}

fge_assert_cmd SOLO-003 'python3, node, and pinned git-2.54.0 oracle are available' \
  check_solo_tools

fge_context fg_digest "$(fge_digest_file "$FG_BIN_RESOLVED")"
fge_context fg_mcp_digest "$(fge_digest_file "$FG_MCP_RESOLVED")"

WORK="$(fge_tempdir solo-maintainer-merge)"
NDJSON_REL="solo_maintainer_merge.ndjson"
SUMMARY_REL="solo_maintainer_merge.summary.json"
NDJSON_LOG="$(fge_artifact_path "$NDJSON_REL")"
SUMMARY_JSON="$(fge_artifact_path "$SUMMARY_REL")"
REPO_SHA="${FGE_REVISION:-unknown}"

: >"$NDJSON_LOG"

fge_phase action
set +e
fge_run_timeout 240 solo-maintainer-merge-driver \
  env PYTHONDONTWRITEBYTECODE=1 \
    FG_BIN="$FG_BIN_RESOLVED" \
    FG_MCP_BIN="$FG_MCP_RESOLVED" \
    GIT_BIN="$GIT_ORACLE_BIN" \
    NODE_BIN="$NODE_BIN_RESOLVED" \
    WORK="$WORK" \
    NDJSON_LOG="$NDJSON_LOG" \
    SUMMARY_JSON="$SUMMARY_JSON" \
    REPO_SHA="$REPO_SHA" \
    python3 -IB "$ROOT/scripts/e2e/helpers/solo_maintainer_merge.py"
DRIVER_RC=$?
set -e

if [[ -f "$NDJSON_LOG" ]]; then
  fge_artifact "$NDJSON_REL" solo_maintainer_merge_ndjson
fi
if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$SUMMARY_REL" solo_maintainer_merge_summary
fi

fge_phase assert
fge_assert_exit SOLO-004 0 "$DRIVER_RC" \
  'dual-hash HTTP, browser, and MCP solo-maintainer merge checks passed'
fge_assert_file SOLO-005 "$SUMMARY_JSON" 'solo_maintainer_merge.summary.json emitted'
fge_assert_file SOLO-006 "$NDJSON_LOG" 'solo_maintainer_merge.ndjson emitted'

if [[ -f "$SUMMARY_JSON" ]]; then
  set +e
  SUMMARY_OUT="$(python3 - "$SUMMARY_JSON" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1], encoding="utf-8"))
failed = [k for k, v in summary.items() if not v]
if failed:
    raise SystemExit(f"solo_maintainer_merge checks failed: {failed}")
print("solo_maintainer_merge: ALL_PASS", json.dumps(summary, sort_keys=True))
PY
)"
  SUMMARY_RC=$?
  set -e
  fge_assert_exit SOLO-007 0 "$SUMMARY_RC" "${SUMMARY_OUT:-summary assertion passed}"
fi

fge_phase teardown
fge_note solo-maintainer-merge-complete 'Completed dual-hash solo-maintainer merge E2E suite.'
