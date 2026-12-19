#!/usr/bin/env bash
# e2e: PR workflow gaps (AC1-AC4): reopen, conversation/line comments in fg at,
# squash/ff byte-identical vs upstream git + strategy policy twins, diff-unchanged
# approval survival vs changed-diff/default twins, and 2-of-3 quorum + path ownership.
# Bead: frankengit-root-doctrine-x2mv.4.20.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init forge-pr-workflow-gaps
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.20
fge_context evidence_class real_binary_cli_and_git_differential
fge_phase setup
if [ -z "${FG_BIN:-}" ] || [ ! -x "$FG_BIN" ]; then
    fge_skip PR-WORKFLOW-001 'FG_BIN must identify a prebuilt native fg; no implicit build or substitute is allowed'
    exit 0
fi
if ! command -v python3 >/dev/null || ! command -v git >/dev/null; then
    fge_skip PR-WORKFLOW-001 'Python 3 and upstream git client are required'
    exit 0
fi
GIT_VERSION="$("$GIT_ORACLE_BIN" --version 2>&1)"
fge_context python "$(python3 --version 2>&1)"
fge_context git_client "$GIT_VERSION"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"
fge_context non_claim 'Drives prebuilt fg CLI against persisted nodes and compares squash/fast-forward commit/tree OIDs against host git client in SHA-1/SHA-256. HTTP/MCP protection round-trips and browser intent proofs are covered by fgit-node/fgit-cli/node --test suites; TLS and hosted deployment are out of scope.'
WORK="$(fge_tempdir forge-pr-workflow-gaps)"
SUMMARY="$WORK/summary.json"
fge_phase action
fge_run_timeout 600 campaign python3 "$E2E_ROOT/pr_workflow_gaps_smoke.py" \
    --fg "$FG_BIN" --work "$WORK/campaign" --summary "$SUMMARY" --git "$GIT_ORACLE_BIN" || true
fge_assert_exit PR-WORKFLOW-001 0 "$FGE_LAST_EXIT" 'real fg binary PR workflow gaps campaign (AC1-AC4) completed'
fge_phase assert
fact() {
    python3 - "$SUMMARY" "$@" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as source:
        summary = json.load(source)
    result = summary.get("complete") is True and all(summary.get("facts", {}).get(key) is True for key in sys.argv[2:])
except (OSError, ValueError) as error:
    print(f"pr workflow gaps summary unavailable: {error}", file=sys.stderr)
    result = False
print(str(result).lower())
PY
}
for format in sha1 sha256; do
    fge_assert_eq "PR-WORKFLOW-$format-AC1" true "$(fact "${format}_ac1_reopen_comments_and_fg_at")" "$format AC1: reopen, plain comment, and line-anchored comment survive restart and appear in fg at"
    fge_assert_eq "PR-WORKFLOW-$format-AC2" true "$(fact "${format}_ac2_squash_and_ff_match_git_and_policy_twins")" "$format AC2: squash and fast-forward match git output with strategy refusal and permitted twins"
    fge_assert_eq "PR-WORKFLOW-$format-AC3" true "$(fact "${format}_ac3_approval_survival_unchanged_changed_and_default")" "$format AC3: diff-unchanged approval survival admits unchanged diff and refuses changed diff and default twin"
    fge_assert_eq "PR-WORKFLOW-$format-AC4" true "$(fact "${format}_ac4_quorum_and_path_ownership_twins")" "$format AC4: 2-of-3 quorum and path-ownership policies refuse under-approved and admit approved twins"
done
if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" pr-workflow-gaps-summary; fi
if [ -f "$WORK/campaign/commands.jsonl" ]; then fge_artifact "$WORK/campaign/commands.jsonl" pr-workflow-gaps-command-journal; fi
fge_note replay "$(fge_replay_command)"
fge_phase teardown
