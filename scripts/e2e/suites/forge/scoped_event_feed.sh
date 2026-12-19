#!/usr/bin/env bash
# e2e: canonical event frame parity, scoped disclosure and append-stable restart
# through prebuilt fg events, fg mcp, and fg serve-http. Bead: x2mv.4.35.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init scoped-event-feed
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.35
fge_context evidence_class real_binary_http_stdio_cli
fge_context non_claim 'Native 24-event issue fixture in SHA-1/SHA-256 with multi-page pinned walks and successor resume (exact-head index hit/extension counts unit-covered in fgit-node::treefs_workspace::events::tests::cache); PR hidden-ref policy is unit-covered. Not full forge history, browser or TLS evidence.'
fge_phase setup
if [ -z "${FG_BIN:-}" ] || [ ! -x "$FG_BIN" ]; then
    fge_skip EVENT-FEED-001 'FG_BIN must identify a prebuilt native fg; no implicit build or substitute is allowed'
    exit 0
fi
if ! command -v python3 >/dev/null; then
    fge_skip EVENT-FEED-001 'Python 3 is absent; the real HTTP/MCP client cannot run'
    exit 0
fi
fge_context python "$(python3 --version 2>&1)"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir scoped-event-feed)"
SUMMARY="$WORK/summary.json"
fge_phase action
fge_run_timeout 900 campaign python3 "$E2E_ROOT/scoped_events_smoke.py" \
    --fg "$FG_BIN" --work "$WORK/campaign" --summary "$SUMMARY" || true
fge_assert_exit EVENT-FEED-001 0 "$FGE_LAST_EXIT" 'actual fg commands, HTTP and MCP requests completed with owned children drained'
fge_phase assert
fact() {
    python3 - "$SUMMARY" "$@" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as source:
        summary = json.load(source)
    result = summary.get("complete") is True and all(summary.get("facts", {}).get(key) is True for key in sys.argv[2:])
except (OSError, ValueError) as error:
    print(f"event feed summary unavailable: {error}", file=sys.stderr)
    result = False
print(str(result).lower())
PY
}
fge_assert_eq EVENT-FEED-002 true "$(fact sha1_parity_scopes_bounds)" 'SHA-1 canonical frame parity; independent read scopes; typed refusal and permitted twins'
fge_assert_eq EVENT-FEED-003 true "$(fact sha256_parity_scopes_bounds)" 'SHA-256 canonical frame parity; independent read scopes; typed refusal and permitted twins'
fge_assert_eq EVENT-FEED-004 true "$(fact sha1_restart_append_drain sha1_bounded_wait)" 'SHA-1 cursors survive reopen; bounded waits observe append and refuse moved pins; services drain'
fge_assert_eq EVENT-FEED-005 true "$(fact sha256_restart_append_drain sha256_bounded_wait)" 'SHA-256 cursors survive reopen; bounded waits observe append and refuse moved pins; services drain'
fge_assert_eq EVENT-FEED-006 true "$(fact sha1_multipage_indexed_resume)" 'SHA-1 24-event multi-page pinned HTTP/MCP parity, old-cursor successor resume, and scoped pulls-only walk'
fge_assert_eq EVENT-FEED-007 true "$(fact sha256_multipage_indexed_resume)" 'SHA-256 24-event multi-page pinned HTTP/MCP parity, old-cursor successor resume, and scoped pulls-only walk'
if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" event-feed-summary; fi
if [ -f "$WORK/campaign/commands.jsonl" ]; then fge_artifact "$WORK/campaign/commands.jsonl" native-command-journal; fi
fge_note replay "$(fge_replay_command)"
