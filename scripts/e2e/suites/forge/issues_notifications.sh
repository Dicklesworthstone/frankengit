#!/usr/bin/env bash
# e2e: FG-045 issues, discussions, typed cross-references, fgit-doc anchors, inbox rebuilds, and schema evolution.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init native-issues-notifications
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg045-issues-notifications-n70
fge_phase setup
fge_assert_cmd FG045-PREBUILT 'FG_BIN names the prebuilt native fg' test -x "${FG_BIN:-}"
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    fge_die 'FG_BIN must name the prebuilt native fg'
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir native-issues-notifications)"
fge_phase action
fge_run_timeout 600 FG045-CAMPAIGN python3 "$E2E_ROOT/helpers/issues_notifications.py" --fg "$FG_BIN" --work "$WORK" || true
fge_assert_exit FG045-EXIT 0 "$FGE_LAST_EXIT"
fge_phase assert
fge_assert_file FG045-RESULTS "$WORK/results.json"
if [[ -f "$WORK/results.json" ]]; then
    fge_artifact "$WORK/results.json" native_issues_notifications_results
fi
for format in sha1 sha256; do
    for criterion in ISSUE-LIFECYCLE TYPED-CROSS-REFS DOC-ANCHORED-COMMENT \
        DISCUSSION-ISOLATION INBOX-PREFS-AND-REBUILD SCHEMA-EVOLUTION-UPCAST; do
        fge_assert_cmd "FG045-$format-$criterion" "native $format $criterion" \
            python3 -c 'import json,sys; rows=json.load(open(sys.argv[1])); row=next(r for r in rows if r["format"] == sys.argv[2]); assert row["result"] == "passed" and sys.argv[3] in row["checks"]' \
            "$WORK/results.json" "$format" "$criterion"
    done
done
