#!/usr/bin/env bash
# e2e: Real-binary dual-hash (SHA-1 & SHA-256) proof that foreign evidence is
# cryptographically bound to its typed commit subject, signer max rank,
# authority-clock age, and supersession (`frankengit-evidence-bound-to-commit-8d3np`).
#
# Drives ONLY the prebuilt `fg` binary ($FG_BIN) and pinned stock `git`
# ($GIT_ORACLE_BIN) on loopback HTTP. Logs one NDJSON record per step with
# sha, fg_digest, object_format, input, expected, actual, exit_code, and
# elapsed_ms, with zero secrets or repository IDs in any log line.

set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init evidence-bound-to-commit
fge_kind e2e-binary
fge_context bead frankengit-evidence-bound-to-commit-8d3np
fge_context evidence_class e2e_security_evidence_bound_to_commit
fge_context non_claim 'Single-node loopback proof in SHA-1 and SHA-256 through prebuilt FG_BIN and pinned stock git. Proves typed subject binding, candidate vs dependency separation, squash same-tree opt-in, signer rank caps, authority-clock expiry, lost-reply retry across expiry, weaker supersession, and policy author history; multi-region federation is out of scope.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_fail EBC-E2E-001 'FG_BIN must point to an executable prebuilt fg binary' "FG_BIN=${FG_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
fge_pass EBC-E2E-001 'FG_BIN names an executable prebuilt fg binary'

if ! command -v python3 >/dev/null 2>&1; then
  fge_fail EBC-E2E-002 "missing required tool: python3"
  fge_phase teardown
  exit 1
fi
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_pass EBC-E2E-002 'python3 and pinned stock git are available'

WORK="$(fge_tempdir evidence-bound-to-commit)"
NDJSON_LOG="$WORK/steps.ndjson"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"
REPO_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
GIT_ORACLE_BIN="$GIT_ORACLE_BIN" \
WORK="$WORK" \
NDJSON_LOG="$NDJSON_LOG" \
SUMMARY_JSON="$SUMMARY_JSON" \
REPO_SHA="$REPO_SHA" \
python3 "$ROOT/scripts/e2e/helpers/evidence_bound_to_commit.py" >"$DRIVER_LOG" 2>&1
DRIVER_RC=$?
set -e

fge_phase assert
if [[ "$DRIVER_RC" -ne 0 ]]; then
  fge_fail EBC-E2E-003 "evidence_bound_to_commit helper failed (exit $DRIVER_RC)" "$(tail -n 60 "$DRIVER_LOG")"
  fge_phase teardown
  exit 1
fi
fge_pass EBC-E2E-003 'dual-hash evidence_bound_to_commit helper exited 0'

check_summary() {
  local id="$1" key="$2" desc="$3"
  fge_assert_cmd "$id" "$desc" python3 -c '
import json, sys
obj = json.load(open(sys.argv[1], "r", encoding="utf-8"))
if obj.get(sys.argv[2]) is not True:
    print("failed check:", sys.argv[2], "got:", obj.get(sys.argv[2]), file=sys.stderr)
    sys.exit(1)
' "$SUMMARY_JSON" "$key"
}

check_summary EBC-E2E-004 old_commit_refused_merge_and_push 'old-commit evidence refused on newer merge and live git push with permitted twins (SHA-1 & SHA-256)'
check_summary EBC-E2E-005 wrong_repo_and_over_cap_refused 'wrong-incarnation and over-cap signer rank refused with permitted twins'
check_summary EBC-E2E-006 source_push_invalidates_evidence 'push to source branch invalidates prior evidence until new evidence arrives'
check_summary EBC-E2E-007 squash_same_tree_enforced 'squash accepted with candidate-same-tree and refused without it'
check_summary EBC-E2E-008 expired_and_lost_reply_retry 'expired evidence refused while lost-reply retry returns first committed decision'
check_summary EBC-E2E-009 dependency_vs_candidate_isolated 'dependency record accepted by dependency rule and refused by candidate rule'
check_summary EBC-E2E-010 weaker_superseder_invalidates 'weaker superseding record makes rule unsatisfied'
check_summary EBC-E2E-011 policy_history_records_authors 'policy revisions record exact authenticated authors in history'
check_summary EBC-E2E-012 ndjson_log_redacted_and_complete 'NDJSON step log has required fields and contains zero secrets or repository IDs'

fge_artifact "$NDJSON_LOG" evidence-bound-to-commit-steps-ndjson
fge_artifact "$SUMMARY_JSON" evidence-bound-to-commit-summary
fge_artifact "$DRIVER_LOG" evidence-bound-to-commit-driver-log
fge_phase teardown
