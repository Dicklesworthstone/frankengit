#!/usr/bin/env bash
# e2e: Dual-hash (SHA-1 & SHA-256) real-binary + stock-Git proof for canonical
# hidden-ref policies (`fg hidden-refs show|set`) across HTTP, SSH, and git://,
# protocols v0/v1/v2, live reload without restart, push indistinguishability,
# and branch-protection coexistence (`frankengit-hidden-refs-no-command-3g7ns`).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$ROOT/scripts/e2e/lib.sh"

fge_init hidden-refs-cli
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-hidden-refs-no-command-3g7ns
fge_context evidence_class e2e_hidden_refs_cli_and_transports
fge_context non_claim 'Drives prebuilt FG_BIN and stock git over loopback HTTP, SSH, and git:// in SHA-1 and SHA-256; already-fetched client objects and commits reachable from visible refs remain fetchable by design.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_fail HREFS-E2E-001 'FG_BIN must point to an executable prebuilt fg binary' "FG_BIN=${FG_BIN:-<unset>}"
  fge_phase teardown
  exit 1
fi
fge_pass HREFS-E2E-001 'FG_BIN names executable prebuilt fg binary'

GIT_BIN="$GIT_ORACLE_BIN"
if [[ -z "$GIT_BIN" || ! -x "$GIT_BIN" ]]; then
  fge_fail HREFS-E2E-002 'the pinned git oracle is required for the hidden-refs transport proof'
  fge_phase teardown
  exit 1
fi
fge_pass HREFS-E2E-002 'the pinned git oracle is available'

WORK="$(fge_tempdir hidden-refs-cli)"
NDJSON_REL="hidden_refs_steps.ndjson"
SUMMARY_REL="hidden_refs_summary.json"
DRIVER_REL="hidden_refs_driver.log"
NDJSON_LOG="$FGE_ARTIFACT_DIR/$NDJSON_REL"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/$SUMMARY_REL"
DRIVER_LOG="$FGE_ARTIFACT_DIR/$DRIVER_REL"
REPO_SHA="${FGE_REVISION:-unknown}"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
GIT_BIN="$GIT_BIN" \
WORK="$WORK" \
NDJSON_LOG="$NDJSON_LOG" \
SUMMARY_JSON="$SUMMARY_JSON" \
REPO_SHA="$REPO_SHA" \
python3 "$ROOT/scripts/e2e/helpers/hidden_refs_e2e.py" >"$DRIVER_LOG" 2>&1
DRIVER_RC=$?
set -e

fge_phase assert
if [[ "$DRIVER_RC" -ne 0 ]]; then
  fge_fail HREFS-E2E-003 "hidden_refs_e2e helper failed (exit $DRIVER_RC)" "$(tail -n 60 "$DRIVER_LOG")"
  fge_phase teardown
  exit 1
fi
fge_pass HREFS-E2E-003 'dual-hash hidden_refs_e2e helper exited 0'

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

check_summary HREFS-E2E-004 ac1_http_ssh_git_v0_v1_v2 'AC1 stock Git over HTTP, SSH, and git:// (v0/v1/v2, SHA-1/SHA-256) hides secret ref while twin exposes it'
check_summary HREFS-E2E-005 ac2_ac3_push_no_oracle_no_leak 'AC2/AC3 hidden ref push refused without existence oracle or OID leak; visible push succeeds'
check_summary HREFS-E2E-006 ac4_branch_protection_coexistence 'AC4 hidden refs coexist with branch protection and enforce administrator authorization'
check_summary HREFS-E2E-007 ac5_idempotency_and_epoch 'AC5 idempotent replay, key-reuse conflict refusal, and wrong expected-epoch refusal verified'
check_summary HREFS-E2E-008 ac6_show_principal_and_clear_live 'AC6 show names acting principal and --clear restores visibility live without server restart'
check_summary HREFS-E2E-009 ndjson_redacted_clean 'NDJSON step log is complete and free of secrets or repository IDs'

[[ -f "$NDJSON_LOG" ]] && fge_artifact "$NDJSON_REL" hidden-refs-steps-ndjson
[[ -f "$SUMMARY_JSON" ]] && fge_artifact "$SUMMARY_REL" hidden-refs-summary
[[ -f "$DRIVER_LOG" ]] && fge_artifact "$DRIVER_REL" hidden-refs-driver-log
fge_phase teardown
