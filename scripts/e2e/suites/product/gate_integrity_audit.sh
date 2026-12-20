#!/usr/bin/env bash
# =============================================================================
# frankengit-7sqj: Independent Gate-Integrity Mutation-Kill Audit Campaign
# =============================================================================
# Jointly verifies G1-G7 gate-integrity repairs (4q5r, 8agl, ighk, ekeu, esdx,
# p1rs, rtqa) against ONE candidate binary set (`fg`, `fg-mcp`,
# `fgit-registry-check`) by proving 100% of planted defects M1-M7 fail closed
# beside passing clean twins.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init product-gate-integrity-audit
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-7sqj
fge_context suite gate-integrity-audit
fge_context evidence_class local_exact
fge_context non_claim 'Verifies planted gate-integrity defects M1-M7 fail closed alongside clean twins against one candidate binary set on an isolated workspace snapshot. Does not replace full C19 release rehearsal.'

main() {
  fge_phase setup
  fge_step setup 'locating candidate fg, fg-mcp, and fgit-registry-check binaries'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  local fg_mcp_bin="${FG_MCP_BIN:-${CARGO_TARGET_DIR}/debug/fg-mcp}"
  local reg_bin="${FG_REGISTRY_CHECK_BIN:-${CARGO_TARGET_DIR}/debug/fgit-registry-check}"
  local oracle_root="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}"
  local oracle_verify_rc=0
  FGIT_ORACLE_ROOT="$oracle_root" \
    FGIT_ORACLE_PIN_MANIFEST="$REPOSITORY_ROOT/scripts/e2e/oracle/pins.tsv" \
    "$REPOSITORY_ROOT/scripts/e2e/oracle/oracle.sh" verify git-2.54.0 >/dev/null 2>&1 || oracle_verify_rc=$?
  fge_assert_eq '7SQJ-SETUP-ORACLE' "0" "$oracle_verify_rc" \
    'pinned git-2.54.0 oracle verified via oracle.sh'
  local git_bin="${oracle_root}/installs/git-2.54.0/bin/git"
  export GIT_EXEC_PATH="${oracle_root}/installs/git-2.54.0/libexec/git-core"
  export GIT_TEMPLATE_DIR="${oracle_root}/installs/git-2.54.0/share/git-core/templates"

  fge_assert_eq '7SQJ-SETUP-FG' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'candidate fg binary is executable'
  fge_assert_eq '7SQJ-SETUP-MCP' "1" "$([[ -x "$fg_mcp_bin" ]] && echo 1 || echo 0)" \
    'candidate fg-mcp binary is executable'
  fge_assert_eq '7SQJ-SETUP-REG' "1" "$([[ -x "$reg_bin" ]] && echo 1 || echo 0)" \
    'candidate fgit-registry-check binary is executable'
  fge_assert_eq '7SQJ-SETUP-GIT' "1" "$([[ -x "$git_bin" ]] && echo 1 || echo 0)" \
    'pinned git oracle binary is executable'

  fge_context fg_sha256 "$(fge_digest_file "$fg_bin")"
  fge_context fg_mcp_sha256 "$(fge_digest_file "$fg_mcp_bin")"
  fge_context registry_check_sha256 "$(fge_digest_file "$reg_bin")"

  local work
  work="$(fge_tempdir fg-7sqj)"
  chmod 700 "$work"
  local report="$work/gate_integrity_report.json"

  fge_phase action
  fge_step selftest 'running gate_integrity_audit driver self-tests'
  local unit_rc=0
  python3 -B -m unittest "$REPOSITORY_ROOT/scripts/e2e/helpers/test_gate_integrity_audit.py" >/dev/null 2>&1 || unit_rc=$?
  fge_assert_eq '7SQJ-DRIVER-SELFTEST' "0" "$unit_rc" \
    'gate_integrity_audit validator self-tests pass (surviving mutation / skipped stage / digest / orphan detection)'

  fge_step execute 'running live M1-M7 mutation-kill matrix + clean twins against candidate binaries'
  local audit_rc=0
  python3 -B "$REPOSITORY_ROOT/scripts/e2e/helpers/gate_integrity_audit.py" \
    --repo-root "$REPOSITORY_ROOT" \
    --fg "$fg_bin" \
    --fg-mcp "$fg_mcp_bin" \
    --registry-check "$reg_bin" \
    --git "$git_bin" \
    --target-dir "$CARGO_TARGET_DIR" \
    --work-dir "$work" \
    --report-out "$report" >/dev/null || audit_rc=$?
  fge_assert_eq '7SQJ-AUDIT-EXIT' "0" "$audit_rc" \
    'live G1-G7 mutation-kill audit driver exited 0'

  fge_phase assert
  local rows
  rows="$(python3 - "$report" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
for m in rep.get("mutations", []):
    print(f"MUT\t{m['id']}\t{m['gate']}\t{int(m['matched'])}\t{m['refusal_code']}\t{m['duration_ms']}")
for t in rep.get("clean_twins", []):
    print(f"TWIN\t{t['id']}\t{t['gate']}\t{int(t['matched'])}\t{t['refusal_code']}\t{t['duration_ms']}")
PY
)"
  while IFS=$'\t' read -r kind cid gate matched rcode dur_ms; do
    [[ -n "$kind" ]] || continue
    if [[ "$kind" == "MUT" ]]; then
      fge_assert_eq "7SQJ-${cid}" "1" "$matched" \
        "[${gate}] planted defect ${cid} killed (${rcode}, ${dur_ms}ms)"
    else
      fge_assert_eq "7SQJ-${cid}" "1" "$matched" \
        "[${gate}] clean twin ${cid} passed (${dur_ms}ms)"
    fi
  done <<<"$rows"

  fge_phase teardown
  fge_note summary 'verified 100% mutation-kill across G1-G7 (M1-M7) and 100% clean-twin pass against one candidate binary set'
}

main "$@"
