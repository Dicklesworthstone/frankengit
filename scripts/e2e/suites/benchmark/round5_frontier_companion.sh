#!/usr/bin/env bash
# Companion Frontier Verification Campaign (Round 5 — `frankengit-64zbq`):
# Jointly verifies all three unique Ambition Round 5 frontier capabilities on
# ONE immutable SHA-256-bound `fg` executable across BOTH SHA-1 and SHA-256:
#   1. Cross-Entity 9-Family `NormalFormDerivationReceipt` & Certified FG-095
#      Workflow DAG Fusion (`frankengit-a2e66`),
#   2. Hierarchical LRC `(k=8,l=2,g=2)` 50% Repair-BW Cut + Zero-Download PoR
#      `< 32 KiB` + Global RFC 6330 RaptorQ Recovery (`frankengit-1vgmt`),
#   3. Causal SCM Counterfactual Latency Diagnosis via integer OffPolicyEvaluator
#      in `fg doctor --diagnose-latency --json` (`frankengit-gbvi9`).
#
# Layer-1 portable: uses pinned oracle/suite.sh (zero raw host `git`), zero
# jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1, delegated stdlib Python driver.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../oracle/suite.sh
. "$REPO_ROOT/scripts/e2e/oracle/suite.sh"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-round5-frontier-companion
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-64zbq
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_round5_frontier_companion
fge_context non_claim 'Verifies single-node Round 5 frontier capabilities (a2e66 certified DAG fusion + 9-family NormalFormDerivationReceipt, 1vgmt LRC 8/2/2 50% BW cut + <32 KiB PoR + global RaptorQ recovery, gbvi9 Causal SCM latency diagnosis) on ONE immutable candidate fg binary across SHA-1 and SHA-256 against pinned git-2.54.0; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
GIT_BIN="${GIT_ORACLE_BIN:-}"

fge_assert_cmd R5-64ZBQ-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd R5-64ZBQ-002 'GIT_ORACLE_BIN names the pinned upstream git oracle binary' \
  test -n "$GIT_BIN" -a -x "$GIT_BIN"
fge_assert_cmd R5-64ZBQ-003 'python3 is available to drive Round 5 frontier campaign' \
  command -v python3

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"

WORK="$(fge_tempdir benchmark-round5-frontier-companion)"
SUMMARY_REL="round5_frontier_companion_summary.json"
NDJSON_REL="round5_frontier_companion_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
# 1. Driver fail-closed unit tests.
fge_run_timeout 60 round5-driver-unit-tests \
  python3 -IB "$E2E_ROOT/helpers/test_round5_frontier_companion.py" || true
fge_assert_exit R5-64ZBQ-004 0 "$FGE_LAST_EXIT" \
  'Round 5 companion driver fail-closed unit tests pass'

# 2. Integrated 3-stage dual-hash live binary campaign on ONE candidate fg SHA-256.
DRIVER_ERR="${WORK}/driver.stderr"
fge_run_timeout 420 round5-frontier-live-campaign \
  bash -c 'python3 -IB "$1" --fg "$2" --git-bin "$3" --work "$4" --summary "$5" --ndjson-out "$6" 2>"$7" || { rc=$?; cat "$7" >&2; exit "$rc"; }' _ \
    "$E2E_ROOT/helpers/round5_frontier_companion.py" \
    "$FG_BIN" \
    "$GIT_BIN" \
    "$WORK/run" \
    "$SUMMARY_JSON" \
    "$NDJSON_LOG" \
    "$DRIVER_ERR" || true
fge_assert_exit R5-64ZBQ-005 0 "$FGE_LAST_EXIT" \
  'all 3 Round 5 frontier stages (a2e66, 1vgmt, gbvi9) pass across SHA-1 & SHA-256 on one SHA-bound fg binary'

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" round5_frontier_companion_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" round5_frontier_companion_receipts
fi

fge_phase assert
fge_assert_cmd R5-64ZBQ-006 \
  'summary JSON validates all 3 stages across SHA-1 & SHA-256 with immutable fg SHA-256 and 0 orphans' \
  python3 -IB -c '
import json, sys
sys.path.insert(0, sys.argv[2])
import round5_frontier_companion as driver
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    summary = json.load(fh)
driver.validate_campaign_summary(summary)
assert summary["fg_sha256_before"] == sys.argv[3], (summary["fg_sha256_before"], sys.argv[3])
assert summary["fg_sha256_after"] == sys.argv[3], (summary["fg_sha256_after"], sys.argv[3])
' "$SUMMARY_JSON" "$E2E_ROOT/helpers" "$FG_DIGEST"

fge_note round5-frontier-companion-complete 'Verified Round 5 frontier triad (a2e66 certified DAG fusion + permutation confluence + planted unsound mutants, 1vgmt LRC 8/2/2 50% BW cut + <32 KiB PoR + durability doctor card + global RaptorQ recovery + pinned git fsck, gbvi9 Causal SCM counterfactual diagnosis + Galaxy-Brain cards + rollback/fallback) on ONE immutable candidate fg binary across SHA-1 & SHA-256.'
