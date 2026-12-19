#!/usr/bin/env bash
# frankengit-rqe2: Cold repository wake and foreground continuity during
# competing maintenance (repair, checkpoint, outbox) on the same host.
#
# Companion to frankengit-t82l (bounded cold reopen residency) and
# frankengit-6cyf (joint foreground/repair/checkpoint/outbox budgeting).
#
# Executes:
#   1. Exact-integer debt reconciliation & regression-oracle unit tests
#      (duplicate completion, late cancellation, mixed physical units, planted
#      starvation/wake-bleed/drift/redaction regressions).
#   2. Live multi-namespace instrumented campaign driving the real prebuilt
#      `fg` binary (`FG_BIN`) and pinned upstream Git oracle (`git-2.54.0`)
#      across BOTH SHA-1 and SHA-256:
#        - idle, warm, cold_under_maintenance, and overloaded cohorts;
#        - warm and cold A/A controls (descriptors, RSS, wake latency, quiescence);
#        - 3 disjoint namespaces verifying ONLY the requested repository wakes;
#        - concurrent real OS maintenance (`fg repair run --apply`,
#          `fg checkpoint outcomes`, `fg webhook dispatch`) + `fg doctor --joint-budget`;
#        - restart + independent readback + isolated clean-replay comparison;
#        - separate raw microsecond distributions per cohort and full redaction.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-cold-under-load
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-rqe2
fge_context plan_refs "Goal-45,Goal-48,A4,A6,O2"
fge_context evidence_class "single_host_multi_namespace_cold_wake_and_maintenance_continuity"
fge_context non_claim "Single-host multi-namespace campaign using real fg serve-http, fg repair, fg checkpoint, fg webhook dispatch, fg doctor --joint-budget, and pinned upstream Git across SHA-1 and SHA-256. Does not amend approved release owner sets, authorize publication, or claim multi-region fleet SLOs."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd RQE2-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"

GIT_PIN="git-2.54.0"
fge_run oracle-verify "$REPO_ROOT/scripts/e2e/oracle/oracle.sh" verify "$GIT_PIN" \
  || fge_die "pinned upstream Git oracle ($GIT_PIN) unavailable"
GIT_BIN="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/$GIT_PIN/bin/git"
fge_assert_cmd RQE2-002 "pinned Git oracle binary is executable" test -x "$GIT_BIN"

fge_context fg_sha256 "$(fge_digest_file "$FG_BIN")"
fge_context git_sha256 "$(fge_digest_file "$GIT_BIN")"
fge_context driver_sha256 "$(fge_digest_file "$SCRIPT_DIR/cold_under_load.py")"
fge_context git_version "$("$GIT_BIN" --version)"

WORK_DIR="$(fge_tempdir cold-under-load)"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/cold_under_load_summary.json"
DIST_JSON="$FGE_ARTIFACT_DIR/cold_under_load_distributions.json"
CAMPAIGN_NDJSON="$FGE_ARTIFACT_DIR/cold_under_load_campaign.ndjson"

fge_phase action
unit_rc=0
fge_capture debt-reconciler-unit-tests \
  python3 -IB "$SCRIPT_DIR/test_cold_under_load.py" -v \
  || unit_rc=$?
unit_out=""
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" debt-reconciler-unit-stderr
  unit_out="$(<"${FGE_LAST_STDERR_FILE}")"
fi

live_rc=0
fge_capture cold-under-load-live \
  python3 -IB "$SCRIPT_DIR/cold_under_load.py" \
    --fg-bin "$FG_BIN" \
    --git-bin "$GIT_BIN" \
    --work-dir "$WORK_DIR/live" \
    --summary "$SUMMARY_JSON" \
    --distributions "$DIST_JSON" \
    --ndjson "$CAMPAIGN_NDJSON" \
  || live_rc=$?
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" cold-under-load-live-stderr
fi

fge_phase assert
fge_assert_exit RQE2-010 0 "$unit_rc" \
  "debt reconciliation unit tests pass (duplicate completion, late cancellation, mixed units, planted regressions)"
fge_assert_contains RQE2-011 "$unit_out" "Ran 4 tests" \
  "all 4 debt reconciliation and regression-oracle unit tests ran"
fge_assert_contains RQE2-012 "$unit_out" "OK" \
  "debt reconciliation unit test suite exited OK"

fge_assert_exit RQE2-020 0 "$live_rc" \
  "live multi-namespace cold wake + competing maintenance + overload + restart/replay campaign passed across SHA-1 and SHA-256"
fge_assert_file RQE2-021 "$SUMMARY_JSON" \
  "structured summary receipt emitted"
fge_assert_file RQE2-022 "$DIST_JSON" \
  "separate per-cohort raw latency distributions artifact emitted"
fge_assert_file RQE2-023 "$CAMPAIGN_NDJSON" \
  "structured frankengit.e2e.v1 NDJSON log emitted"
fge_assert_ndjson RQE2-024 "$CAMPAIGN_NDJSON" \
  "campaign log is valid NDJSON"

if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$SUMMARY_JSON" cold-under-load-summary
  summary_text="$(<"$SUMMARY_JSON")"
  fge_assert_contains RQE2-025 "$summary_text" '"verdict": "PASS"' \
    "independent campaign evaluator recorded PASS"
  fge_assert_contains RQE2-026 "$summary_text" '"sha1"' \
    "SHA-1 native hash domain evidence recorded"
  fge_assert_contains RQE2-027 "$summary_text" '"sha256"' \
    "SHA-256 native hash domain evidence recorded"
  fge_assert_contains RQE2-028 "$summary_text" '"cold_under_maintenance"' \
    "cold_under_maintenance cohort recorded"
  fge_assert_contains RQE2-029 "$summary_text" '"overloaded"' \
    "overloaded cohort recorded"
  fge_assert_contains RQE2-030 "$summary_text" '"aa_cold_b"' \
    "A/A cold wake control recorded"
  fge_assert_not_contains RQE2-031 "$summary_text" '/tmp/' \
    "summary redacts /tmp/ paths"
  fge_assert_not_contains RQE2-032 "$summary_text" '/data/' \
    "summary redacts /data/ paths"
fi
if [[ -f "$DIST_JSON" ]]; then
  fge_artifact "$DIST_JSON" cold-under-load-distributions
fi
if [[ -f "$CAMPAIGN_NDJSON" ]]; then
  fge_artifact "$CAMPAIGN_NDJSON" cold-under-load-ndjson
  ndjson_text="$(<"$CAMPAIGN_NDJSON")"
  fge_assert_not_contains RQE2-033 "$ndjson_text" '/tmp/' \
    "NDJSON redacts /tmp/ paths"
  fge_assert_not_contains RQE2-034 "$ndjson_text" '/data/' \
    "NDJSON redacts /data/ paths"
fi

# Failed inputs remain in $WORK_DIR under FGE_ARTIFACT_DIR on failure; lib.sh
# manages scratch teardown cleanly on exit.
fge_phase teardown
