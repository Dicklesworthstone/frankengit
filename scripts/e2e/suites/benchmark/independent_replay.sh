#!/usr/bin/env bash
# Independently replay semantic and cost failures through the real benchmark
# consumer (`scripts/e2e/suites/benchmark/perf_targets.py`) (`frankengit-gzlq`).
#
# Runs:
#   1. Existing unit suite `scripts/e2e/suites/benchmark/test_perf_targets.py`
#      (fixture evidence);
#   2. Two clean repeats of the real benchmark consumer (`perf_targets.py`)
#      against pinned sandboxed Git 2.54.0 + disposable `fg` (benchmark evidence),
#      independently checking PERF-001/002/007/008/010 transport & storage
#      accounting;
#   3. A separate near-state-ceiling paginated trial under actual limits and a
#      real SIGINT-interrupted benchmark run proving explicit no-credit (live
#      evidence);
#   4. All 9 single-field mutations preserving lengths/totals/timing replayed
#      against real captured observations.
#
# Usage:
#   FG_BIN=/abs/path/to/fg [GZL_SMOKE=1] bash scripts/e2e/suites/benchmark/independent_replay.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-independent-replay
source "$REPO_ROOT/scripts/e2e/suites/benchmark/runner.sh"
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-gzlq"
fge_context evidence_class "independent_benchmark_semantic_and_cost_replay"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Independent single-node consumer replay over perf_targets.py with pinned sandboxed Git 2.54.0 and disposable fg. Separates fixture, live, and benchmark evidence. Does not promote smoke runs or modify registries/performance_targets.tsv or NEG-058."

fge_phase setup
FG_BIN="${FG_BIN:-}"
GZL_SMOKE="${GZL_SMOKE:-1}"
[[ $GZL_SMOKE =~ ^[01]$ ]] || fge_die 'GZL_SMOKE must be 0 or 1'

fge_assert_cmd GZL-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd GZL-002 "python3 is available" \
  command -v python3
fge_assert_cmd GZL-003 "bwrap is available for sandboxed pinned Git 2.54.0" \
  command -v bwrap
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context smoke_mode "$GZL_SMOKE"

WORK="$(fge_tempdir benchmark-independent-replay)"
REPORT_JSON="$WORK/independent_replay.json"
UNIT_LOG="$WORK/unit.log"
REPLAY_LOG="$WORK/replay.log"

fge_phase action
set +e
benchmark_run "$UNIT_LOG" -m unittest discover -s "$REPO_ROOT/scripts/e2e/suites/benchmark" -p 'test_perf_targets.py' -v
UNIT_EXIT=$?

REPLAY_ARGS=(--fg "$FG_BIN" --out-json "$REPORT_JSON")
if [ "$GZL_SMOKE" = "1" ]; then
  REPLAY_ARGS+=(--smoke)
fi
if [[ ${PERF_TARGETS_STRICT:-0} == 1 ]]; then
  REPLAY_ARGS+=(--strict-thresholds)
fi
benchmark_run "$REPLAY_LOG" "$REPO_ROOT/scripts/e2e/suites/benchmark/independent_replay.py" "${REPLAY_ARGS[@]}"
REPLAY_EXIT=$?
set -e

fge_phase assert
fge_assert_eq GZL-010 0 "$UNIT_EXIT" "existing test_perf_targets.py fixture suite passed (see unit.log)"
fge_assert_eq GZL-011 0 "$REPLAY_EXIT" "independent_replay.py completed cleanly (see replay.log)"
if [ "$REPLAY_EXIT" -ne 0 ] && [ -f "$REPLAY_LOG" ]; then
  tail -n 60 "$REPLAY_LOG" >&2 || true
fi

if [ -f "$REPORT_JSON" ]; then
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps({k:d[k] for k in ("gzl_smoke_mode","threshold_enforcement_state","specified_threshold_exceeded","active_threshold_failures")}))' "$REPORT_JSON"
  read_check() {
    python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
k = sys.argv[2]
ev = d["evidence_classification"]
checks = {
    "clean_repeats": ev["benchmark_evidence"]["repeats_identical_identities"] is True and ev["benchmark_evidence"]["clean_repeats"] == 2,
    "near_ceiling": ev["live_evidence"]["near_state_ceiling_trial"]["limit_101_refused"] is True and ev["live_evidence"]["near_state_ceiling_trial"]["issues_created"] >= 100,
    "interrupted_no_credit": all(ev["live_evidence"][key]["no_credit_enforced"] is True for key in
                                 ("interrupted_run_no_credit", "terminated_run_no_credit")),
    "nine_mutations": ev["fixture_and_mutation_replay_evidence"]["mutations_replayed"] == 9 and ev["fixture_and_mutation_replay_evidence"]["all_refused"] is True,
    "redacted": d["zero_token_leak"] is True and d["neg_058_retained"] is True and d["cleanup_ok"] is True,
}
print("true" if checks[k] else "false")
' "$REPORT_JSON" "$1"
  }
  fge_assert_eq GZL-012 true "$(read_check clean_repeats)" \
    "two clean benchmark consumer repeats agree on exact pack/storage identities across PERF-001/002/007/008/010"
  fge_assert_eq GZL-013 true "$(read_check near_ceiling)" \
    "separate near-state-ceiling paginated trial verified exact order and --limit 101 refusal"
  fge_assert_eq GZL-014 true "$(read_check interrupted_no_credit)" \
    "SIGINT and SIGTERM both produced cancelled terminals with zero credit"
  fge_assert_eq GZL-015 true "$(read_check nine_mutations)" \
    "all 9 single-field mutations (swapped refs, reordered pages, stale files, wrong spans, duplicate packets, unrelated 101, altered helper, changed wire framing, partial samples) refused"
  fge_assert_eq GZL-016 true "$(read_check redacted)" \
    "zero token leakage, NEG-058 retained, and clean workspace teardown"
fi

[ -f "$REPORT_JSON" ] && fge_artifact "$REPORT_JSON" json
[ -f "$UNIT_LOG" ] && fge_artifact "$UNIT_LOG" log
[ -f "$REPLAY_LOG" ] && fge_artifact "$REPLAY_LOG" log
fge_phase teardown
