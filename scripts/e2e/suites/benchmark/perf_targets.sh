#!/usr/bin/env bash
# Benchmark E2E suite: single-node performance and unit-economics targets lane
# (`./scripts/verify.sh perf`, `LANE-014`, `frankengit-root-doctrine-x2mv.4.63`).
#
# Reads `registries/performance_targets.tsv` directly and measures every row
# (`PERF-001`..`PERF-010`) against a real prebuilt `fg` binary and pinned/host
# `git` oracle, with an A-A control, raw samples, exact p50/p95/p99 tails,
# equivalence oracle checks, and per-row pass/exceeded verdicts.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/benchmark/perf_targets.sh
#   PERF_TARGETS_SMOKE=1 FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/benchmark/perf_targets.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init perf-targets
fge_kind benchmark
fge_context bead "frankengit-root-doctrine-x2mv.4.63"
fge_context evidence_class "benchmark_single_node_targets_aa"
fge_context non_claim "Single-node reproducible benchmark lane (CLAIM-006) measuring registries/performance_targets.tsv with real fg binary, A-A controls, raw samples, and equivalence oracles. Does not make a hosted SLO (FG-065) or performance-leadership claim."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PERF-LANE-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PERF-LANE-002 "python3 and git are available" bash -c \
  'command -v python3 >/dev/null && command -v git >/dev/null'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

PIN_NAME="git-2.54.0"
PINNED_GIT="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/${PIN_NAME}/bin/git"
if [[ -n "${GIT_ORACLE_BIN:-}" ]]; then
  RESOLVED_GIT="$GIT_ORACLE_BIN"
  GIT_PROVENANCE="custom-git-oracle"
elif [[ -x "$PINNED_GIT" ]] && "$REPO_ROOT/scripts/e2e/oracle/oracle.sh" verify "$PIN_NAME" >/dev/null 2>&1; then
  RESOLVED_GIT="$PINNED_GIT"
  GIT_PROVENANCE="pinned-oracle-${PIN_NAME}"
else
  RESOLVED_GIT="git"
  GIT_PROVENANCE="host-git"
fi
fge_context git_provenance "$GIT_PROVENANCE"
fge_context git_version "$("$RESOLVED_GIT" --version)"

fge_assert_cmd PERF-LANE-003 "perf_targets.py unit tests pass" \
  env PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/e2e/suites/benchmark/test_perf_targets.py"

WORK="$(fge_tempdir perf-targets)"
REPORT_JSON="$WORK/perf_targets_report.json"
SAMPLES_NDJSON="$WORK/perf_targets_samples.ndjson"
RUN_LOG="$WORK/run.log"

EXTRA_ARGS=()
if [[ "${PERF_TARGETS_SMOKE:-0}" == "1" ]]; then
  EXTRA_ARGS+=("--smoke")
fi
if [[ "${PERF_TARGETS_STRICT:-0}" == "1" ]]; then
  EXTRA_ARGS+=("--strict-thresholds")
fi

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/e2e/suites/benchmark/perf_targets.py" \
  --repo-root "$REPO_ROOT" \
  --fg "$FG_BIN" \
  --git "$RESOLVED_GIT" \
  --git-provenance "$GIT_PROVENANCE" \
  --out-json "$REPORT_JSON" \
  --out-ndjson "$SAMPLES_NDJSON" \
  "${EXTRA_ARGS[@]}" >"$RUN_LOG" 2>&1
RUN_RC=$?
set -e

cat "$RUN_LOG"

fge_phase assert
fge_assert_exit PERF-LANE-004 0 "$RUN_RC" \
  "perf_targets.py completed all registry rows with A-A controls and zero oracle failures"
fge_assert_file PERF-LANE-005 "$REPORT_JSON" "perf_targets_report.json artifact was emitted"
fge_assert_file PERF-LANE-006 "$SAMPLES_NDJSON" "perf_targets_samples.ndjson artifact was emitted"
if [[ -f "$REPORT_JSON" ]]; then
  fge_artifact "$REPORT_JSON" json
fi
if [[ -f "$SAMPLES_NDJSON" ]]; then
  fge_artifact "$SAMPLES_NDJSON" ndjson
fi

REPORT_BODY=""
if [[ -f "$REPORT_JSON" ]]; then
  REPORT_BODY="$(cat "$REPORT_JSON")"
fi
fge_assert_contains PERF-LANE-007 "$REPORT_BODY" '"oracle_failures": 0' \
  "Every measured performance row passed its output-equivalence oracle"
fge_assert_contains PERF-LANE-008 "$REPORT_BODY" '"claim_class": "CLAIM-006"' \
  "Report claim class never exceeds CLAIM-006 (benchmark)"
fge_assert_contains PERF-LANE-009 "$REPORT_BODY" '"owner_bead": "frankengit-root-doctrine-x2mv.4.9"' \
  "Writer-throughput row PERF-006 is wired to frankengit-root-doctrine-x2mv.4.9"
