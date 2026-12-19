#!/usr/bin/env bash
# Deliberately outside suites/ because this opt-in benchmark writes to an
# external test repository. Discovery must never start it automatically.
# On-demand operator-host GitHub capped push comparison (`frankengit-epic-zy8q.72`).
#
# NEVER runs on GitHub Actions (DSR-only policy). Reads credentials strictly
# from an operator-owned 0600 private file (`GITHUB_BENCH_TOKEN_FILE`) and
# stops immediately at the first throttle signal (HTTP 429, secondary-rate-limit
# 403, or any Retry-After header).
#
# Usage:
#   # 1. Unit + redaction + loopback throttle-stop verification (zero network):
#   bash scripts/e2e/live/push_bench_github.sh --self-test-only
#
#   # 2. Live capped comparison against a dedicated operator GitHub test org:
#   GITHUB_BENCH_REPO_URL="https://github.com/<test-org>/<bench-repo>.git" \
#   GITHUB_BENCH_ORG="<test-org>" \
#   GITHUB_BENCH_TOKEN_FILE="/path/to/0600/token.file" \
#   GITHUB_BENCH_RATE_CAP="20" \
#   GITHUB_BENCH_STEPS="10,20" \
#   bash scripts/e2e/live/push_bench_github.sh
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" == "true" || -n "${GITHUB_WORKFLOW:-}" ]]; then
  echo "error: push_bench_github.sh is forbidden on GitHub Actions; run on demand from an operator host" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd -P)"
# shellcheck source=../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

SELF_TEST_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --self-test-only) SELF_TEST_ONLY=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

fge_init live-push-bench-github
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead "frankengit-epic-zy8q.72"
fge_context evidence_class "capped_github_push_comparison"
fge_context non_claim "Compares stock-git push workload at a capped offered rate against a dedicated operator GitHub test organization, stopping at the first throttle signal; results are a capped comparison and NOT GitHub's capacity."

fge_phase setup
"$REPO_ROOT/scripts/e2e/oracle/oracle.sh" verify git-2.54.0
pin="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/git-2.54.0"
GIT_BIN="$pin/bin/git"
export GIT_EXEC_PATH="$pin/libexec/git-core"
fge_context git_version "$("$GIT_BIN" --version)"

fge_phase action
unit_rc=0
fge_capture github-compare-unit-and-throttle-tests \
  python3 -IB "$REPO_ROOT/scripts/bench/test_push_github_compare.py" -v \
  || unit_rc=$?
unit_err=""
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" github-compare-unit-stderr
  unit_err="$(<"${FGE_LAST_STDERR_FILE}")"
fi

fge_phase assert
fge_assert_exit GH-BENCH-010 0 "$unit_rc" \
  "throttle-stop, redaction, rate-cap, custody, and GitHub Actions refusal tests passed"
fge_assert_contains GH-BENCH-011 "$unit_err" "Ran 4 tests" \
  "all 4 GitHub push comparison unit and live throttle-stop tests executed"
fge_assert_contains GH-BENCH-012 "$unit_err" "OK" \
  "GitHub push comparison unit test suite exited OK"

if [[ "$SELF_TEST_ONLY" -eq 1 ]]; then
  fge_phase teardown
  exit 0
fi

# Live operator GitHub comparison: fail closed if operator credentials/test org are absent.
REPO_URL="${GITHUB_BENCH_REPO_URL:-}"
TEST_ORG="${GITHUB_BENCH_ORG:-}"
TOKEN_FILE="${GITHUB_BENCH_TOKEN_FILE:-}"
RATE_CAP="${GITHUB_BENCH_RATE_CAP:-20}"
STEPS="${GITHUB_BENCH_STEPS:-10,20}"
STEP_SECONDS="${GITHUB_BENCH_STEP_SECONDS:-15}"
AGENTS="${GITHUB_BENCH_AGENTS:-2}"

fge_assert_cmd GH-BENCH-020 "GITHUB_BENCH_REPO_URL is provided for live operator run" test -n "$REPO_URL"
fge_assert_cmd GH-BENCH-021 "GITHUB_BENCH_ORG is provided for live operator run" test -n "$TEST_ORG"
fge_assert_cmd GH-BENCH-022 "GITHUB_BENCH_TOKEN_FILE exists for live operator run" test -n "$TOKEN_FILE" -a -f "$TOKEN_FILE"

OUT_NDJSON="$FGE_ARTIFACT_DIR/github_push_comparison.ndjson"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/github_push_summary.json"
live_rc=0
fge_capture github-compare-live \
  python3 -IB "$REPO_ROOT/scripts/bench/push_github_compare.py" \
    --target-url "$REPO_URL" \
    --expected-org "$TEST_ORG" \
    --token-file "$TOKEN_FILE" \
    --git "$GIT_BIN" \
    --agents "$AGENTS" \
    --steps "$STEPS" \
    --max-offered-per-min "$RATE_CAP" \
    --step-seconds "$STEP_SECONDS" \
    --out "$OUT_NDJSON" \
    --summary-out "$SUMMARY_JSON" \
  || live_rc=$?

fge_assert_exit GH-BENCH-030 0 "$live_rc" \
  "capped GitHub push comparison completed cleanly or stopped at first throttle"
fge_assert_file GH-BENCH-031 "$OUT_NDJSON" "frankengit.benchmark.evidence.v1 NDJSON emitted"
fge_assert_ndjson GH-BENCH-032 "$OUT_NDJSON" "NDJSON output is valid"
fge_assert_file GH-BENCH-033 "$SUMMARY_JSON" "capped comparison summary JSON emitted"
if [[ -f "$OUT_NDJSON" ]]; then
  fge_artifact "$OUT_NDJSON" github-push-comparison-ndjson
fi
if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$SUMMARY_JSON" github-push-comparison-summary
fi

fge_phase teardown
