#!/usr/bin/env bash
# Benchmark E2E suite: multi-agent push throughput ramp and A-A control against
# real fg serve-http on loopback (frankengit-epic-zy8q.54).
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/benchmark/push_bench.sh
#
# Override defaults for smoke vs full steady-state holds:
#   PUSH_BENCH_AGENTS=16 PUSH_BENCH_STEPS=15,30,60,120 PUSH_BENCH_STEP_SECONDS=600
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-push-throughput
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead "frankengit-epic-zy8q.54"
fge_context evidence_class "benchmark_push_throughput_loopback"
fge_context non_claim "Measures loopback fg serve-http push throughput under concurrent stock-git agents with an A-A repeat pass and stock-git fsck oracle; does not measure hosted proxy/TLS overhead (zy8q.55) or GitHub comparison (zy8q.72)."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PUSH-BENCH-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"

AGENTS="${PUSH_BENCH_AGENTS:-4}"
STEPS="${PUSH_BENCH_STEPS:-20,40}"
STEP_SECONDS="${PUSH_BENCH_STEP_SECONDS:-10}"
PRINCIPAL_MODE="${PUSH_BENCH_PRINCIPAL_MODE:-per-agent}"
MAX_IN_FLIGHT="${PUSH_BENCH_MAX_IN_FLIGHT:-16}"
LEDGER_LINES="${PUSH_BENCH_LEDGER_LINES:-400}"
BUILD_PROFILE="${PUSH_BENCH_BUILD_PROFILE:-debug}"
TRACE_RANGE="${PUSH_BENCH_TRACE_RANGE:-b72924162ff3998d1a2ee1bf3d8446b18c9e7c82..5217b71956a27a74b4f6ee896b57bf8dcdea3dc9}"

WORK="$(fge_tempdir benchmark-push-throughput)"
ARTIFACT_NDJSON="$WORK/benchmark.ndjson"
SUMMARY_JSON="$WORK/summary.json"
RUN_LOG="$WORK/run.log"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 FG_BIN="$FG_BIN" \
  python3 "$REPO_ROOT/scripts/bench/push_workload.py" \
    --mode loopback \
    --principal-mode "$PRINCIPAL_MODE" \
    --fg "$FG_BIN" \
    --git "$GIT_ORACLE_BIN" \
    --agents "$AGENTS" \
    --steps "$STEPS" \
    --step-seconds "$STEP_SECONDS" \
    --max-in-flight "$MAX_IN_FLIGHT" \
    --ledger-lines "$LEDGER_LINES" \
    --trace-range "$TRACE_RANGE" \
    --build-profile "$BUILD_PROFILE" \
    --aa-control \
    --out "$ARTIFACT_NDJSON" \
    --summary-out "$SUMMARY_JSON" >"$RUN_LOG" 2>&1
BENCH_RC=$?
set -e

fge_phase assert
fge_assert_exit PUSH-BENCH-002 0 "$BENCH_RC" \
  "push_workload.py completed loopback ramp + A-A control with exit 0"
fge_assert_file PUSH-BENCH-003 "$ARTIFACT_NDJSON" \
  "benchmark.ndjson evidence artifact was produced"
fge_assert_file PUSH-BENCH-004 "$SUMMARY_JSON" \
  "summary.json was produced"

CHECK_OUT="$(python3 - "$ARTIFACT_NDJSON" "$SUMMARY_JSON" <<'PY'
import json
import sys
from pathlib import Path

art_path, sum_path = Path(sys.argv[1]), Path(sys.argv[2])
if not art_path.exists() or not sum_path.exists():
    print(json.dumps({"ok": False, "error": "missing output"}))
    sys.exit(0)

raw = art_path.read_text(encoding="utf-8")
rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
summary = json.loads(sum_path.read_text(encoding="utf-8"))

begin = rows[0] if rows else {}
terminal = rows[-1] if rows else {}
samples = [r for r in rows if r.get("kind") == "sample"]
required = (
    "sha", "target", "step", "agents", "offered_per_min", "accepted_per_min",
    "outcome", "refusal_cause", "http_status", "latency_ms", "bytes_out",
    "retries", "elapsed_ms",
)
schema_ok = (
    begin.get("kind") == "begin"
    and begin.get("schema") == "frankengit.benchmark.evidence.v1"
    and terminal.get("kind") == "terminal"
    and terminal.get("schema") == "frankengit.benchmark.evidence.v1"
    and len(samples) >= 4
    and all(all(k in r for k in required) for r in samples)
)
aa_ok = (
    {"baseline", "aa_control"}.issubset({r.get("variant") for r in samples})
    and terminal.get("baseline_sustained_accepted_per_min", 0) > 0
    and terminal.get("aa_sustained_accepted_per_min", 0) > 0
    and terminal.get("baseline_oracle", {}).get("oracle_ok") is True
    and terminal.get("aa_oracle", {}).get("oracle_ok") is True
    and summary.get("server", {}).get("baseline_drained") is True
    and summary.get("server", {}).get("aa_control_drained") is True
)
no_secret_leak = ("Bearer " not in raw) and ("Authorization:" not in raw)

print(json.dumps({
    "schema_ok": schema_ok,
    "aa_ok": aa_ok,
    "no_secret_leak": no_secret_leak,
}))
PY
)"

assert_check() {
  local id=$1 key=$2 desc=$3
  local val
  val="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("true" if d.get(sys.argv[2]) is True else "false")' "$CHECK_OUT" "$key")"
  fge_assert_eq "$id" "true" "$val" "$desc"
}

assert_check PUSH-BENCH-005 schema_ok \
  "frankengit.benchmark.evidence.v1 artifact has begin, samples with all required log fields, and terminal"
assert_check PUSH-BENCH-006 aa_ok \
  "baseline and A-A control both sustained pushes, passed stock-git fsck oracle, and drained fg"
assert_check PUSH-BENCH-007 no_secret_leak \
  "benchmark artifact contains zero credential headers or bearer tokens"

if [[ -f "$ARTIFACT_NDJSON" ]]; then
  fge_artifact "work/benchmark-push-throughput/benchmark.ndjson" push-throughput-evidence
fi
fge_phase teardown
