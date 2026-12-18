#!/usr/bin/env bash
# Benchmark E2E suite: hosted serving-topology push throughput and account
# isolation (`frankengit-epic-zy8q.55`).
#
# Drives real `fg supervise run` + real `fg serve-http` listeners (zero mocks
# of `fg`) for two synthetic accounts (`synth-acct-a`, `synth-acct-b`),
# reusing `scripts/bench/push_workload.py` unchanged across:
#   1. Unit tests of SyntheticSetGuard, frankengit.push-ceilings.v1 schema, and
#      the local staging reverse proxy.
#   2. Per-account direct-listener vs ingress-proxy push ramp with stock Git
#      and fsck/tip oracle verification.
#   3. A-A control on `synth-acct-b` followed by noisy-neighbor isolation
#      (saturating `synth-acct-a` while `synth-acct-b` holds moderate rate),
#      recording the p99 vs A-A noise-band result honestly either way.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/benchmark/push_bench_hosted.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init benchmark-push-hosted
fge_kind benchmark
fge_context bead "frankengit-epic-zy8q.55"
fge_context evidence_class "benchmark_push_throughput_hosted_topology"
fge_context non_claim "Exercises real fg supervise + fg serve-http listeners on loopback with synthetic accounts only, separating direct listener cost from staging reverse-proxy ingress cost and measuring noisy-neighbor p99 vs an A-A noise band. Production frankengit.com Cloudflare Worker+Tunnel ceilings require an operator run with --ingress-base-url on production-class hardware with a release fg binary."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PUSH-HOSTED-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"

GIT_BIN="${GIT_ORACLE_BIN:-git}"
if [[ -n "${FGIT_ORACLE_ROOT:-}" && -x "${FGIT_ORACLE_ROOT}/installs/git-2.54.0/bin/git" ]]; then
  GIT_BIN="${FGIT_ORACLE_ROOT}/installs/git-2.54.0/bin/git"
  export GIT_EXEC_PATH="${FGIT_ORACLE_ROOT}/installs/git-2.54.0/libexec/git-core"
fi
fge_context git_version "$("$GIT_BIN" --version)"

AGENTS="${HOSTED_PUSH_AGENTS:-2}"
STEPS="${HOSTED_PUSH_STEPS:-20,40}"
STEP_SECONDS="${HOSTED_PUSH_STEP_SECONDS:-5}"
NEIGHBOR_RATE="${HOSTED_PUSH_NEIGHBOR_RATE:-15}"
VICTIM_RATE="${HOSTED_PUSH_VICTIM_RATE:-120}"
ISO_SECONDS="${HOSTED_PUSH_ISO_SECONDS:-6}"
INGRESS_BASE_URL="${HOSTED_PUSH_INGRESS_BASE_URL:-}"

WORK="$(fge_tempdir benchmark-push-hosted)"
ARTIFACT_NDJSON="$FGE_ARTIFACT_DIR/hosted_push_benchmark.ndjson"
CEILINGS_JSON="$FGE_ARTIFACT_DIR/hosted_push_ceilings.json"

fge_phase action
unit_rc=0
fge_capture hosted-push-unit-tests \
  python3 -IB "$REPO_ROOT/scripts/bench/test_push_hosted_topology.py" -v \
  || unit_rc=$?
unit_err=""
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" hosted-push-unit-stderr
  unit_err="$(<"${FGE_LAST_STDERR_FILE}")"
fi

bench_rc=0
bench_args=(
  "$REPO_ROOT/scripts/bench/push_hosted_topology.py"
  --fg "$FG_BIN"
  --git "$GIT_BIN"
  --work-dir "$WORK/run"
  --agents "$AGENTS"
  --steps "$STEPS"
  --step-seconds "$STEP_SECONDS"
  --neighbor-rate "$NEIGHBOR_RATE"
  --victim-saturation-rate "$VICTIM_RATE"
  --isolation-seconds "$ISO_SECONDS"
  --out "$ARTIFACT_NDJSON"
  --ceilings-out "$CEILINGS_JSON"
)
if [[ -n "$INGRESS_BASE_URL" ]]; then
  bench_args+=(--ingress-base-url "$INGRESS_BASE_URL")
fi

fge_capture hosted-push-live \
  python3 -IB "${bench_args[@]}" \
  || bench_rc=$?
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" hosted-push-live-stderr
fi

fge_phase assert
fge_assert_exit PUSH-HOSTED-010 0 "$unit_rc" \
  "synthetic-set guard, ceilings schema, and staging proxy unit tests passed"
fge_assert_contains PUSH-HOSTED-011 "$unit_err" "Ran 4 tests" \
  "all 4 hosted push benchmark unit tests executed"
fge_assert_contains PUSH-HOSTED-012 "$unit_err" "OK" \
  "unit test suite exited OK"

fge_assert_exit PUSH-HOSTED-020 0 "$bench_rc" \
  "real fg supervise 2-synthetic-account direct/ingress + A-A + isolation campaign exited 0"
fge_assert_file PUSH-HOSTED-021 "$ARTIFACT_NDJSON" \
  "hosted push NDJSON log artifact emitted"
fge_assert_ndjson PUSH-HOSTED-022 "$ARTIFACT_NDJSON" \
  "hosted push log is valid NDJSON"
fge_assert_file PUSH-HOSTED-023 "$CEILINGS_JSON" \
  "frankengit.push-ceilings.v1 artifact emitted"

if [[ -f "$ARTIFACT_NDJSON" && -f "$CEILINGS_JSON" ]]; then
  fge_artifact "$ARTIFACT_NDJSON" hosted-push-ndjson
  fge_artifact "$CEILINGS_JSON" hosted-push-ceilings

  check_rc=0
  fge_capture hosted-push-verify python3 -IB - "$ARTIFACT_NDJSON" "$CEILINGS_JSON" <<'PY' || check_rc=$?
import json
import sys
from pathlib import Path

ndjson_path, ceil_path = Path(sys.argv[1]), Path(sys.argv[2])
raw_ndjson = ndjson_path.read_text(encoding="utf-8")
rows = [json.loads(line) for line in raw_ndjson.splitlines() if line.strip()]
ceil = json.loads(ceil_path.read_text(encoding="utf-8"))

required = (
    "sha", "account_synthetic_id", "listener", "path", "step",
    "offered_per_min", "accepted_per_min", "latency_ms", "outcome",
    "refusal_cause", "http_status", "bytes_out", "elapsed_ms",
)
assert len(rows) >= 8, f"expected >=8 NDJSON rows, got {len(rows)}"
for r in rows:
    for k in required:
        assert k in r, f"missing required log field {k}"
paths_seen = {r["path"] for r in rows}
assert paths_seen == {"direct", "ingress"}, f"expected both direct and ingress paths, got {paths_seen}"
accounts_seen = {r["account_synthetic_id"] for r in rows}
assert accounts_seen == {"synth-acct-a", "synth-acct-b"}, f"unexpected accounts {accounts_seen}"
assert "Bearer " not in raw_ndjson and "Authorization:" not in raw_ndjson, "credential leak in NDJSON"
assert ceil["schema"] == "frankengit.push-ceilings.v1"
assert ceil["supervisor_drained"] is True
for aid in ("synth-acct-a", "synth-acct-b"):
    for pkind in ("direct", "ingress"):
        pstats = ceil["accounts"][aid]["paths"][pkind]
        assert pstats["oracle_ok"] is True, f"{aid}/{pkind} oracle failed"
        assert pstats["sustained_accepted_per_min"] > 0.0, f"{aid}/{pkind} zero sustained pushes"
iso = ceil["isolation"]
assert isinstance(iso["within_aa_noise_band"], bool)
assert iso["aa_pass_1_accepted"] >= 1 and iso["aa_pass_2_accepted"] >= 1
assert iso["neighbor_accepted"] >= 1 and iso["victim_accepted"] >= 1
assert iso["neighbor_oracle_ok"] is True
assert iso["victim_oracle_ok"] is True
PY
  fge_assert_exit PUSH-HOSTED-024 0 "$check_rc" \
    "NDJSON has all 13 required fields across direct+ingress for both synthetic accounts, zero leaks, and clean supervisor drain"
fi

fge_phase teardown
