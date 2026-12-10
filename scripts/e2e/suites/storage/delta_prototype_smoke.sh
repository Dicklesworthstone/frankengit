#!/usr/bin/env bash
# Benchmark smoke suite for the offline delta storage prototype (frankengit-epic-zy8q.50).
#
# Runs `fgit-benchmark delta-prototype` on two small ladder repositories from
# `scripts/bench/amplification_ladder.tsv` (`thiserror` and `anyhow`):
#   1. `thiserror` imported into a real `fg` storage root via `fg init` + `fg import`,
#      then measured strictly read-only via `--fg-root` with before/after tree digest check.
#   2. `anyhow` measured strictly read-only from its pinned bare Git mirror via
#      `--git-mirror` with before/after tree digest check.
#
# Usage:
#   FG_BIN=/path/to/fg FG_BENCH_BIN=/path/to/fgit-benchmark \
#     bash scripts/e2e/suites/storage/delta_prototype_smoke.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init storage-delta-prototype-smoke
fge_kind benchmark
fge_context bead "frankengit-epic-zy8q.50"
fge_context evidence_class "benchmark_delta_prototype_smoke"
fge_context non_claim "Measures two small pinned ladder repositories (thiserror via real fg import storage root and anyhow via bare mirror) with A-A control and before/after tree digests; full 12-repo ladder decision evidence lives in docs/evidence/delta-storage-prototype-2026-12-10.ndjson."

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "${FG_BENCH_BIN:-}" && -n "$FG_BIN" ]]; then
  CAND="$(dirname "$FG_BIN")/fgit-benchmark"
  if [[ -x "$CAND" ]]; then
    FG_BENCH_BIN="$CAND"
  fi
fi
FG_BENCH_BIN="${FG_BENCH_BIN:-}"

fge_assert_cmd DPROTO-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd DPROTO-002 "FG_BENCH_BIN names an executable prebuilt fgit-benchmark binary" \
  test -n "$FG_BENCH_BIN" -a -x "$FG_BENCH_BIN"

fge_context fg_sha256 "$(sha256sum "$FG_BIN" | awk '{print $1}')"
fge_context bench_sha256 "$(sha256sum "$FG_BENCH_BIN" | awk '{print $1}')"

WORK="$(fge_tempdir storage-delta-prototype-smoke)"
MIRROR_ROOT="${DELTA_PROTO_MIRROR_ROOT:-$WORK/mirrors}"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"
HEAD_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 \
  FG_BIN="$FG_BIN" \
  FG_BENCH_BIN="$FG_BENCH_BIN" \
  WORK_DIR="$WORK" \
  MIRROR_ROOT="$MIRROR_ROOT" \
  REPO_ROOT="$REPO_ROOT" \
  HEAD_SHA="$HEAD_SHA" \
  SUMMARY_JSON="$SUMMARY_JSON" \
python3 - <<'PY' >"$DRIVER_LOG" 2>&1
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(os.environ["REPO_ROOT"])
sys.path.insert(0, str(REPO_ROOT / "scripts" / "bench"))
import delta_prototype_runner as dpr  # noqa: E402

FG_BIN = os.environ["FG_BIN"]
FG_BENCH_BIN = os.environ["FG_BENCH_BIN"]
WORK = Path(os.environ["WORK_DIR"])
MIRROR_ROOT = Path(os.environ["MIRROR_ROOT"])
HEAD_SHA = os.environ["HEAD_SHA"]
SUMMARY_JSON = Path(os.environ["SUMMARY_JSON"])

GIT_BIN = os.environ.get("GIT_ORACLE_BIN", "git")
GIT_EXEC = os.environ.get("GIT_EXEC_PATH", "") or None

TENANT = "11" * 16
REPO_ID = "22" * 16
PRINCIPAL = "33" * 16

ladder = {r["repo"]: r for r in dpr.load_ladder(REPO_ROOT / "scripts/bench/amplification_ladder.tsv")}
r_fg = ladder["thiserror"]
r_git = ladder["anyhow"]

MIRROR_ROOT.mkdir(parents=True, exist_ok=True)
mirror_thiserror = dpr.materialize_mirror(r_fg, MIRROR_ROOT, GIT_BIN, GIT_EXEC)
mirror_anyhow = dpr.materialize_mirror(r_git, MIRROR_ROOT, GIT_BIN, GIT_EXEC)

packed_thiserror = sum(p.stat().st_size for p in (mirror_thiserror / "objects/pack").glob("*.pack"))

# Populate real fg storage root via fg init + fg import on thiserror
fg_root = WORK / "fg-storage-thiserror"
fg_root.mkdir(parents=True, mode=0o700)
subprocess.run([FG_BIN, "init", str(fg_root), TENANT, REPO_ID, "sha1"], check=True)
subprocess.run(
    [
        FG_BIN,
        "import",
        str(fg_root),
        TENANT,
        REPO_ID,
        PRINCIPAL,
        "delta-proto-smoke",
        str(mirror_thiserror),
        "--json",
    ],
    check=True,
    stdout=subprocess.DEVNULL,
)

# Capture recursive SHA-256 digests before running read-only prototype
fg_digest_before = dpr.recursive_digest(fg_root)
mirror_digest_before = dpr.recursive_digest(mirror_anyhow)

out_fg = WORK / "thiserror-fg-root.ndjson"
out_git = WORK / "anyhow-mirror.ndjson"

subprocess.run(
    [
        FG_BENCH_BIN,
        "delta-prototype",
        "--fg-root",
        str(fg_root),
        "--packed-bytes",
        str(packed_thiserror),
        "--sha",
        HEAD_SHA,
        "--repo",
        "thiserror",
        "--corpus-class",
        r_fg["corpus_class"],
        "--commit",
        r_fg["pinned_commit"],
        "--threads",
        "4",
        "--aa-passes",
        "2",
        "--verify-readonly-digest",
        "--out",
        str(out_fg),
    ],
    check=True,
)

subprocess.run(
    [
        FG_BENCH_BIN,
        "delta-prototype",
        "--git-mirror",
        str(mirror_anyhow),
        "--sha",
        HEAD_SHA,
        "--repo",
        "anyhow",
        "--corpus-class",
        r_git["corpus_class"],
        "--commit",
        r_git["pinned_commit"],
        "--threads",
        "4",
        "--aa-passes",
        "2",
        "--verify-readonly-digest",
        "--out",
        str(out_git),
    ],
    check=True,
)

fg_digest_after = dpr.recursive_digest(fg_root)
mirror_digest_after = dpr.recursive_digest(mirror_anyhow)

rows_fg = [json.loads(l) for l in out_fg.read_text(encoding="utf-8").splitlines() if l.strip()]
rows_git = [json.loads(l) for l in out_git.read_text(encoding="utf-8").splitlines() if l.strip()]
all_rows = rows_fg + rows_git

req_fields = {
    "sha", "repo", "commit", "encoding", "params", "objects", "stored_bytes",
    "packed_bytes", "a_obj", "encode_ms", "reconstruct_ms_p50", "reconstruct_ms_p99",
    "reconstruct_ms_max", "chain_depth_max", "peak_rss_bytes", "oid_mismatches",
    "elapsed_ms", "outcome",
}

facts = {
    "fg_root_digest_unchanged": fg_digest_before == fg_digest_after,
    "mirror_digest_unchanged": mirror_digest_before == mirror_digest_after,
    "all_18_rows_present": len(rows_fg) == 9 and len(rows_git) == 9,
    "all_required_log_fields_present": all(req_fields.issubset(r.keys()) for r in all_rows),
    "zero_oid_mismatches": all(int(r["oid_mismatches"]) == 0 and r["outcome"] == "pass" for r in all_rows),
    "aa_bytes_exact_and_2_passes": all(r.get("aa_bytes_exact") is True and int(r.get("aa_passes", 0)) == 2 for r in all_rows),
}
SUMMARY_JSON.write_text(
    json.dumps(
        {
            "facts": facts,
            "fg_digest": fg_digest_after,
            "mirror_digest": mirror_digest_after,
            "rows": len(all_rows),
        },
        indent=2,
        sort_keys=True,
    ) + "\n",
    encoding="utf-8",
)
if not all(facts.values()):
    print(json.dumps(facts, indent=2))
    sys.exit(1)
PY
DRIVER_RC=$?
set -e

fge_phase assert
fge_assert_exit DPROTO-003 0 "$DRIVER_RC" \
  "delta-prototype smoke driver completed cleanly across fg-root and git-mirror inputs"

assert_fact() {
  local id=$1 key=$2 desc=$3 val="missing"
  if [[ -f "$SUMMARY_JSON" ]]; then
    val="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("facts",{}).get(sys.argv[2]) is True else "false")' "$SUMMARY_JSON" "$key")"
  fi
  fge_assert_eq "$id" "true" "$val" "$desc"
}

assert_fact DPROTO-004 fg_root_digest_unchanged "fg storage root recursive digest identical before and after run"
assert_fact DPROTO-005 mirror_digest_unchanged "bare Git mirror recursive digest identical before and after run"
assert_fact DPROTO-006 all_18_rows_present "all 9 encodings measured for both thiserror (fg-root) and anyhow (mirror)"
assert_fact DPROTO-007 all_required_log_fields_present "every NDJSON record carries all 18 required log fields"
assert_fact DPROTO-008 zero_oid_mismatches "zero native OID mismatches across every reconstruction"
assert_fact DPROTO-009 aa_bytes_exact_and_2_passes "A-A repeat pass reproduced exact stored_bytes on all 18 rows"

if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "work/storage-delta-prototype-smoke/summary.json" delta-prototype-smoke-summary
fi
fge_phase teardown
