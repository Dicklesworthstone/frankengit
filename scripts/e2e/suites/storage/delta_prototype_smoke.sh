#!/usr/bin/env bash
# Benchmark smoke suite for the offline delta storage prototype (frankengit-epic-zy8q.50).
#
# Runs `fgit-benchmark delta-prototype` on two small ladder repositories from
# `scripts/bench/amplification_ladder.tsv` (`thiserror` and `anyhow`):
#   1. `thiserror` imported into a real `fg` storage root via `fg init` + `fg import`,
#      then measured strictly read-only via `--fg-root` with before/after tree digest check.
#   2. `anyhow` measured strictly read-only from its pinned bare Git mirror via
#      `--git-mirror` with before/after tree digest check.
#   3. The same `thiserror` pack as the import, to check encoding agreement.
#
# Usage:
#   FGIT_ORACLE_ROOT=/path/to/oracle DELTA_PROTO_MIRROR_ROOT=/path/to/prepared \
#     FG_BIN=/path/to/fg FG_BENCH_BIN=/path/to/fgit-benchmark \
#     bash scripts/e2e/suites/storage/delta_prototype_smoke.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init storage-delta-prototype-smoke
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead "frankengit-epic-zy8q.50"
fge_context evidence_class "benchmark_delta_prototype_smoke"
fge_context non_claim "Measures thiserror via import and mirror, and anyhow via mirror, with A-A control and read-only digests. The historical 12-repo evidence lives in docs/evidence/delta-storage-prototype-2026-12-10.ndjson."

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

fge_context fg_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context bench_sha256 "$(sha256sum "$FG_BENCH_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir storage-delta-prototype-smoke)"
MIRROR_ROOT="${DELTA_PROTO_MIRROR_ROOT:-$WORK/mirrors}"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 \
  FG_BIN="$FG_BIN" \
  FG_BENCH_BIN="$FG_BENCH_BIN" \
  WORK_DIR="$WORK" \
  MIRROR_ROOT="$MIRROR_ROOT" \
  REPO_ROOT="$REPO_ROOT" \
  SUMMARY_JSON="$SUMMARY_JSON" \
python3 - <<'PY' >"$DRIVER_LOG" 2>&1
import json
import os
from pathlib import Path
import signal
import sys
import tempfile

REPO_ROOT = Path(os.environ["REPO_ROOT"])
sys.path.insert(0, str(REPO_ROOT / "scripts" / "bench"))
import amplification_ladder as al  # noqa: E402
import delta_prototype_runner as dpr  # noqa: E402

signal.signal(signal.SIGTERM, signal.default_int_handler)
signal.signal(signal.SIGHUP, signal.default_int_handler)
FG_BIN = Path(os.environ["FG_BIN"]).resolve(strict=True)
FG_BENCH_BIN = Path(os.environ["FG_BENCH_BIN"]).resolve(strict=True)
WORK = Path(os.environ["WORK_DIR"])
MIRROR_ROOT = Path(os.environ["MIRROR_ROOT"])
LOCAL = Path(os.environ.get("DELTA_PROTO_LOCAL_MIRRORS", "/data/projects"))
SUMMARY_JSON = Path(os.environ["SUMMARY_JSON"])
identities = {p: al.digest(p) for p in (FG_BIN, FG_BENCH_BIN)}

ladder = {row.repo: row for row in al.load_manifest(dpr.DEFAULT_LADDER_TSV)}
r_fg = ladder["thiserror"]
r_git = ladder["anyhow"]

with tempfile.TemporaryDirectory(prefix="fg-delta-smoke-") as sandbox:
    git, version = al.offline_oracle(REPO_ROOT, Path(sandbox))
    revision, dirty = git.metadata()
    mirror_thiserror, size_fg, stats_fg = al.prepared_source(git, version, r_fg, MIRROR_ROOT, LOCAL, MIRROR_ROOT)
    mirror_anyhow, size_git, stats_git = al.prepared_source(git, version, r_git, MIRROR_ROOT, LOCAL, MIRROR_ROOT)

    fg_root = WORK / "fg-storage-thiserror"
    cause = al.import_for_measurement(r_fg, FG_BIN, mirror_thiserror, fg_root, 1800, 512)
    if cause is not None:
        raise al.LadderError(f"thiserror import refused: {cause}")

    fg_digest_before = dpr.recursive_digest(fg_root)
    mirror_digest_before = dpr.recursive_digest(mirror_anyhow)
    rows_fg = dpr.measure(FG_BENCH_BIN, r_fg, fg_root, size_fg, stats_fg,
                          sha=revision, threads=4, passes=2, timeout=1800, fg_bin=FG_BIN)
    rows_git = dpr.measure(FG_BENCH_BIN, r_git, mirror_anyhow, size_git, stats_git,
                           sha=revision, threads=4, passes=2, timeout=1800)
    rows_pair = dpr.measure(FG_BENCH_BIN, r_fg, mirror_thiserror, size_fg, stats_fg,
                            sha=revision, threads=4, passes=2, timeout=1800)
    fg_digest_after = dpr.recursive_digest(fg_root)
    mirror_digest_after = dpr.recursive_digest(mirror_anyhow)
    if git.metadata()[0] != revision or any(al.digest(p) != sha for p, sha in identities.items()):
        raise al.LadderError("source revision or native executable changed during smoke test")

context = dpr.run_context(git, version, revision, dirty, identities[FG_BENCH_BIN], 4)
for filename, records in (("thiserror-fg-root.ndjson", rows_fg), ("anyhow-mirror.ndjson", rows_git),
                          ("thiserror-mirror.ndjson", rows_pair)):
    path = WORK / filename
    run_id = os.urandom(16).hex()
    al.write_snapshot(path, [dict(r, **context) for r in records], run_id, 1, complete=True)
    if dpr.summarize_ndjson(path)["run_id"] != run_id:
        raise al.LadderError(f"smoke output replaced during validation: {filename}")
comparison = dpr.compare_sources([WORK / "thiserror-fg-root.ndjson"], [WORK / "thiserror-mirror.ndjson"])
all_rows = rows_fg + rows_git + rows_pair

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
    "paired_encodings_match": len(rows_pair) == 9 and comparison["comparisons"] == 8 and not comparison["mismatches"],
    "all_required_log_fields_present": all(req_fields.issubset(r.keys()) for r in all_rows),
    "zero_oid_mismatches": all(int(r["oid_mismatches"]) == 0 and r["outcome"] == "pass" for r in all_rows),
    "aa_bytes_exact_and_2_passes": all(r.get("aa_bytes_exact") is True and int(r.get("aa_passes", 0)) == 2 for r in all_rows),
}
SUMMARY_JSON.write_text(
    json.dumps(
        {
            "facts": facts,
            "source_comparison": comparison,
            "driver_sha": revision,
            "dirty": dirty,
            "fg_sha256": identities[FG_BIN],
            "bench_sha256": identities[FG_BENCH_BIN],
            "git_provenance": git.identity,
            "git_version": version,
            "source_audit": rows_fg[0]["source_audit"],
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
assert_fact DPROTO-009 aa_bytes_exact_and_2_passes "A-A repeat pass reproduced exact stored_bytes on all 27 rows"
assert_fact DPROTO-010 paired_encodings_match "all eight thiserror candidate encodings agree across both readers"

if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$SUMMARY_JSON" delta-prototype-smoke-summary
  fge_artifact "$WORK/thiserror-fg-root.ndjson" delta-prototype-fg-rows
  fge_artifact "$WORK/anyhow-mirror.ndjson" delta-prototype-git-rows
  fge_artifact "$WORK/thiserror-mirror.ndjson" delta-prototype-paired-rows
fi
fge_artifact "$DRIVER_LOG" delta-prototype-log
fge_phase teardown
