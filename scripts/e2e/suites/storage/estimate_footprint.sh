#!/usr/bin/env bash
# End-to-end verification of `fg estimate` across the full amplification ladder
# (`scripts/bench/amplification_ladder.tsv`) for frankengit-epic-zy8q.47.
#
# Exercises the real `fg` binary through `FG_BIN` (zero mocks):
#   1. Runs `fg estimate <mirror> --json`, real `fg init` + `fg import` +
#      `fg index build genesis` on every admitted ladder repository (11 repos),
#      asserting predicted `objects` within 0.5% and predicted totals (both
#      with and without index) within 5.0% of measured storage bytes.
#   2. Runs `fg estimate <mirror> --json` AND real `fg import --max-expanded-mib 1048576`
#      on every ladder repository above import bounds (`asupersync`), asserting
#      exit 0 with a full prediction and exact refusal-cause parity with `fg import`.
#   3. Verifies read-only invariance: runs `fg estimate --json` with both the
#      source tree and `TMPDIR` made unwritable (`chmod -R a-w`), verifying
#      exit 0 and identical before/after recursive SHA-256 source digest.
#   4. Verifies CLI exit codes (usage error -> 2, typed refusals -> 3 paired
#      with accepted twins) and schema/log completeness (every required field).
#
# Usage:
#   Use the pinned offline oracle with a prepared cache or local mirrors.
#   ESTIMATE_REPOS filters by comma-separated names. EST-007 requires
#   asupersync and the accuracy checks also require an admitted repository.
#   ESTIMATE_LOCAL_MIRRORS=/path/to/local/repos FG_BIN=/abs/path/to/fg \
#     bash scripts/e2e/suites/storage/estimate_footprint.sh
#   ESTIMATE_MIRROR_ROOT=/path/to/mirrors FG_BIN=/abs/path/to/fg \
#     bash scripts/e2e/suites/storage/estimate_footprint.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init storage-estimate-footprint
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.47"
fge_context evidence_class "e2e_binary_storage_estimate"
fge_context non_claim "Measures fg estimate against import and the actual genesis index coverage on the selected SHA-1 ladder entries. A filtered run covers only its selection. A partial index cannot establish full index size."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd EST-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

HEAD_SHA="$(fge__git_revision "$REPO_ROOT")"
fge_context repo_sha "$HEAD_SHA"

WORK="$(fge_tempdir storage-estimate-footprint)"
DEFAULT_MIRROR_CACHE="/tmp/fg-amp-bare-cache-20261210"
if [[ -n "${ESTIMATE_MIRROR_ROOT:-}" ]]; then
  MIRROR_ROOT="$ESTIMATE_MIRROR_ROOT"
elif [[ -d "$DEFAULT_MIRROR_CACHE" ]]; then
  MIRROR_ROOT="$DEFAULT_MIRROR_CACHE"
else
  MIRROR_ROOT="$WORK/mirrors"
fi
LOG_NDJSON="$WORK/estimate_footprint.ndjson"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
PYTHONDONTWRITEBYTECODE=1 \
  FG_BIN="$FG_BIN" \
  REPO_ROOT="$REPO_ROOT" \
  WORK_DIR="$WORK" \
  MIRROR_ROOT="$MIRROR_ROOT" \
  HEAD_SHA="$HEAD_SHA" \
  LOG_NDJSON="$LOG_NDJSON" \
  SUMMARY_JSON="$SUMMARY_JSON" \
  ESTIMATE_REPOS="${ESTIMATE_REPOS:-}" \
python3 - <<'PY' >"$DRIVER_LOG" 2>&1
from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(os.environ["REPO_ROOT"])
sys.path.insert(0, str(REPO_ROOT / "scripts" / "bench"))
import amplification_ladder as al  # noqa: E402
import delta_prototype_runner as dpr  # noqa: E402

FG_BIN = os.environ["FG_BIN"]
WORK = Path(os.environ["WORK_DIR"])
MIRROR_ROOT = Path(os.environ["MIRROR_ROOT"])
HEAD_SHA = os.environ["HEAD_SHA"]
LOG_NDJSON = Path(os.environ["LOG_NDJSON"])
SUMMARY_JSON = Path(os.environ["SUMMARY_JSON"])
REPO_FILTER = {r.strip() for r in os.environ.get("ESTIMATE_REPOS", "").split(",") if r.strip()}

signal.signal(signal.SIGTERM, signal.default_int_handler)
signal.signal(signal.SIGHUP, signal.default_int_handler)
if os.environ.get("FGIT_GIT_ORACLE_BIN"):
    raise RuntimeError("custom Git is not permitted for offline replay")
oracle_dir = tempfile.TemporaryDirectory(prefix="fg-estimate-oracle-")
oracle = al.PinnedGit(REPO_ROOT, Path(oracle_dir.name), "")
revision, dirty = oracle.metadata()
if revision != HEAD_SHA:
    raise RuntimeError("source revision changed during oracle setup")
version = al.capture([*oracle.file_command(oracle.work), "--version"], timeout=30)
version.check_returncode()
GIT_VER = version.stdout.decode().strip()
pin = oracle.identity["pin"]
matched = (pin, GIT_VER.removeprefix("git version ")) in al.load_oracle_pins(REPO_ROOT)
if not matched:
    raise RuntimeError(f"pinned Git installation returned an unexpected version: {GIT_VER}")
LOCAL_MIRRORS = Path(os.environ.get("ESTIMATE_LOCAL_MIRRORS", "/data/projects"))
binary_sha256 = al.digest(Path(FG_BIN))

TENANT = "11" * 16
REPO_ID = "22" * 16
PRINCIPAL = "33" * 16
DEFAULT_INDEX_NAME = "genesis"
MEASUREMENT_TIMEOUT_SECS = 1800
NATIVE_TIMEOUT = ("--timeout-secs", str(MEASUREMENT_TIMEOUT_SECS))

REQUIRED_LOG_FIELDS = (
    "sha",
    "repo",
    "commit",
    "object_format",
    "objects",
    "expanded_bytes",
    "packed_bytes",
    "component",
    "predicted_bytes",
    "actual_bytes",
    "error_pct",
    "elapsed_ms",
    "outcome",
    "refusal_cause",
)

REQUIRED_ESTIMATE_KEYS = (
    "schema",
    "schema_version",
    "fg_sha",
    "object_format",
    "objects",
    "packed_bytes",
    "refs",
    "commits",
    "tip_tree_bytes",
    "components",
    "totals",
    "a_obj",
    "a_total_with_index",
    "a_total_without_index",
    "import_admission",
    "model_version",
    "elapsed_ms",
)


def pct_error(predicted: int, actual: int) -> float:
    if actual == 0:
        return 0.0 if predicted == 0 else 100.0
    return round(abs(predicted - actual) * 100.0 / actual, 4)


def run_cmd(cmd: list[str], env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], int]:
    t0 = time.monotonic()
    result = al.capture(cmd, env=env, timeout=MEASUREMENT_TIMEOUT_SECS, terminate_grace=5)
    proc = subprocess.CompletedProcess(cmd, result.returncode, result.stdout.decode(), result.stderr.decode())
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc, elapsed_ms


def chmod_tree(root: Path, add_write: bool) -> None:
    entries: list[Path] = [root]
    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        for d in dirnames:
            entries.append(dp / d)
        for f in filenames:
            entries.append(dp / f)
    if add_write:
        for p in entries:
            mode = os.lstat(p).st_mode
            os.chmod(p, mode | stat.S_IWUSR | (stat.S_IXUSR if p.is_dir() else 0))
    else:
        for p in reversed(entries):
            mode = os.lstat(p).st_mode
            os.chmod(p, mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def detect_import_refusal_cause(stderr: str, stdout: str) -> str:
    combined = f"{stderr}\n{stdout}"
    for token in (
        "ObjectSizeLimit",
        "TotalExpandedLimit",
        "CommandLimitExceeded",
        "ObjectLimitExceeded",
        "PublicationMetadataTooLarge",
        "HeadNotSymbolic",
    ):
        if token in combined:
            return token
    return al.parse_import_refusal_cause(stdout, stderr)


ladder = al.load_manifest(REPO_ROOT / "scripts/bench/amplification_ladder.tsv")
if REPO_FILTER:
    missing = REPO_FILTER - {row.repo for row in ladder}
    if missing:
        raise RuntimeError(f"unknown ladder repositories: {sorted(missing)}")
    ladder = [row for row in ladder if row.repo in REPO_FILTER]
if not ladder:
    raise RuntimeError("no ladder repositories selected")

MIRROR_ROOT.mkdir(parents=True, exist_ok=True)
log_records: list[dict[str, object]] = []
admitted_results: list[dict[str, object]] = []
over_bound_results: list[dict[str, object]] = []

schema_valid = True
max_obj_err_pct = 0.0
max_total_no_idx_err_pct = 0.0
max_total_with_idx_err_pct = 0.0
all_admitted_within_5pct = True
all_objects_within_0_5pct = True
all_over_bound_matched = True

sources = {}
readonly_row = next((row for row in ladder if row.repo == "thiserror"), ladder[0])

for row in ladder:
    repo = row.repo
    commit = row.pinned_commit
    mirror, size, stats = al.prepared_source(oracle, GIT_VER, row, MIRROR_ROOT, LOCAL_MIRRORS, MIRROR_ROOT)
    sources[repo] = dict(commit=commit, pack_sha256=stats["pack_sha256"], packed_bytes=size)
    if row == readonly_row:
        ro_source_base = mirror

    est_proc, est_ms = run_cmd([FG_BIN, "estimate", str(mirror), "--json", *NATIVE_TIMEOUT])
    if est_proc.returncode != 0:
        raise RuntimeError(
            f"fg estimate failed on {repo} (rc={est_proc.returncode}): {est_proc.stderr}"
        )
    est = json.loads(est_proc.stdout)
    al.storage_prediction(est, stats["objects"], size, stats["by_kind"]["commit"], stats["expanded_bytes"])
    if est["objects"]["by_kind"] != stats["by_kind"] or est["refs"] != 1:
        raise RuntimeError(f"estimate differs from the single-ref source for {repo}")
    if row == readonly_row:
        expected_readonly = est
    for k in REQUIRED_ESTIMATE_KEYS:
        if k not in est:
            schema_valid = False
    if est.get("schema") != "frankengit.estimate.v1" or est.get("schema_version") != 1:
        schema_valid = False

    obj_format = str(est["object_format"])
    obj_count = int(est["objects"]["count"])
    expanded_bytes = int(est["objects"]["expanded_bytes"])
    packed_bytes = int(est["packed_bytes"])
    pred_comp = est["components"]
    pred_totals = est["totals"]
    admission = est["import_admission"]
    admitted = bool(admission["admitted"])
    refusal_causes = [str(r["cause"]) for r in admission["refusals"]]

    print(
        f"[estimate] {repo:14s} objs={obj_count:7d} exp={expanded_bytes:13d} "
        f"packed={packed_bytes:10d} admitted={admitted} refusals={refusal_causes} ({est_ms}ms)",
        flush=True,
    )

    if admitted:
        storage_root = WORK / f"storage-{repo}"
        storage_root.mkdir(parents=True, mode=0o700)
        init_proc, _ = run_cmd([FG_BIN, "init", str(storage_root), TENANT, REPO_ID, obj_format])
        if init_proc.returncode != 0:
            raise RuntimeError(f"fg init failed for {repo}: {init_proc.stderr}")

        imp_proc, imp_ms = run_cmd(
            [
                FG_BIN,
                "import",
                str(storage_root),
                TENANT,
                REPO_ID,
                PRINCIPAL,
                f"est-{repo}",
                str(mirror),
                *NATIVE_TIMEOUT,
                "--max-expanded-mib",
                "1048576",
                "--json",
            ]
        )
        if imp_proc.returncode != 0:
            raise RuntimeError(f"fg import failed on admitted repo {repo}: {imp_proc.stderr}")
        al.import_refusal(imp_proc)

        pre_idx_measured = al.measure_storage_root(storage_root)
        actual_without_index = sum(c.apparent_bytes for c in pre_idx_measured.values())

        idx_proc, idx_ms = run_cmd(
            [
                FG_BIN,
                # The index CLI takes a global deadline. Without it the
                # database class can cancel the build after just 15 seconds.
                *NATIVE_TIMEOUT,
                "index",
                str(storage_root),
                TENANT,
                REPO_ID,
                obj_format,
                "refs/heads/main",
                "build",
                DEFAULT_INDEX_NAME,
            ]
        )
        try:
            index_outcome, reason, coverage = al.index_result(idx_proc, commit)
        except al.LadderError as error:
            raise RuntimeError(f"index on {repo} after {idx_ms}ms: {error}") from error
        if coverage is None:
            raise RuntimeError(f"fg index build refused on {repo}: {reason}")
        post_idx_measured, audit = al.audited_storage(
            row, Path(FG_BIN), storage_root, obj_count, expanded_bytes, MEASUREMENT_TIMEOUT_SECS,
            json.loads(idx_proc.stdout)["snapshot_token"],
        )
        sources[repo].update(source_audit=audit, index_outcome=index_outcome, index_coverage=coverage)
        actual_objects = post_idx_measured["objects"].apparent_bytes
        actual_authority = post_idx_measured["authority_db"].apparent_bytes
        actual_derived_index = post_idx_measured["derived_index"].apparent_bytes
        actual_other = (
            post_idx_measured["received_pack_cache"].apparent_bytes
            + post_idx_measured["staging"].apparent_bytes
            + post_idx_measured["maintenance"].apparent_bytes
        )
        actual_with_index = sum(c.apparent_bytes for c in post_idx_measured.values())

        obj_err = pct_error(int(pred_comp["objects"]), actual_objects)
        no_idx_err = pct_error(int(pred_totals["without_index"]), actual_without_index)
        with_idx_err = pct_error(int(pred_totals["with_index"]), actual_with_index)

        max_obj_err_pct = max(max_obj_err_pct, obj_err)
        max_total_no_idx_err_pct = max(max_total_no_idx_err_pct, no_idx_err)
        max_total_with_idx_err_pct = max(max_total_with_idx_err_pct, with_idx_err)
        if obj_err > 0.5:
            all_objects_within_0_5pct = False
        if no_idx_err > 5.0 or with_idx_err > 5.0:
            all_admitted_within_5pct = False

        print(
            f"  [actual] {repo:14s} obj_err={obj_err:6.4f}% no_idx_err={no_idx_err:6.4f}% "
            f"with_idx_err={with_idx_err:6.4f}% (pred_idx={pred_comp['derived_index']} act_idx={actual_derived_index}, "
            f"imp={imp_ms}ms idx={idx_ms}ms)",
            flush=True,
        )

        comparisons = [
            ("objects", int(pred_comp["objects"]), actual_objects),
            ("authority_db", int(pred_comp["authority_db"]), actual_authority),
            ("derived_index", int(pred_comp["derived_index"]), actual_derived_index),
            ("other", int(pred_comp["other"]), actual_other),
            ("total_without_index", int(pred_totals["without_index"]), actual_without_index),
            ("total_with_index", int(pred_totals["with_index"]), actual_with_index),
        ]
        for comp_name, pred_b, act_b in comparisons:
            err = pct_error(pred_b, act_b)
            log_records.append(
                {
                    "sha": HEAD_SHA,
                    "repo": repo,
                    "commit": commit,
                    "object_format": obj_format,
                    "objects": obj_count,
                    "expanded_bytes": expanded_bytes,
                    "packed_bytes": packed_bytes,
                    "component": comp_name,
                    "index_outcome": index_outcome,
                    "index_coverage": coverage,
                    "predicted_bytes": pred_b,
                    "actual_bytes": act_b,
                    "error_pct": err,
                    "elapsed_ms": est_ms,
                    "outcome": "pass",
                    "refusal_cause": None,
                }
            )

        admitted_results.append(
            {
                "repo": repo,
                "index_outcome": index_outcome,
                "index_coverage": coverage,
                "objects_err_pct": obj_err,
                "total_without_index_err_pct": no_idx_err,
                "total_with_index_err_pct": with_idx_err,
                "predicted_without_index": int(pred_totals["without_index"]),
                "actual_without_index": actual_without_index,
                "predicted_with_index": int(pred_totals["with_index"]),
                "actual_with_index": actual_with_index,
                "predicted_derived_index": int(pred_comp["derived_index"]),
                "actual_derived_index": actual_derived_index,
                "estimate_elapsed_ms": est_ms,
            }
        )
    else:
        # Above-bound ladder repository: run real fg import --max-expanded-mib 1048576
        # and verify fg import refuses with a cause code reported by fg estimate.
        storage_root = WORK / f"storage-overbound-{repo}"
        storage_root.mkdir(parents=True, mode=0o700)
        init_proc, _ = run_cmd([FG_BIN, "init", str(storage_root), TENANT, REPO_ID, obj_format])
        if init_proc.returncode != 0:
            raise RuntimeError(f"fg init failed for overbound {repo}: {init_proc.stderr}")

        imp_proc, imp_ms = run_cmd(
            [
                FG_BIN,
                "import",
                str(storage_root),
                TENANT,
                REPO_ID,
                PRINCIPAL,
                f"est-overbound-{repo}",
                str(mirror),
                *NATIVE_TIMEOUT,
                "--max-expanded-mib",
                "1048576",
                "--json",
            ]
        )
        al.import_refusal(imp_proc)
        observed_cause = detect_import_refusal_cause(imp_proc.stderr, imp_proc.stdout)
        cause_matched = (
            imp_proc.returncode != 0
            and obj_count > 0
            and int(pred_comp["objects"]) > 0
            and observed_cause in refusal_causes
        )
        if not cause_matched:
            all_over_bound_matched = False

        print(
            f"  [overbound] {repo:14s} imp_rc={imp_proc.returncode} observed={observed_cause} "
            f"predicted_refusals={refusal_causes} matched={cause_matched} ({imp_ms}ms)",
            flush=True,
        )
        log_records.append(
            {
                "sha": HEAD_SHA,
                "repo": repo,
                "commit": commit,
                "object_format": obj_format,
                "objects": obj_count,
                "expanded_bytes": expanded_bytes,
                "packed_bytes": packed_bytes,
                "component": "total_with_index",
                "predicted_bytes": int(pred_totals["with_index"]),
                "actual_bytes": None,
                "error_pct": None,
                "elapsed_ms": est_ms,
                "outcome": "over_bound_predicted" if cause_matched else "over_bound_mismatch",
                "refusal_cause": observed_cause,
            }
        )
        over_bound_results.append(
            {
                "repo": repo,
                "import_rc": imp_proc.returncode,
                "observed_import_cause": observed_cause,
                "predicted_refusals": refusal_causes,
                "predicted_objects_bytes": int(pred_comp["objects"]),
                "predicted_total_with_index": int(pred_totals["with_index"]),
                "matched": cause_matched,
                "estimate_elapsed_ms": est_ms,
            }
        )

# AC5: Read-only run with unwritable source AND unwritable TMPDIR + before/after recursive digest.
ro_source = WORK / "readonly-source"
ro_tmp = WORK / "readonly-tmp"
shutil.copytree(ro_source_base, ro_source)
ro_tmp.mkdir(parents=True, mode=0o700)
digest_before = dpr.recursive_digest(ro_source)

ro_rc = -1
ro_elapsed_ms = 0
ro_json_ok = False
try:
    chmod_tree(ro_source, add_write=False)
    chmod_tree(ro_tmp, add_write=False)
    ro_env = dict(os.environ)
    ro_env["TMPDIR"] = str(ro_tmp)
    ro_proc, ro_elapsed_ms = run_cmd([FG_BIN, "estimate", str(ro_source), "--json", *NATIVE_TIMEOUT], env=ro_env)
    ro_rc = ro_proc.returncode
    if ro_rc == 0:
        ro_parsed = json.loads(ro_proc.stdout)
        ro_json_ok = (
            ro_parsed.get("schema") == "frankengit.estimate.v1" and ro_parsed["objects"]["count"] > 0
            and {k: v for k, v in ro_parsed.items() if k != "elapsed_ms"}
            == {k: v for k, v in expected_readonly.items() if k != "elapsed_ms"}
        )
finally:
    chmod_tree(ro_source, add_write=True)
    chmod_tree(ro_tmp, add_write=True)

digest_after = dpr.recursive_digest(ro_source)
ro_digest_unchanged = digest_before == digest_after
ro_tmp_empty = not any(ro_tmp.iterdir())
log_records.append(
    {
        "sha": HEAD_SHA,
        "repo": "readonly_invariance",
        "commit": readonly_row.pinned_commit,
        "source_repo": readonly_row.repo,
        "object_format": "sha1",
        "objects": 0,
        "expanded_bytes": 0,
        "packed_bytes": 0,
        "component": "read_only_check",
        "predicted_bytes": 0,
        "actual_bytes": 0,
        "error_pct": 0.0,
        "elapsed_ms": ro_elapsed_ms,
        "outcome": "pass" if (ro_rc == 0 and ro_json_ok and ro_digest_unchanged and ro_tmp_empty) else "fail",
        "refusal_cause": None,
    }
)

# AC4: CLI exit codes and paired typed refusals via live fg binary.
usage_proc, _ = run_cmd([FG_BIN, "estimate"])
usage_timeout_zero, _ = run_cmd([FG_BIN, "estimate", str(ro_source), "--timeout-secs", "0"])

not_repo_dir = WORK / "not-a-repo"
not_repo_dir.mkdir(parents=True)
not_repo_proc, not_repo_ms = run_cmd([FG_BIN, "estimate", str(not_repo_dir), "--json"])
not_repo_err = json.loads(not_repo_proc.stderr) if not_repo_proc.stderr.strip().startswith("{") else {}

corrupt_pack_repo = WORK / "corrupt-pack-repo"
shutil.copytree(ro_source, corrupt_pack_repo)
pack_files = sorted((corrupt_pack_repo / "objects" / "pack").glob("*.pack"))
if not pack_files:
    raise RuntimeError("expected at least one .pack file in copied source for corrupt-pack test")
pack_data = bytearray(pack_files[0].read_bytes())
pack_data[min(20, len(pack_data) - 1)] ^= 0xFF
pack_files[0].write_bytes(bytes(pack_data))
corrupt_pack_proc, corrupt_pack_ms = run_cmd([FG_BIN, "estimate", str(corrupt_pack_repo), "--json"])
corrupt_pack_err = json.loads(corrupt_pack_proc.stderr) if corrupt_pack_proc.stderr.strip().startswith("{") else {}

bad_fmt_repo = WORK / "unsupported-format-repo"
shutil.copytree(ro_source, bad_fmt_repo)
(bad_fmt_repo / "config").write_text(
    "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = blake3\n",
    encoding="utf-8",
)
bad_fmt_proc, bad_fmt_ms = run_cmd([FG_BIN, "estimate", str(bad_fmt_repo), "--json"])
bad_fmt_err = json.loads(bad_fmt_proc.stderr) if bad_fmt_proc.stderr.strip().startswith("{") else {}

# Also test unreadable_path (chmod 000 directory, restored cleanly in finally).
unreadable_dir = WORK / "unreadable-repo"
shutil.copytree(ro_source, unreadable_dir)
unreadable_rc = -1
unreadable_err: dict[str, object] = {}
unreadable_ms = 0
try:
    os.chmod(unreadable_dir, 0o000)
    unreadable_proc, unreadable_ms = run_cmd([FG_BIN, "estimate", str(unreadable_dir), "--json"])
    unreadable_rc = unreadable_proc.returncode
    if unreadable_proc.stderr.strip().startswith("{"):
        unreadable_err = json.loads(unreadable_proc.stderr)
finally:
    os.chmod(unreadable_dir, 0o700)

for name, rc, parsed, ms in (
    ("refusal_not_a_repo", not_repo_proc.returncode, not_repo_err, not_repo_ms),
    ("refusal_corrupt_pack", corrupt_pack_proc.returncode, corrupt_pack_err, corrupt_pack_ms),
    ("refusal_unsupported_format", bad_fmt_proc.returncode, bad_fmt_err, bad_fmt_ms),
    ("refusal_unreadable_path", unreadable_rc, unreadable_err, unreadable_ms),
):
    log_records.append(
        {
            "sha": HEAD_SHA,
            "repo": name,
            "commit": "n/a",
            "object_format": "unknown",
            "objects": 0,
            "expanded_bytes": 0,
            "packed_bytes": 0,
            "component": "refusal",
            "predicted_bytes": None,
            "actual_bytes": None,
            "error_pct": None,
            "elapsed_ms": ms,
            "outcome": "refused" if rc == 3 else f"unexpected_rc_{rc}",
            "refusal_cause": parsed.get("refusal_cause"),
        }
    )

if oracle.metadata()[0] != revision or al.digest(Path(FG_BIN)) != binary_sha256:
    raise RuntimeError("source revision or fg binary changed during measurement")
oracle_dir.cleanup()

# Write NDJSON log and validate every row carries all 14 required fields.
all_log_fields_present = True
with LOG_NDJSON.open("w", encoding="utf-8") as fh:
    for rec in log_records:
        for field in REQUIRED_LOG_FIELDS:
            if field not in rec:
                all_log_fields_present = False
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

summary = {
    "head_sha": HEAD_SHA,
    "git_version": GIT_VER,
    "oracle_pin_matched": matched,
    "git_provenance": oracle.identity,
    "fg_sha256": binary_sha256,
    "measurement_timeout_secs": MEASUREMENT_TIMEOUT_SECS,
    "dirty": dirty,
    "sources": sources,
    "readonly_repo": readonly_row.repo,
    "ladder_count": len(ladder),
    "admitted_count": len(admitted_results),
    "over_bound_count": len(over_bound_results),
    "schema_valid": schema_valid,
    "all_log_fields_present": all_log_fields_present,
    "log_record_count": len(log_records),
    "max_objects_err_pct": max_obj_err_pct,
    "max_total_without_index_err_pct": max_total_no_idx_err_pct,
    "max_total_with_index_err_pct": max_total_with_idx_err_pct,
    "all_objects_within_0_5pct": all_objects_within_0_5pct,
    "all_admitted_within_5pct": all_admitted_within_5pct,
    "all_over_bound_matched": all_over_bound_matched,
    "readonly_rc": ro_rc,
    "readonly_json_ok": ro_json_ok,
    "readonly_digest_unchanged": ro_digest_unchanged,
    "readonly_tmp_empty": ro_tmp_empty,
    "usage_no_args_rc": usage_proc.returncode,
    "usage_zero_timeout_rc": usage_timeout_zero.returncode,
    "not_a_repo_rc": not_repo_proc.returncode,
    "not_a_repo_cause": not_repo_err.get("refusal_cause"),
    "corrupt_pack_rc": corrupt_pack_proc.returncode,
    "corrupt_pack_cause": corrupt_pack_err.get("refusal_cause"),
    "unsupported_format_rc": bad_fmt_proc.returncode,
    "unsupported_format_cause": bad_fmt_err.get("refusal_cause"),
    "unreadable_path_rc": unreadable_rc,
    "unreadable_path_cause": unreadable_err.get("refusal_cause"),
    "admitted_results": admitted_results,
    "over_bound_results": over_bound_results,
}
SUMMARY_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
DRIVER_RC=$?
set -e

fge_assert_exit EST-002 0 "$DRIVER_RC" "estimate_footprint driver completed across the amplification ladder"
fge_assert_cmd EST-003 "summary JSON and NDJSON log files exist" \
  test -s "$SUMMARY_JSON" -a -s "$LOG_NDJSON"

fge_phase assert
check_summary() {
  python3 - "$SUMMARY_JSON" "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
expr = sys.argv[2]
ok = eval(expr, {"__builtins__": {}}, {"d": data})
if not ok:
    print(f"ASSERTION FAILED: {expr}", file=sys.stderr)
    print(json.dumps(data, indent=2, sort_keys=True), file=sys.stderr)
    sys.exit(1)
PY
}

fge_assert_cmd EST-004 "every fg estimate JSON payload conforms to frankengit.estimate.v1 schema" \
  check_summary "d['schema_valid'] is True"

fge_assert_cmd EST-005 "predicted object bytes are within 0.5% of measured object bytes on every admitted ladder repository" \
  check_summary "d['admitted_count'] >= 1 and d['all_objects_within_0_5pct'] is True"

fge_assert_cmd EST-006 "predicted total stored bytes are within 5.0% of measured totals (both with and without index) on every admitted ladder repository" \
  check_summary "d['admitted_count'] >= 1 and d['all_admitted_within_5pct'] is True"

fge_assert_cmd EST-007 "above-bound ladder repository returns full prediction and matches live fg import refusal cause" \
  check_summary "d['over_bound_count'] >= 1 and d['all_over_bound_matched'] is True"

fge_assert_cmd EST-008 "read-only run succeeds with unwritable source and TMPDIR and leaves source digest unchanged" \
  check_summary "d['readonly_rc'] == 0 and d['readonly_json_ok'] is True and d['readonly_digest_unchanged'] is True and d['readonly_tmp_empty'] is True"

fge_assert_cmd EST-009 "CLI usage errors exit 2 and typed refusals exit 3 with exact refusal causes" \
  check_summary "d['usage_no_args_rc'] == 2 and d['usage_zero_timeout_rc'] == 2 and d['not_a_repo_rc'] == 3 and d['not_a_repo_cause'] == 'not_a_repository' and d['corrupt_pack_rc'] == 3 and d['corrupt_pack_cause'] == 'corrupt_pack_or_index' and d['unsupported_format_rc'] == 3 and d['unsupported_format_cause'] == 'unsupported_object_format' and d['unreadable_path_rc'] == 3 and d['unreadable_path_cause'] == 'unreadable_path'"

fge_assert_cmd EST-010 "NDJSON e2e log contains every required field on every record" \
  check_summary "d['all_log_fields_present'] is True and d['log_record_count'] >= 10"

fge_artifact "$LOG_NDJSON" estimate-footprint-ndjson
fge_artifact "$SUMMARY_JSON" estimate-footprint-summary
fge_artifact "$DRIVER_LOG" estimate-footprint-driver-log

fge_phase teardown
