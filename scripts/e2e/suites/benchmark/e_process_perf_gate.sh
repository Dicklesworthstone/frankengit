#!/usr/bin/env bash
# E2E suite: Anytime-Valid Integer E-Process Performance Regression Gate
# (`frankengit-15zs`, Plan §48 / DoD 17).
#
# Drives real prebuilt `fg` and `fgit-benchmark` binaries across BOTH SHA-1 and
# SHA-256 repositories with:
#   1. Interleaved A/A control (`fg doctor` arm A vs arm B, AB/BA order):
#      must stay strictly below 100_000_000 ppm (alpha = 0.01), exit 0 (admitted),
#      emit valid SHA-256-committed Galaxy-Brain `e_fdr` card and `compare_ppm`.
#   2. Planted-regression A/B control (deterministic injected candidate latency):
#      must cross wealth_ppm >= 100_000_000 ppm, exit 3 (regression_detected),
#      early-stop, and populate overwhelming expected-loss posterior (> 990_000 ppm).
#   3. Insufficient-support fallback control (`n = 4 < 8`):
#      must exit 4 (insufficient_support_fallback, `evidence_gap`).
#   4. Exact bit-identical replay of `evidence_body_sha256` and `card_sha256`.
#   5. Live `perf_targets.py::compute_e_process_aa_gates` binary integration parity.
#
# Usage:
#   FG_BIN=/abs/path/to/fg FG_BENCH_BIN=/abs/path/to/fgit-benchmark \
#     bash scripts/e2e/suites/benchmark/e_process_perf_gate.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-e-process-perf-gate
fge_kind e2e-binary
fge_context bead frankengit-15zs
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_e_process_perf_gate
fge_context non_claim 'Proves anytime-valid integer e-process (Bernoulli + predictable BoundedRatioEProcess convex mixture), expected_loss::compare_ppm, PolicyGate deterministic fallback, and SHA-256-committed Galaxy-Brain e_fdr card emission against real prebuilt fg and fgit-benchmark binaries across SHA-1 and SHA-256 single-node traces; does not claim hosted multi-region SLO compliance.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/release/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/release/fg"
elif [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

FG_BENCH_BIN="${FG_BENCH_BIN:-}"
if [ -z "$FG_BENCH_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fgit-benchmark" ]; then
  FG_BENCH_BIN="${CARGO_TARGET_DIR}/debug/fgit-benchmark"
elif [ -z "$FG_BENCH_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/release/fgit-benchmark" ]; then
  FG_BENCH_BIN="${CARGO_TARGET_DIR}/release/fgit-benchmark"
elif [ -z "$FG_BENCH_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-benchmark" ]; then
  FG_BENCH_BIN="$(dirname "$FG_BIN")/fgit-benchmark"
fi

fge_assert_cmd EPROC-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd EPROC-002 'FG_BENCH_BIN names a prebuilt executable fgit-benchmark binary' \
  test -n "$FG_BENCH_BIN" -a -x "$FG_BENCH_BIN"
fge_assert_cmd EPROC-003 'python3 is available to drive dual-hash interleaved timing controls' \
  command -v python3
check_integer_gate_sources() {
  local file rc
  for file in fgit-statistics fgit-benchmark; do
    grep -q '^#!\[forbid(unsafe_code)\]' "$REPO_ROOT/crates/$file/src/lib.rs" || return 1
  done
  for file in fgit-statistics/src/e_process.rs fgit-benchmark/src/e_process_gate.rs; do
    rc=0
    grep -E '\b(f32|f64)\b' "$REPO_ROOT/crates/$file" || rc=$?
    # Only "no matches" is conclusive. An unreadable module must also fail.
    [[ $rc == 1 ]] || return 1
  done
}
fge_assert_cmd EPROC-004 'fgit-statistics and fgit-benchmark forbid unsafe and e-process modules use zero floats' \
  check_integer_gate_sources

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fgit_benchmark_digest "$(fge_digest_file "$FG_BENCH_BIN")"

WORK="$(fge_tempdir benchmark-e-process-perf-gate)"
SUMMARY_REL="e_process_perf_gate_summary.json"
NDJSON_REL="e_process_perf_gate_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 180 e-process-perf-gate-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB - \
    "$REPO_ROOT" "$FG_BIN" "$FG_BENCH_BIN" "$WORK" "$SUMMARY_JSON" "$NDJSON_LOG" <<'PY' || true
import hashlib
import json
import os
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
fg_bin = Path(sys.argv[2]).resolve()
bench_bin = Path(sys.argv[3]).resolve()
work = Path(sys.argv[4]).resolve()
summary_path = Path(sys.argv[5]).resolve()
ndjson_path = Path(sys.argv[6]).resolve()

sys.path.insert(0, str(repo_root / "scripts" / "e2e" / "suites" / "benchmark"))
import perf_targets as pt  # noqa: E402


def run_checked(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


TENANT_HEX = "15151515151515151515151515151515"
REPO_HEX_BY_FMT = {
    "sha1": "21212121212121212121212121212121",
    "sha256": "26262626262626262626262626262626",
}


def time_fg_doctor_us(root: Path, repo_hex: str, extra_delay_ns: int = 0) -> int:
    t0 = time.monotonic_ns()
    run_checked([str(fg_bin), "doctor", str(root), TENANT_HEX, repo_hex])
    if extra_delay_ns > 0:
        target = time.monotonic_ns() + extra_delay_ns
        while time.monotonic_ns() < target:
            time.sleep(0.0005)
    elapsed_ns = max(1_000, time.monotonic_ns() - t0)
    return max(1, elapsed_ns // 1_000)


def write_pairs_tsv(path: Path, pairs: list[tuple[int, int]]) -> None:
    lines = ["# baseline_us\tcandidate_us\n"]
    lines.extend(f"{b}\t{c}\n" for b, c in pairs)
    path.write_text("".join(lines), encoding="utf-8")


def invoke_gate(
    tsv: Path,
    out_json: Path,
    *,
    population: str,
    selection: str,
    evidence_id: str,
    trace_id: str,
    git_sha: str,
    object_format: str,
) -> tuple[int, dict]:
    proc = subprocess.run(
        [
            str(bench_bin),
            "e-process-gate",
            "--pairs-tsv",
            str(tsv),
            "--out",
            str(out_json),
            "--population",
            population,
            "--selection",
            selection,
            "--evidence-id",
            evidence_id,
            "--trace-id",
            trace_id,
            "--git-sha",
            git_sha,
            "--object-format",
            object_format,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if not out_json.is_file():
        raise RuntimeError(
            f"fgit-benchmark e-process-gate did not write {out_json} (rc={proc.returncode}): {proc.stderr}"
        )
    return proc.returncode, json.loads(out_json.read_text(encoding="utf-8"))


ndjson_records: list[dict] = []
formats_summary: dict[str, dict] = {}

for obj_fmt, hex_len, fill_char in (("sha1", 40, "a"), ("sha256", 64, "b")):
    fmt_dir = work / obj_fmt
    repo_dir = fmt_dir / "node"
    repo_hex = REPO_HEX_BY_FMT[obj_fmt]
    fmt_dir.mkdir(parents=True, exist_ok=True)
    run_checked([str(fg_bin), "init", str(repo_dir), TENANT_HEX, repo_hex, obj_fmt])

    # Warm up once to avoid one-shot cold page-fault skew in the first pair.
    _ = time_fg_doctor_us(repo_dir, repo_hex)

    git_sha = fill_char * hex_len

    # 1. Interleaved A/A control (24 pairs alternating AB / BA order against real fg binary).
    aa_pairs: list[tuple[int, int]] = []
    for i in range(24):
        if i % 2 == 0:
            a = time_fg_doctor_us(repo_dir, repo_hex)
            b = time_fg_doctor_us(repo_dir, repo_hex)
        else:
            b = time_fg_doctor_us(repo_dir, repo_hex)
            a = time_fg_doctor_us(repo_dir, repo_hex)
        aa_pairs.append((a, b))
    aa_tsv = fmt_dir / "aa_pairs.tsv"
    aa_json = fmt_dir / "aa_gate.json"
    aa_replay_json = fmt_dir / "aa_gate_replay.json"
    write_pairs_tsv(aa_tsv, aa_pairs)
    aa_rc, aa_report = invoke_gate(
        aa_tsv,
        aa_json,
        population=f"e2e_aa_{obj_fmt}",
        selection="interleaved_ab_ba",
        evidence_id=f"ev-aa-{obj_fmt}",
        trace_id=f"trace-aa-{obj_fmt}",
        git_sha=git_sha,
        object_format=obj_fmt,
    )
    aa_replay_rc, aa_replay_report = invoke_gate(
        aa_tsv,
        aa_replay_json,
        population=f"e2e_aa_{obj_fmt}",
        selection="interleaved_ab_ba",
        evidence_id=f"ev-aa-{obj_fmt}",
        trace_id=f"trace-aa-{obj_fmt}",
        git_sha=git_sha,
        object_format=obj_fmt,
    )
    replay_exact = (
        aa_rc == aa_replay_rc
        and aa_json.read_bytes() == aa_replay_json.read_bytes()
        and aa_report["evidence_body_sha256"] == aa_replay_report["evidence_body_sha256"]
        and aa_report["galaxy_brain_card"]["card_sha256"]
        == aa_replay_report["galaxy_brain_card"]["card_sha256"]
    )
    assert aa_rc == 0, f"{obj_fmt} A/A control unexpectedly alarmed: rc={aa_rc} report={aa_report}"
    assert aa_report["verdict"] == "admitted", aa_report
    assert aa_report["wealth_ppm"] < 100_000_000, aa_report
    assert aa_report["galaxy_brain_card"]["card_kind"] == "e_fdr", aa_report
    assert replay_exact, f"{obj_fmt} replay was not bit-identical"

    # 2. Planted-regression A/B control (36 pairs with deterministic injected latency shift).
    # Measure baseline median so injected delay is at least max(+35%, +5ms) to beat host jitter cleanly.
    med_base_us = sorted(p[0] for p in aa_pairs)[len(aa_pairs) // 2]
    planted_delay_ns = max(5_000_000, (med_base_us * 500))  # >= 5ms or +50% of baseline
    reg_pairs: list[tuple[int, int]] = []
    for i in range(36):
        if i % 2 == 0:
            a = time_fg_doctor_us(repo_dir, repo_hex)
            b = time_fg_doctor_us(repo_dir, repo_hex, extra_delay_ns=planted_delay_ns)
        else:
            b = time_fg_doctor_us(repo_dir, repo_hex, extra_delay_ns=planted_delay_ns)
            a = time_fg_doctor_us(repo_dir, repo_hex)
        reg_pairs.append((a, b))
    reg_tsv = fmt_dir / "reg_pairs.tsv"
    reg_json = fmt_dir / "reg_gate.json"
    write_pairs_tsv(reg_tsv, reg_pairs)
    reg_rc, reg_report = invoke_gate(
        reg_tsv,
        reg_json,
        population=f"e2e_planted_reg_{obj_fmt}",
        selection="interleaved_ab_ba",
        evidence_id=f"ev-reg-{obj_fmt}",
        trace_id=f"trace-reg-{obj_fmt}",
        git_sha=git_sha,
        object_format=obj_fmt,
    )
    assert reg_rc == 3, f"{obj_fmt} planted regression did not return exit 3: rc={reg_rc} report={reg_report}"
    assert reg_report["verdict"] == "regression_detected", reg_report
    assert reg_report["wealth_ppm"] >= 100_000_000, reg_report
    assert reg_report["alarm_step"] is not None and reg_report["alarm_step"] <= 36, reg_report
    assert (reg_report.get("expected_loss_b_exceeds_a_ppm") or 0) > 990_000, reg_report
    assert reg_report["galaxy_brain_card"]["card_kind"] == "e_fdr", reg_report

    # 3. Insufficient-support fallback control (`n = 4 < 8`).
    few_tsv = fmt_dir / "few_pairs.tsv"
    few_json = fmt_dir / "few_gate.json"
    write_pairs_tsv(few_tsv, aa_pairs[:4])
    few_rc, few_report = invoke_gate(
        few_tsv,
        few_json,
        population=f"e2e_few_{obj_fmt}",
        selection="interleaved_ab_ba",
        evidence_id=f"ev-few-{obj_fmt}",
        trace_id=f"trace-few-{obj_fmt}",
        git_sha=git_sha,
        object_format=obj_fmt,
    )
    assert few_rc == 4, f"{obj_fmt} low-n fallback expected rc=4, got {few_rc}: {few_report}"
    assert few_report["verdict"] == "insufficient_support_fallback", few_report
    assert few_report["fallback_reason"] == "evidence_gap", few_report

    # 4. Verify perf_targets.py::compute_e_process_aa_gates invokes fgit-benchmark binary with exact parity.
    pt_gates = pt.compute_e_process_aa_gates(
        [
            {
                "id": "PERF-001",
                "unit": "ms",
                "object_format": obj_fmt,
                "raw_samples_a1": [pt.Fraction(p[0], 1_000) for p in aa_pairs],
                "raw_samples_a2": [pt.Fraction(p[1], 1_000) for p in aa_pairs],
            },
            {
                "id": "PERF-005",
                "unit": "ms",
                "object_format": obj_fmt,
                "raw_samples_a1": [pt.Fraction(p[0], 1_000) for p in reg_pairs],
                "raw_samples_a2": [pt.Fraction(p[1], 1_000) for p in reg_pairs],
            },
        ],
        fgit_benchmark_bin=bench_bin,
        git_sha=git_sha,
    )
    assert pt_gates["PERF-001"]["evaluator"] == "fgit-benchmark-binary", pt_gates["PERF-001"]
    assert pt_gates["PERF-001"]["verdict"] == "admitted", pt_gates["PERF-001"]
    assert pt_gates["PERF-001"]["wealth_ppm"] == aa_report["wealth_ppm"], (pt_gates["PERF-001"], aa_report)
    assert pt_gates["PERF-005"]["evaluator"] == "fgit-benchmark-binary", pt_gates["PERF-005"]
    assert pt_gates["PERF-005"]["verdict"] == "regression_detected", pt_gates["PERF-005"]
    assert pt_gates["PERF-005"]["wealth_ppm"] == reg_report["wealth_ppm"], (pt_gates["PERF-005"], reg_report)

    # Reuse measured pairs through the actual report and process-exit decision.
    # These are doctor controls, not a measurement of the registered clone or push workloads.
    rows = {row.row_id: row for row in pt.load_performance_targets(repo_root / pt.REGISTRY)}
    target = rows["PERF-001" if obj_fmt == "sha1" else "PERF-005"]
    for pairs, alarm in ((aa_pairs, False), (reg_pairs, True)):
        observation = pt.RowMeasurement(
            target, "ms", [pt.Fraction(a, 1_000) for a, _ in pairs],
            [pt.Fraction(b, 1_000) for _, b in pairs], True, "doctor control only",
        )
        args = Namespace(fg=fg_bin, fgit_benchmark=bench_bin, smoke=True, strict_thresholds=False)
        report, samples = pt.prepare_report(
            args, [observation], git_sha, False, "control", {}, "", {}, {"os": "control"},
        )
        sample = json.loads(samples)
        assert report["e_process_aa_failures"] == int(alarm)
        assert pt.campaign_exit_code(report) == int(alarm)
        assert sample["timing_credit_allowed"] is (not alarm)
        assert sample["e_process_aa_gate"] == report["e_process_aa_gates"][target.row_id]
        assert (sample["verdict"] == "UNSTABLE_CONTROL") == alarm

    formats_summary[obj_fmt] = {
        "aa_control": {
            "exit_code": aa_rc,
            "verdict": aa_report["verdict"],
            "sample_count": aa_report["sample_count"],
            "wealth_ppm": aa_report["wealth_ppm"],
            "threshold_ppm": aa_report["threshold_ppm"],
            "evidence_body_sha256": aa_report["evidence_body_sha256"],
            "card_sha256": aa_report["galaxy_brain_card"]["card_sha256"],
            "replay_bit_identical": replay_exact,
        },
        "planted_regression": {
            "exit_code": reg_rc,
            "verdict": reg_report["verdict"],
            "sample_count": reg_report["sample_count"],
            "alarm_step": reg_report["alarm_step"],
            "wealth_ppm": reg_report["wealth_ppm"],
            "threshold_ppm": reg_report["threshold_ppm"],
            "expected_loss_b_exceeds_a_ppm": reg_report["expected_loss_b_exceeds_a_ppm"],
            "evidence_body_sha256": reg_report["evidence_body_sha256"],
            "card_sha256": reg_report["galaxy_brain_card"]["card_sha256"],
        },
        "insufficient_support_fallback": {
            "exit_code": few_rc,
            "verdict": few_report["verdict"],
            "fallback_reason": few_report["fallback_reason"],
            "card_sha256": few_report["galaxy_brain_card"]["card_sha256"],
        },
        "perf_targets_binary_parity_ok": True,
        "perf_targets_control_exit_verified": True,
    }

    for label, rep in (("aa", aa_report), ("reg", reg_report), ("few", few_report)):
        ndjson_records.append(
            {
                "schema": "frankengit.e_process_e2e_receipt.v1",
                "object_format": obj_fmt,
                "control": label,
                "verdict": rep["verdict"],
                "wealth_ppm": rep["wealth_ppm"],
                "threshold_ppm": rep["threshold_ppm"],
                "alarm_step": rep["alarm_step"],
                "evidence_body_sha256": rep["evidence_body_sha256"],
                "card_sha256": rep["galaxy_brain_card"]["card_sha256"],
            }
        )

summary = {
    "schema": "frankengit.e_process_perf_gate_e2e_summary.v1",
    "bead": "frankengit-15zs",
    "status": "pass",
    "fg_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
    "fgit_benchmark_sha256": hashlib.sha256(bench_bin.read_bytes()).hexdigest(),
    "formats": formats_summary,
    "orphans": [],
}
ndjson_path.write_text(
    "".join(json.dumps(r, sort_keys=True) + "\n" for r in ndjson_records),
    encoding="utf-8",
)
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

fge_assert_exit EPROC-005 0 "$FGE_LAST_EXIT" \
  'dual-hash (SHA-1 & SHA-256) A/A admission, planted-regression refusal, PolicyGate fallback, replay, and perf_targets.py parity passed'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" e_process_perf_gate_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" e_process_perf_gate_receipts
fi

fge_phase assert
fge_assert_file EPROC-006 "$SUMMARY_JSON" 'e_process_perf_gate_summary.json artifact emitted'
fge_assert_file EPROC-007 "$NDJSON_LOG" 'e_process_perf_gate_receipts.ndjson artifact emitted'
fge_assert_cmd EPROC-008 'summary verifies SHA-1 and SHA-256 A/A admit, planted regression wealth >= 100_000_000 ppm, fallback, replay, and 0 orphans' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, sys
s = json.loads(open(sys.argv[1], encoding="utf-8").read())
assert s["status"] == "pass", s
assert s["orphans"] == [], s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["aa_control"]["verdict"] == "admitted", row
    assert row["aa_control"]["wealth_ppm"] < 100_000_000, row
    assert row["aa_control"]["replay_bit_identical"] is True, row
    assert row["planted_regression"]["verdict"] == "regression_detected", row
    assert row["planted_regression"]["wealth_ppm"] >= 100_000_000, row
    assert row["planted_regression"]["expected_loss_b_exceeds_a_ppm"] > 990_000, row
    assert row["insufficient_support_fallback"]["verdict"] == "insufficient_support_fallback", row
    assert row["perf_targets_binary_parity_ok"] is True, row
    assert row["perf_targets_control_exit_verified"] is True, row
' "$SUMMARY_JSON"

fge_note e-process-perf-gate-complete 'Verified anytime-valid integer e-process gate across real SHA-1 and SHA-256 fg traces (A/A admission, planted-regression refusal, PolicyGate fallback, bit-identical replay, and perf_targets.py binary parity).'
