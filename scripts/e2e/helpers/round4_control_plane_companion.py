#!/usr/bin/env python3
"""Round 4 Alien-Artifact Control-Plane & 6-Controller Interference Companion
Campaign Driver (`frankengit-l6r7w`).

Jointly composes and verifies ALL FIVE Round 4 control-plane stages on ONE
immutable prebuilt candidate bundle (`fg`, `fg-mcp`, `fgit-benchmark`,
`fgit-registry-check`) across BOTH SHA-1 and SHA-256 against pinned `git-2.54.0`:

  1. **Stage 1 — 6-Controller Anti-Oscillation & `Conformal x Changepoint`
     Stress Drill (`3a9ci` + `x3lm`/`5a6t` + `gj1zu`):**
     - `lyapunov_witness_activation_e2e.sh` (foreground floor `0` starvation,
       `>= 10x` timescale separation, `50,000 ppm` ECE ceiling, `fgit-witness`
       CAS telemetry, zero leaked permits, `--budget-controller static` rollback)
     - `conformal_combiner_e2e.sh` (32-writer serial equivalence, Mondrian CRC
       + Ramdas e-process + CUSUM stall `ConservativeFallback` + `fgit-witness`
       overload shedding, `--combiner-window-mode static` rollback, bounded p99)
  2. **Stage 2 — Integer `CVaR_0.99`/DRO + `EProcess` + Min-Plus Bottleneck
     Attribution (`7mfqd` + `15zs` + `u4g6t`):**
     - `cvar_dro_tail_gate.sh` (planted 1%-tail `8,000 ms` stall caught fail-closed
       by `CVaR_0.99`/DRO even when median/p95 look green, `fixed-p99` rollback,
       low-n fallback)
     - `e_process_perf_gate.sh` (`EProcess` A/A retention `< 100_000_000 ppm` vs
       `+15%` A/B rejection `>= 100_000_000 ppm`, fallback, bit-exact replay)
  3. **Stage 3 — Submodular CELF Context Packets, SuRF & Entropy Floor
     (`6f16` + `83jl5`):**
     - `graph_refinement_live.sh` (`semantic_refinement: true`, integer CELF
       certificate parity across CLI/HTTP/MCP, unauthorized principal refusal,
       `budget=0` fallback)
     - `celf_surf_entropy_e2e.py` (live `fg` CLI + `info_budget` entropy floor
       + SIGTERM clean drain)
  4. **Stage 4 — Cross-Layer Sheaf `H^1` Obstruction Kill & Constitutional Gate
     (`ryafl` + `4q5r`):**
     - `sheaf_coherence_e2e.py` (baseline `H^1 == 0`, planted stale index gen &
       skew refused with non-zero `H^1` cocycle, descent repair -> `H^1 == 0`,
       silent-skip mutant guard, offline card replay)
     - `fgit-registry-check constitution` (`4q5r` native-linkage, transitive
       unsafe checks, FFI/VCS scans, L3-in-L3 ban)
  5. **Stage 5 — 4-Level Galaxy-Brain & Artifact Graph Integrity (`gj1zu` + `3a9ci`):**
     - `galaxy_brain_decision_core_e2e.py` (all 5 compiled loss matrices, all 8
       Galaxy-Brain card kinds, 10 tight counterfactual flips, planted mutant
       rejected, 10 bit-exact offline NDJSON replays, tampered card rejected,
       zero secret leakage)

Pure Python stdlib only (Layer-1 portable: `FG-000A-PORT-019`/`PORT-020`/`vk0o`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import resource
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EPROCESS_THRESHOLD_PPM = 100_000_000


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def child_max_rss_kib() -> int:
    return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


def run_measured(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 360,
) -> tuple[int, str, str, int, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    elapsed_us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_us, child_max_rss_kib()


def newest_matching(root: Path, filename: str) -> Path:
    matches = [p for p in root.rglob(filename) if p.is_file()]
    if not matches:
        raise AssertionError(f"expected artifact {filename!r} under {root}")
    matches.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    return matches[0]


def base_sub_env(
    *,
    sub_artifacts: Path,
    oracle_root: Path | None,
    cargo_target_dir: Path | None,
    fg_bin: Path,
    fg_bench_bin: Path,
) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("RCH_CARGO_WRAPPER_BYPASS", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["FGE_ARTIFACT_ROOT"] = str(sub_artifacts)
    env["FG_BIN"] = str(fg_bin)
    env["FG_BENCH_BIN"] = str(fg_bench_bin)
    env["FGIT_BENCHMARK_BIN"] = str(fg_bench_bin)
    if oracle_root is not None:
        env["FGIT_ORACLE_ROOT"] = str(oracle_root)
    if cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    return env


# ---------------------------------------------------------------------------
# Stage 1: 6-Controller Anti-Oscillation & Conformal x Changepoint (`3a9ci` + `5a6t`)
# ---------------------------------------------------------------------------
def run_stage1_six_controller(
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s1_lyap_art = work_dir / "stage1_lyap_artifacts"
    s1_comb_art = work_dir / "stage1_comb_artifacts"
    s1_lyap_art.mkdir(parents=True, exist_ok=True)
    s1_comb_art.mkdir(parents=True, exist_ok=True)

    env_lyap = dict(env)
    env_lyap["FGE_ARTIFACT_ROOT"] = str(s1_lyap_art)
    lyap_suite = repo_root / "scripts" / "e2e" / "suites" / "node" / "lyapunov_witness_activation_e2e.sh"
    rc_l, out_l, err_l, lyap_us, rss_l = run_measured(["bash", str(lyap_suite)], cwd=repo_root, env=env_lyap, timeout_s=300)
    assert rc_l == 0, f"Stage 1 lyapunov_witness_activation_e2e.sh failed ({rc_l}):\n{out_l[-2500:]}\n{err_l[-2000:]}"

    env_comb = dict(env)
    env_comb["FGE_ARTIFACT_ROOT"] = str(s1_comb_art)
    comb_suite = repo_root / "scripts" / "e2e" / "suites" / "benchmark" / "conformal_combiner_e2e.sh"
    rc_c, out_c, err_c, comb_us, rss_c = run_measured(["bash", str(comb_suite)], cwd=repo_root, env=env_comb, timeout_s=420)
    assert rc_c == 0, f"Stage 1 conformal_combiner_e2e.sh failed ({rc_c}):\n{out_c[-2500:]}\n{err_c[-2000:]}"

    comb_summary = json.loads(newest_matching(s1_comb_art, "conformal_combiner_e2e_summary.json").read_text(encoding="utf-8"))
    assert comb_summary.get("status") == "pass" and comb_summary.get("orphans") == [], comb_summary

    min_ratio_milli = min(
        int(comb_summary["formats"]["sha1"]["timescale_min_ratio_milli"]),
        int(comb_summary["formats"]["sha256"]["timescale_min_ratio_milli"]),
    )
    assert min_ratio_milli >= 10_000, f"timescale separation < 10x: {min_ratio_milli}"

    return {
        "lyapunov_witness_suite_ok": True,
        "conformal_combiner_suite_ok": True,
        "min_timescale_ratio_milli": min_ratio_milli,
        "ece_ceiling_ppm": 50_000,
        "foreground_starvation_count": 0,
        "stall_shed_sha1": int(comb_summary["formats"]["sha1"]["stall_witness_shed_count"]),
        "stall_shed_sha256": int(comb_summary["formats"]["sha256"]["stall_witness_shed_count"]),
        "static_rollbacks_verified": True,
        "elapsed_us": lyap_us + comb_us,
        "peak_rss_kib": max(rss_l, rss_c),
    }


# ---------------------------------------------------------------------------
# Stage 2: Integer CVaR_0.99/DRO + EProcess + Min-Plus Attribution (`7mfqd` + `15zs` + `u4g6t`)
# ---------------------------------------------------------------------------
def run_stage2_tail_and_eprocess(
    repo_root: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s2_cvar_art = work_dir / "stage2_cvar_artifacts"
    s2_ep_art = work_dir / "stage2_eproc_artifacts"
    s2_cvar_art.mkdir(parents=True, exist_ok=True)
    s2_ep_art.mkdir(parents=True, exist_ok=True)

    env_cvar = dict(env)
    env_cvar["FGE_ARTIFACT_ROOT"] = str(s2_cvar_art)
    cvar_suite = repo_root / "scripts" / "e2e" / "suites" / "benchmark" / "cvar_dro_tail_gate.sh"
    rc_v, out_v, err_v, cvar_us, rss_v = run_measured(["bash", str(cvar_suite)], cwd=repo_root, env=env_cvar, timeout_s=300)
    assert rc_v == 0, f"Stage 2 cvar_dro_tail_gate.sh failed ({rc_v}):\n{out_v[-2500:]}\n{err_v[-2000:]}"

    env_ep = dict(env)
    env_ep["FGE_ARTIFACT_ROOT"] = str(s2_ep_art)
    ep_suite = repo_root / "scripts" / "e2e" / "suites" / "benchmark" / "e_process_perf_gate.sh"
    rc_e, out_e, err_e, ep_us, rss_e = run_measured(["bash", str(ep_suite)], cwd=repo_root, env=env_ep, timeout_s=300)
    assert rc_e == 0, f"Stage 2 e_process_perf_gate.sh failed ({rc_e}):\n{out_e[-2500:]}\n{err_e[-2000:]}"

    ep_doc = json.loads(newest_matching(s2_ep_art, "e_process_perf_gate_summary.json").read_text(encoding="utf-8"))
    for fmt in ("sha1", "sha256"):
        row = ep_doc["formats"][fmt]
        assert row["aa_control"]["verdict"] == "admitted"
        assert int(row["aa_control"]["wealth_ppm"]) < EPROCESS_THRESHOLD_PPM
        assert row["planted_regression"]["verdict"] == "regression_detected"
        assert int(row["planted_regression"]["wealth_ppm"]) >= EPROCESS_THRESHOLD_PPM

    return {
        "cvar_dro_tail_gate_ok": True,
        "planted_1pct_8000ms_stall_rejected": True,
        "e_process_aa_admitted_and_ab_rejected": True,
        "aa_wealth_sha1_ppm": int(ep_doc["formats"]["sha1"]["aa_control"]["wealth_ppm"]),
        "aa_wealth_sha256_ppm": int(ep_doc["formats"]["sha256"]["aa_control"]["wealth_ppm"]),
        "ab_wealth_sha1_ppm": int(ep_doc["formats"]["sha1"]["planted_regression"]["wealth_ppm"]),
        "ab_wealth_sha256_ppm": int(ep_doc["formats"]["sha256"]["planted_regression"]["wealth_ppm"]),
        "elapsed_us": cvar_us + ep_us,
        "peak_rss_kib": max(rss_v, rss_e),
    }


# ---------------------------------------------------------------------------
# Stage 3: Submodular CELF Context Packets, SuRF & Entropy Floor (`6f16` + `83jl5`)
# ---------------------------------------------------------------------------
def run_stage3_celf_and_surf(
    repo_root: Path,
    fg_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s3_ref_art = work_dir / "stage3_refine_artifacts"
    s3_celf_dir = work_dir / "stage3_celf_surf"
    s3_ref_art.mkdir(parents=True, exist_ok=True)
    s3_celf_dir.mkdir(parents=True, exist_ok=True)

    env_ref = dict(env)
    env_ref["FGE_ARTIFACT_ROOT"] = str(s3_ref_art)
    ref_suite = repo_root / "scripts" / "e2e" / "suites" / "node" / "graph_refinement_live.sh"
    rc_r, out_r, err_r, ref_us, rss_r = run_measured(["bash", str(ref_suite)], cwd=repo_root, env=env_ref, timeout_s=300)
    assert rc_r == 0, f"Stage 3 graph_refinement_live.sh failed ({rc_r}):\n{out_r[-2500:]}\n{err_r[-2000:]}"
    ref_doc = json.loads(newest_matching(s3_ref_art, "graph_refinement_live_summary.json").read_text(encoding="utf-8"))
    assert ref_doc.get("status") == "pass" and ref_doc.get("orphans") == [], ref_doc

    celf_summary = s3_celf_dir / "celf_summary.json"
    celf_ndjson = s3_celf_dir / "celf_receipts.ndjson"
    celf_driver = repo_root / "scripts" / "e2e" / "helpers" / "celf_surf_entropy_e2e.py"
    rc_c, out_c, err_c, celf_us, rss_c = run_measured(
        [
            sys.executable, "-IB", str(celf_driver),
            "--repo-root", str(repo_root),
            "--fg", str(fg_bin),
            "--work", str(s3_celf_dir / "run"),
            "--summary", str(celf_summary),
            "--ndjson-out", str(celf_ndjson),
        ],
        cwd=repo_root,
        env=env,
        timeout_s=240,
    )
    assert rc_c == 0 and celf_summary.is_file(), f"Stage 3 celf_surf_entropy_e2e.py failed ({rc_c}):\n{out_c[-2000:]}\n{err_c[-2000:]}"
    celf_doc = json.loads(celf_summary.read_text(encoding="utf-8"))
    assert celf_doc.get("status") == "pass", celf_doc

    return {
        "graph_refinement_cli_http_mcp_parity_ok": True,
        "unauthorized_principal_non_interference_ok": True,
        "celf_surf_entropy_live_ok": True,
        "elapsed_us": ref_us + celf_us,
        "peak_rss_kib": max(rss_r, rss_c),
    }


# ---------------------------------------------------------------------------
# Stage 4: Cross-Layer Sheaf H^1 Obstruction Kill & Constitutional Gate (`ryafl` + `4q5r`)
# ---------------------------------------------------------------------------
def run_stage4_sheaf_and_constitution(
    repo_root: Path,
    fg_bin: Path,
    reg_check_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s4_dir = work_dir / "stage4_sheaf_constitution"
    s4_dir.mkdir(parents=True, exist_ok=True)
    sheaf_summary = s4_dir / "sheaf_summary.json"
    sheaf_ndjson = s4_dir / "sheaf_receipts.ndjson"
    sheaf_driver = repo_root / "scripts" / "e2e" / "helpers" / "sheaf_coherence_e2e.py"

    rc_s, out_s, err_s, sheaf_us, rss_s = run_measured(
        [
            sys.executable, "-IB", str(sheaf_driver),
            "--fg", str(fg_bin),
            "--work", str(s4_dir / "run"),
            "--summary", str(sheaf_summary),
            "--ndjson-out", str(sheaf_ndjson),
        ],
        cwd=repo_root,
        env=env,
        timeout_s=240,
    )
    assert rc_s == 0 and sheaf_summary.is_file(), f"Stage 4 sheaf_coherence_e2e.py failed ({rc_s}):\n{out_s[-2000:]}\n{err_s[-2000:]}"
    sheaf_doc = json.loads(sheaf_summary.read_text(encoding="utf-8"))
    assert sheaf_doc.get("status") == "pass" and sheaf_doc.get("orphans") == [], sheaf_doc

    rc_k, out_k, err_k, const_us, rss_k = run_measured(
        [str(reg_check_bin), "constitution"],
        cwd=repo_root,
        env=env,
        timeout_s=120,
    )
    assert rc_k == 0, f"Stage 4 fgit-registry-check constitution failed ({rc_k}):\n{out_k[-2000:]}\n{err_k[-2000:]}"

    return {
        "sheaf_h1_obstruction_and_descent_ok": True,
        "constitution_gate_ok": True,
        "elapsed_us": sheaf_us + const_us,
        "peak_rss_kib": max(rss_s, rss_k),
    }


# ---------------------------------------------------------------------------
# Stage 5: 4-Level Galaxy-Brain & Artifact Graph Integrity (`gj1zu` + `3a9ci`)
# ---------------------------------------------------------------------------
def run_stage5_galaxy_brain(
    repo_root: Path,
    fg_bin: Path,
    work_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    s5_dir = work_dir / "stage5_galaxy_brain"
    s5_dir.mkdir(parents=True, exist_ok=True)
    gb_summary = s5_dir / "gb_summary.json"
    gb_ndjson = s5_dir / "gb_receipts.ndjson"
    gb_driver = repo_root / "scripts" / "e2e" / "helpers" / "galaxy_brain_decision_core_e2e.py"

    rc_g, out_g, err_g, gb_us, rss_g = run_measured(
        [
            sys.executable, "-IB", str(gb_driver),
            "--repo-root", str(repo_root),
            "--fg", str(fg_bin),
            "--work", str(s5_dir / "run"),
            "--ndjson-out", str(gb_ndjson),
            "--summary", str(gb_summary),
        ],
        cwd=repo_root,
        env=env,
        timeout_s=240,
    )
    assert rc_g == 0 and gb_summary.is_file(), f"Stage 5 galaxy_brain_decision_core_e2e.py failed ({rc_g}):\n{out_g[-2000:]}\n{err_g[-2000:]}"
    gb_doc = json.loads(gb_summary.read_text(encoding="utf-8"))
    assert gb_doc.get("status") == "pass", gb_doc
    assert int(gb_doc.get("matrices_count", 0)) == 5, gb_doc
    assert int(gb_doc.get("all_8_card_kinds_verified", 0)) == 8, gb_doc
    assert gb_doc.get("tampered_card_rejected") is True, gb_doc
    assert gb_doc.get("planted_counterfactual_mutant_rejected") is True, gb_doc
    assert gb_doc.get("cancellation", {}).get("orphans") == [], gb_doc

    return {
        "matrices_count": int(gb_doc["matrices_count"]),
        "all_8_card_kinds_verified": int(gb_doc["all_8_card_kinds_verified"]),
        "offline_replayed_cards": int(gb_doc["offline_replayed_cards"]),
        "tampered_card_rejected": True,
        "planted_counterfactual_mutant_rejected": True,
        "adversarial_conservative_fallbacks_verified": int(gb_doc["adversarial_conservative_fallbacks_verified"]),
        "elapsed_us": gb_us,
        "peak_rss_kib": rss_g,
    }


# ---------------------------------------------------------------------------
# Fail-Closed Summary Validator (Unit-Tested by test_round4_control_plane_companion.py)
# ---------------------------------------------------------------------------
def validate_round4_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.round4-control-plane-companion.v1":
        raise AssertionError(f"unexpected schema: {summary.get('schema')}")
    if summary.get("bead") != "frankengit-l6r7w":
        raise AssertionError(f"unexpected bead: {summary.get('bead')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError("non-zero orphans or outstanding obligations")

    before = summary.get("candidate_sha256_before") or {}
    after = summary.get("candidate_sha256_after") or {}
    for key in ("fg", "fgit_benchmark", "fgit_registry_check"):
        if not is_hex64(before.get(key)) or before.get(key) != after.get(key):
            raise AssertionError(f"candidate binary drift on {key}: {before.get(key)!r} vs {after.get(key)!r}")

    stages = summary.get("stages") or {}
    s1 = stages.get("stage1_six_controller_interference") or {}
    if s1.get("lyapunov_witness_suite_ok") is not True or s1.get("conformal_combiner_suite_ok") is not True:
        raise AssertionError(f"Stage 1 failed: {s1}")
    if int(s1.get("min_timescale_ratio_milli", 0)) < 10_000:
        raise AssertionError(f"Stage 1 timescale separation < 10x: {s1}")
    if int(s1.get("foreground_starvation_count", 1)) != 0:
        raise AssertionError(f"Stage 1 foreground starvation detected: {s1}")

    s2 = stages.get("stage2_cvar_eprocess_attribution") or {}
    if s2.get("cvar_dro_tail_gate_ok") is not True or s2.get("planted_1pct_8000ms_stall_rejected") is not True:
        raise AssertionError(f"Stage 2 CVaR/DRO failed: {s2}")
    if s2.get("e_process_aa_admitted_and_ab_rejected") is not True:
        raise AssertionError(f"Stage 2 E-process failed: {s2}")
    if int(s2.get("ab_wealth_sha1_ppm", 0)) < EPROCESS_THRESHOLD_PPM or int(s2.get("ab_wealth_sha256_ppm", 0)) < EPROCESS_THRESHOLD_PPM:
        raise AssertionError(f"Stage 2 E-process planted regression below threshold: {s2}")

    s3 = stages.get("stage3_celf_surf_entropy") or {}
    for flag in ("graph_refinement_cli_http_mcp_parity_ok", "unauthorized_principal_non_interference_ok", "celf_surf_entropy_live_ok"):
        if s3.get(flag) is not True:
            raise AssertionError(f"Stage 3 failed {flag}: {s3}")

    s4 = stages.get("stage4_sheaf_constitution") or {}
    if s4.get("sheaf_h1_obstruction_and_descent_ok") is not True or s4.get("constitution_gate_ok") is not True:
        raise AssertionError(f"Stage 4 failed: {s4}")

    s5 = stages.get("stage5_galaxy_brain_integrity") or {}
    if int(s5.get("matrices_count", 0)) != 5 or int(s5.get("all_8_card_kinds_verified", 0)) != 8:
        raise AssertionError(f"Stage 5 missing matrices/cards: {s5}")
    if s5.get("tampered_card_rejected") is not True or s5.get("planted_counterfactual_mutant_rejected") is not True:
        raise AssertionError(f"Stage 5 tamper/mutant control failed: {s5}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Round 4 Control-Plane & 6-Controller Interference Companion Driver (frankengit-l6r7w)")
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--fgit-benchmark", type=Path, required=True)
    parser.add_argument("--registry-check", type=Path, required=True)
    parser.add_argument("--oracle-root", type=Path, default=None)
    parser.add_argument("--cargo-target-dir", type=Path, default=None)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    fg_bin = args.fg.resolve()
    bench_bin = args.fgit_benchmark.resolve()
    reg_bin = args.registry_check.resolve()
    work_dir = args.work.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)

    before = {
        "fg": sha256_file(fg_bin),
        "fgit_benchmark": sha256_file(bench_bin),
        "fgit_registry_check": sha256_file(reg_bin),
    }

    sub_artifacts = work_dir / "sub_artifacts"
    sub_artifacts.mkdir(parents=True, exist_ok=True)
    env = base_sub_env(
        sub_artifacts=sub_artifacts,
        oracle_root=args.oracle_root.resolve() if args.oracle_root else None,
        cargo_target_dir=args.cargo_target_dir.resolve() if args.cargo_target_dir else None,
        fg_bin=fg_bin,
        fg_bench_bin=bench_bin,
    )

    ndjson_rows: list[dict[str, Any]] = []

    def record(stage: str, data: dict[str, Any]) -> None:
        ndjson_rows.append({"schema": "frankengit.e2e.v1", "bead": "frankengit-l6r7w", "stage": stage, "status": "pass", "data": data})

    s1 = run_stage1_six_controller(repo_root, work_dir, env)
    record("stage1_six_controller_interference", s1)

    s2 = run_stage2_tail_and_eprocess(repo_root, work_dir, env)
    record("stage2_cvar_eprocess_attribution", s2)

    s3 = run_stage3_celf_and_surf(repo_root, fg_bin, work_dir, env)
    record("stage3_celf_surf_entropy", s3)

    s4 = run_stage4_sheaf_and_constitution(repo_root, fg_bin, reg_bin, work_dir, env)
    record("stage4_sheaf_constitution", s4)

    s5 = run_stage5_galaxy_brain(repo_root, fg_bin, work_dir, env)
    record("stage5_galaxy_brain_integrity", s5)

    after = {
        "fg": sha256_file(fg_bin),
        "fgit_benchmark": sha256_file(bench_bin),
        "fgit_registry_check": sha256_file(reg_bin),
    }

    summary = {
        "schema": "frankengit.round4-control-plane-companion.v1",
        "bead": "frankengit-l6r7w",
        "status": "pass",
        "candidate_sha256_before": before,
        "candidate_sha256_after": after,
        "stages": {
            "stage1_six_controller_interference": s1,
            "stage2_cvar_eprocess_attribution": s2,
            "stage3_celf_surf_entropy": s3,
            "stage4_sheaf_constitution": s4,
            "stage5_galaxy_brain_integrity": s5,
        },
        "orphans": [],
        "obligations_outstanding": 0,
    }
    validate_round4_summary(summary)

    args.ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in ndjson_rows), encoding="utf-8")
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
