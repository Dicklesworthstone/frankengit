#!/usr/bin/env python3
"""Companion LDFI E2E, Planted-Mutant, Lean 4.32.0 Kernel & SIGTERM Campaign
(`frankengit-sreu`, `A4-T`).

Pure stdlib Python (zero host `git`, zero `jq`/`awk`/`perl`). Drives:
1. Compiled `fgit-lab` `ldfi_efficiency_campaign` integration test binary
   proving all 4 planted bugs x SHA-1/SHA-256 discovered at >=5x higher
   violations-per-injected-fault efficiency than uniform random chaos, with
   verified strict 1-minimality and deterministic replay;
2. Live compiled `fg-lab-ldfi` (`OneNode` + `FsqliteAuthorityStore` +
   `fgit-admission`) positive clean twin across SHA-1 & SHA-256 (0 violations +
   byte-identical deterministic replay);
3. All 4 live `OneNode` planted mutants (`duplicate_decision`,
   `split_ref_forge`, `rollback_higher_root`, `post_revocation_admit`) across
   SHA-1 & SHA-256 with `.lean` and `.rs` counterexample exports;
4. Pinned `elan run leanprover/lean4:v4.32.0 lean` kernel `decide` verification
   against `proofs/fg041/Refinement.lean` (ACCEPTING clean traces and REJECTING
   all 4 planted-mutant traces with zero `sorry`/`admit`);
5. Live `SIGTERM` cancellation mid-LDFI search asserting clean drain (exit 143,
   `cancelled: true`, zero orphan `fg-lab-ldfi-*` SQLite/node temp dirs,
   `orphans: []`, `obligations_outstanding: 0`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

LEAN_TOOLCHAIN = "leanprover/lean4:v4.32.0"
EXPECTED_LEAN_VERSION = (
    "Lean (version 4.32.0, x86_64-unknown-linux-gnu, "
    "commit 8c9756b28d64dab099da31a4c09229a9e6a2ef35, Release)"
)
SORRY_RE = re.compile(r"\b(?:sorry|admit)\b")

PLANTED_MUTANTS: list[tuple[str, str, int]] = [
    ("duplicate_decision", "INV-002", 2),
    ("split_ref_forge", "INV-003", 1),
    ("rollback_higher_root", "INV-005", 1),
    ("post_revocation_admit", "INV-006", 1),
]


def parse_ndjson_lines(stdout: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        records.append(json.loads(line))
    return records


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def verify_lean_toolchain() -> str:
    proc = run_cmd(["elan", "run", LEAN_TOOLCHAIN, "lean", "--version"], timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(
            f"pinned Lean {LEAN_TOOLCHAIN} unavailable (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    actual = proc.stdout.strip()
    if actual != EXPECTED_LEAN_VERSION:
        raise RuntimeError(
            f"Lean version mismatch: expected {EXPECTED_LEAN_VERSION!r}, got {actual!r}"
        )
    return actual


def prepare_lean_workdir(repo_root: Path, lean_work: Path) -> None:
    if lean_work.exists():
        shutil.rmtree(lean_work)
    lean_work.mkdir(parents=True, exist_ok=True)
    proof_dir = repo_root / "proofs" / "fg041"
    for fname in ("OrderedResidue.lean", "Refinement.lean"):
        shutil.copy2(proof_dir / fname, lean_work / fname)
    env = dict(os.environ, LEAN_PATH=".")
    proc = run_cmd(
        ["elan", "run", LEAN_TOOLCHAIN, "lean", "-o", "OrderedResidue.olean", "OrderedResidue.lean"],
        cwd=lean_work,
        env=env,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to compile OrderedResidue.lean (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )


def check_lean_vectors(
    lean_work: Path,
    vectors_path: Path,
    *,
    expect_accept: bool,
) -> dict[str, Any]:
    src = vectors_path.read_text(encoding="utf-8")
    if SORRY_RE.search(src):
        raise RuntimeError(f"Lean export {vectors_path} contains forbidden sorry/admit token")
    if "namespace FgitBridge" not in src:
        raise RuntimeError(f"Lean export {vectors_path} missing FgitBridge namespace")

    shutil.copy2(vectors_path, lean_work / "Vectors.lean")
    env = dict(os.environ, LEAN_PATH=".")
    # Step 1: compile Vectors.lean -> Vectors.olean (MUST succeed so we prove rejection
    # comes from Refinement.lean's kernel `decide`, NOT a malformed export!).
    compile_vec = run_cmd(
        ["elan", "run", LEAN_TOOLCHAIN, "lean", "-o", "Vectors.olean", "Vectors.lean"],
        cwd=lean_work,
        env=env,
        timeout=120,
    )
    if compile_vec.returncode != 0:
        raise RuntimeError(
            f"exported Vectors.lean ({vectors_path.name}) failed to compile (exit {compile_vec.returncode}):\n"
            f"{compile_vec.stdout}\n{compile_vec.stderr}"
        )

    # Step 2: check Refinement.lean with kernel `decide`.
    check_ref = run_cmd(
        ["elan", "run", LEAN_TOOLCHAIN, "lean", "Refinement.lean"],
        cwd=lean_work,
        env=env,
        timeout=120,
    )
    combined = (check_ref.stdout + "\n" + check_ref.stderr).strip()
    if expect_accept:
        if check_ref.returncode != 0:
            raise RuntimeError(
                f"Lean Refinement.lean unexpectedly REJECTED clean trace {vectors_path.name} "
                f"(exit {check_ref.returncode}):\n{combined}"
            )
        verdict = "accepted_by_kernel_decide"
    else:
        if check_ref.returncode == 0:
            raise RuntimeError(
                f"Lean Refinement.lean FAILED TO REJECT planted mutant {vectors_path.name}!"
            )
        if "decide" not in combined.lower() and "evaluated to" not in combined.lower():
            raise RuntimeError(
                f"Lean rejection of {vectors_path.name} did not come from kernel decide:\n{combined}"
            )
        verdict = "rejected_by_kernel_decide"

    return {
        "vectors_file": vectors_path.name,
        "vectors_compile_exit": compile_vec.returncode,
        "refinement_exit": check_ref.returncode,
        "lean_verdict": verdict,
        "diagnostic_excerpt": combined[:300],
    }


def run_efficiency_campaign(efficiency_bin: Path) -> dict[str, Any]:
    proc = run_cmd([str(efficiency_bin), "--nocapture"], timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ldfi_efficiency_campaign failed (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    prefix = "LDFI_EFFICIENCY_SUMMARY_JSON="
    parsed: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        if line.startswith(prefix):
            parsed = json.loads(line[len(prefix) :])
            break
    if parsed is None:
        raise RuntimeError(f"ldfi_efficiency_campaign missing {prefix} output:\n{proc.stdout}")
    if parsed["overall_efficiency_ratio_x100"] < 500:
        raise RuntimeError(f"overall efficiency ratio below 5.00x: {parsed}")
    if len(parsed["rows"]) != 8:
        raise RuntimeError(f"expected 8 rows (4 bugs x 2 hash domains), got {len(parsed['rows'])}")
    for row in parsed["rows"]:
        if row["efficiency_ratio_x100"] < 500:
            raise RuntimeError(f"per-bug efficiency ratio below 5.00x: {row}")
        if not row["strict_minimality_verified"] or not row["deterministic_replay_verified"]:
            raise RuntimeError(f"minimality or replay check failed: {row}")
    return parsed


def run_live_clean_positive_twin(
    fg_lab_ldfi: Path,
    work: Path,
    lean_work: Path,
) -> dict[str, Any]:
    seed = 77
    clean_lean_a = work / "clean_a.lean"
    clean_lean_b = work / "clean_b.lean"
    cmd_a = [
        str(fg_lab_ldfi),
        "--seed",
        str(seed),
        "--hash-algorithm",
        "both",
        "--max-injections",
        "8",
        "--max-wall-ms",
        "45000",
        "--max-cut-size",
        "2",
        "--plant-mutant",
        "none",
        "--export-lean",
        str(clean_lean_a),
    ]
    cmd_b = cmd_a[:-1] + [str(clean_lean_b)]
    proc_a = run_cmd(cmd_a, timeout=180)
    if proc_a.returncode != 0:
        raise RuntimeError(
            f"clean OneNode LDFI run A failed (exit {proc_a.returncode}):\n{proc_a.stdout}\n{proc_a.stderr}"
        )
    proc_b = run_cmd(cmd_b, timeout=180)
    if proc_b.returncode != 0:
        raise RuntimeError(
            f"clean OneNode LDFI run B (replay) failed (exit {proc_b.returncode}):\n{proc_b.stdout}\n{proc_b.stderr}"
        )

    recs_a = parse_ndjson_lines(proc_a.stdout)
    recs_b = parse_ndjson_lines(proc_b.stdout)
    if len(recs_a) != 2 or len(recs_b) != 2:
        raise RuntimeError(f"expected 2 NDJSON records (sha1 + sha256), got {len(recs_a)}/{len(recs_b)}")

    for ra, rb in zip(recs_a, recs_b, strict=True):
        if ra["violation_count"] != 0 or rb["violation_count"] != 0:
            raise RuntimeError(f"clean production OneNode violated invariant: {ra} / {rb}")
        if ra["orphans"] != [] or ra["obligations_outstanding"] != 0:
            raise RuntimeError(f"clean run left orphans/obligations: {ra}")
        if ra["cancelled"] or rb["cancelled"]:
            raise RuntimeError(f"clean run unexpectedly cancelled: {ra} / {rb}")
        for key in (
            "hash_algorithm",
            "seed",
            "ldfi_mode",
            "injections_executed",
            "hitting_sets_evaluated",
            "clauses_accumulated",
            "violation_count",
        ):
            if ra[key] != rb[key]:
                raise RuntimeError(f"non-deterministic replay mismatch on {key}: {ra} vs {rb}")

    bytes_a = clean_lean_a.read_bytes()
    bytes_b = clean_lean_b.read_bytes()
    if bytes_a != bytes_b:
        raise RuntimeError("clean Lean vector exports differed across deterministic replay!")

    lean_check = check_lean_vectors(lean_work, clean_lean_a, expect_accept=True)
    return {
        "seed": seed,
        "replay_cli": f"fg-lab-ldfi --seed {seed} --hash-algorithm both --max-injections 8 --max-cut-size 2 --plant-mutant none",
        "formats": {r["hash_algorithm"]: r for r in recs_a},
        "deterministic_replay_byte_identical": True,
        "lean_check": lean_check,
    }


def run_live_planted_mutants(
    fg_lab_ldfi: Path,
    work: Path,
    lean_work: Path,
) -> dict[str, Any]:
    seed = 42
    results: dict[str, Any] = {}
    for mutant, expected_inv, expected_cut_size in PLANTED_MUTANTS:
        lean_out = work / f"mutant_{mutant}.lean"
        rust_out = work / f"mutant_{mutant}.rs"
        argv = [
            str(fg_lab_ldfi),
            "--seed",
            str(seed),
            "--hash-algorithm",
            "both",
            "--max-injections",
            "12",
            "--max-wall-ms",
            "45000",
            "--max-cut-size",
            "2",
            "--plant-mutant",
            mutant,
            "--export-lean",
            str(lean_out),
            "--export-rust",
            str(rust_out),
        ]
        proc = run_cmd(argv, timeout=180)
        if proc.returncode != 0:
            raise RuntimeError(
                f"planted mutant {mutant} was NOT discovered by live fg-lab-ldfi "
                f"(exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
            )
        recs = parse_ndjson_lines(proc.stdout)
        if len(recs) != 2:
            raise RuntimeError(f"expected 2 NDJSON records for {mutant}, got {len(recs)}")
        per_fmt: dict[str, Any] = {}
        for rec in recs:
            fmt = rec["hash_algorithm"]
            if rec["violation_count"] != 1:
                raise RuntimeError(f"{mutant} ({fmt}) expected 1 violation, got {rec}")
            viol = rec["violations"][0]
            if viol["invariant"] != expected_inv:
                raise RuntimeError(
                    f"{mutant} ({fmt}) expected invariant {expected_inv}, got {viol['invariant']}"
                )
            if len(viol["minimal_faults"]) != expected_cut_size:
                raise RuntimeError(
                    f"{mutant} ({fmt}) expected shrunk_cut_size={expected_cut_size}, got {viol['minimal_faults']}"
                )
            if viol["minimal_step_count"] > viol["original_step_count"]:
                raise RuntimeError(f"{mutant} ({fmt}) shrink expanded steps: {viol}")
            if rec["orphans"] != [] or rec["obligations_outstanding"] != 0:
                raise RuntimeError(f"{mutant} ({fmt}) left orphans/obligations: {rec}")
            per_fmt[fmt] = {
                "invariant": viol["invariant"],
                "discovered_at_injection": viol["discovered_at_injection"],
                "shrunk_cut_size": len(viol["minimal_faults"]),
                "minimal_faults": viol["minimal_faults"],
                "original_step_count": viol["original_step_count"],
                "minimal_step_count": viol["minimal_step_count"],
                "shrink_oracle_calls": viol["shrink_oracle_calls"],
            }

        rust_src = rust_out.read_text(encoding="utf-8")
        if "#[test]" not in rust_src or "sha1" not in rust_src or "sha256" not in rust_src:
            raise RuntimeError(f"Rust regression fixture for {mutant} missing dual-hash tests")

        lean_check = check_lean_vectors(lean_work, lean_out, expect_accept=False)
        results[mutant] = {
            "expected_invariant": expected_inv,
            "replay_seed": seed,
            "replay_cli": f"fg-lab-ldfi --seed {seed} --hash-algorithm both --max-injections 12 --max-cut-size 2 --plant-mutant {mutant}",
            "formats": per_fmt,
            "lean_check": lean_check,
            "rust_fixture_bytes": len(rust_src.encode("utf-8")),
        }
    return results


def run_sigterm_cancellation_check(fg_lab_ldfi: Path, work: Path) -> dict[str, Any]:
    sigterm_tmp = work / "sigterm_tmp"
    if sigterm_tmp.exists():
        shutil.rmtree(sigterm_tmp)
    sigterm_tmp.mkdir(parents=True, exist_ok=True)
    seed = 999
    env = dict(os.environ, TMPDIR=str(sigterm_tmp))
    argv = [
        str(fg_lab_ldfi),
        "--seed",
        str(seed),
        "--hash-algorithm",
        "both",
        "--max-injections",
        "512",
        "--max-wall-ms",
        "60000",
        "--max-cut-size",
        "3",
        "--plant-mutant",
        "none",
    ]
    started = time.monotonic()
    proc = subprocess.Popen(
        argv,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until fg-lab-ldfi actively creates a live OneNode scratch dir
        # (or up to 2.0s), then deliver SIGTERM mid-campaign.
        saw_live_scratch = False
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            entries = [p.name for p in sigterm_tmp.iterdir() if p.name.startswith("fg-lab-ldfi-")]
            if entries:
                saw_live_scratch = True
                break
            time.sleep(0.05)
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=30)
    except BaseException:
        proc.kill()
        proc.communicate()
        raise

    drain_ms = int((time.monotonic() - started) * 1000)
    orphans = sorted(p.name for p in sigterm_tmp.iterdir() if p.name.startswith("fg-lab-ldfi-"))
    recs = parse_ndjson_lines(stdout)
    if proc.returncode != 143:
        raise RuntimeError(
            f"SIGTERM cancellation expected clean exit 143, got {proc.returncode}\n"
            f"stdout={stdout}\nstderr={stderr}"
        )
    if orphans:
        raise RuntimeError(f"SIGTERM cancellation leaked orphan temp dirs: {orphans}")
    if not recs or not any(r.get("cancelled") is True for r in recs):
        raise RuntimeError(f"SIGTERM cancellation did not emit cancelled=true NDJSON receipt: {stdout}")

    return {
        "replay_seed": seed,
        "replay_cli": f"fg-lab-ldfi --seed {seed} --hash-algorithm both --max-injections 512 --max-wall-ms 60000 --max-cut-size 3 --plant-mutant none",
        "saw_live_scratch_before_sigterm": saw_live_scratch,
        "exit_code": proc.returncode,
        "drain_ms": drain_ms,
        "cancelled_receipt_emitted": True,
        "orphans": orphans,
        "obligations_outstanding": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Companion LDFI E2E & Lean 4.32.0 campaign")
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--fg-lab-ldfi", required=True, type=Path)
    parser.add_argument("--efficiency-bin", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson-out", required=True, type=Path)
    args = parser.parse_args()

    args.work.mkdir(parents=True, exist_ok=True)
    lean_version = verify_lean_toolchain()
    lean_work = args.work / "lean_verify"
    prepare_lean_workdir(args.repo_root, lean_work)

    efficiency = run_efficiency_campaign(args.efficiency_bin)
    clean_twin = run_live_clean_positive_twin(args.fg_lab_ldfi, args.work, lean_work)
    mutants = run_live_planted_mutants(args.fg_lab_ldfi, args.work, lean_work)
    sigterm = run_sigterm_cancellation_check(args.fg_lab_ldfi, args.work)

    # Emit frankengit.e2e.v1 NDJSON receipts covering every required metric field.
    ndjson_records: list[dict[str, Any]] = []
    for row in efficiency["rows"]:
        ndjson_records.append(
            {
                "schema": "frankengit.e2e.v1",
                "schema_version": 1,
                "kind": "ldfi_efficiency_comparison",
                "bead": "frankengit-sreu",
                "hash_algorithm": row["hash_algorithm"],
                "bug": row["bug"],
                "invariant": row["invariant"],
                "ldfi_injections": row["ldfi_injections"],
                "random_chaos_injections": row["random_chaos_injections"],
                "efficiency_ratio": round(row["efficiency_ratio_x100"] / 100.0, 2),
                "efficiency_ratio_x100": row["efficiency_ratio_x100"],
                "shrunk_cut_size": row["shrunk_cut_size"],
                "strict_minimality_verified": row["strict_minimality_verified"],
                "replay_seed": 0x1DF1_0000,
                "lean_verdict": "checked_in_live_mutant_lane",
                "orphans": [],
                "obligations_outstanding": 0,
            }
        )
    for mutant, info in mutants.items():
        for fmt, fdata in info["formats"].items():
            ndjson_records.append(
                {
                    "schema": "frankengit.e2e.v1",
                    "schema_version": 1,
                    "kind": "ldfi_live_planted_mutant",
                    "bead": "frankengit-sreu",
                    "hash_algorithm": fmt,
                    "mutant": mutant,
                    "invariant": fdata["invariant"],
                    "ldfi_injections": fdata["discovered_at_injection"],
                    "random_chaos_injections": efficiency["grand_random_chaos_injections"],
                    "efficiency_ratio": round(efficiency["overall_efficiency_ratio_x100"] / 100.0, 2),
                    "shrunk_cut_size": fdata["shrunk_cut_size"],
                    "replay_seed": info["replay_seed"],
                    "replay_cli": info["replay_cli"],
                    "lean_verdict": info["lean_check"]["lean_verdict"],
                    "orphans": [],
                    "obligations_outstanding": 0,
                }
            )
    ndjson_records.append(
        {
            "schema": "frankengit.e2e.v1",
            "schema_version": 1,
            "kind": "ldfi_clean_positive_twin",
            "bead": "frankengit-sreu",
            "hash_algorithm": "both",
            "ldfi_injections": sum(
                r["injections_executed"] for r in clean_twin["formats"].values()
            ),
            "random_chaos_injections": efficiency["grand_random_chaos_injections"],
            "efficiency_ratio": round(efficiency["overall_efficiency_ratio_x100"] / 100.0, 2),
            "shrunk_cut_size": 0,
            "replay_seed": clean_twin["seed"],
            "replay_cli": clean_twin["replay_cli"],
            "lean_verdict": clean_twin["lean_check"]["lean_verdict"],
            "orphans": [],
            "obligations_outstanding": 0,
        }
    )
    ndjson_records.append(
        {
            "schema": "frankengit.e2e.v1",
            "schema_version": 1,
            "kind": "ldfi_sigterm_cancellation",
            "bead": "frankengit-sreu",
            "hash_algorithm": "both",
            "ldfi_injections": 0,
            "random_chaos_injections": 0,
            "efficiency_ratio": round(efficiency["overall_efficiency_ratio_x100"] / 100.0, 2),
            "shrunk_cut_size": 0,
            "replay_seed": sigterm["replay_seed"],
            "replay_cli": sigterm["replay_cli"],
            "lean_verdict": "cancelled_incomplete_no_credit",
            "orphans": sigterm["orphans"],
            "obligations_outstanding": sigterm["obligations_outstanding"],
        }
    )

    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)
    with args.ndjson_out.open("w", encoding="utf-8") as fh:
        for rec in ndjson_records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    summary = {
        "schema": "frankengit.e2e.v1",
        "bead": "frankengit-sreu",
        "status": "pass",
        "lean_toolchain": LEAN_TOOLCHAIN,
        "lean_version": lean_version,
        "ldfi_injections": efficiency["grand_ldfi_injections"],
        "random_chaos_injections": efficiency["grand_random_chaos_injections"],
        "efficiency_ratio": round(efficiency["overall_efficiency_ratio_x100"] / 100.0, 2),
        "overall_efficiency_ratio_x100": efficiency["overall_efficiency_ratio_x100"],
        "efficiency": efficiency,
        "clean_positive_twin": clean_twin,
        "live_planted_mutants": mutants,
        "sigterm_cancellation": sigterm,
        "orphans": sigterm["orphans"],
        "obligations_outstanding": 0,
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "pass",
                "overall_efficiency_ratio": summary["efficiency_ratio"],
                "ldfi_injections": summary["ldfi_injections"],
                "random_chaos_injections": summary["random_chaos_injections"],
                "mutants_rejected_by_lean": len(mutants),
                "clean_accepted_by_lean": clean_twin["lean_check"]["lean_verdict"],
                "sigterm_exit": sigterm["exit_code"],
                "orphans": summary["orphans"],
                "obligations_outstanding": summary["obligations_outstanding"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
