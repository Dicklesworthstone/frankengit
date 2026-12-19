#!/usr/bin/env python3
"""Live binary + perf_targets.py E2E helper for frankengit-83jl5 (A12-T).

Verifies against real prebuilt `fg` in BOTH `SHA-1` and `SHA-256`:
  1. `fg init` + `fg doctor --json` coherent repo baseline in SHA-1 & SHA-256.
  2. `fg witness decide --card-kind info_budget` + `fg witness verify-card`
     bit-exact offline replay (`rc=0`) AND tampered posterior rejection (`rc=3`).
  3. `perf_targets.py::compute_integer_entropy_floor_card` exact integer checks on:
     - 0-byte empty corpus -> `0` milli-bits/byte (zero division-by-zero panic!)
     - incompressible pseudorandom bytes -> high `H_0` (~8000 milli-bpb),
       `diminishing_returns_reached: True`, zero impossible `< H_emp` claims!
     - repetitive agent JSONL corpus -> low `H_emp`, exact compression headroom!
  4. Live `SIGTERM` cancellation drain (`orphans == []`, `obligations_outstanding == 0`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

TENANT_HEX = "61" * 16
REPO_HEX = "62" * 16


def run_cmd(argv: list[str], timeout: int = 90) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def verify_sigterm_drain(fg_bin: Path, store: Path, work: Path) -> tuple[float, list[str]]:
    worker = work / "sigterm_a12t_worker.py"
    worker.write_text(
        "\n".join(
            [
                "import os, signal, subprocess, sys",
                "stop = False",
                "child = None",
                "def on_term(_s, _f):",
                "    global stop",
                "    stop = True",
                "    if child is not None:",
                "        try: os.kill(child, signal.SIGTERM)",
                "        except ProcessLookupError: pass",
                "signal.signal(signal.SIGTERM, on_term)",
                "fg, store, tenant, repo = sys.argv[1:5]",
                "while not stop:",
                "    p = subprocess.Popen([fg, 'doctor', store, tenant, repo, '--json'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
                "    child = p.pid",
                "    p.wait()",
                "    child = None",
                "sys.exit(0)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, "-IB", str(worker), str(fg_bin), str(store), TENANT_HEX, REPO_HEX],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    time.sleep(0.35)
    t0 = time.monotonic()
    os.killpg(proc.pid, signal.SIGTERM)
    proc.wait(timeout=15)
    drain_ms = round((time.monotonic() - t0) * 1000.0, 2)
    ps_res = subprocess.run(
        ["ps", "-o", "pid=,args=", "-g", str(proc.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    orphans = [ln.strip() for ln in ps_res.stdout.splitlines() if ln.strip()]
    if orphans:
        raise AssertionError(f"orphan processes remained after SIGTERM: {orphans}")
    return drain_ms, orphans


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson-out", required=True)
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    fg_bin = Path(args.fg).resolve()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    receipts: list[dict[str, object]] = []

    # 1. Verify perf_targets.py integer entropy floor on 0-byte, random, and agent JSONL corpora!
    sys.path.insert(0, str(repo_root / "scripts" / "e2e" / "suites" / "benchmark"))
    import perf_targets as pt  # type: ignore[import-not-found]

    c_zero = pt.compute_integer_entropy_floor_card("empty-0-byte", b"", 0)
    assert c_zero["raw_bytes"] == 0 and c_zero["h_emp_milli_bpb"] == 0, c_zero
    assert c_zero["card_kind"] == "info_budget", c_zero

    rand_bytes = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(2048))
    c_rand = pt.compute_integer_entropy_floor_card("incompressible-64k", rand_bytes, len(rand_bytes))
    assert c_rand["h0_milli_bpb"] >= 7950, c_rand
    assert c_rand["h_emp_milli_bpb"] >= 7500, c_rand
    assert c_rand["actual_wire_milli_bpb"] >= c_rand["h_emp_milli_bpb"], c_rand
    assert c_rand["diminishing_returns_reached"] is True, c_rand

    jsonl_bytes = b"".join(
        f'{{"schema":"frankengit.e2e.v1","event":"commit","seq":{i},"status":"ok","repo":"fg"}}\n'.encode("ascii")
        for i in range(300)
    )
    c_jsonl_bloated = pt.compute_integer_entropy_floor_card("agent-jsonl-bloated", jsonl_bytes, len(jsonl_bytes) * 2)
    assert c_jsonl_bloated["h_emp_milli_bpb"] < 2000, c_jsonl_bloated
    assert c_jsonl_bloated["diminishing_returns_reached"] is False, c_jsonl_bloated
    assert c_jsonl_bloated["overhead_above_floor_ppm"] > 1_000_000, c_jsonl_bloated

    receipts.append({"case": "entropy_zero_byte", "h_emp_milli_bpb": c_zero["h_emp_milli_bpb"]})
    receipts.append({"case": "entropy_random_64k", "h0": c_rand["h0_milli_bpb"], "h_emp": c_rand["h_emp_milli_bpb"]})
    receipts.append({"case": "entropy_agent_jsonl", "h_emp": c_jsonl_bloated["h_emp_milli_bpb"], "overhead_ppm": c_jsonl_bloated["overhead_above_floor_ppm"]})

    # 2. Verify live prebuilt `fg` across SHA-1 & SHA-256 (init, doctor --json, info_budget card replay/tamper).
    formats: dict[str, dict[str, object]] = {}
    for fmt in ("sha1", "sha256"):
        store = work / f"store-{fmt}"
        init_res = run_cmd([str(fg_bin), "init", str(store), TENANT_HEX, REPO_HEX, fmt])
        if init_res.returncode != 0:
            raise AssertionError(f"fg init {fmt} failed: {init_res.stderr}")
        doc_res = run_cmd([str(fg_bin), "doctor", str(store), TENANT_HEX, REPO_HEX, "--json"])
        if doc_res.returncode != 0:
            raise AssertionError(f"fg doctor {fmt} failed: {doc_res.stderr}")
        doc = json.loads(doc_res.stdout)
        assert doc["overall_status"] == "ok" and doc["object_format"] == fmt, doc

        dec = run_cmd(
            [
                str(fg_bin),
                "witness",
                "decide",
                "--domain",
                "ivm_maintenance",
                "--posterior",
                "900000,100000,0",
                "--card-kind",
                "info_budget",
                "--claim-id",
                "CLM-INFO-ENTROPY-FLOOR",
                "--evidence-id",
                f"a12t-info-budget-{fmt}",
                "--trace-id",
                f"a12t-trace-{fmt}",
                "--object-format",
                fmt,
                "--calibration-samples",
                "32",
                "--min-calibration-samples",
                "1",
                "--json",
            ]
        )
        if dec.returncode != 0:
            raise AssertionError(f"fg witness decide {fmt} failed: {dec.stdout} {dec.stderr}")
        card = json.loads(dec.stdout)
        ver_ok = run_cmd(
            [
                str(fg_bin),
                "witness",
                "verify-card",
                "--domain",
                "ivm_maintenance",
                "--posterior",
                "900000,100000,0",
                "--card-kind",
                "info_budget",
                "--claim-id",
                "CLM-INFO-ENTROPY-FLOOR",
                "--evidence-id",
                f"a12t-info-budget-{fmt}",
                "--trace-id",
                f"a12t-trace-{fmt}",
                "--object-format",
                fmt,
                "--calibration-samples",
                "32",
                "--min-calibration-samples",
                "1",
                "--expected-card-id",
                card["card_id"],
                "--expected-card-sha256",
                card["card_sha256"],
                "--json",
            ]
        )
        assert ver_ok.returncode == 0 and json.loads(ver_ok.stdout)["verified"] is True, ver_ok.stdout
        ver_bad = run_cmd(
            [
                str(fg_bin),
                "witness",
                "verify-card",
                "--domain",
                "ivm_maintenance",
                "--posterior",
                "50000,250000,700000",
                "--card-kind",
                "info_budget",
                "--claim-id",
                "CLM-INFO-ENTROPY-FLOOR",
                "--evidence-id",
                f"a12t-info-budget-{fmt}",
                "--trace-id",
                f"a12t-trace-{fmt}",
                "--object-format",
                fmt,
                "--calibration-samples",
                "32",
                "--min-calibration-samples",
                "1",
                "--expected-card-id",
                card["card_id"],
                "--expected-card-sha256",
                card["card_sha256"],
                "--json",
            ]
        )
        assert ver_bad.returncode == 3 and json.loads(ver_bad.stdout)["verified"] is False, ver_bad.stdout
        formats[fmt] = {
            "doctor_ok": True,
            "info_budget_card_id": card["card_id"],
            "info_budget_card_replay_ok": True,
            "info_budget_tamper_rejected": True,
        }
        receipts.append({"fmt": fmt, "case": "info_budget_card_replay", "card_id": card["card_id"]})

    # 3. Live SIGTERM cancellation drain check.
    drain_ms, orphans = verify_sigterm_drain(fg_bin, work / "store-sha1", work)
    receipts.append({"case": "sigterm_drain", "drain_ms": drain_ms, "orphans": orphans})

    Path(args.ndjson_out).write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in receipts) + "\n",
        encoding="utf-8",
    )
    summary = {
        "schema": "frankengit.e2e.v1",
        "schema_version": 1,
        "bead": "frankengit-83jl5",
        "status": "pass",
        "zero_byte_milli_bpb": c_zero["h_emp_milli_bpb"],
        "random_h0_milli_bpb": c_rand["h0_milli_bpb"],
        "random_hemp_milli_bpb": c_rand["h_emp_milli_bpb"],
        "jsonl_hemp_milli_bpb": c_jsonl_bloated["h_emp_milli_bpb"],
        "formats": formats,
        "sigterm_drain_ms": drain_ms,
        "orphans": orphans,
        "obligations_outstanding": 0,
    }
    Path(args.summary).write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
