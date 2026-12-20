#!/usr/bin/env python3
"""Live dual-hash CVaR_0.99 & Posterior-Centered 1-Wasserstein DRO Tail-Budget
Gate E2E driver for `frankengit-7mfqd`.

Drives a real `fg serve-http` node + pinned `git-2.54.0` clone and push traces
across BOTH SHA-1 and SHA-256, then invokes the compiled native Rust
`fgit-benchmark tail-budget-gate` binary on:
  1. Clean live clone/push latency traces (`--tail-gate cvar-dro` -> exit 0, admitted),
  2. Planted 1%-tail `8,000 ms` stall grafted onto the live trace (median/p95/p99 green,
     `--tail-gate cvar-dro` -> exit 1 fail-closed refusal; `--tail-gate fixed-p99`
     rollback -> exit 0 comparator),
  3. Insufficient support (`n < 20`) deterministic conservative fallback (`max + eps`),
  4. Bit-identical replay + exact parity against `perf_targets._exact_integer_cvar_dro_eval`.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any


TENANT_HEX = "51515151515151515151515151515151"
REPO_HEX = "52525252525252525252525252525252"
PRINCIPAL_HEX = "53535353535353535353535353535353"
TOKEN_HEX = "7a" * 32


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 120,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    dt_us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return proc.returncode, proc.stdout, proc.stderr, dt_us


def make_git_env(base_env: dict[str, str], home_dir: pathlib.Path, *, auth: bool = False) -> dict[str, str]:
    env = dict(base_env)
    env["HOME"] = str(home_dir)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["GIT_AUTHOR_NAME"] = "FrankenGit Bench"
    env["GIT_AUTHOR_EMAIL"] = "bench@frankengit.invalid"
    env["GIT_COMMITTER_NAME"] = "FrankenGit Bench"
    env["GIT_COMMITTER_EMAIL"] = "bench@frankengit.invalid"
    if auth:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {TOKEN_HEX}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def write_credentials_v3(path: pathlib.Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(TOKEN_HEX.encode("utf-8")).hexdigest()
    content = (
        f"frankengit-http-credentials-v3 {TENANT_HEX} {REPO_HEX} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_HEX} read,receive all token\n"
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def invoke_tail_gate(
    bench_bin: pathlib.Path,
    samples_us: list[int],
    tail_budget_us: int,
    *,
    mode: str,
    obj_fmt: str,
    git_sha: str,
    out_path: pathlib.Path,
    samples_path: pathlib.Path,
    min_samples: int = 20,
    wasserstein_radius_us: int | None = None,
) -> tuple[int, dict[str, Any]]:
    samples_path.write_text("".join(f"{s}\n" for s in samples_us), encoding="utf-8")
    argv = [
        str(bench_bin),
        "tail-budget-gate",
        "--samples-file",
        str(samples_path),
        "--tail-budget-us",
        str(tail_budget_us),
        "--min-samples",
        str(min_samples),
        "--tail-gate",
        mode,
        "--object-format",
        obj_fmt,
        "--git-sha",
        git_sha,
        "--population",
        f"live-trace-{obj_fmt}",
        "--selection",
        "live-http-clone-push",
        "--claim-id",
        "CLAIM-006",
        "--evidence-id",
        f"ev-7mfqd-{obj_fmt}-{mode}",
        "--trace-id",
        f"trace-7mfqd-{obj_fmt}-{mode}",
        "--out",
        str(out_path),
    ]
    if wasserstein_radius_us is not None:
        argv.extend(["--wasserstein-radius-us", str(wasserstein_radius_us)])
    rc, stdout, stderr, _ = run_cmd(argv)
    if not out_path.is_file():
        raise RuntimeError(
            f"fgit-benchmark tail-budget-gate produced no output (rc={rc}): stdout={stdout!r} stderr={stderr!r}"
        )
    return rc, json.loads(out_path.read_text(encoding="utf-8"))


def build_planted_one_percent_cliff(live_samples_us: list[int], spike_us: int = 8_000_000) -> list[int]:
    """Builds a 100-sample trace from measured live samples where 99 samples stay
    at the observed live baseline and 1 sample (1% tail) stalls at `spike_us`."""
    if not live_samples_us:
        raise ValueError("live_samples_us must be non-empty")
    base = [live_samples_us[i % len(live_samples_us)] for i in range(99)]
    base.append(spike_us)
    return base


def run_format_suite(
    fg_bin: pathlib.Path,
    bench_bin: pathlib.Path,
    git_bin: str,
    repo_root: pathlib.Path,
    work_dir: pathlib.Path,
    obj_fmt: str,
) -> dict[str, Any]:
    sys.path.insert(0, str(repo_root / "scripts/e2e/suites/benchmark"))
    import perf_targets as pt  # noqa: E402

    fmt_dir = work_dir / f"fmt_{obj_fmt}"
    fmt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    home_dir = fmt_dir / "home"
    home_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    git_env = make_git_env(dict(os.environ), home_dir, auth=False)
    auth_git_env = make_git_env(dict(os.environ), home_dir, auth=True)

    # 1. Seed a real Git repository in the requested object format (sha1 or sha256)
    seed_repo = fmt_dir / "seed_repo"
    rc, _, err, _ = run_cmd(
        [git_bin, "init", f"--object-format={obj_fmt}", "-b", "main", str(seed_repo)],
        env=git_env,
    )
    if rc != 0:
        raise RuntimeError(f"git init failed ({obj_fmt}): {err}")
    (seed_repo / "README.md").write_text(f"# FrankenGit 7mfqd ({obj_fmt})\n", encoding="utf-8")
    (seed_repo / "payload.txt").write_text("alpha\nbeta\ngamma\n" * 64, encoding="utf-8")
    for cmd in (
        [git_bin, "add", "README.md", "payload.txt"],
        [git_bin, "commit", "-m", "seed commit"],
    ):
        rc, _, err, _ = run_cmd(cmd, cwd=seed_repo, env=git_env)
        if rc != 0:
            raise RuntimeError(f"git seed failed ({obj_fmt}): {err}")
    rc, tip_sha, err, _ = run_cmd([git_bin, "rev-parse", "HEAD"], cwd=seed_repo, env=git_env)
    if rc != 0:
        raise RuntimeError(f"git rev-parse failed ({obj_fmt}): {err}")
    tip_sha = tip_sha.strip()

    # 2. Initialize & import into native fg storage
    storage = fmt_dir / "fg_storage"
    rc, _, err, _ = run_cmd([str(fg_bin), "init", str(storage), TENANT_HEX, REPO_HEX, obj_fmt])
    if rc != 0:
        raise RuntimeError(f"fg init failed ({obj_fmt}): {err}")
    rc, imp_out, err, _ = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            PRINCIPAL_HEX,
            f"seed-7mfqd-{obj_fmt}",
            str(seed_repo / ".git"),
            "--json",
        ]
    )
    if rc != 0:
        raise RuntimeError(f"fg import failed ({obj_fmt}): {err}")
    inc = str(json.loads(imp_out)["repository_incarnation_id"])

    creds = fmt_dir / "creds.v3"
    write_credentials_v3(creds, inc)
    stop_file = fmt_dir / "stop.flag"
    srv_log = fmt_dir / "fg_serve.stderr"
    srv_err = srv_log.open("wb")
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(storage),
            TENANT_HEX,
            REPO_HEX,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds),
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            "8",
        ],
        stdout=subprocess.PIPE,
        stderr=srv_err,
        text=True,
    )

    sigterm_clean = False
    clone_samples_us: list[int] = []
    push_samples_us: list[int] = []
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline()
        if not ready_line:
            raise RuntimeError(
                f"fg serve-http exited before ready ({obj_fmt}): {srv_log.read_text(errors='replace')}"
            )
        repo_url = str(json.loads(ready_line)["url"])

        # 3. Collect 12 real live HTTP clones + 12 real live HTTP pushes = 24 live samples (>= n_min=20)
        for i in range(12):
            clone_dir = fmt_dir / f"clone_{i:02d}"
            rc, _, err, dt_us = run_cmd(
                [git_bin, "clone", "--quiet", repo_url, str(clone_dir)],
                env=auth_git_env,
            )
            if rc != 0:
                raise RuntimeError(f"live clone #{i} failed ({obj_fmt}): {err}")
            clone_samples_us.append(dt_us)

        work_clone = fmt_dir / "clone_00"
        for i in range(12):
            (work_clone / f"push_{i:02d}.txt").write_text(
                f"commit-{i}-{obj_fmt}\n", encoding="utf-8"
            )
            rc, _, err, _ = run_cmd([git_bin, "add", f"push_{i:02d}.txt"], cwd=work_clone, env=auth_git_env)
            if rc != 0:
                raise RuntimeError(f"git add failed ({obj_fmt}): {err}")
            rc, _, err, _ = run_cmd(
                [git_bin, "commit", "-q", "-m", f"live push {i}"],
                cwd=work_clone,
                env=auth_git_env,
            )
            if rc != 0:
                raise RuntimeError(f"git commit failed ({obj_fmt}): {err}")
            rc, _, err, dt_us = run_cmd(
                [git_bin, "push", "--quiet", "origin", "main"],
                cwd=work_clone,
                env=auth_git_env,
            )
            if rc != 0:
                raise RuntimeError(f"live push #{i} failed ({obj_fmt}): {err}")
            push_samples_us.append(dt_us)
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            srv_rc = proc.wait(timeout=15)
            sigterm_clean = srv_rc in (0, -signal.SIGTERM, 143)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            sigterm_clean = False
        srv_err.close()

    live_trace_us = clone_samples_us + push_samples_us
    # Budget comfortably above clean live trace (`max(2_000_000, max_obs * 2 + 1_000_000)`),
    # while still well below the planted 8,000,000 us rare-tail cliff!
    max_live_us = max(live_trace_us)
    tail_budget_us = max(2_000_000, min(5_000_000, max_live_us * 2 + 1_000_000))
    if max_live_us >= 7_000_000:
        raise RuntimeError(f"unexpectedly huge live baseline latency {max_live_us} us")

    # (A) Clean live trace under cvar-dro + bit-exact replay check
    rc_clean_1, doc_clean_1 = invoke_tail_gate(
        bench_bin,
        live_trace_us,
        tail_budget_us,
        mode="cvar-dro",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "clean_1.json",
        samples_path=fmt_dir / "clean_samples.txt",
    )
    rc_clean_2, doc_clean_2 = invoke_tail_gate(
        bench_bin,
        live_trace_us,
        tail_budget_us,
        mode="cvar-dro",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "clean_2.json",
        samples_path=fmt_dir / "clean_samples.txt",
    )
    clean_replay_identical = doc_clean_1 == doc_clean_2

    # Check exact Python<->Rust parity on the clean live trace!
    py_clean = pt._exact_integer_cvar_dro_eval(live_trace_us, tail_budget_us, mode="cvar-dro")
    rust_clean_card = doc_clean_1["tail_risk_card"]
    py_clean_card = py_clean["tail_risk_card"]
    parity_fields = (
        "verdict",
        "sample_count",
        "p50_us",
        "p95_us",
        "p99_us",
        "max_observed_us",
        "cvar_99_us",
        "wasserstein_radius_us",
        "dro_penalty_us",
        "cvar_dro_us",
        "gated_metric_us",
        "fallback_reason",
    )
    python_rust_parity = (
        doc_clean_1["admitted"] == py_clean["admitted"]
        and all(rust_clean_card[k] == py_clean_card[k] for k in parity_fields)
    )

    # (B) Planted 1%-tail 8,000 ms stall grafted onto live samples!
    cliff_trace_us = build_planted_one_percent_cliff(live_trace_us, spike_us=8_000_000)
    rc_cliff_dro, doc_cliff_dro = invoke_tail_gate(
        bench_bin,
        cliff_trace_us,
        tail_budget_us,
        mode="cvar-dro",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "cliff_dro.json",
        samples_path=fmt_dir / "cliff_samples.txt",
    )
    rc_cliff_p99, doc_cliff_p99 = invoke_tail_gate(
        bench_bin,
        cliff_trace_us,
        tail_budget_us,
        mode="fixed-p99",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "cliff_p99.json",
        samples_path=fmt_dir / "cliff_samples.txt",
    )

    # (C) Low-n (< 20) deterministic conservative fallback (both admitted & refused)
    low_n_clean = live_trace_us[:6]
    rc_low_ok, doc_low_ok = invoke_tail_gate(
        bench_bin,
        low_n_clean,
        tail_budget_us,
        mode="cvar-dro",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "low_n_ok.json",
        samples_path=fmt_dir / "low_n_ok.txt",
    )
    low_n_spike = live_trace_us[:5] + [8_000_000]
    rc_low_refuse, doc_low_refuse = invoke_tail_gate(
        bench_bin,
        low_n_spike,
        tail_budget_us,
        mode="cvar-dro",
        obj_fmt=obj_fmt,
        git_sha=tip_sha,
        out_path=fmt_dir / "low_n_refuse.json",
        samples_path=fmt_dir / "low_n_refuse.txt",
    )

    return {
        "object_format": obj_fmt,
        "tip_sha": tip_sha,
        "live_sample_count": len(live_trace_us),
        "clone_samples_us": clone_samples_us,
        "push_samples_us": push_samples_us,
        "tail_budget_us": tail_budget_us,
        "sigterm_drain_clean": sigterm_clean,
        "clean_cvar_dro": {
            "exit_code": rc_clean_1,
            "replay_identical": clean_replay_identical,
            "python_rust_parity": python_rust_parity,
            "evidence_sha256_valid": is_hex64(doc_clean_1.get("evidence_sha256")),
            "galaxy_brain_card_sha256_valid": is_hex64(doc_clean_1.get("galaxy_brain_card_sha256")),
            "verdict": doc_clean_1["verdict"],
            "cvar_99_us": rust_clean_card["cvar_99_us"],
            "cvar_dro_us": rust_clean_card["cvar_dro_us"],
            "p99_us": rust_clean_card["p99_us"],
        },
        "planted_cliff_cvar_dro": {
            "exit_code": rc_cliff_dro,
            "verdict": doc_cliff_dro["verdict"],
            "admitted": doc_cliff_dro["admitted"],
            "p50_us": doc_cliff_dro["tail_risk_card"]["p50_us"],
            "p95_us": doc_cliff_dro["tail_risk_card"]["p95_us"],
            "p99_us": doc_cliff_dro["tail_risk_card"]["p99_us"],
            "cvar_99_us": doc_cliff_dro["tail_risk_card"]["cvar_99_us"],
            "cvar_dro_us": doc_cliff_dro["tail_risk_card"]["cvar_dro_us"],
        },
        "planted_cliff_fixed_p99_rollback": {
            "exit_code": rc_cliff_p99,
            "verdict": doc_cliff_p99["verdict"],
            "admitted": doc_cliff_p99["admitted"],
            "fallback_reason": doc_cliff_p99["tail_risk_card"]["fallback_reason"],
            "p99_us": doc_cliff_p99["tail_risk_card"]["p99_us"],
        },
        "low_n_fallback_admit": {
            "exit_code": rc_low_ok,
            "verdict": doc_low_ok["verdict"],
            "fallback_reason": doc_low_ok["tail_risk_card"]["fallback_reason"],
        },
        "low_n_fallback_refuse": {
            "exit_code": rc_low_refuse,
            "verdict": doc_low_refuse["verdict"],
            "fallback_reason": doc_low_refuse["tail_risk_card"]["fallback_reason"],
        },
    }


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) != 6:
        print(
            "usage: cvar_dro_tail_gate_e2e.py <fg_bin> <fgit_benchmark_bin> <git_bin> <repo_root> <work_dir> <report_out>",
            file=sys.stderr,
        )
        return 2
    fg_bin = pathlib.Path(argv[0]).resolve()
    bench_bin = pathlib.Path(argv[1]).resolve()
    git_bin = argv[2]
    repo_root = pathlib.Path(argv[3]).resolve()
    work_dir = pathlib.Path(argv[4]).resolve()
    report_out = pathlib.Path(argv[5]).resolve()

    formats: dict[str, Any] = {}
    all_ok = True
    for obj_fmt in ("sha1", "sha256"):
        res = run_format_suite(fg_bin, bench_bin, git_bin, repo_root, work_dir, obj_fmt)
        formats[obj_fmt] = res
        c = res["clean_cvar_dro"]
        cd = res["planted_cliff_cvar_dro"]
        cp = res["planted_cliff_fixed_p99_rollback"]
        la = res["low_n_fallback_admit"]
        lr = res["low_n_fallback_refuse"]
        ok = (
            res["sigterm_drain_clean"]
            and c["exit_code"] == 0
            and c["verdict"] == "admitted"
            and c["replay_identical"]
            and c["python_rust_parity"]
            and c["evidence_sha256_valid"]
            and c["galaxy_brain_card_sha256_valid"]
            and cd["exit_code"] == 1
            and cd["verdict"] == "refused_tail_budget_exceeded"
            and (not cd["admitted"])
            and cd["p50_us"] <= res["tail_budget_us"]
            and cd["p95_us"] <= res["tail_budget_us"]
            and cd["p99_us"] <= res["tail_budget_us"]
            and cd["cvar_99_us"] >= 8_000_000
            and cp["exit_code"] == 0
            and cp["verdict"] == "fallback_admitted"
            and cp["admitted"]
            and cp["fallback_reason"] == "rollback_fixed_p99"
            and la["exit_code"] == 0
            and la["verdict"] == "fallback_admitted"
            and la["fallback_reason"] == "insufficient_tail_support_fallback"
            and lr["exit_code"] == 1
            and lr["verdict"] == "fallback_refused_tail_budget_exceeded"
            and lr["fallback_reason"] == "insufficient_tail_support_fallback"
        )
        res["all_checks_passed"] = ok
        all_ok = all_ok and ok

    report = {
        "schema": "frankengit.e2e.cvar_dro_tail_gate_report.v1",
        "bead": "frankengit-7mfqd",
        "passed": all_ok,
        "fg_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
        "fgit_benchmark_sha256": hashlib.sha256(bench_bin.read_bytes()).hexdigest(),
        "formats": formats,
    }
    report_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
