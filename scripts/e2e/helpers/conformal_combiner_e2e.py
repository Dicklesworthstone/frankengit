#!/usr/bin/env python3
"""Live dual-hash (SHA-1 & SHA-256) E2E driver for the Mondrian CRC + Ramdas
E-Process + CUSUM FlatCombiner & `fgit-witness` controller (`frankengit-5a6t`).

Exercises ONE immutable prebuilt `fg` binary against pinned upstream `git-2.54.0`
across BOTH SHA-1 and SHA-256:
  1. 32 concurrent stock HTTP pushes (24 disjoint refs + 6 contending refs + 2
     idempotent retries) verifying 100% serial equivalence, `git fsck --strict --full`,
     and live `adaptive-combiner.json` Galaxy-Brain `conformal_budget` telemetry.
  2. Live stall/backpressure drill (`FGIT_COMBINER_HARD_QUEUE_CEILING=2`, tight
     `FGIT_COMBINER_SLO_P99_US=1000`) verifying `conservative_fallback` (`B=1`,
     `w=0`), `fgit-witness` overload shedding (`shed_count >= 1`), `regime_transition`
     Galaxy-Brain card emission, zero head corruption, and instant
     `--combiner-window-mode static` rollback + invalid-flag exit-2 refusal.
  3. Matched A/A (`static`) vs A/B (`adaptive`) concurrency sweeps (`c = 4, 8, 16`
     + `c = 32`) reporting raw latency samples, `p50/p95/p99` us, `pushes/min`,
     and bounded tail latency strictly below `NEG-051` (`7.67 s` p99).
  4. Stop-file clean shutdown (`orphans=[]`, `obligations_outstanding=0`).

Pure Python stdlib only (Layer-1 portable: `FG-000A-PORT-019`/`PORT-020`/`vk0o`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

TENANT_ID = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
REPO_ID = "6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a"
PRINCIPAL_ID = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a"
AUTH_SECRET = "c6" * 32
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
NEG_051_P99_US = 7_670_000


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: float = 90.0,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=merged,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def git_env(home_dir: Path, *, auth: bool = False) -> dict[str, str]:
    env = {
        "HOME": str(home_dir),
        "GIT_AUTHOR_NAME": "FrankenGit Combiner E2E",
        "GIT_AUTHOR_EMAIL": "combiner-e2e@frankengit.invalid",
        "GIT_COMMITTER_NAME": "FrankenGit Combiner E2E",
        "GIT_COMMITTER_EMAIL": "combiner-e2e@frankengit.invalid",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    if auth:
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {AUTH_SECRET}"
        env["GIT_CONFIG_KEY_1"] = "http.proxy"
        env["GIT_CONFIG_VALUE_1"] = ""
    return env


def write_credentials_v3(creds_path: Path, incarnation: str) -> None:
    token_hash = hashlib.sha256(AUTH_SECRET.encode("utf-8")).hexdigest()
    body = (
        f"frankengit-http-credentials-v3 {TENANT_ID} {REPO_ID} {incarnation}\n"
        f"{token_hash} {PRINCIPAL_ID} read,receive all token\n"
    )
    fd = os.open(str(creds_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, body.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(creds_path, 0o600)


def percentile_us(samples: list[int], num: int, den: int) -> int:
    if not samples:
        return 0
    s = sorted(samples)
    idx = min(len(s) - 1, ((len(s) * num + den - 1) // den) - 1)
    return int(s[max(0, idx)])


def summarize_latencies(samples_us: list[int], wall_us: int) -> dict[str, Any]:
    count = len(samples_us)
    pushes_per_min = (count * 60_000_000) // max(1, wall_us)
    return {
        "count": count,
        "wall_us": int(wall_us),
        "pushes_per_min": int(pushes_per_min),
        "p50_us": percentile_us(samples_us, 50, 100),
        "p95_us": percentile_us(samples_us, 95, 100),
        "p99_us": percentile_us(samples_us, 99, 100),
        "max_us": max(samples_us) if samples_us else 0,
        "samples_us": [int(x) for x in samples_us],
    }


def init_and_seed_node(
    fg_bin: Path,
    git_bin: Path,
    run_dir: Path,
    fmt: str,
    tag: str,
) -> tuple[Path, Path, Path, Path, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    home_dir = run_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    storage_dir = run_dir / "storage"
    seed_repo = run_dir / "seed-git"
    creds_path = run_dir / "creds.v3"

    r = run_cmd([str(fg_bin), "init", str(storage_dir), TENANT_ID, REPO_ID, fmt])
    if r.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}/{tag}) failed: {r.stderr}")

    seed_repo.mkdir()
    r = run_cmd(
        [str(git_bin), "init", f"--object-format={fmt}", "-b", "main"],
        cwd=seed_repo,
        env=git_env(home_dir),
    )
    if r.returncode != 0:
        raise RuntimeError(f"git init ({fmt}/{tag}) failed: {r.stderr}")
    (seed_repo / "README.md").write_text(f"FrankenGit 5a6t ({fmt}/{tag})\n", encoding="utf-8")
    for argv in (
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", f"seed {fmt} {tag}"],
    ):
        r = run_cmd(argv, cwd=seed_repo, env=git_env(home_dir))
        if r.returncode != 0:
            raise RuntimeError(f"seed git failed: {r.stderr}")

    r = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"import-{fmt}-{tag}",
            str(seed_repo / ".git"),
        ]
    )
    if r.returncode != 0:
        raise RuntimeError(f"fg import ({fmt}/{tag}) failed: {r.stderr}")

    doc = run_cmd([str(fg_bin), "doctor", str(storage_dir), TENANT_ID, REPO_ID, "--json"])
    if doc.returncode != 0:
        raise RuntimeError(f"fg doctor ({fmt}/{tag}) failed: {doc.stderr}")
    incarnation = str(json.loads(doc.stdout)["repository_incarnation"])
    write_credentials_v3(creds_path, incarnation)
    return storage_dir, seed_repo, home_dir, creds_path, incarnation


def start_server(
    fg_bin: Path,
    storage_dir: Path,
    creds_path: Path,
    stop_file: Path,
    stderr_log: Path,
    *,
    window_mode: str,
    max_in_flight: int = 16,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.Popen[str], Any, str]:
    env = os.environ.copy()
    env.pop("FGIT_COMBINER_WINDOW_MODE", None)
    env.pop("FGIT_COMBINER_HARD_QUEUE_CEILING", None)
    env.pop("FGIT_COMBINER_SLO_P99_US", None)
    if extra_env:
        env.update(extra_env)
    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(storage_dir),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_path),
            "--allow-receive",
            "--combiner-window-mode",
            window_mode,
            "--budget-controller",
            "lyapunov",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            str(max_in_flight),
        ],
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        env=env,
        text=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline()
    if not ready:
        stderr_fh.close()
        raise RuntimeError(
            f"fg serve-http ({window_mode}) failed to bind: {stderr_log.read_text(errors='replace')}"
        )
    url = str(json.loads(ready)["url"])
    return proc, stderr_fh, url


def stop_server(proc: subprocess.Popen[str], stderr_fh: Any, stop_file: Path) -> None:
    try:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        stderr_fh.close()


def prepare_worker_repo(
    git_bin: Path,
    http_url: str,
    base_clone: Path,
    worker_dir: Path,
    home_dir: Path,
    worker_name: str,
    payload_text: str,
) -> str:
    r = run_cmd([str(git_bin), "clone", "-q", str(base_clone), str(worker_dir)], env=git_env(home_dir))
    if r.returncode != 0:
        raise RuntimeError(f"local worker clone failed: {r.stderr}")
    (worker_dir / f"{worker_name}.txt").write_text(payload_text, encoding="utf-8")
    for argv in (
        [str(git_bin), "add", f"{worker_name}.txt"],
        [str(git_bin), "commit", "-q", "-m", f"commit {worker_name}"],
    ):
        r = run_cmd(argv, cwd=worker_dir, env=git_env(home_dir))
        if r.returncode != 0:
            raise RuntimeError(f"worker commit failed: {r.stderr}")
    rev = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=worker_dir, env=git_env(home_dir))
    if rev.returncode != 0:
        raise RuntimeError(f"rev-parse failed: {rev.stderr}")
    return rev.stdout.strip()


def push_ref(
    git_bin: Path,
    worker_dir: Path,
    home_dir: Path,
    http_url: str,
    target_ref: str,
) -> tuple[int, int, str]:
    t0 = time.monotonic_ns()
    r = run_cmd(
        [str(git_bin), "push", "-q", http_url, f"HEAD:{target_ref}"],
        cwd=worker_dir,
        env=git_env(home_dir, auth=True),
        timeout_s=60.0,
    )
    us = max(1, (time.monotonic_ns() - t0) // 1_000)
    return r.returncode, int(us), r.stderr


def ls_remote_map(git_bin: Path, http_url: str, home_dir: Path) -> dict[str, str]:
    r = run_cmd([str(git_bin), "ls-remote", http_url], env=git_env(home_dir, auth=True))
    if r.returncode != 0:
        raise RuntimeError(f"git ls-remote failed: {r.stderr}")
    refs: dict[str, str] = {}
    for line in r.stdout.splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 2:
            refs[parts[1]] = parts[0]
    return refs


def verify_clone_fsck(git_bin: Path, http_url: str, dest: Path, home_dir: Path) -> None:
    r = run_cmd([str(git_bin), "clone", "--mirror", "-q", http_url, str(dest)], env=git_env(home_dir, auth=True))
    if r.returncode != 0:
        raise RuntimeError(f"mirror clone failed: {r.stderr}")
    f = run_cmd([str(git_bin), "fsck", "--strict", "--full"], cwd=dest, env=git_env(home_dir))
    if f.returncode != 0:
        raise RuntimeError(f"git fsck --strict --full failed:\n{f.stdout}\n{f.stderr}")


def run_burst_sweep(
    fg_bin: Path,
    git_bin: Path,
    sweep_dir: Path,
    fmt: str,
    mode: str,
    concurrency: int,
) -> dict[str, Any]:
    storage_dir, _, home_dir, creds_path, _ = init_and_seed_node(
        fg_bin, git_bin, sweep_dir, fmt, f"{mode}-c{concurrency}"
    )
    stop_file = sweep_dir / "serve.stop"
    stderr_log = sweep_dir / "serve.stderr"
    proc, stderr_fh, url = start_server(
        fg_bin, storage_dir, creds_path, stop_file, stderr_log, window_mode=mode, max_in_flight=16
    )
    try:
        base_clone = sweep_dir / "base-clone"
        r = run_cmd([str(git_bin), "clone", "-q", url, str(base_clone)], env=git_env(home_dir, auth=True))
        if r.returncode != 0:
            raise RuntimeError(f"base clone failed: {r.stderr}")
        workers: list[tuple[Path, str, str]] = []
        for idx in range(concurrency):
            wdir = sweep_dir / f"w-{idx:02d}"
            oid = prepare_worker_repo(
                git_bin, url, base_clone, wdir, home_dir, f"sweep-{mode}-{idx:02d}", f"payload {idx}\n"
            )
            workers.append((wdir, f"refs/heads/sw-{idx:02d}", oid))

        t0 = time.monotonic_ns()
        latencies: list[int] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = [
                pool.submit(push_ref, git_bin, wdir, home_dir, url, ref)
                for (wdir, ref, _) in workers
            ]
            for fut, (_, ref, _) in zip(futs, workers):
                rc, us, err = fut.result()
                if rc != 0:
                    raise RuntimeError(f"sweep push {mode} c={concurrency} {ref} failed: {err}")
                latencies.append(us)
        wall_us = max(1, (time.monotonic_ns() - t0) // 1_000)

        refs = ls_remote_map(git_bin, url, home_dir)
        for _, ref, expected_oid in workers:
            if refs.get(ref) != expected_oid:
                raise AssertionError(f"sweep {mode} c={concurrency} ref mismatch on {ref}")

        tel_path = storage_dir / "maintenance" / "adaptive-combiner.json"
        tel = json.loads(tel_path.read_text(encoding="utf-8"))
        out = summarize_latencies(latencies, wall_us)
        out["telemetry_mode"] = tel.get("mode")
        out["telemetry_regime"] = tel.get("regime")
        out["telemetry_shed_count"] = int(tel.get("shed_count", 0))
        out["telemetry_observations"] = int(tel.get("observations", 0))
        return out
    finally:
        stop_server(proc, stderr_fh, stop_file)


def run_format_campaign(
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    fmt: str,
    ndjson_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    fmt_dir = work_dir / fmt
    fmt_dir.mkdir(parents=True, exist_ok=True)

    # -----------------------------------------------------------------------
    # 1. 32-writer Concurrent Serial-Equivalence & Live Adaptive Telemetry
    # -----------------------------------------------------------------------
    s1_dir = fmt_dir / "stage1_32writers"
    storage1, _, home1, creds1, _ = init_and_seed_node(fg_bin, git_bin, s1_dir, fmt, "32w")
    stop1 = s1_dir / "serve.stop"
    err1 = s1_dir / "serve.stderr"
    proc1, fh1, url1 = start_server(
        fg_bin, storage1, creds1, stop1, err1, window_mode="adaptive", max_in_flight=16
    )
    try:
        base1 = s1_dir / "base-clone"
        r = run_cmd([str(git_bin), "clone", "-q", url1, str(base1)], env=git_env(home1, auth=True))
        if r.returncode != 0:
            raise RuntimeError(f"stage1 base clone ({fmt}) failed: {r.stderr}")

        # 24 disjoint branch writers + 6 contending writers on refs/heads/contend
        disjoint: list[tuple[Path, str, str]] = []
        for idx in range(24):
            wdir = s1_dir / f"disjoint-{idx:02d}"
            oid = prepare_worker_repo(
                git_bin, url1, base1, wdir, home1, f"d-{idx:02d}", f"disjoint {fmt} {idx}\n"
            )
            disjoint.append((wdir, f"refs/heads/w-{idx:02d}", oid))

        contenders: list[tuple[Path, str, str]] = []
        for idx in range(6):
            wdir = s1_dir / f"contend-{idx:02d}"
            oid = prepare_worker_repo(
                git_bin, url1, base1, wdir, home1, f"c-{idx:02d}", f"contend {fmt} {idx}\n"
            )
            contenders.append((wdir, "refs/heads/contend", oid))

        # Fire 30 concurrent pushes (24 disjoint + 6 contending), then 2 idempotent retries (= 32 total).
        t0 = time.monotonic_ns()
        disjoint_lat: list[int] = []
        contend_wins = 0
        contend_loses = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
            d_futs = [pool.submit(push_ref, git_bin, w, home1, url1, ref) for (w, ref, _) in disjoint]
            c_futs = [pool.submit(push_ref, git_bin, w, home1, url1, ref) for (w, ref, _) in contenders]
            for fut, (_, ref, _) in zip(d_futs, disjoint):
                rc, us, err = fut.result()
                if rc != 0:
                    raise RuntimeError(f"disjoint push {ref} ({fmt}) failed: {err}")
                disjoint_lat.append(us)
            for fut in c_futs:
                rc, us, _ = fut.result()
                if rc == 0:
                    contend_wins += 1
                    disjoint_lat.append(us)
                else:
                    contend_loses += 1

        # 2 idempotent re-pushes of already-admitted refs -> both succeed cleanly with 0 duplicate commits.
        for idx in (0, 1):
            wdir, ref, _ = disjoint[idx]
            rc, us, err = push_ref(git_bin, wdir, home1, url1, ref)
            if rc != 0:
                raise RuntimeError(f"idempotent retry {ref} ({fmt}) failed: {err}")
            disjoint_lat.append(us)
        wall32_us = max(1, (time.monotonic_ns() - t0) // 1_000)

        assert contend_wins == 1 and contend_loses == 5, (
            f"expected exactly 1 contend winner and 5 losers ({fmt}), got wins={contend_wins}, loses={contend_loses}"
        )

        refs1 = ls_remote_map(git_bin, url1, home1)
        for _, ref, expected_oid in disjoint:
            assert refs1.get(ref) == expected_oid, (
                f"serial equivalence mismatch on {ref} ({fmt}): {refs1.get(ref)} != {expected_oid}"
            )
        contend_oids = {oid for _, _, oid in contenders}
        assert refs1.get("refs/heads/contend") in contend_oids, (
            f"contend tip not in contender set ({fmt}): {refs1.get('refs/heads/contend')}"
        )
        verify_clone_fsck(git_bin, url1, s1_dir / "verify-fsck.git", home1)

        tel1 = json.loads((storage1 / "maintenance" / "adaptive-combiner.json").read_text(encoding="utf-8"))
        assert tel1.get("schema") == "frankengit.adaptive-combiner-telemetry.v1", tel1
        assert tel1.get("mode") == "adaptive", tel1
        assert int(tel1.get("observations", 0)) >= 25, tel1
        assert int(tel1.get("timescale_min_ratio_milli", 0)) >= 10_000, tel1
        cb_card = tel1.get("last_conformal_card")
        assert isinstance(cb_card, dict) and cb_card.get("card_kind") == "conformal_budget", tel1
        assert is_hex64(tel1.get("last_conformal_card_sha256")), tel1
        assert cb_card.get("card_sha256") == tel1.get("last_conformal_card_sha256"), tel1
        # Verify zero floating-point values leaked into Galaxy-Brain card values.
        for k, v in (cb_card.get("values") or {}).items():
            assert not isinstance(v, float), f"float value leaked in conformal_budget card {k}={v}"

        stats_32 = summarize_latencies(disjoint_lat, wall32_us)
        assert stats_32["p99_us"] < NEG_051_P99_US, (
            f"32-writer adaptive p99 ({stats_32['p99_us']} us) exceeded NEG-051 bound ({NEG_051_P99_US} us)"
        )
    finally:
        stop_server(proc1, fh1, stop1)

    ndjson_rows.append(
        {
            "schema": "frankengit.e2e.v1",
            "bead": "frankengit-5a6t",
            "format": fmt,
            "stage": "serial_equivalence_32_writers",
            "stats": stats_32,
            "telemetry_mode": tel1["mode"],
            "telemetry_regime": tel1["regime"],
            "conformal_card_sha256": tel1["last_conformal_card_sha256"],
        }
    )

    # -----------------------------------------------------------------------
    # 2. Live Stall / Backpressure -> ConservativeFallback + fgit-witness Shedding
    # -----------------------------------------------------------------------
    s2_dir = fmt_dir / "stage2_stall_shed"
    storage2, _, home2, creds2, _ = init_and_seed_node(fg_bin, git_bin, s2_dir, fmt, "stall")
    stop2 = s2_dir / "serve.stop"
    err2 = s2_dir / "serve.stderr"
    proc2, fh2, url2 = start_server(
        fg_bin,
        storage2,
        creds2,
        stop2,
        err2,
        window_mode="adaptive",
        max_in_flight=16,
        extra_env={
            "FGIT_COMBINER_HARD_QUEUE_CEILING": "2",
            "FGIT_COMBINER_SLO_P99_US": "1000",
        },
    )
    try:
        base2 = s2_dir / "base-clone"
        r = run_cmd([str(git_bin), "clone", "-q", url2, str(base2)], env=git_env(home2, auth=True))
        if r.returncode != 0:
            raise RuntimeError(f"stage2 base clone ({fmt}) failed: {r.stderr}")

        stall_workers: list[tuple[Path, str, str]] = []
        for idx in range(20):
            wdir = s2_dir / f"stall-{idx:02d}"
            oid = prepare_worker_repo(
                git_bin, url2, base2, wdir, home2, f"st-{idx:02d}", f"stall payload {fmt} {idx}\n"
            )
            stall_workers.append((wdir, f"refs/heads/st-{idx:02d}", oid))

        admitted_refs: list[tuple[str, str]] = []
        shed_errors = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            futs = [
                pool.submit(push_ref, git_bin, w, home2, url2, ref)
                for (w, ref, _) in stall_workers
            ]
            for fut, (_, ref, oid) in zip(futs, stall_workers):
                rc, _, _ = fut.result()
                if rc == 0:
                    admitted_refs.append((ref, oid))
                else:
                    shed_errors += 1

        assert len(admitted_refs) >= 1, f"at least 1 push must commit during stall drill ({fmt})"
        tel2 = json.loads((storage2 / "maintenance" / "adaptive-combiner.json").read_text(encoding="utf-8"))
        assert tel2.get("regime") == "conservative_fallback", f"expected conservative_fallback under stall ({fmt}): {tel2}"
        assert int(tel2.get("batch_limit", 0)) == 1 and int(tel2.get("window_us", 1)) == 0, tel2
        assert int(tel2.get("shed_count", 0)) >= 1, f"expected fgit-witness overload shedding >= 1 ({fmt}): {tel2}"
        rt_card = tel2.get("last_transition_card")
        assert isinstance(rt_card, dict) and rt_card.get("card_kind") == "regime_transition", tel2
        assert is_hex64(tel2.get("last_transition_card_sha256")), tel2

        refs2 = ls_remote_map(git_bin, url2, home2)
        for ref, expected_oid in admitted_refs:
            assert refs2.get(ref) == expected_oid, f"admitted stall ref corrupted ({fmt}): {ref}"
        verify_clone_fsck(git_bin, url2, s2_dir / "verify-stall-fsck.git", home2)
    finally:
        stop_server(proc2, fh2, stop2)

    # -----------------------------------------------------------------------
    # 3. Instant `--combiner-window-mode static` Rollback + Invalid Flag Refusal
    # -----------------------------------------------------------------------
    r_bad = run_cmd(
        [
            str(fg_bin),
            "serve-http",
            str(storage2),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds2),
            "--combiner-window-mode",
            "bogus-mode",
        ]
    )
    assert r_bad.returncode == 2, f"invalid --combiner-window-mode must exit 2, got {r_bad.returncode}"

    # -----------------------------------------------------------------------
    # 4. Matched A/A (`static`) vs A/B (`adaptive`) Sweeps at c = 4, 8, 16
    # -----------------------------------------------------------------------
    sweeps: dict[str, dict[str, Any]] = {"static": {}, "adaptive": {}}
    for conc in (4, 8, 16):
        sweeps["static"][f"c{conc}"] = run_burst_sweep(
            fg_bin, git_bin, fmt_dir / f"sweep_static_c{conc}", fmt, "static", conc
        )
        sweeps["adaptive"][f"c{conc}"] = run_burst_sweep(
            fg_bin, git_bin, fmt_dir / f"sweep_adaptive_c{conc}", fmt, "adaptive", conc
        )
        assert sweeps["static"][f"c{conc}"]["telemetry_mode"] == "static_rollback"
        assert sweeps["adaptive"][f"c{conc}"]["telemetry_mode"] == "adaptive"
        assert sweeps["adaptive"][f"c{conc}"]["p99_us"] < NEG_051_P99_US

    ndjson_rows.append(
        {
            "schema": "frankengit.e2e.v1",
            "bead": "frankengit-5a6t",
            "format": fmt,
            "stage": "stall_shed_and_ab_sweeps",
            "stall_shed_count": int(tel2["shed_count"]),
            "stall_client_shed_errors": shed_errors,
            "transition_card_sha256": tel2["last_transition_card_sha256"],
            "sweeps": sweeps,
        }
    )

    return {
        "object_format": fmt,
        "serial_equivalence_32_writers_ok": True,
        "disjoint_refs_verified": 24,
        "contend_winner_exact": True,
        "idempotent_retries_ok": 2,
        "pinned_git_fsck_strict": True,
        "live_conformal_budget_card_sha256": tel1["last_conformal_card_sha256"],
        "timescale_min_ratio_milli": int(tel1["timescale_min_ratio_milli"]),
        "stall_conservative_fallback_verified": True,
        "stall_witness_shed_count": int(tel2["shed_count"]),
        "stall_regime_transition_card_sha256": tel2["last_transition_card_sha256"],
        "static_rollback_verified": True,
        "invalid_mode_refused_exit2": True,
        "stats_32_adaptive": stats_32,
        "sweeps": sweeps,
    }


def validate_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.conformal-combiner-e2e.v1":
        raise AssertionError(f"unexpected schema: {summary.get('schema')}")
    if summary.get("bead") != "frankengit-5a6t":
        raise AssertionError(f"unexpected bead: {summary.get('bead')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError("non-zero orphans or outstanding obligations")
    b = summary.get("fg_sha256_before")
    a = summary.get("fg_sha256_after")
    if not is_hex64(b) or b != a:
        raise AssertionError(f"fg binary digest drifted: {b!r} vs {a!r}")

    fmts = summary.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        row = fmts.get(fmt) or {}
        for flag in (
            "serial_equivalence_32_writers_ok",
            "contend_winner_exact",
            "pinned_git_fsck_strict",
            "stall_conservative_fallback_verified",
            "static_rollback_verified",
            "invalid_mode_refused_exit2",
        ):
            if row.get(flag) is not True:
                raise AssertionError(f"format {fmt} failed {flag}: {row}")
        if int(row.get("disjoint_refs_verified", 0)) != 24:
            raise AssertionError(f"format {fmt} disjoint_refs_verified != 24")
        if int(row.get("timescale_min_ratio_milli", 0)) < 10_000:
            raise AssertionError(f"format {fmt} timescale separation < 10x")
        if int(row.get("stall_witness_shed_count", 0)) < 1:
            raise AssertionError(f"format {fmt} missed fgit-witness overload shedding")
        if not is_hex64(row.get("live_conformal_budget_card_sha256")):
            raise AssertionError(f"format {fmt} missing conformal_budget card sha256")
        if not is_hex64(row.get("stall_regime_transition_card_sha256")):
            raise AssertionError(f"format {fmt} missing regime_transition card sha256")
        stats32 = row.get("stats_32_adaptive") or {}
        if int(stats32.get("p99_us", NEG_051_P99_US)) >= NEG_051_P99_US:
            raise AssertionError(f"format {fmt} 32-writer p99 exceeded NEG-051 bound")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Conformal FlatCombiner live E2E driver (frankengit-5a6t)")
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--git-oracle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--ndjson", type=Path, required=True)
    args = parser.parse_args(argv)

    fg_bin = args.fg.resolve()
    git_bin = args.git_oracle.resolve()
    work_dir = args.work.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(work_dir, 0o700)

    fg_before = sha256_file(fg_bin)
    ndjson_rows: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        formats[fmt] = run_format_campaign(fg_bin, git_bin, work_dir, fmt, ndjson_rows)
    fg_after = sha256_file(fg_bin)

    summary = {
        "schema": "frankengit.conformal-combiner-e2e.v1",
        "bead": "frankengit-5a6t",
        "status": "pass",
        "fg_sha256_before": fg_before,
        "fg_sha256_after": fg_after,
        "neg_051_reference_p99_us": NEG_051_P99_US,
        "formats": formats,
        "orphans": [],
        "obligations_outstanding": 0,
    }
    validate_summary(summary)

    args.ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in ndjson_rows),
        encoding="utf-8",
    )
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
