#!/usr/bin/env python3
"""Live E2E verification for frankengit-lone-push-refused-as-overload-ui81z.

Drives one real prebuilt `fg serve-http` binary with pinned stock Git in BOTH
SHA-1 and SHA-256:
  1. AC 3: With `--combiner-window-mode adaptive` and
     `FGIT_COMBINER_SLO_P99_US=1000` (so real commits exceed the target SLO and
     raise regime alarms), 30 serial pushes by stock Git all succeed (0/30
     refusals). Logs push number, status, duration (ms), and controller regime.
  2. AC 5 / default check: Plain `fg serve-http` without `--combiner-window-mode`
     runs in `static_rollback` mode and accepts pushes cleanly.
  3. AC 4: With `FGIT_COMBINER_HARD_QUEUE_CEILING=2` and more concurrent pushes
     than the ceiling allows, surplus pushes receive HTTP 429 with an explicit
     busy reason (`server is busy`), no-change confirmation (`changed nothing`),
     and retry wait (`retry after`), leave their target ref untouched, and
     succeed when repeated serially.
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
import threading
import time
from pathlib import Path
from typing import Any

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_ID = "33333333333333333333333333333333"
BEARER_TOKEN = "a" * 64


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def git_env(home: Path, *, auth: bool = False) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "FrankenGit Test",
        "GIT_AUTHOR_EMAIL": "test@frankengit.invalid",
        "GIT_COMMITTER_NAME": "FrankenGit Test",
        "GIT_COMMITTER_EMAIL": "test@frankengit.invalid",
        "GIT_AUTHOR_DATE": "1734825600 +0000",
        "GIT_COMMITTER_DATE": "1734825600 +0000",
        "LC_ALL": "C",
    }
    if auth:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {BEARER_TOKEN}"
    return env


def init_and_seed_node(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str, label: str
) -> tuple[Path, Path, Path]:
    storage = base / f"{label}_storage"
    home = base / f"{label}_home"
    seed = base / f"{label}_seed"
    home.mkdir(parents=True, exist_ok=True)
    seed.mkdir(parents=True, exist_ok=True)

    r_init = run_cmd(
        [str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt]
    )
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}/{label}) failed: {r_init.stderr}")

    env_local = git_env(home, auth=False)
    for cmd in [
        [str(git_bin), "init", "--initial-branch=main", f"--object-format={fmt}"],
        [str(git_bin), "config", "user.name", "FrankenGit Test"],
        [str(git_bin), "config", "user.email", "test@frankengit.invalid"],
    ]:
        res = run_cmd(cmd, cwd=seed, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"seed git cmd failed: {res.stderr}")
    (seed / "README.md").write_text(f"seed {fmt} {label}\n", encoding="utf-8")
    for cmd in [
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", "initial seed"],
    ]:
        res = run_cmd(cmd, cwd=seed, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"seed commit failed: {res.stderr}")

    r_imp = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"seed-{fmt}-{label}",
            str(seed),
        ]
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import ({fmt}/{label}) failed: {r_imp.stderr}")

    token_file = base / f"{label}_token.txt"
    token_file.write_text(f"{BEARER_TOKEN}\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    return storage, home, token_file


def start_server(
    fg_bin: Path,
    storage: Path,
    creds: Path,
    stop_file: Path,
    stderr_log: Path,
    *,
    window_mode: str | None = None,
    max_in_flight: int = 16,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.Popen[str], Any, str]:
    env = os.environ.copy()
    env.pop("FGIT_COMBINER_WINDOW_MODE", None)
    env.pop("FGIT_COMBINER_HARD_QUEUE_CEILING", None)
    env.pop("FGIT_COMBINER_SLO_P99_US", None)
    if extra_env:
        env.update(extra_env)
    argv = [
        str(fg_bin),
        "serve-http",
        str(storage),
        TENANT_ID,
        REPO_ID,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        str(creds),
        "--principal",
        PRINCIPAL_ID,
        "--allow-receive",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--max-in-flight",
        str(max_in_flight),
    ]
    if window_mode is not None:
        argv.extend(["--combiner-window-mode", window_mode])
    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        argv,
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
            f"fg serve-http failed to start: {stderr_log.read_text(errors='replace')}"
        )
    ready_s = ready.strip()
    url = ""
    if ready_s.startswith("{"):
        try:
            url = str(json.loads(ready_s).get("url", ""))
        except json.JSONDecodeError:
            url = ""
    if not url:
        m = re.search(r"(https?://\S+)", ready_s)
        if m:
            url = m.group(1)
    if not url:
        stop_server(proc, stderr_fh, stop_file)
        raise RuntimeError(f"could not parse serve-http readiness URL from: {ready_s!r}")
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
        stderr_fh.close()


def read_combiner_telemetry(storage: Path) -> dict[str, Any]:
    path = storage / "maintenance" / "adaptive-combiner.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def ls_remote_map(git_bin: Path, url: str, home: Path) -> dict[str, str]:
    res = run_cmd([str(git_bin), "ls-remote", url], env=git_env(home, auth=True))
    if res.returncode != 0:
        raise RuntimeError(f"ls-remote failed: {res.stderr}")
    refs: dict[str, str] = {}
    for line in res.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2:
            refs[parts[1].strip()] = parts[0].strip()
    return refs


def run_format_checks(
    fg_bin: Path,
    git_bin: Path,
    fmt_dir: Path,
    fmt: str,
    ndjson_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    fmt_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Stage 1 (AC 3): 30 serial pushes under adaptive mode with tight SLO
    # (FGIT_COMBINER_SLO_P99_US=1000) -> 0/30 refusals!
    # ------------------------------------------------------------------
    s1_dir = fmt_dir / "serial_adaptive"
    storage1, home1, creds1 = init_and_seed_node(fg_bin, git_bin, s1_dir, fmt, "serial")
    stop1 = s1_dir / "serve.stop"
    err1 = s1_dir / "serve.stderr"
    proc1, fh1, url1 = start_server(
        fg_bin,
        storage1,
        creds1,
        stop1,
        err1,
        window_mode="adaptive",
        max_in_flight=8,
        extra_env={"FGIT_COMBINER_SLO_P99_US": "1000"},
    )
    serial_regimes: list[str] = []
    try:
        work = s1_dir / "clone"
        res = run_cmd(
            [str(git_bin), "clone", "-q", url1, str(work)],
            env=git_env(home1, auth=True),
        )
        if res.returncode != 0:
            raise RuntimeError(f"clone failed ({fmt}): {res.stderr}")
        for cmd in [
            [str(git_bin), "config", "user.name", "FrankenGit Test"],
            [str(git_bin), "config", "user.email", "test@frankengit.invalid"],
        ]:
            run_cmd(cmd, cwd=work, env=git_env(home1, auth=False))

        for push_num in range(1, 31):
            (work / "serial.txt").write_text(
                f"push {push_num} format {fmt}\n", encoding="utf-8"
            )
            r_add = run_cmd(
                [str(git_bin), "add", "serial.txt"],
                cwd=work,
                env=git_env(home1, auth=False),
            )
            if r_add.returncode != 0:
                raise RuntimeError(f"git add failed: {r_add.stderr}")
            r_ci = run_cmd(
                [str(git_bin), "commit", "-q", "-m", f"serial commit {push_num}"],
                cwd=work,
                env=git_env(home1, auth=False),
            )
            if r_ci.returncode != 0:
                raise RuntimeError(f"git commit failed: {r_ci.stderr}")
            t0 = time.monotonic()
            r_push = run_cmd(
                [str(git_bin), "push", "-q", "origin", "main"],
                cwd=work,
                env=git_env(home1, auth=True),
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            tel = read_combiner_telemetry(storage1)
            regime = str(tel.get("regime", "unknown"))
            serial_regimes.append(regime)
            ndjson_rows.append(
                {
                    "schema": "frankengit.e2e.v1",
                    "bead": "frankengit-lone-push-refused-as-overload-ui81z",
                    "stage": "serial_30_adaptive_slow_slo",
                    "object_format": fmt,
                    "push_number": push_num,
                    "status": "ok" if r_push.returncode == 0 else "refused",
                    "exit_code": r_push.returncode,
                    "elapsed_ms": elapsed_ms,
                    "regime": regime,
                    "shed_count": int(tel.get("shed_count", 0)),
                }
            )
            if r_push.returncode != 0:
                raise AssertionError(
                    f"serial push #{push_num} ({fmt}) refused under adaptive mode "
                    f"(regime={regime}): {r_push.stderr}"
                )
        final_tel = read_combiner_telemetry(storage1)
        if int(final_tel.get("shed_count", -1)) != 0:
            raise AssertionError(
                f"expected shed_count==0 for 30 serial pushes ({fmt}), got {final_tel}"
            )
        if final_tel.get("regime") != "conservative_fallback":
            raise AssertionError(
                f"expected conservative_fallback under FGIT_COMBINER_SLO_P99_US=1000 ({fmt}), got {final_tel}"
            )
    finally:
        stop_server(proc1, fh1, stop1)

    # ------------------------------------------------------------------
    # Stage 2 (DELIVER 2): Default mode without --combiner-window-mode
    # starts in static_rollback and accepts pushes cleanly.
    # ------------------------------------------------------------------
    s2_dir = fmt_dir / "default_static"
    storage2, home2, creds2 = init_and_seed_node(fg_bin, git_bin, s2_dir, fmt, "defstatic")
    stop2 = s2_dir / "serve.stop"
    err2 = s2_dir / "serve.stderr"
    proc2, fh2, url2 = start_server(
        fg_bin,
        storage2,
        creds2,
        stop2,
        err2,
        window_mode=None,
        max_in_flight=4,
    )
    try:
        work2 = s2_dir / "clone"
        res = run_cmd(
            [str(git_bin), "clone", "-q", url2, str(work2)],
            env=git_env(home2, auth=True),
        )
        if res.returncode != 0:
            raise RuntimeError(f"default-static clone failed ({fmt}): {res.stderr}")
        run_cmd([str(git_bin), "config", "user.name", "FrankenGit Test"], cwd=work2, env=git_env(home2))
        run_cmd([str(git_bin), "config", "user.email", "test@frankengit.invalid"], cwd=work2, env=git_env(home2))
        (work2 / "default.txt").write_text("default static mode\n", encoding="utf-8")
        run_cmd([str(git_bin), "add", "default.txt"], cwd=work2, env=git_env(home2))
        run_cmd([str(git_bin), "commit", "-q", "-m", "default static push"], cwd=work2, env=git_env(home2))
        r_push = run_cmd([str(git_bin), "push", "-q", "origin", "main"], cwd=work2, env=git_env(home2, auth=True))
        if r_push.returncode != 0:
            raise AssertionError(f"default static push failed ({fmt}): {r_push.stderr}")
        tel2 = read_combiner_telemetry(storage2)
        if tel2.get("mode") != "static_rollback":
            raise AssertionError(f"expected default mode static_rollback ({fmt}), got {tel2}")
        ndjson_rows.append(
            {
                "schema": "frankengit.e2e.v1",
                "bead": "frankengit-lone-push-refused-as-overload-ui81z",
                "stage": "default_static_mode",
                "object_format": fmt,
                "mode": tel2.get("mode"),
                "regime": tel2.get("regime"),
                "exit_code": r_push.returncode,
            }
        )
    finally:
        stop_server(proc2, fh2, stop2)

    # ------------------------------------------------------------------
    # Stage 3 (AC 4): Concurrent pushes exceeding FGIT_COMBINER_HARD_QUEUE_CEILING=2
    # receive 429 naming busy reason + no-mutation + wait, leave refused refs
    # unchanged, and every refused push succeeds when repeated.
    # ------------------------------------------------------------------
    s3_dir = fmt_dir / "concurrent_ceiling"
    storage3, home3, creds3 = init_and_seed_node(fg_bin, git_bin, s3_dir, fmt, "conc")
    stop3 = s3_dir / "serve.stop"
    err3 = s3_dir / "serve.stderr"
    proc3, fh3, url3 = start_server(
        fg_bin,
        storage3,
        creds3,
        stop3,
        err3,
        window_mode=None,
        max_in_flight=16,
        extra_env={"FGIT_COMBINER_HARD_QUEUE_CEILING": "2"},
    )
    try:
        base3 = s3_dir / "base"
        res = run_cmd([str(git_bin), "clone", "-q", url3, str(base3)], env=git_env(home3, auth=True))
        if res.returncode != 0:
            raise RuntimeError(f"conc base clone failed ({fmt}): {res.stderr}")

        worker_count = 16
        workers: list[tuple[Path, str, str]] = []
        for idx in range(worker_count):
            wdir = s3_dir / f"w-{idx:02d}"
            run_cmd([str(git_bin), "clone", "-q", str(base3), str(wdir)], env=git_env(home3))
            run_cmd([str(git_bin), "remote", "set-url", "origin", url3], cwd=wdir, env=git_env(home3))
            run_cmd([str(git_bin), "config", "user.name", "FrankenGit Test"], cwd=wdir, env=git_env(home3))
            run_cmd([str(git_bin), "config", "user.email", "test@frankengit.invalid"], cwd=wdir, env=git_env(home3))
            branch = f"conc-{idx:02d}"
            run_cmd([str(git_bin), "checkout", "-q", "-b", branch], cwd=wdir, env=git_env(home3))
            # Incompressible deterministic payload (~256 KiB) so staging + commit
            # overlaps reliably across the 16 concurrent barrier-released pushers.
            payload = bytearray()
            block = hashlib.sha256(f"{fmt}-{idx}-seed".encode("ascii")).digest()
            while len(payload) < 256 * 1024:
                block = hashlib.sha256(block).digest()
                payload.extend(block)
            (wdir / f"blob-{idx:02d}.bin").write_bytes(bytes(payload))
            run_cmd([str(git_bin), "add", f"blob-{idx:02d}.bin"], cwd=wdir, env=git_env(home3))
            run_cmd([str(git_bin), "commit", "-q", "-m", f"concurrent {idx}"], cwd=wdir, env=git_env(home3))
            oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=wdir, env=git_env(home3)).stdout.strip()
            workers.append((wdir, f"refs/heads/{branch}", oid))

        barrier = threading.Barrier(worker_count)

        def push_worker(item: tuple[Path, str, str]) -> tuple[str, str, int, str, int]:
            wdir, ref, oid = item
            barrier.wait(timeout=30)
            t0 = time.monotonic()
            env_push = git_env(home3, auth=True)
            env_push["GIT_TRACE_CURL"] = "1"
            r = run_cmd(
                [str(git_bin), "push", "origin", f"HEAD:{ref}"],
                cwd=wdir,
                env=env_push,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return ref, oid, r.returncode, r.stderr, elapsed_ms

        admitted: list[tuple[Path, str, str]] = []
        refused: list[tuple[Path, str, str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            futs = [(item, pool.submit(push_worker, item)) for item in workers]
            for (wdir, _, _), fut in futs:
                ref, oid, rc, stderr, elapsed_ms = fut.result()
                ndjson_rows.append(
                    {
                        "schema": "frankengit.e2e.v1",
                        "bead": "frankengit-lone-push-refused-as-overload-ui81z",
                        "stage": "concurrent_ceiling_burst",
                        "object_format": fmt,
                        "ref": ref,
                        "status": "ok" if rc == 0 else "refused",
                        "exit_code": rc,
                        "elapsed_ms": elapsed_ms,
                    }
                )
                if rc == 0:
                    admitted.append((wdir, ref, oid))
                else:
                    refused.append((wdir, ref, oid, stderr))

        tel3 = read_combiner_telemetry(storage3)
        if not admitted:
            raise AssertionError(f"at least one concurrent push must succeed ({fmt})")
        if not refused or int(tel3.get("shed_count", 0)) < 1:
            raise AssertionError(
                f"expected concurrent ceiling shedding >= 1 ({fmt}), refused={len(refused)} tel={tel3}"
            )

        # Verify no refused push changed its ref, and every admitted ref matches.
        refs_mid = ls_remote_map(git_bin, url3, home3)
        for _, ref, oid in admitted:
            if refs_mid.get(ref) != oid:
                raise AssertionError(f"admitted ref mismatch ({fmt}): {ref}")
        for _, ref, _, stderr in refused:
            if ref in refs_mid:
                raise AssertionError(f"refused push must NOT change ref ({fmt}): {ref}")
            lower = stderr.lower()
            recv_chunks = []
            for line in stderr.splitlines():
                m = re.search(r"<= Recv data: (.*)$", line)
                if not m:
                    m = re.search(r"(?:^|\s)[0-9a-f]{4}: (.*)$", line)
                if m:
                    recv_chunks.append(m.group(1))
            body_text = "".join(recv_chunks).lower()
            combined = lower + "\n" + body_text
            if "429" not in lower:
                raise AssertionError(
                    f"refusal output must report HTTP 429 ({fmt}): {stderr!r}"
                )
            if (
                "retry-after:" not in combined
                or "server is busy" not in combined
                or "changed nothing" not in combined
                or "retry after" not in combined
            ):
                raise AssertionError(
                    f"429 refusal wire trace must carry Retry-After, busy reason, no-change text, and retry wait ({fmt}): {stderr!r}"
                )

        # Verify every refused push succeeds when repeated serially.
        for wdir, ref, oid, _ in refused:
            t0 = time.monotonic()
            r_retry = run_cmd(
                [str(git_bin), "push", "-q", "origin", f"HEAD:{ref}"],
                cwd=wdir,
                env=git_env(home3, auth=True),
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            ndjson_rows.append(
                {
                    "schema": "frankengit.e2e.v1",
                    "bead": "frankengit-lone-push-refused-as-overload-ui81z",
                    "stage": "concurrent_ceiling_retry",
                    "object_format": fmt,
                    "ref": ref,
                    "status": "ok" if r_retry.returncode == 0 else "refused",
                    "exit_code": r_retry.returncode,
                    "elapsed_ms": elapsed_ms,
                }
            )
            if r_retry.returncode != 0:
                raise AssertionError(f"retry of refused push failed ({fmt}, {ref}): {r_retry.stderr}")

        refs_after = ls_remote_map(git_bin, url3, home3)
        for _, ref, oid in workers:
            if refs_after.get(ref) != oid:
                raise AssertionError(f"post-retry ref mismatch ({fmt}): {ref}")
    finally:
        stop_server(proc3, fh3, stop3)

    return {
        "object_format": fmt,
        "serial_pushes_accepted": 30,
        "serial_final_regime": serial_regimes[-1],
        "default_static_verified": True,
        "concurrent_admitted": len(admitted),
        "concurrent_refused_and_retried": len(refused),
        "concurrent_shed_count": int(tel3.get("shed_count", 0)),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--git-oracle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson", required=True, type=Path)
    args = parser.parse_args()

    ndjson_rows: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        formats[fmt] = run_format_checks(
            args.fg, args.git_oracle, args.work / fmt, fmt, ndjson_rows
        )

    args.ndjson.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in ndjson_rows),
        encoding="utf-8",
    )
    summary = {
        "schema": "frankengit.lone-push-overload-summary.v1",
        "bead": "frankengit-lone-push-refused-as-overload-ui81z",
        "formats": formats,
        "ndjson_rows": len(ndjson_rows),
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
