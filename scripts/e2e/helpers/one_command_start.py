#!/usr/bin/env python3
"""Dual-hash live E2E driver for frankengit-one-command-start-m19d3.

Exercises ALL 8 acceptance criteria through the real FG_BIN binary in SHA-1 and
SHA-256 and logs one sanitized NDJSON record per step with:
  sha, fg_digest, object_format, input, expected, actual, exit_code, elapsed_ms
with zero secrets and zero repository IDs ever written to any log.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any


def sanitize_log_check(ndjson_text: str, secrets: list[str], repo_ids: list[str]) -> None:
    for secret in secrets:
        if secret and secret in ndjson_text:
            raise AssertionError("secret leaked into NDJSON log")
    for repo_id in repo_ids:
        if repo_id and repo_id in ndjson_text:
            raise AssertionError("repository id leaked into NDJSON log")
    if "fg_pat_" in ndjson_text or "fg_setup_" in ndjson_text:
        raise AssertionError("token prefix leaked into NDJSON log")


class StepLogger:
    def __init__(self, git_sha: str, fg_digest: str) -> None:
        self.git_sha = git_sha
        self.fg_digest = fg_digest
        self.records: list[dict[str, Any]] = []

    def record(
        self,
        *,
        object_format: str,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        self.records.append(
            {
                "sha": self.git_sha,
                "fg_digest": self.fg_digest,
                "object_format": object_format,
                "input": step_input,
                "expected": expected,
                "actual": actual,
                "exit_code": exit_code,
                "elapsed_ms": elapsed_ms,
            }
        )


def git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Operator",
        "GIT_AUTHOR_EMAIL": "operator@example.test",
        "GIT_COMMITTER_NAME": "Operator",
        "GIT_COMMITTER_EMAIL": "operator@example.test",
        "GIT_TERMINAL_PROMPT": "0",
    }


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


def wait_human_ready(proc: subprocess.Popen[str], timeout_s: float = 30.0) -> str:
    assert proc.stdout is not None
    lines: list[str] = []
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(
                    f"fg setup start exited early ({proc.returncode}): {err}"
                )
            time.sleep(0.05)
            continue
        lines.append(line)
        if "To start again:" in line:
            return "".join(lines)
    raise RuntimeError(f"timed out waiting for human startup banner; saw:\n{''.join(lines)}")


def extract_printed_git_commands(banner: str) -> tuple[str, str, str]:
    push_cmd = None
    clone_cmd = None
    url = None
    for raw_line in banner.splitlines():
        line = raw_line.strip()
        if line.startswith("Clone URL:"):
            url = line.split("Clone URL:", 1)[1].strip()
        elif line.startswith("git -c credential.helper=") and " push " in line:
            push_cmd = line
        elif line.startswith("git -c credential.helper=") and " clone " in line:
            clone_cmd = line
    if not url or not push_cmd or not clone_cmd:
        raise AssertionError(f"could not parse printed git commands from banner:\n{banner}")
    return url, push_cmd, clone_cmd


def sample_ps_for_secret(token: str, stop_event: threading.Event, leaked: list[str]) -> None:
    while not stop_event.is_set():
        proc = subprocess.run(
            ["ps", "-eo", "args"],
            text=True,
            capture_output=True,
            check=False,
        )
        if token in proc.stdout or "fg_pat_" in proc.stdout:
            leaked.append("token_seen_in_ps")
            return
        time.sleep(0.02)


def assert_file_modes(forge_dir: Path) -> None:
    for rel in (
        "config/operator.token",
        "config/git-credentials",
        "config/setup-token.json",
        "config/.setup-token.key",
        "config/repositories.table",
    ):
        mode = stat.S_IMODE(os.lstat(forge_dir / rel).st_mode)
        if mode != 0o600:
            raise AssertionError(f"{rel} expected mode 0600, got {oct(mode)}")
    for rel in ("store", "config", "config/credentials", "run"):
        mode = stat.S_IMODE(os.lstat(forge_dir / rel).st_mode)
        if mode != 0o700:
            raise AssertionError(f"{rel} expected mode 0700, got {oct(mode)}")


def stored_object_files(forge_dir: Path) -> int:
    """How many object files the forge holds; it grows once the server processes a push."""
    return sum(
        len(files)
        for objects in (forge_dir / "store").glob("*/objects")
        for _, _, files in os.walk(objects)
    )


def assert_port_closed(url: str) -> None:
    m = re.match(r"^http://127\.0\.0\.1:(\d+)/", url)
    if not m:
        raise AssertionError(f"unexpected URL format: {url}")
    port = int(m.group(1))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    try:
        err = sock.connect_ex(("127.0.0.1", port))
        if err == 0:
            raise AssertionError(f"socket on port {port} is still listening after stop")
    finally:
        sock.close()


def scrub_json_line(raw: str, forge_dir: Path, tenant: str, repo: str, port: str) -> dict[str, Any]:
    obj = json.loads(raw)
    dir_s = str(forge_dir)
    for k, v in list(obj.items()):
        if k in ("issued_at_unix", "expires_at_unix", "claimed_at_unix"):
            obj[k] = "<UNIX>"
        elif k == "setup_token":
            obj[k] = "fg_setup_<HEX64>"
        elif k == "operator_token":
            obj[k] = "fg_pat_<HEX64>"
        elif k in ("token_sha256", "operator_token_sha256"):
            obj[k] = "<HEX64>"
        elif k in ("incarnation_id", "principal_id"):
            obj[k] = "<HEX32>"
        elif k == "tenant_id":
            obj[k] = "<TENANT>"
        elif k == "repository_id":
            obj[k] = "<REPO>"
        elif k == "tx_id":
            obj[k] = "<TX>"
        elif isinstance(v, str):
            obj[k] = (
                v.replace(dir_s, "<DIR>")
                .replace(tenant, "<TENANT>")
                .replace(repo, "<REPO>")
                .replace(f"127.0.0.1:{port}", "127.0.0.1:<PORT>")
            )
    return obj


def run_format(
    *,
    fg: Path,
    git_bin: Path,
    repo_root: Path,
    work_fmt: Path,
    fmt: str,
    logger: StepLogger,
    secrets: list[str],
    repo_ids: list[str],
) -> dict[str, Any]:
    work_fmt.mkdir(parents=True, exist_ok=True)
    forge_dir = work_fmt / "forge"
    forge_dir.mkdir()

    # 1. Start from empty directory and copy the EXACT printed git commands.
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(forge_dir),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    banner = wait_human_ready(proc)
    url, push_cmd, clone_cmd = extract_printed_git_commands(banner)
    token = (forge_dir / "config" / "operator.token").read_text(encoding="utf-8").strip()
    secrets.append(token)
    setup_json = json.loads(
        (forge_dir / "config" / "setup-token.json").read_text(encoding="utf-8")
    )
    repo_ids.append(str(setup_json["repository_id"]))
    assert_file_modes(forge_dir)
    logger.record(
        object_format=fmt,
        step_input="setup start empty-dir",
        expected="listening with printed push/clone commands and 0600/0700 modes",
        actual="ready",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # 2. Sample `ps` continuously while running the exact printed push & clone.
    src_repo = work_fmt / "src-repo"
    src_repo.mkdir()
    init_args = [str(git_bin), "init", "-b", "main"]
    if fmt == "sha256":
        init_args.append("--object-format=sha256")
    assert run_cmd(init_args, cwd=src_repo, env=git_env()).returncode == 0
    (src_repo / "hello.txt").write_text(f"hello from {fmt}\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "hello.txt"], cwd=src_repo, env=git_env()).returncode == 0
    assert (
        run_cmd([str(git_bin), "commit", "-m", "initial"], cwd=src_repo, env=git_env()).returncode
        == 0
    )
    head_sha = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=src_repo, env=git_env()).stdout.strip()

    stop_ps = threading.Event()
    ps_leaks: list[str] = []
    ps_thread = threading.Thread(target=sample_ps_for_secret, args=(token, stop_ps, ps_leaks))
    ps_thread.start()
    try:
        t0 = time.monotonic()
        push_argv = shlex.split(push_cmd)
        push_argv[0] = str(git_bin)
        res_push = run_cmd(push_argv, cwd=src_repo, env=git_env())
        logger.record(
            object_format=fmt,
            step_input="printed git push command",
            expected="exit 0",
            actual=f"exit {res_push.returncode}",
            exit_code=res_push.returncode,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        if res_push.returncode != 0:
            raise AssertionError(f"[{fmt}] printed push failed: {res_push.stderr}")

        clone_parent = work_fmt / "clone-1"
        clone_parent.mkdir()
        t0 = time.monotonic()
        clone_argv = shlex.split(clone_cmd)
        clone_argv[0] = str(git_bin)
        res_clone = run_cmd(clone_argv, cwd=clone_parent, env=git_env())
        logger.record(
            object_format=fmt,
            step_input="printed git clone command",
            expected="exit 0",
            actual=f"exit {res_clone.returncode}",
            exit_code=res_clone.returncode,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        if res_clone.returncode != 0:
            raise AssertionError(f"[{fmt}] printed clone failed: {res_clone.stderr}")
    finally:
        stop_ps.set()
        ps_thread.join(timeout=5)
    if ps_leaks:
        raise AssertionError(f"[{fmt}] token appeared in process list during git commands")

    cloned_sha = run_cmd(
        [str(git_bin), "rev-parse", "HEAD"], cwd=clone_parent / "initial", env=git_env()
    ).stdout.strip()
    if cloned_sha != head_sha:
        raise AssertionError(f"[{fmt}] clone HEAD {cloned_sha} != pushed {head_sha}")

    # 3. Conflict: starting a second instance while first is running must fail cleanly.
    t0 = time.monotonic()
    res_busy = run_cmd(
        [str(fg), "setup", "start", str(forge_dir), "--listen", "127.0.0.1:0"]
    )
    logger.record(
        object_format=fmt,
        step_input="setup start while already running",
        expected="non-zero refusal naming already running",
        actual="refused" if res_busy.returncode != 0 else "unexpected_ok",
        exit_code=res_busy.returncode,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if res_busy.returncode == 0 or "already running" not in res_busy.stderr:
        raise AssertionError(f"[{fmt}] expected running lock refusal: {res_busy.stderr}")

    # 4. Ctrl-C (SIGINT) while idle exits cleanly <= 3s and releases socket.
    t0 = time.monotonic()
    proc.send_signal(signal.SIGINT)
    rc_idle = proc.wait(timeout=10)
    elapsed_idle = int((time.monotonic() - t0) * 1000)
    err_idle = proc.stderr.read() if proc.stderr else ""
    if token in err_idle:
        raise AssertionError(f"[{fmt}] token leaked into stderr")
    assert_port_closed(url)
    logger.record(
        object_format=fmt,
        step_input="SIGINT while idle",
        expected="exit 0 within 3000ms and socket closed",
        actual=f"exit {rc_idle} in {elapsed_idle}ms",
        exit_code=rc_idle,
        elapsed_ms=elapsed_idle,
    )
    if rc_idle != 0 or elapsed_idle > 3000:
        raise AssertionError(f"[{fmt}] idle SIGINT took {elapsed_idle}ms (rc={rc_idle}): {err_idle}")

    # 5. Restart preserves same repository, token, and history; does not re-print token.
    t0 = time.monotonic()
    proc2 = subprocess.Popen(
        [str(fg), "setup", "start", str(forge_dir), "--listen", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    banner2 = wait_human_ready(proc2)
    url2, push_cmd2, clone_cmd2 = extract_printed_git_commands(banner2)
    if token in banner2:
        raise AssertionError(f"[{fmt}] restart banner must not print plaintext token again")
    token_after = (forge_dir / "config" / "operator.token").read_text(encoding="utf-8").strip()
    if token_after != token:
        raise AssertionError(f"[{fmt}] restart rotated operator token")
    clone2_parent = work_fmt / "clone-2"
    clone2_parent.mkdir()
    clone2_argv = shlex.split(clone_cmd2)
    clone2_argv[0] = str(git_bin)
    res_clone2 = run_cmd(clone2_argv, cwd=clone2_parent, env=git_env())
    if res_clone2.returncode != 0:
        raise AssertionError(f"[{fmt}] clone after restart failed: {res_clone2.stderr}")
    cloned2_sha = run_cmd(
        [str(git_bin), "rev-parse", "HEAD"], cwd=clone2_parent / "initial", env=git_env()
    ).stdout.strip()
    if cloned2_sha != head_sha:
        raise AssertionError(f"[{fmt}] history lost across restart")
    logger.record(
        object_format=fmt,
        step_input="restart existing forge and clone",
        expected="same token, same history, token omitted from banner",
        actual="preserved",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # 6. SIGINT and SIGTERM during a large push + second-signal immediate stop.
    #    Create a 24 MiB incompressible blob so the push stays in flight long
    #    enough to receive SIGINT/SIGTERM cleanly.
    big_repo = work_fmt / "big-push"
    assert run_cmd([str(git_bin), "clone", str(src_repo), str(big_repo)], env=git_env()).returncode == 0
    (big_repo / "payload.bin").write_bytes(os.urandom(24 * 1024 * 1024))
    assert run_cmd([str(git_bin), "add", "payload.bin"], cwd=big_repo, env=git_env()).returncode == 0
    assert (
        run_cmd([str(git_bin), "commit", "-m", "large payload"], cwd=big_repo, env=git_env()).returncode
        == 0
    )

    for sig_name, sig_num, double_sig in [
        ("SIGINT-single-during-push", signal.SIGINT, False),
        ("SIGTERM-single-during-push", signal.SIGTERM, False),
        ("SIGINT-double-during-push", signal.SIGINT, True),
        # For most of a push this size Git still compresses and the server is idle, so the
        # three cases above seldom meet a request at work. These two wait for one.
        ("SIGTERM-single-while-server-works", signal.SIGTERM, False),
        ("SIGINT-double-while-server-works", signal.SIGINT, True),
    ]:
        server_works = sig_name.endswith("while-server-works")
        if server_works:
            (big_repo / "payload.bin").write_bytes(os.urandom(24 * 1024 * 1024))
            assert (
                run_cmd([str(git_bin), "commit", "-am", sig_name], cwd=big_repo, env=git_env()).returncode
                == 0
            )
        if proc2.poll() is not None:
            proc2 = subprocess.Popen(
                [str(fg), "setup", "start", str(forge_dir), "--listen", "127.0.0.1:0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            banner2 = wait_human_ready(proc2)
            url2, push_cmd2, _ = extract_printed_git_commands(banner2)

        push2_argv = shlex.split(push_cmd2)
        push2_argv[0] = str(git_bin)
        # Push to a fresh branch name so we can verify atomic complete-or-absent semantics.
        branch_ref = f"refs/heads/sig-{sig_name.lower()}"
        push2_argv[-1] = f"HEAD:{branch_ref}"
        objects_before = stored_object_files(forge_dir)

        push_proc = subprocess.Popen(
            push2_argv,
            cwd=str(big_repo),
            env=git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if server_works:
            give_up = time.monotonic() + 120
            while stored_object_files(forge_dir) == objects_before:
                if push_proc.poll() is not None or time.monotonic() > give_up:
                    raise AssertionError(f"[{fmt}] {sig_name}: the server never stored an object")
                time.sleep(0.005)
        else:
            time.sleep(0.15)
        t0 = time.monotonic()
        proc2.send_signal(sig_num)
        if double_sig:
            time.sleep(0.1)
            if proc2.poll() is None:
                proc2.send_signal(sig_num)
        try:
            rc_srv = proc2.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc2.kill()
            proc2.wait(timeout=10)
            push_proc.kill()
            push_proc.wait(timeout=10)
            raise AssertionError(f"[{fmt}] {sig_name}: the server did not end within 15 s") from None
        elapsed_srv = int((time.monotonic() - t0) * 1000)
        srv_err = proc2.stderr.read() if proc2.stderr else ""
        try:
            push_rc = push_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            push_proc.kill()
            push_rc = push_proc.wait(timeout=5)

        if token in srv_err:
            raise AssertionError(f"[{fmt}] token leaked into stderr during {sig_name}")
        assert_port_closed(url2)
        max_allowed_ms = 4000 if double_sig else 10000
        logger.record(
            object_format=fmt,
            step_input=sig_name,
            expected=f"server exits 0 within {max_allowed_ms}ms with atomic ref state",
            actual=f"srv_rc={rc_srv} push_rc={push_rc} in {elapsed_srv}ms",
            exit_code=rc_srv,
            elapsed_ms=elapsed_srv,
        )
        if rc_srv != 0 or elapsed_srv > max_allowed_ms:
            raise AssertionError(
                f"[{fmt}] {sig_name}: server rc={rc_srv}, elapsed={elapsed_srv}ms (> {max_allowed_ms}ms), stderr={srv_err}"
            )

        # Restart and confirm `refs/heads/main` is still intact and the branch ref
        # either committed completely (if push_rc == 0) or does not exist at all.
        proc2 = subprocess.Popen(
            [str(fg), "setup", "start", str(forge_dir), "--listen", "127.0.0.1:0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        banner2 = wait_human_ready(proc2)
        url2, push_cmd2, _ = extract_printed_git_commands(banner2)
        ls_argv = [
            str(git_bin),
            "-c",
            f"credential.helper=store --file={forge_dir / 'config' / 'git-credentials'}",
            "ls-remote",
            url2,
        ]
        ls_out = run_cmd(ls_argv, env=git_env())
        if ls_out.returncode != 0:
            raise AssertionError(f"[{fmt}] ls-remote after {sig_name} failed: {ls_out.stderr}")
        if f"{head_sha}\trefs/heads/main" not in ls_out.stdout:
            raise AssertionError(f"[{fmt}] refs/heads/main damaged after {sig_name}: {ls_out.stdout}")
        if server_works:
            # The stop can fall between the decision and its reply. Then Git reports a failure
            # for a push that landed, so the ref may exist, but only at the complete commit.
            big_sha = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=big_repo, env=git_env()).stdout.strip()
            landed = f"{big_sha}\t{branch_ref}" in ls_out.stdout.splitlines()
            if branch_ref in ls_out.stdout and not landed:
                raise AssertionError(f"[{fmt}] {branch_ref} names another commit after {sig_name}")
            if push_rc == 0 and not landed:
                raise AssertionError(f"[{fmt}] acknowledged push is missing after {sig_name}")
        elif push_rc != 0 and branch_ref in ls_out.stdout:
            raise AssertionError(f"[{fmt}] failed push changed ref {branch_ref} during {sig_name}")

    # Stop the active restarted server cleanly.
    proc2.send_signal(signal.SIGINT)
    assert proc2.wait(timeout=10) == 0

    # 7. Refusals: non-loopback, foreign directory, taken port (all leave data unchanged).
    non_loopback = run_cmd(
        [str(fg), "setup", "start", str(work_fmt / "nonloop"), "--listen", "0.0.0.0:8080"]
    )
    logger.record(
        object_format=fmt,
        step_input="non-loopback --listen 0.0.0.0:8080",
        expected="refused pointing to docs/TRUSTED_PROXY_PROFILE.md and zero files created",
        actual="refused" if non_loopback.returncode != 0 else "unexpected_ok",
        exit_code=non_loopback.returncode,
        elapsed_ms=1,
    )
    if (
        non_loopback.returncode == 0
        or "TRUSTED_PROXY_PROFILE.md" not in non_loopback.stderr
        or (work_fmt / "nonloop").exists()
    ):
        raise AssertionError(f"[{fmt}] non-loopback check failed: {non_loopback.stderr}")

    foreign_dir = work_fmt / "foreign"
    foreign_dir.mkdir()
    (foreign_dir / "keep.txt").write_text("unchanged\n", encoding="utf-8")
    res_foreign = run_cmd(
        [str(fg), "setup", "start", str(foreign_dir), "--listen", "127.0.0.1:0"]
    )
    if res_foreign.returncode == 0 or (foreign_dir / "keep.txt").read_text(encoding="utf-8") != "unchanged\n":
        raise AssertionError(f"[{fmt}] foreign dir refusal failed: {res_foreign.stderr}")
    logger.record(
        object_format=fmt,
        step_input="foreign non-empty directory",
        expected="refused with existing files untouched",
        actual="refused",
        exit_code=res_foreign.returncode,
        elapsed_ms=1,
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    taken_port = sock.getsockname()[1]
    taken_dir = work_fmt / "taken-port"
    taken_dir.mkdir()
    try:
        res_taken = run_cmd(
            [str(fg), "setup", "start", str(taken_dir), "--listen", f"127.0.0.1:{taken_port}"]
        )
    finally:
        sock.close()
    if res_taken.returncode == 0 or any(taken_dir.iterdir()):
        raise AssertionError(f"[{fmt}] taken port refusal failed: {res_taken.stderr}")
    logger.record(
        object_format=fmt,
        step_input="taken loopback port",
        expected="refused with zero files created",
        actual="refused",
        exit_code=res_taken.returncode,
        elapsed_ms=1,
    )

    # 8. Ctrl-C during startup leaves a directory that starts cleanly afterward.
    start_sig_dir = work_fmt / "sig-during-start"
    start_sig_dir.mkdir()
    t0 = time.monotonic()
    p_start = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(start_sig_dir),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.05)
    p_start.send_signal(signal.SIGINT)
    p_start.wait(timeout=10)
    # Now start cleanly in the SAME directory and verify it comes up ready.
    p_recover = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(start_sig_dir),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    recover_banner = wait_human_ready(p_recover)
    p_recover.send_signal(signal.SIGINT)
    rc_recover = p_recover.wait(timeout=10)
    logger.record(
        object_format=fmt,
        step_input="SIGINT during start then restart",
        expected="recovers and starts cleanly",
        actual=f"exit {rc_recover}",
        exit_code=rc_recover,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if rc_recover != 0 or "Clone URL:" not in recover_banner:
        raise AssertionError(f"[{fmt}] recovery after Ctrl-C during start failed")

    # 9. --json golden comparison + --stop-file shutdown check.
    json_dir = work_fmt / "json-golden"
    stop1 = work_fmt / "json-stop-1"
    stop2 = work_fmt / "json-stop-2"
    t0 = time.monotonic()
    pj1 = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(json_dir),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
            "--stop-file",
            str(stop1),
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert pj1.stdout is not None
    lines1 = [pj1.stdout.readline().strip() for _ in range(3)]
    stop1.write_text("stop\n", encoding="utf-8")
    lines1.append(pj1.stdout.readline().strip())
    assert pj1.wait(timeout=15) == 0

    pj2 = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(json_dir),
            "--listen",
            "127.0.0.1:0",
            "--stop-file",
            str(stop2),
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert pj2.stdout is not None
    lines2 = [pj2.stdout.readline().strip()]
    stop2.write_text("stop\n", encoding="utf-8")
    lines2.append(pj2.stdout.readline().strip())
    assert pj2.wait(timeout=15) == 0

    init_obj = json.loads(lines1[0])
    listen1_obj = json.loads(lines1[2])
    listen2_obj = json.loads(lines2[0])
    tenant = str(init_obj["tenant_id"])
    repo = str(init_obj["repository_id"])
    repo_ids.append(repo)
    port1 = str(listen1_obj["address"]).rsplit(":", 1)[1]
    port2 = str(listen2_obj["address"]).rsplit(":", 1)[1]
    actual_golden = {
        "first_start": [scrub_json_line(l, json_dir, tenant, repo, port1) for l in lines1],
        "restart": [scrub_json_line(l, json_dir, tenant, repo, port2) for l in lines2],
    }
    golden_path = repo_root / "crates" / "fgit-cli" / "tests" / "goldens" / f"setup_start_{fmt}.json"
    expected_golden = json.loads(golden_path.read_text(encoding="utf-8"))
    if actual_golden != expected_golden:
        raise AssertionError(
            f"[{fmt}] --json output mismatch against {golden_path}:\nactual={actual_golden}\nexpected={expected_golden}"
        )
    logger.record(
        object_format=fmt,
        step_input="--json first start + restart + stop-file vs golden",
        expected="exact golden match and exit 0",
        actual="matched",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    # 10 & 11. Folder names with a space (Defect 1) and with `$` and `;` (Defect 3):
    #          run the LITERAL printed git commands through real `bash -c` so both
    #          outer shell quoting and Git's inner `/bin/sh -c` credential.helper
    #          invocation are exercised end-to-end.
    for label, dir_name in [
        ("folder-with-space", "forge with space"),
        ("folder-with-dollar-semicolon", "forge-$HOME;pwn_canary"),
    ]:
        t0 = time.monotonic()
        special_dir = work_fmt / dir_name
        p_spec = subprocess.Popen(
            [
                str(fg),
                "setup",
                "start",
                str(special_dir),
                "--listen",
                "127.0.0.1:0",
                "--object-format",
                fmt,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            spec_banner = wait_human_ready(p_spec)
            _, spec_push, spec_clone = extract_printed_git_commands(spec_banner)
            spec_token = (
                (special_dir / "config" / "operator.token")
                .read_text(encoding="utf-8")
                .strip()
            )
            secrets.append(spec_token)
            spec_setup = json.loads(
                (special_dir / "config" / "setup-token.json").read_text(
                    encoding="utf-8"
                )
            )
            repo_ids.append(str(spec_setup["repository_id"]))

            # Substitute ONLY the leading `git ` with the pinned oracle binary path
            # while leaving every single quoted argument untouched for bash -c.
            assert spec_push.startswith("git ") and spec_clone.startswith("git ")
            bash_push = f"{shlex.quote(str(git_bin))} {spec_push[4:]}"
            bash_clone = f"{shlex.quote(str(git_bin))} {spec_clone[4:]}"

            res_sp = run_cmd(["bash", "-c", bash_push], cwd=src_repo, env=git_env())
            if res_sp.returncode != 0:
                raise AssertionError(
                    f"[{fmt}] {label} printed push via bash failed: {res_sp.stderr}"
                )
            spec_clone_parent = work_fmt / f"clone-{label}"
            spec_clone_parent.mkdir()
            res_sc = run_cmd(
                ["bash", "-c", bash_clone], cwd=spec_clone_parent, env=git_env()
            )
            if res_sc.returncode != 0:
                raise AssertionError(
                    f"[{fmt}] {label} printed clone via bash failed: {res_sc.stderr}"
                )
            spec_sha = run_cmd(
                [str(git_bin), "rev-parse", "HEAD"],
                cwd=spec_clone_parent / "initial",
                env=git_env(),
            ).stdout.strip()
            if spec_sha != head_sha:
                raise AssertionError(
                    f"[{fmt}] {label} clone HEAD {spec_sha} != {head_sha}"
                )
        finally:
            p_spec.send_signal(signal.SIGINT)
            rc_spec = p_spec.wait(timeout=15)
        if rc_spec != 0:
            raise AssertionError(f"[{fmt}] {label} clean stop exited {rc_spec}")
        logger.record(
            object_format=fmt,
            step_input=f"setup start {label} + literal bash push/clone",
            expected="exit 0 and exact commit parity",
            actual="verified",
            exit_code=0,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    # 12. Pushes over 64 MiB (Defect 2):
    #     (a) Default `fg setup start` accepts a 72 MiB multi-file push (matching
    #         `fg serve-http`'s 128 MiB default, not bare 64 MiB HTTP 413).
    #     (b) A 36 MiB single blob is refused by default (naming --receive-max-blob-mib)
    #         and accepted when `fg setup start --receive-max-blob-mib 48` is used.
    t0 = time.monotonic()
    large_dir = work_fmt / "large-push-forge"
    large_repo = work_fmt / "large-72mib-repo"
    assert (
        run_cmd(
            [str(git_bin), "clone", str(src_repo), str(large_repo)], env=git_env()
        ).returncode
        == 0
    )
    for part_idx in range(3):
        (large_repo / f"chunk-{part_idx}.bin").write_bytes(
            os.urandom(24 * 1024 * 1024)
        )
    assert (
        run_cmd(
            [str(git_bin), "add", "chunk-0.bin", "chunk-1.bin", "chunk-2.bin"],
            cwd=large_repo,
            env=git_env(),
        ).returncode
        == 0
    )
    assert (
        run_cmd(
            [str(git_bin), "commit", "-m", "72 MiB across three 24 MiB blobs"],
            cwd=large_repo,
            env=git_env(),
        ).returncode
        == 0
    )
    large_sha = run_cmd(
        [str(git_bin), "rev-parse", "HEAD"], cwd=large_repo, env=git_env()
    ).stdout.strip()

    p_large = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(large_dir),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        large_banner = wait_human_ready(p_large)
        _, large_push, _ = extract_printed_git_commands(large_banner)
        large_token = (
            (large_dir / "config" / "operator.token")
            .read_text(encoding="utf-8")
            .strip()
        )
        secrets.append(large_token)
        large_setup = json.loads(
            (large_dir / "config" / "setup-token.json").read_text(encoding="utf-8")
        )
        repo_ids.append(str(large_setup["repository_id"]))

        lp_argv = shlex.split(large_push)
        lp_argv[0] = str(git_bin)
        res_72 = run_cmd(lp_argv, cwd=large_repo, env=git_env(), timeout=240)
        if res_72.returncode != 0:
            raise AssertionError(
                f"[{fmt}] 72 MiB push to default fg setup start failed: {res_72.stderr}"
            )

        # Single 36 MiB blob refused at default 32 MiB per-object ceiling.
        blob36_repo = work_fmt / "large-36mib-blob-repo"
        assert (
            run_cmd(
                [str(git_bin), "clone", str(src_repo), str(blob36_repo)], env=git_env()
            ).returncode
            == 0
        )
        (blob36_repo / "single-36mib.bin").write_bytes(os.urandom(36 * 1024 * 1024))
        assert (
            run_cmd(
                [str(git_bin), "add", "single-36mib.bin"],
                cwd=blob36_repo,
                env=git_env(),
            ).returncode
            == 0
        )
        assert (
            run_cmd(
                [str(git_bin), "commit", "-m", "36 MiB single blob"],
                cwd=blob36_repo,
                env=git_env(),
            ).returncode
            == 0
        )
        blob36_sha = run_cmd(
            [str(git_bin), "rev-parse", "HEAD"], cwd=blob36_repo, env=git_env()
        ).stdout.strip()
        b36_argv = list(lp_argv)
        b36_argv[-1] = "HEAD:refs/heads/blob36"
        res_36_refused = run_cmd(
            b36_argv, cwd=blob36_repo, env=git_env(), timeout=240
        )
        if (
            res_36_refused.returncode == 0
            or "--receive-max-blob-mib" not in res_36_refused.stderr
        ):
            raise AssertionError(
                f"[{fmt}] expected 36 MiB single blob refusal naming --receive-max-blob-mib, got rc={res_36_refused.returncode}: {res_36_refused.stderr}"
            )
    finally:
        p_large.send_signal(signal.SIGINT)
        assert p_large.wait(timeout=15) == 0

    # Restart with --receive-max-blob-mib 48 and verify the exact same 36 MiB blob push succeeds.
    p_large2 = subprocess.Popen(
        [
            str(fg),
            "setup",
            "start",
            str(large_dir),
            "--listen",
            "127.0.0.1:0",
            "--receive-max-blob-mib",
            "48",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        large_banner2 = wait_human_ready(p_large2)
        large_url2, large_push2, _ = extract_printed_git_commands(large_banner2)
        b36_ok_argv = shlex.split(large_push2)
        b36_ok_argv[0] = str(git_bin)
        b36_ok_argv[-1] = "HEAD:refs/heads/blob36"
        res_36_ok = run_cmd(
            b36_ok_argv, cwd=blob36_repo, env=git_env(), timeout=240
        )
        if res_36_ok.returncode != 0:
            raise AssertionError(
                f"[{fmt}] 36 MiB single blob push with --receive-max-blob-mib 48 failed: {res_36_ok.stderr}"
            )
        ls_large = run_cmd(
            [
                str(git_bin),
                "-c",
                f"credential.helper=store --file={large_dir / 'config' / 'git-credentials'}",
                "ls-remote",
                large_url2,
            ],
            env=git_env(),
        )
        if (
            ls_large.returncode != 0
            or f"{large_sha}\trefs/heads/main" not in ls_large.stdout
            or f"{blob36_sha}\trefs/heads/blob36" not in ls_large.stdout
        ):
            raise AssertionError(
                f"[{fmt}] large-push refs mismatch: {ls_large.stdout} {ls_large.stderr}"
            )
    finally:
        p_large2.send_signal(signal.SIGINT)
        assert p_large2.wait(timeout=15) == 0
    logger.record(
        object_format=fmt,
        step_input=">64 MiB default push (72 MiB) + --receive-max-blob-mib 48 (36 MiB blob)",
        expected="72 MiB accepted by default; 36 MiB refused at default then accepted with --receive-max-blob-mib 48",
        actual="verified",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )

    return {
        "object_format": fmt,
        "status": "pass",
        "ps_leak_detected": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--fg-digest", required=True)
    parser.add_argument("--git-sha", required=True)
    parser.add_argument("--git-oracle", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--ndjson", required=True)
    args = parser.parse_args()

    logger = StepLogger(args.git_sha, args.fg_digest)
    secrets: list[str] = []
    repo_ids: list[str] = []
    results: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        results[fmt] = run_format(
            fg=Path(args.fg),
            git_bin=Path(args.git_oracle),
            repo_root=Path(args.repo_root),
            work_fmt=Path(args.work) / fmt,
            fmt=fmt,
            logger=logger,
            secrets=secrets,
            repo_ids=repo_ids,
        )

    ndjson_text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in logger.records)
    sanitize_log_check(ndjson_text, secrets, repo_ids)

    ndjson_path = Path(args.ndjson)
    ndjson_path.parent.mkdir(parents=True, exist_ok=True)
    ndjson_path.write_text(ndjson_text, encoding="utf-8")

    summary_path = Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "bead": "frankengit-one-command-start-m19d3",
                "status": "pass",
                "formats": results,
                "steps": len(logger.records),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
