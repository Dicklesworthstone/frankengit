#!/usr/bin/env python3
"""Differential E2E campaign for pushing from shallow clones (frankengit-push-from-shallow-clone-7e4pl).

Drives real prebuilt `fg` (`serve-http` and `serve-ssh`) and stock `git` across
both SHA-1 and SHA-256, comparing every case against stock Git's own server on
the same history.

Logs one NDJSON record per case containing:
  seed, client_version, transport, object_format, depth, sent_packets,
  http_status, per_ref_result, oracle_per_ref_result, refs_before, refs_after,
  fg_digest, elapsed_ms.
No secret token, key, or repository ID is emitted in logs.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from typing import Any


TENANT_ID = "11" * 16
REPO_ID = "22" * 16
PRINCIPAL_ID = "33" * 16


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, proc: subprocess.Popen[Any], timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early with code {proc.returncode}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"server did not listen on 127.0.0.1:{port} within {timeout_s}s")


def base_git_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home_dir),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Shallow Tester",
        "GIT_AUTHOR_EMAIL": "shallow@example.invalid",
        "GIT_COMMITTER_NAME": "Shallow Tester",
        "GIT_COMMITTER_EMAIL": "shallow@example.invalid",
    }
    if extra:
        env.update(extra)
    return env


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: float = 60.0,
) -> tuple[int, str, str, int]:
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    elapsed_ms = (time.monotonic_ns() - t0) // 1_000_000
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def git_version(git_bin: str) -> str:
    rc, out, err, _ = run_cmd([git_bin, "--version"])
    if rc != 0:
        raise RuntimeError(f"git --version failed: {err}")
    return out.strip()


def parse_sent_packets(trace_stderr: str) -> list[str]:
    """Extract sanitized client-sent receive-pack packet summaries from GIT_TRACE_PACKET."""
    packets: list[str] = []
    for line in trace_stderr.splitlines():
        if "git> " not in line and "push> " not in line:
            continue
        payload = line.split("> ", 1)[1].strip()
        if payload.startswith("shallow "):
            packets.append(f"shallow {payload.split()[1][:12]}...")
        elif payload == "0000":
            packets.append("flush")
        elif "refs/" in payload:
            parts = payload.split("\x00", 1)[0].split()
            if len(parts) >= 3:
                packets.append(f"cmd {parts[2]}")
    return packets


def parse_http_status(stderr_text: str, rc: int) -> int | None:
    m = re.search(r"HTTP\s+(\d{3})", stderr_text)
    if m:
        return int(m.group(1))
    return 200 if rc == 0 else None


def parse_per_ref_result(stderr_text: str) -> dict[str, str]:
    results: dict[str, str] = {}
    for line in stderr_text.splitlines():
        m_rej = re.match(r"^\s*!\s+\[remote rejected\]\s+.+?\s+->\s+(\S+)\s+\((.+)\)\s*$", line)
        if m_rej:
            results[m_rej.group(1)] = f"ng:{m_rej.group(2)}"
            continue
        m_new = re.match(r"^\s*\*\s+\[new (?:branch|tag)\]\s+.+?\s+->\s+(\S+)\s*$", line)
        if m_new:
            results[m_new.group(1)] = "ok:new"
            continue
        m_del = re.match(r"^\s*-\s+\[deleted\]\s+(\S+)\s*$", line)
        if m_del:
            results[m_del.group(1)] = "ok:deleted"
            continue
        m_upd = re.match(r"^\s*[0-9a-f]+\.\.\.?[0-9a-f]+\s+.+?\s+->\s+(\S+)(?:\s+\(forced update\))?\s*$", line)
        if m_upd:
            results[m_upd.group(1)] = "ok:updated"
            continue
    return results


def ls_remote_refs(
    git_bin: str,
    url: str,
    env: dict[str, str],
    extra_git_args: list[str] | None = None,
) -> dict[str, str]:
    argv = [git_bin, *(extra_git_args or []), "ls-remote", url]
    rc, out, err, _ = run_cmd(argv, env=env)
    if rc != 0:
        raise RuntimeError(f"ls-remote failed ({rc}): {err}")
    refs: dict[str, str] = {}
    for line in out.splitlines():
        if "\t" not in line:
            continue
        oid, ref = line.split("\t", 1)
        if ref.startswith("refs/"):
            refs[ref] = oid
    return refs


def make_commit(
    git_bin: str,
    repo: Path,
    env: dict[str, str],
    filename: str,
    content: str,
    message: str,
    step_ts: int,
) -> str:
    (repo / filename).write_text(content, encoding="utf-8")
    c_env = dict(env)
    c_env["GIT_AUTHOR_DATE"] = f"{step_ts} +0000"
    c_env["GIT_COMMITTER_DATE"] = f"{step_ts} +0000"
    rc, _, err, _ = run_cmd([git_bin, "-C", str(repo), "add", filename], env=c_env)
    if rc != 0:
        raise RuntimeError(f"git add failed: {err}")
    rc, _, err, _ = run_cmd([git_bin, "-C", str(repo), "commit", "-q", "-m", message], env=c_env)
    if rc != 0:
        raise RuntimeError(f"git commit failed: {err}")
    rc, out, err, _ = run_cmd([git_bin, "-C", str(repo), "rev-parse", "HEAD"], env=c_env)
    if rc != 0:
        raise RuntimeError(f"rev-parse HEAD failed: {err}")
    return out.strip()


def run_push_case(
    git_bin: str,
    repo: Path,
    remote_url: str,
    refspecs: list[str],
    env: dict[str, str],
    *,
    extra_git_args: list[str] | None = None,
    push_flags: list[str] | None = None,
) -> tuple[int, str, str, int, list[str], int | None, dict[str, str]]:
    trace_env = dict(env)
    trace_env["GIT_TRACE_PACKET"] = "2"
    argv = [
        git_bin,
        *(extra_git_args or []),
        "-C",
        str(repo),
        "push",
        *(push_flags or []),
        remote_url,
        *refspecs,
    ]
    rc, out, err, elapsed_ms = run_cmd(argv, env=trace_env)
    packets = parse_sent_packets(err)
    http_status = parse_http_status(err, rc)
    per_ref = parse_per_ref_result(err)
    return rc, out, err, elapsed_ms, packets, http_status, per_ref


def verify_full_clone_fsck(
    git_bin: str,
    url: str,
    dest: Path,
    env: dict[str, str],
    extra_git_args: list[str] | None = None,
) -> None:
    rc, _, err, _ = run_cmd(
        [git_bin, *(extra_git_args or []), "clone", "--mirror", "-q", url, str(dest)],
        env=env,
    )
    if rc != 0:
        raise AssertionError(f"full mirror clone failed ({rc}): {err}")
    rc, _, err, _ = run_cmd([git_bin, "-C", str(dest), "fsck", "--strict", "--full"], env=env)
    if rc != 0:
        raise AssertionError(f"git fsck --strict --full failed ({rc}): {err}")


@contextlib.contextmanager
def start_http_server(
    fg_bin: Path,
    storage: Path,
    work_dir: Path,
    token: str,
):
    rc, header_out, header_err, _ = run_cmd(
        [
            str(fg_bin),
            "serve-http",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ]
    )
    if rc != 0:
        raise RuntimeError(f"print-credentials-header failed: {header_err}")
    token_sha = hashlib.sha256(token.encode("ascii")).hexdigest()
    creds_path = work_dir / "http-creds"
    creds_path.write_text(
        f"{header_out.strip()}\n{token_sha} {PRINCIPAL_ID} read,receive\n",
        encoding="utf-8",
    )
    creds_path.chmod(0o600)
    stop_file = work_dir / "http.stop"
    err_log = work_dir / "http.stderr"
    err_fh = err_log.open("wb")
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-http",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            str(creds_path),
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=err_fh,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline()
        if not ready:
            raise RuntimeError(f"serve-http exited before readiness: {err_log.read_text(errors='replace')}")
        url = str(json.loads(ready)["url"])
        yield url
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
        err_fh.close()


@contextlib.contextmanager
def start_ssh_server(
    fg_bin: Path,
    storage: Path,
    work_dir: Path,
    env: dict[str, str],
):
    client_key = work_dir / "ssh_client_ed25519"
    rc, _, err, _ = run_cmd(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(client_key), "-C", "shallow-e2e", "-q"],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"ssh-keygen failed: {err}")
    pub_raw = base64.b64decode(client_key.with_suffix(".pub").read_text(encoding="utf-8").split()[1])
    pub_hex = pub_raw[-32:].hex()
    deploy_file = work_dir / "deploy_keys"
    deploy_file.write_text(f"{pub_hex} {PRINCIPAL_ID} read,write\n", encoding="utf-8")
    deploy_file.chmod(0o600)
    host_key_file = work_dir / "host_key.hex"
    host_key_file.write_text(secrets.token_hex(32), encoding="utf-8")
    host_key_file.chmod(0o600)
    stop_file = work_dir / "ssh.stop"
    err_log = work_dir / "ssh.stderr"
    err_fh = err_log.open("wb")
    port = free_port()
    proc = subprocess.Popen(
        [
            str(fg_bin),
            "serve-ssh",
            str(storage),
            TENANT_ID,
            REPO_ID,
            f"127.0.0.1:{port}",
            "--host-key-file",
            str(host_key_file),
            "--deploy-keys-file",
            str(deploy_file),
            "--unowned-repositories",
            "--allow-receive",
            "--continuous",
            "--stop-file",
            str(stop_file),
        ],
        stdout=subprocess.PIPE,
        stderr=err_fh,
        text=True,
    )
    try:
        wait_port(port, proc)
        ssh_cmd = (
            f"ssh -p {port} -i {client_key} -o StrictHostKeyChecking=no "
            "-o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR"
        )
        url = f"ssh://git@127.0.0.1:{port}/{REPO_ID}.git"
        yield url, ssh_cmd
    finally:
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
        err_fh.close()


def run_transport_matrix(
    *,
    fg_bin: Path,
    fg_digest: str,
    git_bin: str,
    git_ver: str,
    seed: str,
    work_dir: Path,
    fmt: str,
    transport: str,
    records: list[dict[str, Any]],
    expect_before_fix_http400: bool = False,
) -> None:
    case_dir = work_dir / f"{fmt}-{transport}"
    case_dir.mkdir(parents=True, exist_ok=True)
    home_dir = case_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    storage = case_dir / "storage"
    storage.mkdir(parents=True, exist_ok=True)
    oracle_bare = case_dir / "oracle.git"
    alien_bare = case_dir / "alien.git"

    env = base_git_env(home_dir)
    rc, _, err, _ = run_cmd([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt])
    if rc != 0:
        raise RuntimeError(f"fg init ({fmt}) failed: {err}")

    rc, _, err, _ = run_cmd(
        [git_bin, "init", "--bare", f"--object-format={fmt}", "-b", "main", str(oracle_bare)],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"git init oracle ({fmt}) failed: {err}")
    rc, _, err, _ = run_cmd(
        [git_bin, "init", "--bare", f"--object-format={fmt}", "-b", "main", str(alien_bare)],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"git init alien ({fmt}) failed: {err}")

    # Seed identical 5-commit history on both fg and stock Git oracle.
    seed_repo = case_dir / "seed"
    rc, _, err, _ = run_cmd(
        [git_bin, "init", f"--object-format={fmt}", "-b", "main", str(seed_repo)],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"git init seed ({fmt}) failed: {err}")
    seed_commits: list[str] = []
    for idx in range(1, 6):
        oid = make_commit(
            git_bin,
            seed_repo,
            env,
            f"file-{idx}.txt",
            f"seed {fmt} {idx}\n",
            f"seed commit {idx}",
            1_700_000_000 + idx * 60,
        )
        seed_commits.append(oid)

    # Seed an alien repository with 4 distinct commits (disjoint history).
    alien_seed = case_dir / "alien-seed"
    rc, _, err, _ = run_cmd(
        [git_bin, "init", f"--object-format={fmt}", "-b", "main", str(alien_seed)],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"git init alien-seed ({fmt}) failed: {err}")
    for idx in range(1, 5):
        make_commit(
            git_bin,
            alien_seed,
            env,
            f"alien-{idx}.txt",
            f"alien {fmt} {idx}\n",
            f"alien commit {idx}",
            1_700_100_000 + idx * 60,
        )
    rc, _, err, _ = run_cmd(
        [git_bin, "-C", str(alien_seed), "push", "-q", f"file://{alien_bare}", "main:refs/heads/main"],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"push alien seed failed: {err}")

    rc, _, err, _ = run_cmd(
        [git_bin, "-C", str(seed_repo), "push", "-q", f"file://{oracle_bare}", "main:refs/heads/main"],
        env=env,
    )
    if rc != 0:
        raise RuntimeError(f"push oracle seed failed: {err}")

    token = secrets.token_hex(32)
    extra_git: list[str] = []
    run_env = dict(env)

    with contextlib.ExitStack() as stack:
        if transport == "http":
            fg_url = stack.enter_context(start_http_server(fg_bin, storage, case_dir, token))
            extra_git = ["-c", f"http.extraHeader=Authorization: Bearer {token}"]
        elif transport == "ssh":
            fg_url, ssh_cmd = stack.enter_context(start_ssh_server(fg_bin, storage, case_dir, env))
            run_env["GIT_SSH_COMMAND"] = ssh_cmd
        else:
            raise ValueError(f"unsupported transport {transport}")

        oracle_url = f"file://{oracle_bare}"

        # Seed fg server from the same seed_repo.
        rc, _, err, _ = run_cmd(
            [git_bin, *extra_git, "-C", str(seed_repo), "push", "-q", fg_url, "main:refs/heads/main"],
            env=run_env,
        )
        if rc != 0:
            raise RuntimeError(f"seed push to fg ({fmt}/{transport}) failed: {err}")

        def record_case(
            case_name: str,
            depth: int,
            *,
            fg_res: tuple[int, str, str, int, list[str], int | None, dict[str, str]],
            ora_res: tuple[int, str, str, int, list[str], int | None, dict[str, str]],
            refs_before: dict[str, str],
            refs_after: dict[str, str],
        ) -> None:
            fg_rc, _, _, elapsed_ms, packets, http_status, fg_per_ref = fg_res
            ora_rc, _, _, _, _, _, ora_per_ref = ora_res
            records.append(
                {
                    "schema": "frankengit.shallow-push-e2e.v1",
                    "seed": seed,
                    "client_version": git_ver,
                    "fg_digest": fg_digest,
                    "object_format": fmt,
                    "transport": transport,
                    "case": case_name,
                    "depth": depth,
                    "sent_packets": packets,
                    "http_status": http_status if transport == "http" else None,
                    "fg_exit_code": fg_rc,
                    "oracle_exit_code": ora_rc,
                    "per_ref_result": fg_per_ref,
                    "oracle_per_ref_result": ora_per_ref,
                    "refs_before": refs_before,
                    "refs_after": refs_after,
                    "elapsed_ms": elapsed_ms,
                }
            )

        # ---- Case 1: Depth-1 clone, commit, create branch ----
        sh1_fg = case_dir / "sh1-fg"
        sh1_ora = case_dir / "sh1-ora"
        rc, _, err, _ = run_cmd(
            [git_bin, *extra_git, "clone", "--depth", "1", "-q", fg_url, str(sh1_fg)],
            env=run_env,
        )
        if rc != 0:
            raise RuntimeError(f"depth-1 clone fg ({fmt}/{transport}) failed: {err}")
        rc, _, err, _ = run_cmd(
            [git_bin, "clone", "--depth", "1", "-q", oracle_url, str(sh1_ora)],
            env=env,
        )
        if rc != 0:
            raise RuntimeError(f"depth-1 clone oracle ({fmt}) failed: {err}")

        c_d1_fg = make_commit(git_bin, sh1_fg, run_env, "d1.txt", "depth 1 create\n", "d1 create", 1_700_200_001)
        c_d1_ora = make_commit(git_bin, sh1_ora, env, "d1.txt", "depth 1 create\n", "d1 create", 1_700_200_001)
        assert c_d1_fg == c_d1_ora, (c_d1_fg, c_d1_ora)

        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(git_bin, sh1_fg, fg_url, ["HEAD:refs/heads/d1-branch"], run_env, extra_git_args=extra_git)
        ora_res = run_push_case(git_bin, sh1_ora, oracle_url, ["HEAD:refs/heads/d1-branch"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth1_create_branch", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)

        if expect_before_fix_http400:
            assert fg_res[0] != 0 and fg_res[5] == 400, (
                f"expected pre-fix HTTP 400 failure, got rc={fg_res[0]} http={fg_res[5]} stderr={fg_res[2]}"
            )
            return

        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth1 create failed: fg={fg_res[2]} ora={ora_res[2]}"
        assert after.get("refs/heads/d1-branch") == c_d1_fg, after

        # ---- Case 2: Depth-1 fast-forward update ----
        c_ff_fg = make_commit(git_bin, sh1_fg, run_env, "d1-ff.txt", "depth 1 ff\n", "d1 ff", 1_700_200_060)
        c_ff_ora = make_commit(git_bin, sh1_ora, env, "d1-ff.txt", "depth 1 ff\n", "d1 ff", 1_700_200_060)
        assert c_ff_fg == c_ff_ora
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(git_bin, sh1_fg, fg_url, ["HEAD:refs/heads/d1-branch"], run_env, extra_git_args=extra_git)
        ora_res = run_push_case(git_bin, sh1_ora, oracle_url, ["HEAD:refs/heads/d1-branch"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth1_fast_forward", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth1 ff failed: {fg_res[2]}"
        assert after.get("refs/heads/d1-branch") == c_ff_fg

        # ---- Case 3: Depth-1 force push (rewritten commit on shallow base) ----
        for repo_p, e in ((sh1_fg, run_env), (sh1_ora, env)):
            rc, _, err, _ = run_cmd([git_bin, "-C", str(repo_p), "reset", "--hard", "HEAD~1"], env=e)
            assert rc == 0, err
        c_force_fg = make_commit(git_bin, sh1_fg, run_env, "d1-force.txt", "force\n", "d1 force", 1_700_200_120)
        c_force_ora = make_commit(git_bin, sh1_ora, env, "d1-force.txt", "force\n", "d1 force", 1_700_200_120)
        assert c_force_fg == c_force_ora
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(
            git_bin, sh1_fg, fg_url, ["+HEAD:refs/heads/d1-branch"], run_env, extra_git_args=extra_git
        )
        ora_res = run_push_case(git_bin, sh1_ora, oracle_url, ["+HEAD:refs/heads/d1-branch"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth1_force_update", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth1 force failed: {fg_res[2]}"
        assert after.get("refs/heads/d1-branch") == c_force_fg

        # ---- Case 4: Depth-1 annotated tag + two-ref push ----
        for repo_p, e in ((sh1_fg, run_env), (sh1_ora, env)):
            te = dict(e, GIT_AUTHOR_DATE="1700200180 +0000", GIT_COMMITTER_DATE="1700200180 +0000")
            rc, _, err, _ = run_cmd([git_bin, "-C", str(repo_p), "tag", "-a", "v1.0-shallow", "-m", "shallow tag"], env=te)
            assert rc == 0, err
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(
            git_bin,
            sh1_fg,
            fg_url,
            ["HEAD:refs/heads/d1-second", "refs/tags/v1.0-shallow:refs/tags/v1.0-shallow"],
            run_env,
            extra_git_args=extra_git,
        )
        ora_res = run_push_case(
            git_bin,
            sh1_ora,
            oracle_url,
            ["HEAD:refs/heads/d1-second", "refs/tags/v1.0-shallow:refs/tags/v1.0-shallow"],
            env,
        )
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth1_two_refs_and_tag", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth1 two-ref+tag failed: {fg_res[2]}"
        assert after.get("refs/heads/d1-second") == c_force_fg
        assert "refs/tags/v1.0-shallow" in after

        # ---- Case 5: Depth-1 delete without pack ----
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(git_bin, sh1_fg, fg_url, [":refs/heads/d1-second"], run_env, extra_git_args=extra_git)
        ora_res = run_push_case(git_bin, sh1_ora, oracle_url, [":refs/heads/d1-second"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth1_delete_no_pack", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth1 delete failed: {fg_res[2]}"
        assert "refs/heads/d1-second" not in after

        # ---- Case 6: Depth-3 clone, commit, push ----
        sh3_fg = case_dir / "sh3-fg"
        sh3_ora = case_dir / "sh3-ora"
        rc, _, err, _ = run_cmd(
            [git_bin, *extra_git, "clone", "--depth", "3", "-q", fg_url, str(sh3_fg)],
            env=run_env,
        )
        assert rc == 0, err
        rc, _, err, _ = run_cmd([git_bin, "clone", "--depth", "3", "-q", oracle_url, str(sh3_ora)], env=env)
        assert rc == 0, err
        c_d3_fg = make_commit(git_bin, sh3_fg, run_env, "d3.txt", "depth 3\n", "d3 commit", 1_700_200_240)
        c_d3_ora = make_commit(git_bin, sh3_ora, env, "d3.txt", "depth 3\n", "d3 commit", 1_700_200_240)
        assert c_d3_fg == c_d3_ora
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(git_bin, sh3_fg, fg_url, ["HEAD:refs/heads/d3-branch"], run_env, extra_git_args=extra_git)
        ora_res = run_push_case(git_bin, sh3_ora, oracle_url, ["HEAD:refs/heads/d3-branch"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("depth3_create_branch", 3, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] == 0 and ora_res[0] == 0, f"depth3 push failed: {fg_res[2]}"
        assert after.get("refs/heads/d3-branch") == c_d3_fg

        # Verify full clone + git fsck --strict + complete history (AC 2).
        full_verify = case_dir / "full-verify.git"
        verify_full_clone_fsck(git_bin, fg_url, full_verify, run_env, extra_git)
        rc, count_out, err, _ = run_cmd([git_bin, "-C", str(full_verify), "rev-list", "--count", "refs/heads/d3-branch"], env=env)
        assert rc == 0 and int(count_out.strip()) == 6, (rc, count_out, err)

        # ---- Case 7: Alien shallow clone (missing parent) -> refused `shallow update not allowed` ----
        alien_sh = case_dir / "alien-sh"
        rc, _, err, _ = run_cmd([git_bin, "clone", "--depth", "1", "-q", f"file://{alien_bare}", str(alien_sh)], env=env)
        assert rc == 0, err
        make_commit(git_bin, alien_sh, env, "alien-new.txt", "alien new\n", "alien new", 1_700_200_300)

        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(git_bin, alien_sh, fg_url, ["HEAD:refs/heads/alien-ref"], run_env, extra_git_args=extra_git)
        ora_res = run_push_case(git_bin, alien_sh, oracle_url, ["HEAD:refs/heads/alien-ref"], env)
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("alien_shallow_refused", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] != 0 and ora_res[0] != 0, (fg_res[0], ora_res[0])
        assert "shallow update not allowed" in fg_res[2], f"expected shallow update not allowed, got: {fg_res[2]}"
        assert "shallow update not allowed" in ora_res[2], ora_res[2]
        assert after == before, f"alien shallow push mutated refs: {before} -> {after}"

        # ---- Case 8 & 9: Mixed non-atomic (good publishes, bad refused) & atomic (neither publishes) ----
        rc, _, err, _ = run_cmd(
            [git_bin, *extra_git, "-C", str(alien_sh), "fetch", "--depth=1", "-q", fg_url, "refs/heads/main"],
            env=run_env,
        )
        assert rc == 0, err
        rc, _, err, _ = run_cmd([git_bin, "-C", str(alien_sh), "checkout", "-q", "-b", "good-br", "FETCH_HEAD"], env=env)
        assert rc == 0, err
        c_mix_good = make_commit(git_bin, alien_sh, env, "mix-good.txt", "good\n", "mix good", 1_700_200_360)

        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(
            git_bin,
            alien_sh,
            fg_url,
            ["good-br:refs/heads/mix-good", "main:refs/heads/mix-bad"],
            run_env,
            extra_git_args=extra_git,
        )
        ora_res = run_push_case(
            git_bin,
            alien_sh,
            oracle_url,
            ["good-br:refs/heads/mix-good", "main:refs/heads/mix-bad"],
            env,
        )
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("mixed_non_atomic_good_and_bad", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] != 0 and ora_res[0] != 0
        assert after.get("refs/heads/mix-good") == c_mix_good, f"good ref must publish in non-atomic push: {after}"
        assert "refs/heads/mix-bad" not in after, f"bad ref must not publish: {after}"
        assert "shallow update not allowed" in fg_res[2], fg_res[2]

        # Atomic mixed push: NEITHER atom-good NOR atom-bad may publish (AC 5).
        before = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        fg_res = run_push_case(
            git_bin,
            alien_sh,
            fg_url,
            ["good-br:refs/heads/atom-good", "main:refs/heads/atom-bad"],
            run_env,
            extra_git_args=extra_git,
            push_flags=["--atomic"],
        )
        ora_res = run_push_case(
            git_bin,
            alien_sh,
            oracle_url,
            ["good-br:refs/heads/atom-good", "main:refs/heads/atom-bad"],
            env,
            push_flags=["--atomic"],
        )
        after = ls_remote_refs(git_bin, fg_url, run_env, extra_git)
        record_case("mixed_atomic_neither_publishes", 1, fg_res=fg_res, ora_res=ora_res, refs_before=before, refs_after=after)
        assert fg_res[0] != 0
        assert "refs/heads/atom-good" not in after, f"atomic push must NOT publish good ref when sibling fails: {after}"
        assert "refs/heads/atom-bad" not in after, f"atomic push must NOT publish bad ref: {after}"
        assert "shallow update not allowed" in fg_res[2], fg_res[2]
        assert after == before

        # Final fsck after all pushes (confirm no partial/broken objects were stored).
        verify_full_clone_fsck(git_bin, fg_url, case_dir / "final-verify.git", run_env, extra_git)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fg", required=True)
    ap.add_argument("--git", default="git")
    ap.add_argument("--work", required=True)
    ap.add_argument("--ndjson", required=True)
    ap.add_argument("--summary", required=True)
    ap.add_argument("--seed", default="shallow-push-e2e-v1")
    ap.add_argument("--formats", default="sha1,sha256")
    ap.add_argument("--transports", default="http,ssh")
    ap.add_argument("--expect-before-fix-http400", action="store_true")
    args = ap.parse_args()

    fg_bin = Path(args.fg).resolve()
    work_dir = Path(args.work).resolve()
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ndjson_path = Path(args.ndjson).resolve()
    summary_path = Path(args.summary).resolve()

    fg_digest = sha256_file(fg_bin)
    git_ver = git_version(args.git)
    formats = [x.strip() for x in args.formats.split(",") if x.strip()]
    transports = [x.strip() for x in args.transports.split(",") if x.strip()]

    records: list[dict[str, Any]] = []
    for fmt in formats:
        for transport in transports:
            run_transport_matrix(
                fg_bin=fg_bin,
                fg_digest=fg_digest,
                git_bin=args.git,
                git_ver=git_ver,
                seed=args.seed,
                work_dir=work_dir,
                fmt=fmt,
                transport=transport,
                records=records,
                expect_before_fix_http400=args.expect_before_fix_http400,
            )

    with ndjson_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    summary = {
        "schema": "frankengit.shallow-push-e2e-summary.v1",
        "client_version": git_ver,
        "fg_digest": fg_digest,
        "formats": formats,
        "transports": transports,
        "cases_recorded": len(records),
        "expect_before_fix_http400": args.expect_before_fix_http400,
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
