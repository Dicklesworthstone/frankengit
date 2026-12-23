#!/usr/bin/env python3
"""Live E2E & power-cut state generator for frankengit-checkpoint-log-sync-iq68j.

Exercises the real `fg` binary and pinned stock Git over HTTP in both SHA-1 and
SHA-256:
  - AC 1: Traces the server's real `pwrite64`/`write`/`ftruncate`/`fsync`/
    `fdatasync` calls on `authority.fsqlite` and `authority.fsqlite-wal`,
    verifies byte-exact replay against the resulting files on disk, and builds
    >= 20 deterministic power-cut states per hash format by combining random
    non-empty strict subsets of the checkpoint's database page writes with the
    exact WAL bytes as of the last WAL sync strictly before the first database
    page write. Verifies every generated state opens cleanly (`fg doctor` +
    `fg at ... latest refs`) at an acknowledged commit with readable refs.
    When `--old-fg` (fsqlite 0.4.10) is supplied, runs the identical generator
    on `--old-fg` and proves it produces states that fail to open or have
    unreadable refs.
  - AC 2: Verifies "sync the WAL, then write the first database page, then sync
    the database" via Linux `strace` for BOTH the shutdown checkpoint and a
    live background auto-checkpoint (crossing `wal_autocheckpoint` before stop).
  - AC 3: Injects `EIO` on the checkpoint WAL sync via `strace -e inject=...`,
    verifies zero database page writes and byte-identical `authority.fsqlite`,
    then retries cleanly and verifies recovery (plus a permitted twin).
  - AC 5: When `--old-fg` (0.4.10) is supplied, verifies forward upgrade
    (0.4.10 -> new fg) and probes reverse open (new fg -> 0.4.10) in both
    hash formats, recording exact observed outcomes.
  - AC 8: Emits one NDJSON record per step with `sha`, `fg_digest`,
    `object_format`, `input`, `expected`, `actual`, `exit_code`, and
    `elapsed_ms`, with zero secret or repository/tenant ID leakage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_ID = "33333333333333333333333333333333"
BEARER_TOKEN = "b" * 64

PID_PREFIX_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(.*)$")
PWRITE_RE = re.compile(
    r'pwrite64\(\d+<([^>]+)>,\s*"((?:[^"\\]|\\.)*)",\s*(\d+),\s*(\d+)\)\s*=\s*(-?\d+)'
)
PWRITE_SHORT_RE = re.compile(
    r"pwrite64\(\d+<([^>]+)>,\s*.*,\s*(\d+),\s*(\d+)\)\s*=\s*(-?\d+)"
)
FTRUNC_RE = re.compile(r"ftruncate\(\d+<([^>]+)>,\s*(\d+)\)\s*=\s*(-?\d+)")
SYNC_RE = re.compile(r"\b(fsync|fdatasync)\(\d+<([^>]+)>\)\s*=\s*(-?\d+)(.*)")
OPEN_MARKER_RE = re.compile(r'openat\([^,]+,\s*"([^"]+)"')


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_strace_string(raw: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw)
    escapes = {
        "n": 10,
        "r": 13,
        "t": 9,
        "\\": 92,
        '"': 34,
        "v": 11,
        "f": 12,
        "a": 7,
        "b": 8,
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < n:
                out.append(int(raw[i + 2 : i + 4], 16))
                i += 4
                continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and raw[j] in "01234567":
                    j += 1
                out.append(int(raw[i + 1 : j], 8))
                i = j
                continue
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
        out.append(ord(ch))
        i += 1
    return bytes(out)


def reassemble_strace_lines(text: str) -> list[str]:
    pending: dict[int, str] = {}
    complete: list[str] = []
    for raw_line in text.splitlines():
        m = PID_PREFIX_RE.match(raw_line)
        if m:
            pid = int(m.group(1) or m.group(2))
            body = m.group(3).strip()
        else:
            pid = 0
            body = raw_line.strip()
        if body.endswith("<unfinished ...>"):
            pending[pid] = body[: -len("<unfinished ...>")]
            continue
        if body.startswith("<... ") and " resumed>" in body:
            _, tail = body.split(" resumed>", 1)
            prefix = pending.pop(pid, "")
            if prefix:
                complete.append(prefix + tail)
            continue
        complete.append(body)
    return complete


def parse_trace_with_payloads(trace_path: Path, storage: Path) -> list[dict[str, Any]]:
    tracked = {
        str(storage / name): name
        for name in (
            "authority.fsqlite",
            "authority.fsqlite-wal",
            "authority.fsqlite-wal-cert",
            "authority.fsqlite-wal-cert-head",
        )
    }
    events: list[dict[str, Any]] = []
    for line in reassemble_strace_lines(trace_path.read_text(encoding="latin-1")):
        if "authority.fsqlite" not in line and "iq68j-marker-" not in line:
            continue
        if line.startswith("openat(") and "iq68j-marker-" in line:
            mm = OPEN_MARKER_RE.search(line)
            if mm:
                events.append({"kind": "marker", "name": Path(mm.group(1)).name})
            continue
        m = PWRITE_RE.search(line)
        if m:
            path, raw, cnt, off, ret = (
                m.group(1),
                m.group(2),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
            )
            fname = tracked.get(path)
            if fname is not None and ret > 0:
                data = decode_strace_string(raw)
                if len(data) != ret:
                    raise RuntimeError(
                        f"strace truncated pwrite64 payload on {fname}: "
                        f"got {len(data)} bytes vs ret={ret} (cnt={cnt}, off={off})"
                    )
                events.append(
                    {
                        "kind": "pwrite",
                        "file": fname,
                        "offset": off,
                        "data": data,
                        "ret": ret,
                    }
                )
            continue
        m = FTRUNC_RE.search(line)
        if m:
            path, sz, ret = m.group(1), int(m.group(2)), int(m.group(3))
            fname = tracked.get(path)
            if fname is not None and ret == 0:
                events.append({"kind": "ftruncate", "file": fname, "size": sz})
            continue
        m = SYNC_RE.search(line)
        if m:
            syscall, path, ret, rest = (
                m.group(1),
                m.group(2),
                int(m.group(3)),
                m.group(4),
            )
            fname = tracked.get(path)
            if fname is not None:
                events.append(
                    {
                        "kind": "sync",
                        "syscall": syscall,
                        "file": fname,
                        "ret": ret,
                        "injected": "(INJECTED)" in rest,
                    }
                )
    return events


def parse_trace_order_only(trace_path: Path, storage: Path) -> list[dict[str, Any]]:
    tracked = {
        str(storage / name): name
        for name in (
            "authority.fsqlite",
            "authority.fsqlite-wal",
            "authority.fsqlite-wal-cert",
            "authority.fsqlite-wal-cert-head",
        )
    }
    events: list[dict[str, Any]] = []
    for line in reassemble_strace_lines(trace_path.read_text(encoding="latin-1")):
        if line.startswith("openat(") and "iq68j-marker-" in line:
            mm = OPEN_MARKER_RE.search(line)
            if mm:
                events.append({"kind": "marker", "name": Path(mm.group(1)).name})
            continue
        if "authority.fsqlite" not in line:
            continue
        if line.startswith("pwrite64("):
            m = PWRITE_SHORT_RE.search(line)
            if m:
                fname = tracked.get(m.group(1))
                ret = int(m.group(4))
                if fname is not None and ret > 0:
                    events.append(
                        {
                            "kind": "pwrite",
                            "file": fname,
                            "offset": int(m.group(3)),
                            "ret": ret,
                        }
                    )
            continue
        m = SYNC_RE.search(line)
        if m:
            fname = tracked.get(m.group(2))
            if fname is not None:
                events.append(
                    {
                        "kind": "sync",
                        "syscall": m.group(1),
                        "file": fname,
                        "ret": int(m.group(3)),
                        "injected": "(INJECTED)" in m.group(4),
                    }
                )
    return events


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


def init_and_seed_repo(
    fg_bin: Path, git_bin: Path, base: Path, fmt: str, label: str
) -> tuple[Path, Path, Path, Path, str]:
    storage = base / f"{label}_storage"
    home = base / f"{label}_home"
    worktree = base / f"{label}_client"
    home.mkdir(parents=True, exist_ok=True)
    worktree.mkdir(parents=True, exist_ok=True)

    r_init = run_cmd([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt])
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}/{label}) failed: {r_init.stderr}")

    env_local = git_env(home, auth=False)
    for cmd in [
        [str(git_bin), "init", "--initial-branch=main", f"--object-format={fmt}"],
        [str(git_bin), "config", "user.name", "FrankenGit Test"],
        [str(git_bin), "config", "user.email", "test@frankengit.invalid"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"git init failed: {res.stderr}")
    (worktree / "README.md").write_text(f"seed {fmt} {label}\n", encoding="utf-8")
    for cmd in [
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", "initial seed"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"git commit failed: {res.stderr}")
    seed_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env_local).stdout.strip()

    r_imp = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"seed-{fmt}-{label}",
            str(worktree),
        ]
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import ({fmt}/{label}) failed: {r_imp.stderr}")

    token_file = base / f"{label}_token"
    token_file.write_text(f"{BEARER_TOKEN}\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    return storage, home, worktree, token_file, seed_oid


def start_traced_server(
    fg_bin: Path,
    storage: Path,
    creds: Path,
    stop_file: Path,
    stderr_log: Path,
    trace_log: Path,
    *,
    capture_payloads: bool,
    inject_wal_sync_eio: bool = False,
    inject_wal_sync_eio_when: int | None = None,
) -> tuple[subprocess.Popen[str], Any, str]:
    strace_cmd = [
        "strace",
        "-f",
        "-y",
        "-o",
        str(trace_log),
    ]
    if capture_payloads:
        strace_cmd.extend(["-x", "-s", "1048576"])
    else:
        strace_cmd.extend(["-s", "0"])
    if inject_wal_sync_eio:
        when_n = 1 if inject_wal_sync_eio_when is None else inject_wal_sync_eio_when
        strace_cmd.extend(
            [
                "-P",
                str(storage / "authority.fsqlite"),
                "-P",
                str(storage / "authority.fsqlite-wal"),
                "-e",
                "trace=pwrite64,write,fsync,fdatasync",
                "-e",
                f"inject=fsync,fdatasync:error=EIO:when={when_n}",
            ]
        )
    else:
        strace_cmd.extend(
            [
                "-P",
                str(storage / "authority.fsqlite"),
                "-P",
                str(storage / "authority.fsqlite-wal"),
                "-P",
                str(storage / "authority.fsqlite-wal-cert"),
                "-P",
                str(storage / "authority.fsqlite-wal-cert-head"),
                "-e",
                "trace=pwrite64,write,fsync,fdatasync,ftruncate",
            ]
        )

    argv = strace_cmd + [
        "--",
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
        "--combiner-window-mode",
        "static",
    ]
    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
        start_new_session=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline()
    if not ready:
        stderr_fh.close()
        raise RuntimeError(
            f"traced fg serve-http failed to start: {stderr_log.read_text(errors='replace')}"
        )
    ready_s = ready.strip()
    if ready_s.startswith("{"):
        url = str(json.loads(ready_s)["url"])
    else:
        # Handle key=value / plain "listening on http://..." or "http://..." readiness lines.
        m_url = re.search(r"(https?://\S+)", ready_s)
        if not m_url:
            stderr_fh.close()
            raise RuntimeError(f"unrecognized serve-http ready line: {ready_s!r}")
        url = m_url.group(1)
    return proc, stderr_fh, url


def stop_server(
    proc: subprocess.Popen[str],
    stderr_fh: Any,
    stop_file: Path,
    *,
    hard_kill: bool = False,
) -> int:
    try:
        if hard_kill:
            # SIGKILL the entire process group (traced fg + strace) so no
            # shutdown checkpoint runs and committed frames stay in the WAL.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return proc.wait(timeout=15)
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            return proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            return proc.wait(timeout=15)
    finally:
        if proc.poll() is None:
            proc.kill()
        stderr_fh.close()


def read_refs_from_store(fg_bin: Path, storage: Path) -> tuple[int, dict[str, str], str]:
    res = run_cmd([str(fg_bin), "at", str(storage), TENANT_ID, REPO_ID, "latest", "refs"])
    if res.returncode != 0:
        return res.returncode, {}, res.stderr.strip()
    refs: dict[str, str] = {}
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if " -> " in line:
            lhs, rhs = line.split(" -> ", 1)
            ref_name = lhs.strip()
            target = rhs.strip().split()[0]
            if ref_name.startswith("refs/"):
                refs[ref_name] = target
                continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            parts = line.split()
            if len(parts) >= 2 and parts[0].startswith("refs/"):
                refs[parts[0]] = parts[1]
            elif len(parts) >= 2 and parts[1].startswith("refs/"):
                refs[parts[1]] = parts[0]
            continue
        if isinstance(obj, dict):
            if "refs" in obj and isinstance(obj["refs"], list):
                for entry in obj["refs"]:
                    if isinstance(entry, dict) and "name" in entry and "target" in entry:
                        refs[str(entry["name"])] = str(entry["target"])
                    elif isinstance(entry, dict) and "ref_name" in entry and "oid" in entry:
                        refs[str(entry["ref_name"])] = str(entry["oid"])
            elif "refs" in obj and isinstance(obj["refs"], dict):
                for k, v in obj["refs"].items():
                    refs[str(k)] = str(v)
    return 0, refs, res.stdout.strip()


def check_doctor_and_refs(
    fg_bin: Path, storage: Path, valid_main_oids: set[str]
) -> tuple[bool, str]:
    # Open the store normally first so WAL recovery runs cleanly after a power cut
    # (fg doctor uses strictly read-only open and refuses unrecovered WAL sidecars).
    rc, refs, raw = read_refs_from_store(fg_bin, storage)
    if rc != 0:
        first_err = (raw.splitlines() or [""])[0][:80]
        return False, f"at_refs_exit={rc}({first_err})"
    main_oid = refs.get("refs/heads/main")
    if main_oid is None:
        return False, "missing_refs_heads_main"
    if main_oid not in valid_main_oids:
        return False, f"unexpected_main={main_oid[:12]}"
    doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID])
    if doc.returncode != 0:
        first_err = (doc.stderr.strip().splitlines() or [""])[0][:80]
        return False, f"doctor_exit={doc.returncode}({first_err})"
    return True, f"ok(oid={main_oid[:12]})"


def push_commits(
    git_bin: Path,
    worktree: Path,
    home: Path,
    url: str,
    count: int,
    *,
    prefix: str,
    payload_bytes: int = 256,
    push_each: bool = True,
    branch: str = "main",
) -> list[str]:
    env_local = git_env(home, auth=False)
    env_auth = git_env(home, auth=True)
    oids: list[str] = []
    for i in range(count):
        fname = worktree / f"{prefix}_{i:04d}.txt"
        body = (f"{prefix}-{i}-" + hashlib.sha256(f"{prefix}-{i}".encode()).hexdigest()) * (
            max(1, payload_bytes // 64)
        )
        fname.write_text(body[:payload_bytes] + "\n", encoding="utf-8")
        r_add = run_cmd([str(git_bin), "add", fname.name], cwd=worktree, env=env_local)
        if r_add.returncode != 0:
            raise RuntimeError(f"git add failed: {r_add.stderr}")
        r_cm = run_cmd(
            [str(git_bin), "commit", "-q", "-m", f"{prefix} commit {i}"],
            cwd=worktree,
            env=env_local,
        )
        if r_cm.returncode != 0:
            raise RuntimeError(f"git commit failed: {r_cm.stderr}")
        oid = run_cmd(
            [str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env_local
        ).stdout.strip()
        oids.append(oid)
        if push_each:
            r_push = run_cmd(
                [str(git_bin), "push", "-q", url, f"HEAD:refs/heads/{branch}"],
                cwd=worktree,
                env=env_auth,
            )
            if r_push.returncode != 0:
                raise RuntimeError(f"git push #{i} failed: {r_push.stderr}")
    if not push_each:
        r_push = run_cmd(
            [str(git_bin), "push", "-q", url, f"HEAD:refs/heads/{branch}"],
            cwd=worktree,
            env=env_auth,
        )
        if r_push.returncode != 0:
            raise RuntimeError(f"batch git push failed: {r_push.stderr}")
    return oids


def run_traced_cmd(
    argv: list[str], storage: Path, trace_log: Path
) -> subprocess.CompletedProcess[str]:
    strace_argv = [
        "strace",
        "-f",
        "-y",
        "-x",
        "-s",
        "1048576",
        "-P",
        str(storage / "authority.fsqlite"),
        "-P",
        str(storage / "authority.fsqlite-wal"),
        "-P",
        str(storage / "authority.fsqlite-wal-cert"),
        "-P",
        str(storage / "authority.fsqlite-wal-cert-head"),
        "-e",
        "trace=pwrite64,write,fsync,fdatasync,ftruncate",
        "-o",
        str(trace_log),
        "--",
    ] + argv
    return run_cmd(strace_argv)


def apply_events_to_state(
    events: list[dict[str, Any]],
    mem: dict[str, bytearray],
    durable: dict[str, bytes],
) -> None:
    for ev in events:
        kind = ev["kind"]
        fname = ev.get("file")
        if kind == "pwrite":
            off = ev["offset"]
            data = ev["data"]
            buf = mem[fname]
            end = off + len(data)
            if len(buf) < end:
                buf.extend(b"\x00" * (end - len(buf)))
            buf[off:end] = data
        elif kind == "ftruncate":
            buf = mem[fname]
            sz = ev["size"]
            if len(buf) > sz:
                del buf[sz:]
            elif len(buf) < sz:
                buf.extend(b"\x00" * (sz - len(buf)))
        elif kind == "sync" and ev["ret"] == 0:
            durable[fname] = bytes(mem[fname])


def run_power_cut_generator(
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    fmt: str,
    label: str,
    *,
    num_states: int,
    expect_safe: bool,
    log_step: Any,
) -> dict[str, Any]:
    t0 = time.monotonic()
    storage = work_dir / f"{label}_storage"
    home = work_dir / f"{label}_home"
    worktree = work_dir / f"{label}_client"
    home.mkdir(parents=True, exist_ok=True)
    worktree.mkdir(parents=True, exist_ok=True)

    tracked_names = (
        "authority.fsqlite",
        "authority.fsqlite-wal",
        "authority.fsqlite-wal-cert",
        "authority.fsqlite-wal-cert-head",
    )
    mem = {k: bytearray() for k in tracked_names}
    durable = {k: b"" for k in tracked_names}

    # Trace fg init from empty storage so durable["authority.fsqlite-wal"]
    # reflects ONLY real OS fsync/fdatasync calls since repository creation.
    init_trace = work_dir / f"{label}_init_trace.log"
    r_init = run_traced_cmd(
        [str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt],
        storage,
        init_trace,
    )
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init ({fmt}/{label}) failed: {r_init.stderr}")
    apply_events_to_state(parse_trace_with_payloads(init_trace, storage), mem, durable)

    env_local = git_env(home, auth=False)
    for cmd in [
        [str(git_bin), "init", "--initial-branch=main", f"--object-format={fmt}"],
        [str(git_bin), "config", "user.name", "FrankenGit Test"],
        [str(git_bin), "config", "user.email", "test@frankengit.invalid"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"git init failed: {res.stderr}")
    (worktree / "README.md").write_text(f"seed {fmt} {label}\n", encoding="utf-8")
    for cmd in [
        [str(git_bin), "add", "README.md"],
        [str(git_bin), "commit", "-q", "-m", "initial seed"],
    ]:
        res = run_cmd(cmd, cwd=worktree, env=env_local)
        if res.returncode != 0:
            raise RuntimeError(f"git commit failed: {res.stderr}")
    seed_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=worktree, env=env_local).stdout.strip()

    imp_trace = work_dir / f"{label}_import_trace.log"
    r_imp = run_traced_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_ID,
            f"seed-{fmt}-{label}",
            str(worktree),
        ],
        storage,
        imp_trace,
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import ({fmt}/{label}) failed: {r_imp.stderr}")
    apply_events_to_state(parse_trace_with_payloads(imp_trace, storage), mem, durable)

    creds = work_dir / f"{label}_token"
    creds.write_text(f"{BEARER_TOKEN}\n", encoding="utf-8")
    os.chmod(creds, 0o600)

    stop_file = work_dir / f"{label}_stop"
    stderr_log = work_dir / f"{label}_stderr.log"
    trace_log = work_dir / f"{label}_trace.log"
    proc, stderr_fh, url = start_traced_server(
        fg_bin,
        storage,
        creds,
        stop_file,
        stderr_log,
        trace_log,
        capture_payloads=True,
    )
    acked_oids = [seed_oid]
    try:
        pushed = push_commits(
            git_bin, worktree, home, url, 6, prefix=f"cut_{label}", payload_bytes=4096
        )
        acked_oids.extend(pushed)
        # Also push a second branch so multiple refs exist in the store.
        r_rel = run_cmd(
            [str(git_bin), "push", "-q", url, "HEAD:refs/heads/release"],
            cwd=worktree,
            env=git_env(home, auth=True),
        )
        if r_rel.returncode != 0:
            raise RuntimeError(f"release branch push failed: {r_rel.stderr}")
    finally:
        exit_rc = stop_server(proc, stderr_fh, stop_file)

    if exit_rc != 0:
        raise RuntimeError(
            f"serve-http ({label}) exited {exit_rc}: {stderr_log.read_text(errors='replace')}"
        )

    events = parse_trace_with_payloads(trace_log, storage)

    first_db_write_idx: int | None = None
    last_wal_write_before_db: int | None = None
    wal_synced_after_writes_before_db = False
    db_writes_in_checkpoint: list[tuple[int, bytes]] = []
    db_base_before_checkpoint: bytes | None = None
    wal_durable_before_checkpoint: bytes | None = None
    cert_durable_before_checkpoint: bytes | None = None
    cert_head_durable_before_checkpoint: bytes | None = None
    db_synced_after_writes = False
    checkpoint_done = False

    for idx, ev in enumerate(events):
        kind = ev["kind"]
        fname = ev.get("file")
        if kind == "pwrite":
            off = ev["offset"]
            data = ev["data"]
            if fname == "authority.fsqlite":
                if first_db_write_idx is None:
                    first_db_write_idx = idx
                    db_base_before_checkpoint = bytes(mem["authority.fsqlite"])
                    wal_durable_before_checkpoint = durable["authority.fsqlite-wal"]
                    cert_durable_before_checkpoint = durable["authority.fsqlite-wal-cert"]
                    cert_head_durable_before_checkpoint = durable[
                        "authority.fsqlite-wal-cert-head"
                    ]
                    if last_wal_write_before_db is not None:
                        wal_synced_after_writes_before_db = any(
                            e["kind"] == "sync"
                            and e["file"] == "authority.fsqlite-wal"
                            and e["ret"] == 0
                            for e in events[last_wal_write_before_db + 1 : first_db_write_idx]
                        )
                if not checkpoint_done:
                    db_writes_in_checkpoint.append((off, data))
            elif fname == "authority.fsqlite-wal" and first_db_write_idx is None:
                last_wal_write_before_db = idx
            buf = mem[fname]
            end = off + len(data)
            if len(buf) < end:
                buf.extend(b"\x00" * (end - len(buf)))
            buf[off:end] = data
        elif kind == "ftruncate":
            buf = mem[fname]
            sz = ev["size"]
            if len(buf) > sz:
                del buf[sz:]
            elif len(buf) < sz:
                buf.extend(b"\x00" * (sz - len(buf)))
        elif kind == "sync" and ev["ret"] == 0:
            durable[fname] = bytes(mem[fname])
            if fname == "authority.fsqlite" and first_db_write_idx is not None:
                db_synced_after_writes = True
                checkpoint_done = True

    # Self-check: replayed final bytes must match disk byte-for-byte.
    for fname in ("authority.fsqlite", "authority.fsqlite-wal"):
        disk_bytes = (storage / fname).read_bytes()
        if bytes(mem[fname]) != disk_bytes:
            raise RuntimeError(
                f"trace replay mismatch on {fname} ({label}): "
                f"replay={len(mem[fname])}B disk={len(disk_bytes)}B"
            )

    if first_db_write_idx is None or db_base_before_checkpoint is None:
        raise RuntimeError(f"no checkpoint DB page writes observed in {label}")
    if wal_durable_before_checkpoint is None:
        raise RuntimeError(f"missing durable WAL snapshot in {label}")

    # Group checkpoint writes by page offset, preserving write order for subset selection.
    # Keep distinct page-write steps (each 4096-byte page write).
    page_writes = list(db_writes_in_checkpoint)
    if len(page_writes) < 2:
        raise RuntimeError(f"expected >= 2 checkpoint DB writes, got {len(page_writes)}")

    rng = random.Random(20261222 if fmt == "sha1" else 20261223)
    subsets: list[list[int]] = []
    n_writes = len(page_writes)
    # Deterministic edge subsets + random ~50% subsets.
    subsets.append([0])
    subsets.append(list(range(0, n_writes, 2)))
    subsets.append(list(range(1, n_writes, 2)))
    subsets.append(list(range(1, n_writes)))  # all except page 0
    while len(subsets) < num_states:
        k = rng.randint(1, n_writes - 1)
        picks = sorted(rng.sample(range(n_writes), k))
        subsets.append(picks)

    valid_oids = set(acked_oids)
    opened_ok = 0
    failed_states: list[str] = []
    states_root = work_dir / f"{label}_states"
    states_root.mkdir(parents=True, exist_ok=True)

    for s_idx, picks in enumerate(subsets):
        cut_store = states_root / f"state_{s_idx:02d}"
        shutil.copytree(storage, cut_store)
        db_buf = bytearray(db_base_before_checkpoint)
        for p_idx in picks:
            off, data = page_writes[p_idx]
            end = off + len(data)
            if len(db_buf) < end:
                db_buf.extend(b"\x00" * (end - len(db_buf)))
            db_buf[off:end] = data
        (cut_store / "authority.fsqlite").write_bytes(bytes(db_buf))
        (cut_store / "authority.fsqlite-wal").write_bytes(wal_durable_before_checkpoint)
        for stale in ("authority.fsqlite-shm", "authority.fsqlite.fsqlite-shm"):
            sf = cut_store / stale
            if sf.exists():
                sf.unlink()
        if cert_durable_before_checkpoint:
            (cut_store / "authority.fsqlite-wal-cert").write_bytes(
                cert_durable_before_checkpoint
            )
        elif (cut_store / "authority.fsqlite-wal-cert").exists():
            (cut_store / "authority.fsqlite-wal-cert").unlink()
        if cert_head_durable_before_checkpoint:
            (cut_store / "authority.fsqlite-wal-cert-head").write_bytes(
                cert_head_durable_before_checkpoint
            )
        elif (cut_store / "authority.fsqlite-wal-cert-head").exists():
            (cut_store / "authority.fsqlite-wal-cert-head").unlink()

        ok, detail = check_doctor_and_refs(fg_bin, cut_store, valid_oids)
        if ok:
            opened_ok += 1
        else:
            failed_states.append(f"state_{s_idx:02d}:{detail}")
        shutil.rmtree(cut_store)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    log_step(
        fmt,
        f"power_cut_generator_{label}",
        f"states={num_states},page_writes={n_writes},wal_durable_bytes={len(wal_durable_before_checkpoint)}",
        "all_open_with_wal_sync_before_db_write" if expect_safe else "unsynced_wal_produces_unreadable_states",
        f"opened_ok={opened_ok}/{num_states},wal_synced_before_db={wal_synced_after_writes_before_db},db_synced_after={db_synced_after_writes}",
        0 if ((opened_ok == num_states and wal_synced_after_writes_before_db) if expect_safe else (not wal_synced_after_writes_before_db and opened_ok < num_states)) else 1,
        elapsed_ms,
    )

    if expect_safe:
        if not wal_synced_after_writes_before_db:
            raise RuntimeError(f"[{fmt}/{label}] WAL was NOT synced before first DB page write!")
        if not db_synced_after_writes:
            raise RuntimeError(f"[{fmt}/{label}] DB was NOT synced after checkpoint writes!")
        if opened_ok != num_states:
            raise RuntimeError(
                f"[{fmt}/{label}] only {opened_ok}/{num_states} power-cut states opened cleanly: {failed_states[:5]}"
            )
    else:
        if wal_synced_after_writes_before_db:
            raise RuntimeError(f"[{fmt}/{label}] negative control unexpectedly synced WAL before DB write")
        if opened_ok == num_states:
            raise RuntimeError(f"[{fmt}/{label}] negative control unexpectedly opened all {num_states} states")

    return {
        "format": fmt,
        "label": label,
        "checkpoint_page_writes": n_writes,
        "wal_durable_bytes_before_first_db_write": len(wal_durable_before_checkpoint),
        "wal_synced_before_first_db_write": wal_synced_after_writes_before_db,
        "db_synced_after_writes": db_synced_after_writes,
        "states_tested": num_states,
        "states_opened_ok": opened_ok,
        "states_failed": len(failed_states),
        "sample_failures": failed_states[:5],
    }


def run_background_checkpoint_order_check(
    fg_bin: Path, git_bin: Path, work_dir: Path, fmt: str, log_step: Any
) -> dict[str, Any]:
    """Push enough commits through a live `fg serve-http` to trigger fsqlite's
    automatic background WAL checkpoint BEFORE touching `--stop-file`, then
    assert WAL fsync occurred strictly after the preceding WAL write and
    strictly before the first background checkpoint DB page write."""
    t0 = time.monotonic()
    label = f"bg_{fmt}"
    storage, home, worktree, creds, _ = init_and_seed_repo(
        fg_bin, git_bin, work_dir, fmt, label
    )
    stop_file = work_dir / f"{label}_stop"
    stderr_log = work_dir / f"{label}_stderr.log"
    trace_log = work_dir / f"{label}_trace.log"

    proc, stderr_fh, url = start_traced_server(
        fg_bin,
        storage,
        creds,
        stop_file,
        stderr_log,
        trace_log,
        capture_payloads=False,
    )
    pushes_done = 0
    bg_triggered = False
    try:
        # Push batches until authority.fsqlite receives a live checkpoint pwrite64
        # while the server is still running (crossing wal_autocheckpoint = 1000 frames).
        for batch in range(1, 200):
            push_commits(
                git_bin,
                worktree,
                home,
                url,
                1,
                prefix=f"bg_{fmt}_{batch}",
                payload_bytes=2048,
                push_each=True,
            )
            pushes_done += 1
            if batch % 5 == 0 and trace_log.is_file():
                evs = parse_trace_order_only(trace_log, storage)
                if any(
                    e["kind"] == "pwrite" and e["file"] == "authority.fsqlite"
                    for e in evs
                ):
                    bg_triggered = True
                    break
    finally:
        # Hard-kill BEFORE touching stop-file so shutdown checkpoint never runs
        # and every DB write in trace_log is strictly from background checkpoint.
        stop_server(proc, stderr_fh, stop_file, hard_kill=True)

    events = parse_trace_order_only(trace_log, storage)
    first_db_idx = next(
        (
            i
            for i, e in enumerate(events)
            if e["kind"] == "pwrite" and e["file"] == "authority.fsqlite"
        ),
        None,
    )
    if not bg_triggered or first_db_idx is None:
        raise RuntimeError(
            f"[{fmt}] background auto-checkpoint did not fire within {pushes_done} pushes"
        )
    last_wal_write_idx = max(
        (
            i
            for i in range(first_db_idx)
            if events[i]["kind"] == "pwrite" and events[i]["file"] == "authority.fsqlite-wal"
        ),
        default=None,
    )
    if last_wal_write_idx is None:
        raise RuntimeError(f"[{fmt}] no WAL write before background checkpoint DB write")
    wal_synced_before_db = any(
        e["kind"] == "sync" and e["file"] == "authority.fsqlite-wal" and e["ret"] == 0
        for e in events[last_wal_write_idx + 1 : first_db_idx]
    )
    db_synced_after = any(
        e["kind"] == "sync" and e["file"] == "authority.fsqlite" and e["ret"] == 0
        for e in events[first_db_idx + 1 :]
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    log_step(
        fmt,
        "background_checkpoint_sync_order",
        f"pushes_until_bg_ckpt={pushes_done}",
        "wal_synced_before_first_bg_db_write=True",
        f"wal_synced_before_db={wal_synced_before_db},db_synced_after={db_synced_after}",
        0 if (wal_synced_before_db and db_synced_after) else 1,
        elapsed_ms,
    )
    if not wal_synced_before_db or not db_synced_after:
        raise RuntimeError(
            f"[{fmt}] background checkpoint sync order failed: "
            f"wal_synced={wal_synced_before_db} db_synced={db_synced_after}"
        )
    return {
        "format": fmt,
        "pushes_until_bg_checkpoint": pushes_done,
        "wal_synced_before_first_db_write": wal_synced_before_db,
        "db_synced_after_writes": db_synced_after,
    }


def judge_wal_sync_before_db_writes(
    events: list[dict[str, Any]],
) -> tuple[int, int, list[str]]:
    """Verify universal checkpoint safety invariant on a kernel syscall trace:
    no page of `authority.fsqlite` is written while `authority.fsqlite-wal` has
    bytes not covered by a successful (ret == 0) fsync/fdatasync."""
    wal_dirty = False
    db_writes = 0
    bad_db_writes = 0
    injected_files: list[str] = []
    for e in events:
        if e["kind"] == "pwrite" and e["file"] == "authority.fsqlite-wal":
            wal_dirty = True
        elif e["kind"] == "sync" and e["file"] == "authority.fsqlite-wal":
            if e["ret"] == 0:
                wal_dirty = False
            else:
                wal_dirty = True
        elif e["kind"] == "pwrite" and e["file"] == "authority.fsqlite":
            db_writes += 1
            if wal_dirty:
                bad_db_writes += 1
        if e["kind"] == "sync" and e.get("injected"):
            injected_files.append(str(e["file"]))
    return db_writes, bad_db_writes, injected_files


def run_sync_failure_and_retry_check(
    fg_bin: Path, git_bin: Path, work_dir: Path, fmt: str, log_step: Any
) -> dict[str, Any]:
    """AC 3: Stage uncheckpointed pushes in the WAL, sweep injected EIO across
    sequential sync positions (`when=1..=16`) so builds that also fsync the WAL
    on each push still deterministically hit the shutdown checkpoint's WAL sync,
    verify zero DB writes on an unsynced WAL in EVERY run, require a run where
    the failed WAL sync stops the checkpoint before writing any DB page (leaving
    the DB byte-identical), and verify clean retry recovery after every run."""
    t0 = time.monotonic()
    label = f"eio_{fmt}"
    base_storage, base_home, base_worktree, base_creds, seed_oid = init_and_seed_repo(
        fg_bin, git_bin, work_dir, fmt, f"{label}_base"
    )

    # Stage 3 pushes into the WAL and hard-kill so they remain uncheckpointed.
    stop1 = work_dir / f"{label}_stop1"
    stderr1 = work_dir / f"{label}_stderr1.log"
    trace1 = work_dir / f"{label}_trace1.log"
    proc1, fh1, url1 = start_traced_server(
        fg_bin, base_storage, base_creds, stop1, stderr1, trace1, capture_payloads=False
    )
    try:
        pushed = push_commits(
            git_bin, base_worktree, base_home, url1, 3, prefix=f"eio_{fmt}", payload_bytes=2048
        )
    finally:
        stop_server(proc1, fh1, stop1, hard_kill=True)
    base_latest_oid = pushed[-1]
    base_db_before = (base_storage / "authority.fsqlite").read_bytes()
    base_db_sha_before = hashlib.sha256(base_db_before).hexdigest()

    max_when = 16
    runs_checked = 0
    total_unsynced_db_writes = 0
    checkpoint_hit: dict[str, Any] | None = None

    for fail_when in range(1, max_when + 1):
        runs_checked += 1
        trial_dir = work_dir / f"{label}_w{fail_when:02d}"
        trial_dir.mkdir(parents=True, exist_ok=True)
        storage = trial_dir / "storage"
        worktree = trial_dir / "worktree"
        shutil.copytree(base_storage, storage)
        shutil.copytree(base_worktree, worktree)

        db_path = storage / "authority.fsqlite"
        db_before = db_path.read_bytes()
        stop2 = trial_dir / "stop2"
        stderr2 = trial_dir / "stderr2.log"
        trace2 = trial_dir / "trace2.log"
        proc2, fh2, url2 = start_traced_server(
            fg_bin,
            storage,
            base_creds,
            stop2,
            stderr2,
            trace2,
            capture_payloads=False,
            inject_wal_sync_eio=True,
            inject_wal_sync_eio_when=fail_when,
        )
        pushed2: list[str] = []
        try:
            try:
                pushed2 = push_commits(
                    git_bin,
                    worktree,
                    base_home,
                    url2,
                    1,
                    prefix=f"eio2_{fmt}_w{fail_when}",
                    payload_bytes=2048,
                )
            except RuntimeError:
                # If EIO hit the push's own WAL commit sync, the push may refuse/ambiguate.
                pushed2 = []
        finally:
            eio_exit = stop_server(proc2, fh2, stop2, hard_kill=False)

        eio_events = parse_trace_order_only(trace2, storage)
        db_writes_during_eio, bad_db_writes, injected_files = judge_wal_sync_before_db_writes(
            eio_events
        )
        total_unsynced_db_writes += bad_db_writes
        db_after_eio = db_path.read_bytes()
        db_unchanged = db_after_eio == db_before

        if bad_db_writes != 0:
            raise RuntimeError(
                f"[{fmt}] AC 3 invariant violation at when={fail_when}: "
                f"db_writes_with_unsynced_wal={bad_db_writes} (injected={injected_files})"
            )

        # Verify repository refs remain readable and coherent immediately after the fault.
        rc_mid, refs_mid, raw_mid = read_refs_from_store(fg_bin, storage)
        client_head = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=worktree).stdout.strip()
        allowed_mid = {pushed2[-1]} if pushed2 else {base_latest_oid, client_head}
        if rc_mid != 0 or refs_mid.get("refs/heads/main") not in allowed_mid:
            raise RuntimeError(
                f"[{fmt}] AC 3 incoherent store after fault when={fail_when}: "
                f"rc={rc_mid} main={refs_mid.get('refs/heads/main')} allowed={allowed_mid} raw={raw_mid[:200]}"
            )
        # Re-align client worktree to the store's observed main tip before clean retry push.
        if refs_mid.get("refs/heads/main") == base_latest_oid and client_head != base_latest_oid:
            run_cmd([str(git_bin), "reset", "--hard", base_latest_oid], cwd=worktree)

        # Retry cleanly without fault injection (1 push + clean stop triggers checkpoint retry).
        stop3 = trial_dir / "stop3"
        stderr3 = trial_dir / "stderr3.log"
        trace3 = trial_dir / "trace3.log"
        proc3, fh3, url3 = start_traced_server(
            fg_bin, storage, base_creds, stop3, stderr3, trace3, capture_payloads=False
        )
        try:
            pushed3 = push_commits(
                git_bin,
                worktree,
                base_home,
                url3,
                1,
                prefix=f"eio3_{fmt}_w{fail_when}",
                payload_bytes=2048,
            )
            latest_oid = pushed3[-1]
        finally:
            retry_exit = stop_server(proc3, fh3, stop3, hard_kill=False)

        retry_events = parse_trace_order_only(trace3, storage)
        retry_db_writes, retry_bad, _ = judge_wal_sync_before_db_writes(retry_events)
        retry_wal_syncs = sum(
            1
            for e in retry_events
            if e["kind"] == "sync" and e["file"] == "authority.fsqlite-wal" and e["ret"] == 0
        )
        ok_after_retry, detail_after = check_doctor_and_refs(fg_bin, storage, {latest_oid})
        if retry_exit != 0 or retry_bad != 0 or retry_db_writes <= 0 or not ok_after_retry:
            raise RuntimeError(
                f"[{fmt}] AC 3 clean retry failed at when={fail_when}: "
                f"retry_exit={retry_exit} retry_bad={retry_bad} "
                f"retry_db_writes={retry_db_writes} after={detail_after}"
            )

        # Did this injected WAL sync stop the shutdown checkpoint before any DB write?
        if (
            "authority.fsqlite-wal" in injected_files
            and db_writes_during_eio == 0
            and db_unchanged
            and eio_exit != 0
        ):
            checkpoint_hit = {
                "format": fmt,
                "runs_checked": runs_checked,
                "checkpoint_hit_when": fail_when,
                "total_unsynced_db_writes": total_unsynced_db_writes,
                "injected_wal_sync_eio": True,
                "eio_server_exit": eio_exit,
                "db_writes_during_eio": db_writes_during_eio,
                "db_unchanged_after_eio": db_unchanged,
                "retry_server_exit": retry_exit,
                "retry_wal_syncs": retry_wal_syncs,
                "retry_db_writes": retry_db_writes,
                "recovered_latest_commit": ok_after_retry,
                "detail_after": detail_after,
            }
            break

        # If we already passed the checkpoint (injected on DB sync or no injection triggered),
        # stop sweeping further; missing a checkpoint WAL sync hit will fail below.
        if not injected_files:
            break

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    passed = checkpoint_hit is not None and total_unsynced_db_writes == 0
    actual_desc = (
        f"runs={runs_checked},hit_when={checkpoint_hit['checkpoint_hit_when']},"
        f"eio_exit={checkpoint_hit['eio_server_exit']},db_writes_eio=0,"
        f"db_unchanged=True,unsynced_db_writes=0,retry_exit=0,"
        f"retry_wal_syncs={checkpoint_hit['retry_wal_syncs']},"
        f"retry_db_writes={checkpoint_hit['retry_db_writes']},"
        f"after={checkpoint_hit['detail_after']}"
        if checkpoint_hit is not None
        else f"runs={runs_checked},checkpoint_hit=None,unsynced_db_writes={total_unsynced_db_writes}"
    )
    log_step(
        fmt,
        "checkpoint_wal_sync_eio_and_retry",
        f"db_sha_before={base_db_sha_before[:12]}",
        "checkpoint_wal_eio_hit=True,db_writes_during_eio=0,db_unchanged=True,unsynced_db_writes=0,retry_ok=True",
        actual_desc,
        0 if passed else 1,
        elapsed_ms,
    )
    if checkpoint_hit is None:
        raise RuntimeError(
            f"[{fmt}] AC 3 EIO/retry check failed: no fault in when=1..={runs_checked} "
            f"hit a checkpoint-stopping WAL sync EIO (unsynced_db_writes={total_unsynced_db_writes})"
        )
    return {k: v for k, v in checkpoint_hit.items() if k != "detail_after"}


def run_upgrade_compat_check(
    old_fg: Path, new_fg: Path, git_bin: Path, work_dir: Path, fmt: str, log_step: Any
) -> dict[str, Any]:
    """AC 5: Verify 0.4.10 -> 0.4.13 forward upgrade succeeds and probe
    0.4.13 -> 0.4.10 reverse open (clean closed store and active WAL store)."""
    t0 = time.monotonic()
    # 1. Forward: written by old_fg (0.4.10), opened & pushed by new_fg (0.4.13).
    f_storage, f_home, f_wt, f_creds, _ = init_and_seed_repo(
        old_fg, git_bin, work_dir, fmt, f"fwd_{fmt}"
    )
    stop1 = work_dir / f"fwd_{fmt}_stop1"
    stderr1 = work_dir / f"fwd_{fmt}_stderr1.log"
    trace1 = work_dir / f"fwd_{fmt}_trace1.log"
    p1, fh1, url1 = start_traced_server(
        old_fg, f_storage, f_creds, stop1, stderr1, trace1, capture_payloads=False
    )
    try:
        old_oids = push_commits(
            git_bin, f_wt, f_home, url1, 2, prefix=f"old_{fmt}", payload_bytes=1024
        )
    finally:
        stop_server(p1, fh1, stop1)

    fwd_open_ok, fwd_detail = check_doctor_and_refs(new_fg, f_storage, {old_oids[-1]})
    if not fwd_open_ok:
        raise RuntimeError(f"[{fmt}] 0.4.10 -> 0.4.13 open failed: {fwd_detail}")

    stop2 = work_dir / f"fwd_{fmt}_stop2"
    stderr2 = work_dir / f"fwd_{fmt}_stderr2.log"
    trace2 = work_dir / f"fwd_{fmt}_trace2.log"
    p2, fh2, url2 = start_traced_server(
        new_fg, f_storage, f_creds, stop2, stderr2, trace2, capture_payloads=False
    )
    try:
        new_oids = push_commits(
            git_bin, f_wt, f_home, url2, 2, prefix=f"upgraded_{fmt}", payload_bytes=1024
        )
    finally:
        stop_server(p2, fh2, stop2)

    fwd_after_push_ok, fwd_after_detail = check_doctor_and_refs(
        new_fg, f_storage, {new_oids[-1]}
    )
    if not fwd_after_push_ok:
        raise RuntimeError(
            f"[{fmt}] 0.4.10 -> 0.4.13 push-after-upgrade failed: {fwd_after_detail}"
        )

    # 2. Reverse: written by new_fg (0.4.13), probed by old_fg (0.4.10).
    r_storage, r_home, r_wt, r_creds, _ = init_and_seed_repo(
        new_fg, git_bin, work_dir, fmt, f"rev_{fmt}"
    )
    stop3 = work_dir / f"rev_{fmt}_stop"
    stderr3 = work_dir / f"rev_{fmt}_stderr.log"
    trace3 = work_dir / f"rev_{fmt}_trace.log"
    p3, fh3, url3 = start_traced_server(
        new_fg, r_storage, r_creds, stop3, stderr3, trace3, capture_payloads=False
    )
    try:
        rev_oids = push_commits(
            git_bin, r_wt, r_home, url3, 2, prefix=f"new_{fmt}", payload_bytes=1024
        )
    finally:
        stop_server(p3, fh3, stop3)

    rev_doc = run_cmd([str(old_fg), "doctor", str(r_storage), TENANT_ID, REPO_ID])
    rev_rc, rev_refs, _ = read_refs_from_store(old_fg, r_storage)
    rev_open_ok = (
        rev_doc.returncode == 0
        and rev_rc == 0
        and rev_refs.get("refs/heads/main") == rev_oids[-1]
    )
    rev_stderr_summary = (rev_doc.stderr.strip().splitlines() or [""])[0][:160]

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    log_step(
        fmt,
        "store_upgrade_forward_and_reverse",
        "old=0.4.10,new=0.4.13",
        "forward_ok=True,reverse_observed",
        f"forward_open={fwd_open_ok},forward_push={fwd_after_push_ok},reverse_doctor_rc={rev_doc.returncode},reverse_refs_rc={rev_rc},reverse_ok={rev_open_ok}",
        0 if (fwd_open_ok and fwd_after_push_ok) else 1,
        elapsed_ms,
    )
    return {
        "format": fmt,
        "forward_0410_to_0413_open_ok": fwd_open_ok,
        "forward_0410_to_0413_push_ok": fwd_after_push_ok,
        "reverse_0413_to_0410_doctor_exit": rev_doc.returncode,
        "reverse_0413_to_0410_refs_exit": rev_rc,
        "reverse_0413_to_0410_open_ok": rev_open_ok,
        "reverse_0413_to_0410_stderr_head": rev_stderr_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--old-fg", type=Path, default=None)
    parser.add_argument("--git-oracle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--ndjson", required=True, type=Path)
    parser.add_argument("--states", type=int, default=24)
    parser.add_argument(
        "--only-negative-control",
        action="store_true",
        help="Run only the AC 1 negative control against --fg (used to test 0.4.10 directly).",
    )
    args = parser.parse_args()

    args.work.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson.parent.mkdir(parents=True, exist_ok=True)

    git_sha = run_cmd(["git", "rev-parse", "HEAD"]).stdout.strip() or "unknown"
    fg_digest = sha256_file(args.fg)
    old_fg_digest = sha256_file(args.old_fg) if args.old_fg else None
    records: list[dict[str, Any]] = []

    def log_step(
        fmt: str,
        step: str,
        inp: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "sha": git_sha,
            "fg_digest": fg_digest,
            "object_format": fmt,
            "step": step,
            "input": inp,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        records.append(rec)

    summary: dict[str, Any] = {
        "sha": git_sha,
        "fg_digest": fg_digest,
        "old_fg_digest": old_fg_digest,
        "formats": {},
    }

    try:
        for fmt in ("sha1", "sha256"):
            fmt_dir = args.work / fmt
            fmt_dir.mkdir(parents=True, exist_ok=True)
            if args.only_negative_control:
                neg = run_power_cut_generator(
                    args.fg,
                    args.git_oracle,
                    fmt_dir,
                    fmt,
                    f"neg0410_{fmt}",
                    num_states=args.states,
                    expect_safe=False,
                    log_step=log_step,
                )
                summary["formats"][fmt] = {"negative_control_0410": neg}
                continue

            fmt_summary: dict[str, Any] = {}
            fmt_summary["shutdown_power_cut"] = run_power_cut_generator(
                args.fg,
                args.git_oracle,
                fmt_dir,
                fmt,
                f"new0413_{fmt}",
                num_states=args.states,
                expect_safe=True,
                log_step=log_step,
            )
            fmt_summary["background_checkpoint"] = run_background_checkpoint_order_check(
                args.fg, args.git_oracle, fmt_dir, fmt, log_step
            )
            fmt_summary["wal_sync_eio_retry"] = run_sync_failure_and_retry_check(
                args.fg, args.git_oracle, fmt_dir, fmt, log_step
            )
            if args.old_fg is not None:
                fmt_summary["negative_control_0410"] = run_power_cut_generator(
                    args.old_fg,
                    args.git_oracle,
                    fmt_dir,
                    fmt,
                    f"neg0410_{fmt}",
                    num_states=args.states,
                    expect_safe=False,
                    log_step=log_step,
                )
                fmt_summary["upgrade_compatibility"] = run_upgrade_compat_check(
                    args.old_fg, args.fg, args.git_oracle, fmt_dir, fmt, log_step
                )
            summary["formats"][fmt] = fmt_summary
    finally:
        with args.ndjson.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # AC 8 self-check: no secret, repository ID, or tenant ID may appear in logs.
    for path in (args.ndjson, args.summary):
        blob = path.read_text(encoding="utf-8")
        for forbidden_name, forbidden_val in (
            ("bearer_token", BEARER_TOKEN),
            ("repository_id", REPO_ID),
            ("tenant_id", TENANT_ID),
            ("principal_id", PRINCIPAL_ID),
        ):
            if forbidden_val in blob:
                raise RuntimeError(f"AC 8 leak check failed: {forbidden_name} found in {path.name}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
