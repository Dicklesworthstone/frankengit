#!/usr/bin/env python3
"""Dual-hash (SHA-1 & SHA-256) live E2E verifier for frankengit-push-ack-before-durable-9kt0k.

Exercises ONLY the real `fg` binary, pinned stock Git, and real Linux `strace`:
  - AC 1: After an acknowledged push, a disk copy keeping ONLY synced files (and
    rolling back unsynced writes and unsynced `-shm` to the pre-push snapshot)
    opens at the pushed commit in both SHA-1 and SHA-256. The exact same test
    FAILS on `--before-fg` (the commit before the fix, where WAL receives 0 syncs).
  - AC 2: Same synced-only power-cut check for:
      (a) branch deletion (`git push origin :branch`),
      (b) PR approval (`POST /api/v1/pulls/1/reviews/approve`),
      (c) merge (`POST /api/v1/pulls/1/merge`),
      (d) token revocation (`fg agent-credential revoke` — revoked token stays
          rejected with HTTP 401 after power-cut reopen!),
      (e) `fg agent settle` (settlement ACK survives power-cut copy of both
          storage root and journal directory, verified by `fg agent recover`).
  - AC 4: Real `strace -e inject=fsync,fdatasync:error=EIO:when=1` on
    `authority.fsqlite-wal` at COMMIT returns HTTP 503 with `outcome_unknown: true`
    (never 200 OK, never 4xx refusal), the tainted connection is torn down, and
    retrying with the exact same `Idempotency-Key` produces ONE canonical decision.
  - AC 5: Permitted twin — random `kill -9` during concurrent pushes loses zero
    acknowledged pushes and leaves every interrupted branch atomically at old or
    new head, never a mixture.
  - AC 6: Alternating 1-commit push wall-time benchmark (`--before-fg` vs `--fg`,
    >= 40 alternating pushes per format + A/A control, raw samples saved),
    asserting median growth <= 10%.
  - AC 8: Per-step NDJSON with sha, fg_digest, object_format, input, expected,
    actual, exit_code, elapsed_ms; asserts zero leaks of secrets, tenant, repo,
    or principal IDs.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TENANT_ID = "11111111111111111111111111111111"
REPO_ID = "22222222222222222222222222222222"
PRINCIPAL_OWNER = "33333333333333333333333333333333"
PRINCIPAL_REVIEWER = "44444444444444444444444444444444"
PRINCIPAL_AGENT = "55555555555555555555555555555555"
TOKEN_OWNER = "a" * 64
TOKEN_REVIEWER = "b" * 64
EFFECT_JOURNAL_MAGIC = b"FGIT-EFFECT-JOURNAL\x00\x01"
EFFECT_JOURNAL_HEADER_LEN = len(EFFECT_JOURNAL_MAGIC) + 16 + 32 + 32 + 32


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def git_env(home: Path, *, token: str | None = None) -> dict[str, str]:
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
    if token is not None:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {token}"
    return env


def http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    token: str,
    *,
    body: bytes = b"",
    content_type: str | None = None,
    key: str | None = None,
    timeout: int = 30,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Authorization": f"Bearer {token}", "Host": f"{host}:{port}"}
    if content_type:
        headers["Content-Type"] = content_type
    if key:
        headers["Idempotency-Key"] = key
    if body or method == "POST":
        headers["Content-Length"] = str(len(body))
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, hdrs


def parse_multipart_bundle(content_type: str, raw: bytes) -> tuple[dict[str, Any], bytes]:
    boundary = None
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("boundary="):
            boundary = part.split("=", 1)[1].strip('"')
    if boundary is None:
        raise RuntimeError(f"missing boundary in {content_type!r}")
    delim = f"--{boundary}".encode("ascii")
    meta = None
    bundle = None
    for chunk in raw.split(delim)[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        head, _, payload = chunk.partition(b"\r\n\r\n")
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        head_s = head.decode("utf-8", errors="replace")
        if 'name="metadata"' in head_s:
            meta = json.loads(payload.decode("utf-8"))
        elif 'name="bundle"' in head_s:
            bundle = payload
    if meta is None or bundle is None:
        raise RuntimeError("incomplete multipart preparation response")
    return meta, bundle


def encode_multipart(
    command_form: str, bundle: bytes, boundary: str = "fg-dur-e2e-boundary"
) -> tuple[str, bytes]:
    parts = [
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="command"\r\n'
        f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        f"{command_form}\r\n".encode("utf-8"),
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="bundle"; filename="candidate.bundle"\r\n'
        f"Content-Type: application/x-git-bundle\r\n\r\n".encode("utf-8")
        + bundle
        + b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


class StepLogger:
    def __init__(self, ndjson_path: Path, sha: str, fg_digest: str) -> None:
        self.ndjson_path = ndjson_path
        self.sha = sha
        self.fg_digest = fg_digest
        self.secrets: list[str] = [
            TOKEN_OWNER,
            TOKEN_REVIEWER,
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_OWNER,
            PRINCIPAL_REVIEWER,
            PRINCIPAL_AGENT,
        ]
        self.ndjson_path.parent.mkdir(parents=True, exist_ok=True)
        self.ndjson_path.write_text("", encoding="utf-8")

    def add_secret(self, value: str) -> None:
        if value and value not in self.secrets:
            self.secrets.append(value)

    def log(
        self,
        *,
        step: str,
        fmt: str,
        inp: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "step": step,
            "sha": self.sha,
            "fg_digest": self.fg_digest,
            "object_format": fmt,
            "input": inp,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        line = json.dumps(rec, sort_keys=True)
        for secret in self.secrets:
            if secret in line:
                raise AssertionError(f"NDJSON step {step} leaked restricted value!")
        with self.ndjson_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        print(f"[{fmt}] {step}: exit={exit_code} ({elapsed_ms}ms) {actual}", flush=True)


# ---------------------------------------------------------------------------
# POSIX power-cut synced-only disk-state reconstructor from strace logs
# ---------------------------------------------------------------------------

_FD_PATH_RE = re.compile(r"^\w+\(\d+<([^>]+)>")
_RET_RE = re.compile(r"\)\s*=\s*(-?\d+)")
_LINK_TWO_RE = re.compile(r'^(?:link|rename)\("([^"]+)",\s*"([^"]+)"\)')
_LINKAT_RE = re.compile(
    r'^(?:linkat|renameat|renameat2)\(([^,]+),\s*"([^"]+)",\s*([^,]+),\s*"([^"]+)"'
)
_DIRFD_PATH_RE = re.compile(r"^\s*\d+<([^>]+)>\s*$")
_SYNC_TRACE_SPEC = (
    "trace=write,pwrite64,writev,pwritev,pwritev2,ftruncate,"
    "fsync,fdatasync,link,linkat,rename,renameat,renameat2,io_uring_enter"
)


def _resolve_at_path(dirfd_token: str, raw_path: str) -> str:
    if raw_path.startswith("/"):
        return os.path.normpath(raw_path)
    m = _DIRFD_PATH_RE.match(dirfd_token)
    if m:
        return os.path.normpath(os.path.join(m.group(1), raw_path))
    return os.path.normpath(raw_path)


def reassemble_strace(raw: str) -> list[str]:
    pending: dict[str, str] = {}
    out: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        pid = "0"
        body = s
        if s.startswith("[pid "):
            m = re.match(r"^\[pid\s+(\d+)\]\s+(.*)$", s)
            if m:
                pid, body = m.group(1), m.group(2)
        else:
            m = re.match(r"^(\d+)\s+(.*)$", s)
            if m:
                pid, body = m.group(1), m.group(2)
        if body.endswith("<unfinished ...>"):
            pending[pid] = body[: -len("<unfinished ...>")]
            continue
        if body.startswith("<... ") and " resumed>" in body:
            tail = body.split(" resumed>", 1)[1]
            if pid in pending:
                out.append(pending.pop(pid) + tail)
            continue
        out.append(body)
    return out


def parse_synced_files(trace_path: Path, watch_roots: list[Path]) -> dict[str, Any]:
    """Parse real strace write/sync/link/rename syscalls under `watch_roots`.

    Models real POSIX crash-durability semantics:
      - A file written directly is durable iff its final write/truncate was
        followed by a successful `fsync`/`fdatasync` (ret == 0).
      - A file published via `link`/`linkat`/`rename`/`renameat`/`renameat2`
        from a previously `fsync`-clean staged file is durable iff its parent
        directory (or the destination itself) received a successful
        `fsync`/`fdatasync` AFTER the link/rename, with no unsynced write to
        the destination afterward.

    Returns:
      - `synced_clean`: set of resolved file paths durable across power cut.
      - `unsynced_written`: set of resolved file paths that were written or
        truncated and NOT synced afterward.
      - `wal_sync_count`: total successful `fsync`/`fdatasync` calls on
        `authority.fsqlite-wal`.
      - `io_uring_enter_count`: count of `io_uring_enter` calls (sanity check).
    """
    roots = [str(r.resolve()) for r in watch_roots]

    def in_roots(p: str) -> bool:
        return any(p == r or p.startswith(r + "/") for r in roots)

    raw = trace_path.read_text(encoding="utf-8", errors="replace")
    lines = reassemble_strace(raw)
    last_op: dict[str, str] = {}  # path -> "write" | "sync"
    last_write_seq: dict[str, int] = {}
    last_sync_seq: dict[str, int] = {}
    promoted_links: dict[str, tuple[int, str]] = {}  # dst -> (link_seq, parent_dir)
    wal_sync_count = 0
    io_uring_count = 0

    for seq, line in enumerate(lines):
        if line.startswith("io_uring_enter("):
            io_uring_count += 1
            continue
        syscall = line.split("(", 1)[0]
        if syscall in ("link", "rename", "linkat", "renameat", "renameat2"):
            m_ret = _RET_RE.search(line)
            if not m_ret or int(m_ret.group(1)) != 0:
                continue
            if syscall in ("link", "rename"):
                m_lr = _LINK_TWO_RE.match(line)
                if not m_lr:
                    continue
                src_path = os.path.normpath(m_lr.group(1))
                dst_path = os.path.normpath(m_lr.group(2))
            else:
                m_la = _LINKAT_RE.match(line)
                if not m_la:
                    continue
                src_path = _resolve_at_path(m_la.group(1), m_la.group(2))
                dst_path = _resolve_at_path(m_la.group(3), m_la.group(4))
            if not in_roots(dst_path):
                continue
            src_durable = last_op.get(src_path) == "sync"
            if not src_durable and src_path in promoted_links:
                p_seq, p_parent = promoted_links[src_path]
                if last_write_seq.get(src_path, -1) <= p_seq and (
                    last_sync_seq.get(p_parent, -1) > p_seq
                    or last_sync_seq.get(src_path, -1) > p_seq
                ):
                    src_durable = True
            if src_durable:
                promoted_links[dst_path] = (seq, str(Path(dst_path).parent))
            continue

        if syscall not in (
            "write",
            "pwrite64",
            "writev",
            "pwritev",
            "pwritev2",
            "ftruncate",
            "fsync",
            "fdatasync",
        ):
            continue
        m_path = _FD_PATH_RE.match(line)
        m_ret = _RET_RE.search(line)
        if not m_path or not m_ret:
            continue
        path_str = os.path.normpath(m_path.group(1))
        ret = int(m_ret.group(1))
        if not in_roots(path_str):
            continue
        if syscall in ("fsync", "fdatasync"):
            if ret == 0:
                last_op[path_str] = "sync"
                last_sync_seq[path_str] = seq
                if path_str.endswith("/authority.fsqlite-wal") or path_str.endswith("authority.fsqlite-wal"):
                    wal_sync_count += 1
        else:
            if ret >= 0:
                last_op[path_str] = "write"
                last_write_seq[path_str] = seq
                promoted_links.pop(path_str, None)

    synced_clean = {p for p, op in last_op.items() if op == "sync"}
    for dst_path, (link_seq, parent_dir) in promoted_links.items():
        if last_write_seq.get(dst_path, -1) > link_seq:
            continue
        if (
            last_sync_seq.get(parent_dir, -1) > link_seq
            or last_sync_seq.get(dst_path, -1) > link_seq
        ):
            synced_clean.add(dst_path)

    unsynced_written = {p for p, op in last_op.items() if op == "write"} - synced_clean
    return {
        "synced_clean": synced_clean,
        "unsynced_written": unsynced_written,
        "wal_sync_count": wal_sync_count,
        "io_uring_enter_count": io_uring_count,
    }


def copy_tree_clean(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def build_synced_only_powercut_copy(
    *,
    before_root: Path,
    after_root: Path,
    dest_root: Path,
    trace_info: dict[str, Any],
    traced_root: Path,
) -> dict[str, Any]:
    """Construct the POSIX-permitted power-cut disk state keeping ONLY synced bytes.

    Starts from `after_root`, then for every regular file that was modified or
    created between `before_root` and `after_root`:
      - If its traced path is NOT in `trace_info["synced_clean"]`, roll it back
        to its exact `before_root` bytes (or remove it if it did not exist before).
      - Specifically keep `before_root`'s `-shm` sidecar (if any) because `-shm`
        is memory-mapped and never synced, exercising `9kt0k` + `owayu` together!
    """
    copy_tree_clean(after_root, dest_root)
    traced_base = traced_root.resolve()
    synced_clean: set[str] = trace_info["synced_clean"]
    rolled_back: list[str] = []
    kept_synced: list[str] = []

    after_files: set[Path] = set()
    for p in after_root.rglob("*"):
        if p.is_file():
            after_files.add(p.relative_to(after_root))
    before_files: set[Path] = set()
    for p in before_root.rglob("*"):
        if p.is_file():
            before_files.add(p.relative_to(before_root))

    all_rel = sorted(after_files | before_files)
    for rel in all_rel:
        b_file = before_root / rel
        a_file = after_root / rel
        d_file = dest_root / rel
        traced_file = str(traced_base / rel)

        # Never preserve local lock files across power cut.
        if rel.name.endswith(".lock"):
            if d_file.exists():
                d_file.unlink()
            continue

        b_bytes = b_file.read_bytes() if b_file.exists() else None
        a_bytes = a_file.read_bytes() if a_file.exists() else None
        if b_bytes == a_bytes:
            continue

        if traced_file in synced_clean:
            kept_synced.append(str(rel))
        else:
            rolled_back.append(str(rel))
            if b_bytes is not None:
                d_file.parent.mkdir(parents=True, exist_ok=True)
                d_file.write_bytes(b_bytes)
            elif d_file.exists():
                d_file.unlink()

    return {"kept_synced": kept_synced, "rolled_back": rolled_back}


# ---------------------------------------------------------------------------
# Server & fixture helpers
# ---------------------------------------------------------------------------


def make_credentials_file(fg_bin: Path, storage: Path, _fmt: str, creds_path: Path) -> None:
    r = run_cmd(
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
    if r.returncode != 0:
        raise RuntimeError(f"print-credentials-header failed: {r.stderr}")
    header = r.stdout.strip()
    lines = [
        header,
        f"{hashlib.sha256(TOKEN_OWNER.encode()).hexdigest()} {PRINCIPAL_OWNER} read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write",
        f"{hashlib.sha256(TOKEN_REVIEWER.encode()).hexdigest()} {PRINCIPAL_REVIEWER} read,pulls-read,reviews-read,reviews-write",
    ]
    creds_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(creds_path, 0o600)


def start_server(
    fg_bin: Path,
    storage: Path,
    creds_file: Path,
    stop_file: Path,
    stderr_log: Path,
    fmt: str,
    *,
    strace_log: Path | None = None,
    extra_strace: list[str] | None = None,
    extra_fg: list[str] | None = None,
    allow_pulls: bool = True,
) -> tuple[subprocess.Popen[str], Any, str]:
    fg_argv = [
        str(fg_bin),
        "serve-http",
        str(storage),
        TENANT_ID,
        REPO_ID,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        str(creds_file),
        "--allow-receive",
        "--allow-outcomes",
        "--continuous",
        "--stop-file",
        str(stop_file),
        "--combiner-window-mode",
        "static",
    ]
    if allow_pulls:
        fg_argv.extend(["--allow-pulls", "--allow-issues"])
    else:
        fg_argv.append("--allow-issues")
    if extra_fg:
        fg_argv.extend(extra_fg)

    if strace_log is not None:
        argv = [
            "strace",
            "-f",
            "-y",
            "-s",
            "512",
            "-o",
            str(strace_log),
            *(extra_strace or [
                "-e",
                _SYNC_TRACE_SPEC,
            ]),
            "--",
            *fg_argv,
        ]
    else:
        argv = fg_argv

    stderr_fh = stderr_log.open("wb")
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=stderr_fh,
        text=True,
        start_new_session=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if not ready:
        stderr_fh.close()
        raise RuntimeError(
            f"fg serve-http failed to start: {stderr_log.read_text(errors='replace')}"
        )
    if ready.startswith("{"):
        url = str(json.loads(ready)["url"])
    else:
        url = ready.split()[-1]
    return proc, stderr_fh, url


def stop_server(proc: subprocess.Popen[str], stderr_fh: Any, stop_file: Path, *, kill: bool = False) -> int:
    try:
        if kill:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            return proc.wait(timeout=15)
        stop_file.write_text("stop\n", encoding="utf-8")
        try:
            return proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            return proc.wait(timeout=10)
    finally:
        stderr_fh.close()


def read_refs_map(fg_bin: Path, storage: Path, fmt: str) -> dict[str, str]:
    r = run_cmd(
        [
            str(fg_bin),
            "refs",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    if r.returncode != 0:
        raise RuntimeError(f"fg refs failed ({r.returncode}): {r.stderr}")
    doc = json.loads(r.stdout)
    out: dict[str, str] = {}
    for entry in doc.get("references", doc.get("refs", [])):
        name_hex = entry.get("reference_hex")
        tip = entry.get("tip")
        if name_hex and tip:
            out[bytes.fromhex(name_hex).decode("utf-8", errors="replace")] = str(tip)
        elif entry.get("name") and tip:
            out[str(entry["name"])] = str(tip)
    return out


def init_seed_repo(
    fg_bin: Path, git_bin: Path, area: Path, fmt: str, label: str
) -> dict[str, Any]:
    storage = area / f"{label}_storage"
    work = area / f"{label}_git"
    home = area / f"{label}_home"
    work.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)
    env = git_env(home)

    r_init = run_cmd([str(fg_bin), "init", str(storage), TENANT_ID, REPO_ID, fmt, "--with-agent-revocations"])
    if r_init.returncode != 0:
        raise RuntimeError(f"fg init failed: {r_init.stderr}")
    r_gi = run_cmd([str(git_bin), "init", f"--object-format={fmt}", "-b", "main"], cwd=work, env=env)
    if r_gi.returncode != 0:
        raise RuntimeError(f"git init failed: {r_gi.stderr}")

    (work / "README.md").write_text("seed\n", encoding="utf-8")
    (work / "src").mkdir(exist_ok=True)
    (work / "src" / "lib.rs").write_text('pub fn status() -> &\'static str {\n    "seed"\n}\n', encoding="utf-8")
    (work / "workflow.yml").write_text(
        "name: agent-check\non: push\njobs:\n  verify:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: test -f src/lib.rs\n",
        encoding="utf-8",
    )
    assert run_cmd([str(git_bin), "add", "."], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-m", "seed commit"], cwd=work, env=env).returncode == 0
    seed_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()

    # Create a topic branch for deletion and a diverged topic branch for PR approve + merge.
    assert run_cmd([str(git_bin), "checkout", "-b", "topic-delete"], cwd=work, env=env).returncode == 0
    (work / "del.txt").write_text("to delete\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "del.txt"], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-m", "delete branch commit"], cwd=work, env=env).returncode == 0
    del_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()

    assert run_cmd([str(git_bin), "checkout", "-b", "topic-pr", seed_oid], cwd=work, env=env).returncode == 0
    (work / "pr.txt").write_text("pr payload\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "pr.txt"], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-m", "pr feature"], cwd=work, env=env).returncode == 0
    pr_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()

    assert run_cmd([str(git_bin), "checkout", "main"], cwd=work, env=env).returncode == 0
    (work / "main_diverge.txt").write_text("main advance\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "main_diverge.txt"], cwd=work, env=env).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-m", "main diverge"], cwd=work, env=env).returncode == 0
    main_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()

    r_imp = run_cmd(
        [
            str(fg_bin),
            "import",
            str(storage),
            TENANT_ID,
            REPO_ID,
            PRINCIPAL_OWNER,
            f"seed-{fmt}-{label}",
            str(work / ".git"),
        ]
    )
    if r_imp.returncode != 0:
        raise RuntimeError(f"fg import failed: {r_imp.stderr}")

    creds = area / f"{label}_creds"
    make_credentials_file(fg_bin, storage, fmt, creds)
    return {
        "storage": storage,
        "work": work,
        "home": home,
        "creds": creds,
        "seed_oid": seed_oid,
        "main_oid": main_oid,
        "del_oid": del_oid,
        "pr_oid": pr_oid,
    }


# ---------------------------------------------------------------------------
# AC 1: Synced-only power-cut check for acknowledged push (+ negative control)
# ---------------------------------------------------------------------------


def run_ac1_push_powercut(
    fg_bin: Path,
    git_bin: Path,
    area: Path,
    fmt: str,
    label: str,
    expect_survive: bool,
    logger: StepLogger,
) -> int:
    t0 = time.monotonic()
    ctx = init_seed_repo(fg_bin, git_bin, area, fmt, label)
    storage: Path = ctx["storage"]
    work: Path = ctx["work"]
    home: Path = ctx["home"]
    creds: Path = ctx["creds"]
    old_main: str = ctx["main_oid"]

    # Create the new commit locally before starting the traced server.
    env_auth = git_env(home, token=TOKEN_OWNER)
    (work / "pushed.txt").write_text(f"durable-{fmt}-{label}\n", encoding="utf-8")
    assert run_cmd([str(git_bin), "add", "pushed.txt"], cwd=work, env=env_auth).returncode == 0
    assert run_cmd([str(git_bin), "commit", "-m", "acknowledged push"], cwd=work, env=env_auth).returncode == 0
    new_main = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=work, env=env_auth).stdout.strip()

    # Snapshot exact disk state BEFORE the push.
    before_copy = area / f"{label}_before"
    copy_tree_clean(storage, before_copy)

    stop_file = area / f"{label}_stop"
    stderr_log = area / f"{label}_server.err"
    trace_log = area / f"{label}_server.strace"
    proc, stderr_fh, url = start_server(
        fg_bin, storage, creds, stop_file, stderr_log, fmt, strace_log=trace_log
    )
    try:
        r_push = run_cmd([str(git_bin), "push", url, "refs/heads/main:refs/heads/main"], cwd=work, env=env_auth)
        if r_push.returncode != 0:
            raise RuntimeError(f"git push failed ({label}): {r_push.stderr}")
        # Simulate sudden power cut immediately after acknowledgement (SIGKILL, no shutdown checkpoint!).
        after_copy = area / f"{label}_after_raw"
        copy_tree_clean(storage, after_copy)
    finally:
        stop_server(proc, stderr_fh, stop_file, kill=True)

    trace_info = parse_synced_files(trace_log, [storage])
    powercut_copy = area / f"{label}_powercut"
    recon = build_synced_only_powercut_copy(
        before_root=before_copy,
        after_root=after_copy,
        dest_root=powercut_copy,
        trace_info=trace_info,
        traced_root=storage,
    )

    refs_after = read_refs_map(fg_bin, powercut_copy, fmt)
    observed_main = refs_after.get("refs/heads/main", "")
    doctor_rc = run_cmd(
        [str(fg_bin), "doctor", str(powercut_copy), TENANT_ID, REPO_ID, "--json"]
    ).returncode

    # Also verify real stock `git clone` against powercut_copy when survival is expected.
    clone_ok = True
    if expect_survive:
        stop2 = area / f"{label}_verify_stop"
        err2 = area / f"{label}_verify.err"
        p2, fh2, url2 = start_server(fg_bin, powercut_copy, creds, stop2, err2, fmt)
        try:
            clone_dir = area / f"{label}_clone"
            r_cl = run_cmd([str(git_bin), "clone", url2, str(clone_dir)], env=env_auth)
            if r_cl.returncode != 0:
                clone_ok = False
            else:
                cloned_oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=clone_dir, env=env_auth).stdout.strip()
                clone_ok = cloned_oid == new_main
        finally:
            stop_server(p2, fh2, stop2)

    elapsed = int((time.monotonic() - t0) * 1000)
    if expect_survive:
        ok = (
            observed_main == new_main
            and trace_info["wal_sync_count"] >= 1
            and doctor_rc == 0
            and clone_ok
        )
        logger.log(
            step=f"ac1_push_powercut_{label}",
            fmt=fmt,
            inp="stock git push + SIGKILL + synced-only disk reconstruction + reopen & clone",
            expected=f"head={new_main[:12]} wal_syncs>=1 doctor=0 clone=ok",
            actual=f"head={observed_main[:12]} wal_syncs={trace_info['wal_sync_count']} doctor={doctor_rc} clone={clone_ok} rolled_back={len(recon['rolled_back'])}",
            exit_code=0 if ok else 1,
            elapsed_ms=elapsed,
        )
        if not ok:
            raise AssertionError(f"AC1 failed for {fmt}/{label}: observed={observed_main} expected={new_main} trace={trace_info}")
    else:
        # Negative control on before-fix binary: MUST lose the acknowledged push (revert to old_main)!
        lost = observed_main == old_main and trace_info["wal_sync_count"] == 0
        logger.log(
            step=f"ac1_negative_control_{label}",
            fmt=fmt,
            inp="before-fix fg push + synced-only disk reconstruction (negative control)",
            expected=f"reverts_to={old_main[:12]} wal_syncs=0",
            actual=f"head={observed_main[:12]} wal_syncs={trace_info['wal_sync_count']} rolled_back={len(recon['rolled_back'])}",
            exit_code=0 if lost else 1,
            elapsed_ms=elapsed,
        )
        if not lost:
            raise AssertionError(
                f"AC1 negative control on before-fix binary unexpectedly survived! observed={observed_main} old={old_main} wal_syncs={trace_info['wal_sync_count']}"
            )
    return int(trace_info["wal_sync_count"])


# ---------------------------------------------------------------------------
# AC 2: Synced-only power-cut for branch delete, approval, merge, token revoke, agent settle
# ---------------------------------------------------------------------------


def run_ac2_other_writes(
    fg_bin: Path, git_bin: Path, area: Path, fmt: str, logger: StepLogger
) -> None:
    ctx = init_seed_repo(fg_bin, git_bin, area, fmt, "ac2")
    storage: Path = ctx["storage"]
    work: Path = ctx["work"]
    home: Path = ctx["home"]
    creds: Path = ctx["creds"]
    env_auth = git_env(home, token=TOKEN_OWNER)

    # 2a. Branch deletion
    t0 = time.monotonic()
    before_del = area / "ac2_del_before"
    copy_tree_clean(storage, before_del)
    stop_del = area / "ac2_del_stop"
    err_del = area / "ac2_del.err"
    tr_del = area / "ac2_del.strace"
    p, fh, url = start_server(fg_bin, storage, creds, stop_del, err_del, fmt, strace_log=tr_del)
    try:
        r_del = run_cmd([str(git_bin), "push", url, ":refs/heads/topic-delete"], cwd=work, env=env_auth)
        if r_del.returncode != 0:
            raise RuntimeError(f"branch delete push failed: {r_del.stderr}")
        after_del = area / "ac2_del_after"
        copy_tree_clean(storage, after_del)
    finally:
        stop_server(p, fh, stop_del, kill=True)
    ti_del = parse_synced_files(tr_del, [storage])
    pc_del = area / "ac2_del_powercut"
    build_synced_only_powercut_copy(
        before_root=before_del, after_root=after_del, dest_root=pc_del, trace_info=ti_del, traced_root=storage
    )
    refs_del = read_refs_map(fg_bin, pc_del, fmt)
    ok_del = "refs/heads/topic-delete" not in refs_del and ti_del["wal_sync_count"] >= 1
    logger.log(
        step="ac2_branch_delete_powercut",
        fmt=fmt,
        inp="git push :refs/heads/topic-delete + synced-only power-cut copy",
        expected="topic-delete absent & wal_syncs>=1",
        actual=f"present={'refs/heads/topic-delete' in refs_del} wal_syncs={ti_del['wal_sync_count']}",
        exit_code=0 if ok_del else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok_del:
        raise AssertionError(f"AC2 branch deletion lost on power cut ({fmt})")

    # Continue from power-cut-survived state for PR open -> approval -> merge!
    copy_tree_clean(pc_del, storage)

    # Open PR #1 and prepare merge candidate (not traced for power-cut yet).
    stop_pr = area / "ac2_pr_stop"
    err_pr = area / "ac2_pr.err"
    p, fh, url = start_server(fg_bin, storage, creds, stop_pr, err_pr, fmt)
    parsed = urllib.parse.urlparse(url)
    host, port = parsed.hostname or "127.0.0.1", parsed.port or 80
    base_route = parsed.path.rstrip("/")
    try:
        open_form = urllib.parse.urlencode(
            {
                "object_format": fmt,
                "expected_version": "0",
                "source_ref": "refs/heads/topic-pr",
                "target_ref": "refs/heads/main",
                "source_tip": ctx["pr_oid"],
                "target_tip": ctx["main_oid"],
                "title": "Durability PR",
                "body": "Test approval and merge durability",
            }
        ).encode("utf-8")
        st_o, body_o, _ = http_req(
            host,
            port,
            "POST",
            f"{base_route}/api/v1/pulls/1/open",
            TOKEN_OWNER,
            body=open_form,
            content_type="application/x-www-form-urlencoded",
            key="dur-open-1",
        )
        if st_o != 200:
            raise RuntimeError(f"open PR 1 failed ({st_o}): {body_o!r}")
        prep_form = urllib.parse.urlencode(
            {
                "object_format": fmt,
                "pull_request_version": "1",
                "policy_epoch": "1",
                "source_ref": "refs/heads/topic-pr",
                "target_ref": "refs/heads/main",
                "source_tip": ctx["pr_oid"],
                "target_tip": ctx["main_oid"],
                "author": "Durability <dur@example.invalid>",
                "committer": "Durability <dur@example.invalid>",
                "timestamp": "10",
                "message": "merge durability pr\n",
                "method": "merge-commit",
            }
        ).encode("utf-8")
        st_p, raw_p, hdr_p = http_req(
            host,
            port,
            "POST",
            f"{base_route}/api/v1/pulls/1/prepare",
            TOKEN_OWNER,
            body=prep_form,
            content_type="application/x-www-form-urlencoded",
        )
        if st_p != 200:
            raise RuntimeError(f"prepare PR 1 failed ({st_p}): {raw_p!r}")
        meta, bundle = parse_multipart_bundle(hdr_p["content-type"], raw_p)
        cand = meta.get("candidate") or meta
        merge_base = cand["merge_base"]
        candidate_commit = cand.get("commit") or cand["candidate_commit"]
    finally:
        stop_server(p, fh, stop_pr)

    # 2b. PR approval power-cut test
    t0 = time.monotonic()
    before_app = area / "ac2_app_before"
    copy_tree_clean(storage, before_app)
    stop_app = area / "ac2_app_stop"
    err_app = area / "ac2_app.err"
    tr_app = area / "ac2_app.strace"
    p, fh, url = start_server(fg_bin, storage, creds, stop_app, err_app, fmt, strace_log=tr_app)
    parsed = urllib.parse.urlparse(url)
    host, port, base_route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
    try:
        app_form = urllib.parse.urlencode(
            {
                "object_format": fmt,
                "pull_request_version": "1",
                "policy_epoch": "1",
                "source_ref": "refs/heads/topic-pr",
                "target_ref": "refs/heads/main",
                "source_tip": ctx["pr_oid"],
                "target_tip": ctx["main_oid"],
                "merge_base": merge_base,
                "candidate_commit": candidate_commit,
                "expected_version": "0",
                "reason": "durable approval",
            }
        )
        ct_app, mb_app = encode_multipart(app_form, bundle)
        st_a, body_a, _ = http_req(
            host,
            port,
            "POST",
            f"{base_route}/api/v1/pulls/1/reviews/approve",
            TOKEN_REVIEWER,
            body=mb_app,
            content_type=ct_app,
            key="dur-approve-1",
        )
        if st_a != 200:
            raise RuntimeError(f"approve failed ({st_a}): {body_a!r}")
        after_app = area / "ac2_app_after"
        copy_tree_clean(storage, after_app)
    finally:
        stop_server(p, fh, stop_app, kill=True)
    ti_app = parse_synced_files(tr_app, [storage])
    pc_app = area / "ac2_app_powercut"
    build_synced_only_powercut_copy(
        before_root=before_app, after_root=after_app, dest_root=pc_app, trace_info=ti_app, traced_root=storage
    )
    # Verify approval survived on power-cut copy via live HTTP GET /reviews.
    stop_av = area / "ac2_app_ver_stop"
    err_av = area / "ac2_app_ver.err"
    p, fh, url = start_server(fg_bin, pc_app, creds, stop_av, err_av, fmt)
    parsed = urllib.parse.urlparse(url)
    host, port, base_route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
    try:
        st_r, body_r, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls/1/reviews", TOKEN_OWNER)
        rev_doc = json.loads(body_r.decode("utf-8"))
        reviews = rev_doc.get("reviews", [])
        app_survived = st_r == 200 and any(
            str(r.get("state", "")).lower() == "approved" or str(r.get("decision", "")).lower() == "approved"
            for r in reviews
        ) or (st_r == 200 and len(reviews) >= 1 and "approv" in body_r.decode("utf-8", errors="replace").lower())
    finally:
        stop_server(p, fh, stop_av)
    ok_app = app_survived and ti_app["wal_sync_count"] >= 1
    logger.log(
        step="ac2_approval_powercut",
        fmt=fmt,
        inp="POST /api/v1/pulls/1/reviews/approve + synced-only power-cut copy",
        expected="approval present & wal_syncs>=1",
        actual=f"survived={app_survived} reviews={len(reviews)} wal_syncs={ti_app['wal_sync_count']}",
        exit_code=0 if ok_app else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok_app:
        raise AssertionError(f"AC2 approval lost on power cut ({fmt}): {body_r!r}")

    # 2c. Merge power-cut test
    copy_tree_clean(pc_app, storage)
    t0 = time.monotonic()
    before_m = area / "ac2_merge_before"
    copy_tree_clean(storage, before_m)
    stop_m = area / "ac2_merge_stop"
    err_m = area / "ac2_merge.err"
    tr_m = area / "ac2_merge.strace"
    p, fh, url = start_server(fg_bin, storage, creds, stop_m, err_m, fmt, strace_log=tr_m)
    parsed = urllib.parse.urlparse(url)
    host, port, base_route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
    try:
        merge_form = urllib.parse.urlencode(
            {
                "object_format": fmt,
                "pull_request_version": "1",
                "policy_epoch": "1",
                "source_ref": "refs/heads/topic-pr",
                "target_ref": "refs/heads/main",
                "source_tip": ctx["pr_oid"],
                "target_tip": ctx["main_oid"],
                "merge_base": merge_base,
                "candidate_commit": candidate_commit,
                "method": "merge-commit",
            }
        )
        ct_m, mb_m = encode_multipart(merge_form, bundle)
        st_m, body_m, _ = http_req(
            host,
            port,
            "POST",
            f"{base_route}/api/v1/pulls/1/merge",
            TOKEN_OWNER,
            body=mb_m,
            content_type=ct_m,
            key="dur-merge-1",
        )
        if st_m != 200 or json.loads(body_m.decode("utf-8")).get("outcome") != "committed":
            raise RuntimeError(f"merge failed ({st_m}): {body_m!r}")
        after_m = area / "ac2_merge_after"
        copy_tree_clean(storage, after_m)
    finally:
        stop_server(p, fh, stop_m, kill=True)
    ti_m = parse_synced_files(tr_m, [storage])
    pc_m = area / "ac2_merge_powercut"
    build_synced_only_powercut_copy(
        before_root=before_m, after_root=after_m, dest_root=pc_m, trace_info=ti_m, traced_root=storage
    )
    refs_m = read_refs_map(fg_bin, pc_m, fmt)
    ok_m = refs_m.get("refs/heads/main") == candidate_commit and ti_m["wal_sync_count"] >= 1
    logger.log(
        step="ac2_merge_powercut",
        fmt=fmt,
        inp="POST /api/v1/pulls/1/merge + synced-only power-cut copy",
        expected=f"main={candidate_commit[:12]} wal_syncs>=1",
        actual=f"main={refs_m.get('refs/heads/main', '')[:12]} wal_syncs={ti_m['wal_sync_count']}",
        exit_code=0 if ok_m else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok_m:
        raise AssertionError(f"AC2 merge lost on power cut ({fmt})")

    # 2d. Token revocation power-cut test (revoked token MUST stay revoked -> HTTP 401!)
    copy_tree_clean(pc_m, storage)
    t0 = time.monotonic()
    r_doc = run_cmd([str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--json"])
    if r_doc.returncode != 0:
        raise RuntimeError(f"fg doctor failed: {r_doc.stdout} {r_doc.stderr}")
    incarnation = str(json.loads(r_doc.stdout)["repository_incarnation"])
    token_file = area / "agent_token.secret"
    r_gen = run_cmd([str(fg_bin), "agent-credential", "generate-token", "--output", str(token_file)])
    if r_gen.returncode != 0:
        raise RuntimeError(f"generate-token failed: {r_gen.stderr}")
    agent_token = token_file.read_text(encoding="utf-8").strip()
    logger.add_secret(agent_token)
    now_s = int(time.time())
    r_iss = run_cmd(
        [
            str(fg_bin),
            "agent-credential",
            "issue",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "--trusted-local",
            "--incarnation",
            incarnation,
            "--principal",
            PRINCIPAL_OWNER,
            "--agent",
            PRINCIPAL_AGENT,
            "--sponsor-kind",
            "human",
            "--token-file",
            str(token_file),
            "--issued-at",
            str(now_s - 1),
            "--expires-at",
            str(now_s + 3600),
            "--operations",
            "pulls-read",
            "--idempotency-key",
            "dur-issue-cred-1",
            "--object-format",
            fmt,
        ]
    )
    if r_iss.returncode != 0:
        raise RuntimeError(f"agent-credential issue failed: {r_iss.stdout} {r_iss.stderr}")
    cred_id = str(json.loads(r_iss.stdout)["credential_id"])
    # Confirm token works BEFORE revocation (HTTP 200).
    stop_t1 = area / "ac2_tok1_stop"
    err_t1 = area / "ac2_tok1.err"
    p, fh, url = start_server(fg_bin, storage, creds, stop_t1, err_t1, fmt)
    parsed = urllib.parse.urlparse(url)
    host, port, base_route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
    try:
        st_pre, _, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls", agent_token)
    finally:
        stop_server(p, fh, stop_t1)
    if st_pre != 200:
        raise RuntimeError(f"issued agent token did not authenticate before revoke: status={st_pre}")

    # Snapshot before revocation, then run `fg agent-credential revoke` under strace!
    before_rev = area / "ac2_rev_before"
    copy_tree_clean(storage, before_rev)
    tr_rev = area / "ac2_rev.strace"
    r_rev = run_cmd(
        [
            "strace",
            "-f",
            "-y",
            "-s",
            "512",
            "-o",
            str(tr_rev),
            "-e",
            _SYNC_TRACE_SPEC,
            "--",
            str(fg_bin),
            "agent-credential",
            "revoke",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "--trusted-local",
            "--incarnation",
            incarnation,
            "--principal",
            PRINCIPAL_OWNER,
            "--credential-id",
            cred_id,
            "--expected-version",
            "1",
            "--idempotency-key",
            "dur-revoke-cred-1",
            "--object-format",
            fmt,
        ]
    )
    if r_rev.returncode != 0:
        raise RuntimeError(f"agent-credential revoke failed: {r_rev.stdout} {r_rev.stderr}")
    after_rev = area / "ac2_rev_after"
    copy_tree_clean(storage, after_rev)
    ti_rev = parse_synced_files(tr_rev, [storage])
    pc_rev = area / "ac2_rev_powercut"
    build_synced_only_powercut_copy(
        before_root=before_rev, after_root=after_rev, dest_root=pc_rev, trace_info=ti_rev, traced_root=storage
    )
    # Reopen power-cut copy and assert the revoked token is STILL rejected (401) while owner works (200)!
    stop_t2 = area / "ac2_tok2_stop"
    err_t2 = area / "ac2_tok2.err"
    p, fh, url = start_server(fg_bin, pc_rev, creds, stop_t2, err_t2, fmt)
    parsed = urllib.parse.urlparse(url)
    host, port, base_route = parsed.hostname or "127.0.0.1", parsed.port or 80, parsed.path.rstrip("/")
    try:
        st_post_revoked, _, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls", agent_token)
        st_post_owner, _, _ = http_req(host, port, "GET", f"{base_route}/api/v1/pulls", TOKEN_OWNER)
    finally:
        stop_server(p, fh, stop_t2)
    ok_rev = st_pre == 200 and st_post_revoked == 401 and st_post_owner == 200 and ti_rev["wal_sync_count"] >= 1
    logger.log(
        step="ac2_token_revocation_powercut",
        fmt=fmt,
        inp="fg agent-credential revoke + synced-only power-cut copy + HTTP auth check",
        expected="pre=200 post_revoked=401 post_owner=200 wal_syncs>=1",
        actual=f"pre={st_pre} post_revoked={st_post_revoked} post_owner={st_post_owner} wal_syncs={ti_rev['wal_sync_count']}",
        exit_code=0 if ok_rev else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok_rev:
        raise AssertionError(f"AC2 token revocation failed power-cut check ({fmt})")

    # 2e. `fg agent settle` power-cut test
    run_ac2_agent_settle(
        fg_bin,
        area,
        fmt,
        pc_rev,
        candidate_commit,
        incarnation,
        ["README.md", "main_diverge.txt", "pr.txt", "src", "workflow.yml"],
        logger,
    )


def parse_journal_strip_last_frame(journal_path: Path) -> dict[str, Any]:
    """Parse a real `fg-agent-journal` file, returning header anchors and
    the exact prefix obtained by stripping its final frame (the ACK frame)."""
    data = journal_path.read_bytes()
    if not data.startswith(EFFECT_JOURNAL_MAGIC):
        raise RuntimeError(f"unexpected journal magic in {journal_path}")
    run_id_hex = data[len(EFFECT_JOURNAL_MAGIC) : len(EFFECT_JOURNAL_MAGIC) + 16].hex()
    run_commitment_hex = data[len(EFFECT_JOURNAL_MAGIC) + 16 : len(EFFECT_JOURNAL_MAGIC) + 48].hex()

    pos = EFFECT_JOURNAL_HEADER_LEN
    frames: list[tuple[int, int, bytes]] = []  # (start_offset, seq, prev_digest)
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        seq = struct.unpack(">Q", data[pos + 4 : pos + 12])[0]
        prev_digest = data[pos + 12 : pos + 44]
        frames.append((pos, seq, prev_digest))
        pos += 4 + length
    if len(frames) < 2:
        raise RuntimeError(f"expected >=2 journal frames to strip ACK, found {len(frames)}")
    last_start, last_seq, last_prev_digest = frames[-1]
    return {
        "run_id": run_id_hex,
        "run_commitment": run_commitment_hex,
        "pre_ack_bytes": data[:last_start],
        "pre_ack_entries": last_seq,
        "pre_ack_len": last_start,
        "pre_ack_digest": last_prev_digest.hex(),
    }


def run_ac2_agent_settle(
    fg_bin: Path,
    area: Path,
    fmt: str,
    seed_storage: Path,
    current_main: str,
    incarnation: str,
    read_paths: list[str],
    logger: StepLogger,
) -> None:
    t0 = time.monotonic()
    settle_area = area / "ac2_settle"
    settle_area.mkdir(parents=True, exist_ok=True)
    storage = settle_area / "storage"
    copy_tree_clean(seed_storage, storage)
    task_dir = settle_area / "task"
    task_dir.mkdir(mode=0o700, exist_ok=True)

    # Generate producer, sponsor, and independent verifier 0600 Ed25519 seeds & derive public keys.
    def gen_key(name: str, seed_byte: str) -> tuple[Path, str]:
        kp = settle_area / f"{name}.key"
        kp.write_text((seed_byte * 32) + "\n", encoding="utf-8")
        os.chmod(kp, 0o600)
        probe_att = settle_area / f"probe_{name}.json"
        r = run_cmd(
            [
                str(fg_bin),
                "agent",
                "verify-ecc",
                "--verifier-key-file",
                str(kp),
                "--output",
                str(probe_att),
                "--tenant",
                TENANT_ID,
                "--repository",
                REPO_ID,
                "--object-format",
                fmt,
                "--ecc-id",
                "aa" * 32,
                "--base-head-id",
                "bb" * 32,
                "--closure-root",
                "cc" * 32,
                "--check-receipt",
                "dd" * 32,
            ]
        )
        if r.returncode != 0:
            raise RuntimeError(f"agent verify-ecc key probe failed: {r.stdout} {r.stderr}")
        return kp, str(json.loads(r.stdout)["verifier_pubkey"])

    _, prod_pub = gen_key("prod", "11")
    _, spon_pub = gen_key("spon", "22")
    verif_key, verif_pub = gen_key("verif", "33")
    r_reg = run_cmd(
        [
            str(fg_bin),
            "agent",
            "verifier",
            "enroll",
            str(storage),
            TENANT_ID,
            REPO_ID,
            "--trusted-local",
            "--principal",
            PRINCIPAL_OWNER,
            "--expected-incarnation",
            incarnation,
            "--idempotency-key",
            f"dur-enroll-verif-{fmt}",
            "--number",
            "1",
            "--verifier-principal",
            PRINCIPAL_AGENT,
            "--public-key",
            verif_pub,
            "--label",
            "durability-verifier",
            "--scope",
            "all",
            "--ref-scope",
            "all",
            "--workspace-id",
            "5001",
            "--credentials-id",
            "5002",
            "--harness-id",
            "5003",
            "--context-id",
            "5004",
            "--oracle-id",
            "5005",
            "--sponsor-id",
            "5006",
            "--human-id",
            "5007",
            "--object-format",
            fmt,
        ]
    )
    if r_reg.returncode != 0:
        raise RuntimeError(f"agent verifier enroll failed: {r_reg.stdout} {r_reg.stderr}")

    patch_path = settle_area / "change.patch"
    patch_path.write_text(
        'diff --git a/src/lib.rs b/src/lib.rs\n'
        '--- a/src/lib.rs\n'
        '+++ b/src/lib.rs\n'
        '@@ -1,3 +1,3 @@\n'
        ' pub fn status() -> &\'static str {\n'
        '-    "seed"\n'
        '+    "settled-durable"\n'
        ' }\n',
        encoding="utf-8",
    )
    spec_path = settle_area / "spec.json"
    spec_obj = {
        "reference": "refs/heads/main",
        "expected_commit": current_main,
        "read_paths": read_paths,
        "write_paths": ["src/lib.rs"],
        "workflow_path": "workflow.yml",
        "author": "Agent <agent@example.invalid>",
        "committer": "Agent <agent@example.invalid>",
        "timestamp": 1700000100,
        "lease_expires_at_unix": int(time.time()) + 3600,
        "message": "agent durable change\n",
        "idempotency_key": f"dur-ecc-{fmt}-1",
        "run_id": 7001 if fmt == "sha1" else 7002,
        "approval_root": "42" * 32,
        "issuer_key_hex": "99" * 32,
        "producer_facts_seed": 1000,
        "producer_pubkey_hex": prod_pub,
        "sponsor_pubkey_hex": spon_pub,
    }
    spec_path.write_text(json.dumps(spec_obj), encoding="utf-8")
    os.chmod(spec_path, 0o600)

    def native_base(jdir: Path) -> list[str]:
        jdir.mkdir(mode=0o700, exist_ok=True)
        return [
            str(fg_bin),
            "agent",
            "task",
            "native",
            "execute-ecc",
            str(storage),
            TENANT_ID,
            REPO_ID,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            PRINCIPAL_OWNER,
            "--expected-incarnation",
            incarnation,
            "--object-format",
            fmt,
            "--execution-spec",
            str(spec_path),
            "--patch-file",
            str(patch_path),
            "--journal-dir",
            str(jdir),
        ]

    manifest_path = settle_area / "manifest.json"
    att_path = settle_area / "att.json"
    j_ok = settle_area / "j_ok"
    # Warm the fg binary in OS page cache so stage + verify + publish fit comfortably inside 1s.
    run_cmd([str(fg_bin), "--version"])
    r_exec: subprocess.CompletedProcess[str] | None = None
    for attempt in range(10):
        # `execute-ecc` derives `ecc_id` using whole-second wall-clock `logical_now`,
        # so align `--stage-candidate-only` and publish right at the start of a fresh Unix second.
        frac = time.time() % 1.0
        if frac > 0.05:
            time.sleep(1.005 - frac)
        stage_dir = settle_area / f"j_stage_{attempt}"
        j_ok = settle_area / f"j_ok_{attempt}"
        r_stage = run_cmd(
            native_base(stage_dir)
            + ["--stage-candidate-only", "--candidate-manifest-out", str(manifest_path)]
        )
        if r_stage.returncode != 0:
            raise RuntimeError(f"execute-ecc stage failed: {r_stage.stdout} {r_stage.stderr}")
        r_att = run_cmd(
            [
                str(fg_bin),
                "agent",
                "verify-ecc",
                "--verifier-key-file",
                str(verif_key),
                "--candidate-manifest",
                str(manifest_path),
                "--verifier-facts-seed",
                "7000",
                "--output",
                str(att_path),
            ]
        )
        if r_att.returncode != 0:
            raise RuntimeError(f"agent verify-ecc failed: {r_att.stdout} {r_att.stderr}")
        r_exec = run_cmd(
            native_base(j_ok)
            + ["--candidate-manifest", str(manifest_path), "--verifier-attestation", str(att_path)]
        )
        if r_exec.returncode == 0:
            break
        if "OperatorAssertedCheckReceiptRefused" not in r_exec.stdout:
            break
    assert r_exec is not None
    if r_exec.returncode != 0:
        raise RuntimeError(f"execute-ecc publish failed: {r_exec.stdout} {r_exec.stderr}")
    exec_doc = json.loads(r_exec.stdout)
    effect_id = str(exec_doc["effect_id"])

    # Locate the real `.fg-agent-journal` file and prepare an exact pre-ACK interrupted journal copy.
    journals = list(j_ok.glob("*.fg-agent-journal"))
    if len(journals) != 1:
        raise RuntimeError(f"expected 1 journal in {j_ok}, found {journals}")
    j_info = parse_journal_strip_last_frame(journals[0])

    j_unsettled = settle_area / "j_unsettled"
    j_unsettled.mkdir(mode=0o700, exist_ok=True)
    # Copy run/envelope metadata if present, then write exact pre-ACK journal bytes.
    for item in j_ok.iterdir():
        if item.is_file() and item.name != journals[0].name:
            shutil.copy2(item, j_unsettled / item.name)
    pre_journal = j_unsettled / journals[0].name
    pre_journal.write_bytes(j_info["pre_ack_bytes"])
    os.chmod(pre_journal, 0o600)

    # Snapshot both storage and journal BEFORE `fg agent settle`.
    before_storage = settle_area / "storage_before_settle"
    before_journal = settle_area / "journal_before_settle"
    copy_tree_clean(storage, before_storage)
    copy_tree_clean(j_unsettled, before_journal)

    # Trace `fg agent settle`!
    tr_settle = settle_area / "settle.strace"
    r_settle = run_cmd(
        [
            "strace",
            "-f",
            "-y",
            "-s",
            "512",
            "-o",
            str(tr_settle),
            "-e",
            _SYNC_TRACE_SPEC,
            "--",
            str(fg_bin),
            "agent",
            "settle",
            str(storage),
            TENANT_ID,
            REPO_ID,
            str(j_unsettled),
            "--trusted-local",
            "--principal",
            PRINCIPAL_OWNER,
            "--run-id",
            j_info["run_id"],
            "--effect-id",
            effect_id,
            "--expected-run",
            j_info["run_commitment"],
            "--expected-tail-entries",
            str(j_info["pre_ack_entries"]),
            "--expected-tail-bytes",
            str(j_info["pre_ack_len"]),
            "--expected-tail-digest",
            j_info["pre_ack_digest"],
            "--observed-at",
            str(int(time.time()) + 86400),
            "--object-format",
            fmt,
        ]
    )
    if r_settle.returncode != 0:
        raise RuntimeError(f"fg agent settle failed ({r_settle.returncode}): {r_settle.stdout} {r_settle.stderr}")
    settle_doc = json.loads(r_settle.stdout)
    new_tail = settle_doc["journal"]["current_tail"]

    after_storage = settle_area / "storage_after_settle"
    after_journal = settle_area / "journal_after_settle"
    copy_tree_clean(storage, after_storage)
    copy_tree_clean(j_unsettled, after_journal)

    ti_settle = parse_synced_files(tr_settle, [storage, j_unsettled])
    pc_storage = settle_area / "storage_powercut"
    pc_journal = settle_area / "journal_powercut"
    build_synced_only_powercut_copy(
        before_root=before_storage, after_root=after_storage, dest_root=pc_storage, trace_info=ti_settle, traced_root=storage
    )
    build_synced_only_powercut_copy(
        before_root=before_journal, after_root=after_journal, dest_root=pc_journal, trace_info=ti_settle, traced_root=j_unsettled
    )

    # Verify the synced-only power-cut copy of journal + storage proves the settlement ACK survived!
    r_rec = run_cmd(
        [
            str(fg_bin),
            "agent",
            "recover",
            str(pc_storage),
            TENANT_ID,
            REPO_ID,
            str(pc_journal),
            "--trusted-local",
            "--principal",
            PRINCIPAL_OWNER,
            "--run-id",
            j_info["run_id"],
            "--effect-id",
            effect_id,
            "--expected-run",
            j_info["run_commitment"],
            "--expected-tail-entries",
            str(new_tail["entries"]),
            "--expected-tail-bytes",
            str(new_tail["bytes"]),
            "--expected-tail-digest",
            str(new_tail["digest"]),
            "--object-format",
            fmt,
        ]
    )
    ok_settle = False
    actual_summary = f"recover_rc={r_rec.returncode}"
    if r_rec.returncode == 0:
        rec_doc = json.loads(r_rec.stdout)
        journal_synced = str(pre_journal.resolve()) in ti_settle["synced_clean"]
        j_doc = rec_doc.get("journal", {})
        resp_doc = rec_doc.get("journal_responsibility", {})
        ok_settle = (
            journal_synced
            and rec_doc.get("type") == "agent_recovery"
            and j_doc.get("anchor_matched") is True
            and j_doc.get("digest") == new_tail["digest"]
            and resp_doc.get("terminal_acknowledged") is True
            and resp_doc.get("debt_retained") is False
        )
        actual_summary = f"recover_rc=0 journal_synced={journal_synced} entries={new_tail['entries']} state={resp_doc.get('state')}"
    logger.log(
        step="ac2_agent_settle_powercut",
        fmt=fmt,
        inp="fg agent settle + synced-only power-cut copy of storage & journal + fg agent recover",
        expected="recover_rc=0 journal_synced=True tail_matches=True",
        actual=actual_summary,
        exit_code=0 if ok_settle else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok_settle:
        raise AssertionError(f"AC2 agent settle failed power-cut verification ({fmt}): {r_rec.stdout} {r_rec.stderr}")


# ---------------------------------------------------------------------------
# AC 4: COMMIT-time WAL sync EIO -> HTTP 503 outcome_unknown, retry -> 1 decision
# ---------------------------------------------------------------------------


def run_ac4_commit_sync_eio(
    fg_bin: Path, git_bin: Path, area: Path, fmt: str, logger: StepLogger
) -> None:
    ctx = init_seed_repo(fg_bin, git_bin, area, fmt, "ac4")
    storage: Path = ctx["storage"]
    creds: Path = ctx["creds"]
    wal_path = storage / "authority.fsqlite-wal"

    for case_name, issue_num, extra_strace, extra_fg, kill_fault_srv in [
        (
            "ac4_commit_wal_fsync_eio_and_idempotent_retry",
            1,
            [
                "-P",
                str(wal_path),
                "-e",
                "trace=fsync,fdatasync",
                "-e",
                "inject=fsync,fdatasync:error=EIO:when=1..50",
            ],
            ["--session-timeout-secs", "2"],
            True,
        ),
        (
            "ac4_commit_wal_pwrite_eio_taint_and_idempotent_retry",
            2,
            [
                "-P",
                str(wal_path),
                "-e",
                "trace=pwrite64,write",
                "-e",
                "inject=pwrite64:error=EIO:when=1",
            ],
            [],
            False,
        ),
    ]:
        t0 = time.monotonic()
        stop_fault = area / f"{case_name}_fault_stop"
        stderr_fault = area / f"{case_name}_fault.err"
        trace_log = area / f"{case_name}.strace"
        p_fault, fh_fault, url_fault = start_server(
            fg_bin,
            storage,
            creds,
            stop_fault,
            stderr_fault,
            fmt,
            strace_log=trace_log,
            extra_strace=extra_strace,
            extra_fg=extra_fg,
            allow_pulls=False,
        )
        parsed = urllib.parse.urlparse(url_fault)
        host, port, base_route = (
            parsed.hostname or "127.0.0.1",
            parsed.port or 80,
            parsed.path.rstrip("/"),
        )
        idem_key = f"{case_name}-{fmt}"
        issue_form = urllib.parse.urlencode(
            {
                "expected_version": "0",
                "title": f"AC4 COMMIT fault {issue_num}",
                "body": "Must return unknown on EIO, refuse tainted reuse, and settle to one decision on retry",
            }
        ).encode("utf-8")
        try:
            # First call hits COMMIT WAL I/O/sync EIO: MUST return 503 + outcome_unknown=true
            # (never 200 OK, never 4xx refusal!).
            st1, body1, _ = http_req(
                host,
                port,
                "POST",
                f"{base_route}/api/v1/issues/{issue_num}/open",
                TOKEN_OWNER,
                body=issue_form,
                content_type="application/x-www-form-urlencoded",
                key=idem_key,
            )
            doc1 = json.loads(body1.decode("utf-8"))
            # Second call on the SAME tainted server must refuse reuse with outcome_unknown=true
            # (never silently reuse a connection whose COMMIT sync failed!).
            st_tainted, body_tainted, _ = http_req(
                host,
                port,
                "POST",
                f"{base_route}/api/v1/issues/{issue_num}/open",
                TOKEN_OWNER,
                body=issue_form,
                content_type="application/x-www-form-urlencoded",
                key=idem_key,
            )
            doc_tainted = json.loads(body_tainted.decode("utf-8"))
        finally:
            stop_server(p_fault, fh_fault, stop_fault, kill=kill_fault_srv)

        # Restart a fresh untainted server from disk and retry with the IDENTICAL Idempotency-Key:
        # reconciles cleanly to ONE canonical decision!
        stop_ok = area / f"{case_name}_ok_stop"
        stderr_ok = area / f"{case_name}_ok.err"
        p_ok, fh_ok, url_ok = start_server(
            fg_bin, storage, creds, stop_ok, stderr_ok, fmt, allow_pulls=False
        )
        parsed_ok = urllib.parse.urlparse(url_ok)
        host_ok, port_ok, route_ok = (
            parsed_ok.hostname or "127.0.0.1",
            parsed_ok.port or 80,
            parsed_ok.path.rstrip("/"),
        )
        try:
            st2, body2, _ = http_req(
                host_ok,
                port_ok,
                "POST",
                f"{route_ok}/api/v1/issues/{issue_num}/open",
                TOKEN_OWNER,
                body=issue_form,
                content_type="application/x-www-form-urlencoded",
                key=idem_key,
            )
            doc2 = json.loads(body2.decode("utf-8"))
            st3, body3, _ = http_req(
                host_ok,
                port_ok,
                "POST",
                f"{route_ok}/api/v1/issues/{issue_num}/open",
                TOKEN_OWNER,
                body=issue_form,
                content_type="application/x-www-form-urlencoded",
                key=idem_key,
            )
            doc3 = json.loads(body3.decode("utf-8"))
        finally:
            stop_server(p_ok, fh_ok, stop_ok)

        trace_raw = trace_log.read_text(encoding="utf-8", errors="replace")
        injected = trace_raw.count("(INJECTED)")
        ok = (
            injected >= 1
            and st1 == 503
            and doc1.get("outcome_unknown") is True
            and st_tainted == 503
            and doc_tainted.get("outcome_unknown") is True
            and st2 == 200
            and doc2.get("outcome") == "committed"
            and st3 == 200
            and doc3.get("tx_id") == doc2.get("tx_id")
        )
        logger.log(
            step=case_name,
            fmt=fmt,
            inp=f"strace EIO ({extra_strace[-1]}) at COMMIT -> tainted reuse refusal -> clean reopen retry same key",
            expected="injected>=1 st1=503 unknown=True tainted=503 unknown=True st2=200 st3=200 single_tx=True",
            actual=f"injected={injected} st1={st1} unknown={doc1.get('outcome_unknown')} tainted={st_tainted}/{doc_tainted.get('outcome_unknown')} st2={st2} st3={st3} same_tx={doc3.get('tx_id') == doc2.get('tx_id')}",
            exit_code=0 if ok else 1,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        if not ok:
            raise AssertionError(
                f"AC4 ({case_name}) failed ({fmt}): injected={injected} st1={st1} {doc1} tainted={st_tainted} {doc_tainted} st2={st2} {doc2} st3={st3} {doc3}"
            )


# ---------------------------------------------------------------------------
# AC 5: Permitted twin — random kill -9 during concurrent pushes
# ---------------------------------------------------------------------------


def run_ac5_kill9_twin(
    fg_bin: Path, git_bin: Path, area: Path, fmt: str, logger: StepLogger
) -> None:
    t0 = time.monotonic()
    ctx = init_seed_repo(fg_bin, git_bin, area, fmt, "ac5")
    storage: Path = ctx["storage"]
    creds: Path = ctx["creds"]
    home: Path = ctx["home"]
    env_auth = git_env(home, token=TOKEN_OWNER)

    # Seed 3 independent client worktrees on 3 branches.
    branches = ["kill-b0", "kill-b1", "kill-b2"]
    acked_tips: dict[str, str] = {}
    all_candidates: dict[str, set[str]] = {b: {ctx["main_oid"]} for b in branches}
    clients: dict[str, Path] = {}
    for idx, br in enumerate(branches):
        cl = area / f"ac5_client_{idx}"
        shutil.copytree(ctx["work"], cl)
        assert run_cmd([str(git_bin), "checkout", "-b", br], cwd=cl, env=env_auth).returncode == 0
        clients[br] = cl

    rng = random.Random(9001 if fmt == "sha1" else 9002)
    kills = 0
    acked_count = 0
    total_attempts = 0
    rounds = 5
    for rnd in range(rounds):
        stop_f = area / f"ac5_stop_{rnd}"
        err_f = area / f"ac5_err_{rnd}.log"
        proc, fh, url = start_server(fg_bin, storage, creds, stop_f, err_f, fmt, allow_pulls=False)
        # Prepare 1 new commit on each branch and push concurrently while killing mid-round!
        batch_oids: dict[str, str] = {}
        for br in branches:
            cl = clients[br]
            (cl / f"r{rnd}.txt").write_text(f"{br}-round-{rnd}\n", encoding="utf-8")
            assert run_cmd([str(git_bin), "add", f"r{rnd}.txt"], cwd=cl, env=env_auth).returncode == 0
            assert run_cmd([str(git_bin), "commit", "-m", f"{br} r{rnd}"], cwd=cl, env=env_auth).returncode == 0
            oid = run_cmd([str(git_bin), "rev-parse", "HEAD"], cwd=cl, env=env_auth).stdout.strip()
            batch_oids[br] = oid
            all_candidates[br].add(oid)

        def push_branch(br_name: str) -> tuple[str, int]:
            r = run_cmd(
                [str(git_bin), "push", url, f"refs/heads/{br_name}:refs/heads/{br_name}"],
                cwd=clients[br_name],
                env=env_auth,
                timeout=30,
            )
            return br_name, r.returncode

        with ThreadPoolExecutor(max_workers=len(branches)) as pool:
            futs = [pool.submit(push_branch, br) for br in branches]
            # On rounds 1..3, kill -9 at a random moment (50-220ms) while pushes are in flight;
            # on rounds 0 and 4, let all pushes finish cleanly before kill -9 so we always test both!
            if 1 <= rnd <= 3:
                time.sleep(rng.uniform(0.05, 0.22))
                stop_server(proc, fh, stop_f, kill=True)
                kills += 1
                results = [f.result() for f in futs]
            else:
                results = [f.result() for f in futs]
                stop_server(proc, fh, stop_f, kill=True)
                kills += 1

        for br, rc in results:
            total_attempts += 1
            if rc == 0:
                acked_tips[br] = batch_oids[br]
                acked_count += 1

    # Reopen after all kill -9s and verify EVERY acknowledged tip survived AND every branch is atomic!
    refs_final = read_refs_map(fg_bin, storage, fmt)
    doctor_rc = run_cmd(
        [str(fg_bin), "doctor", str(storage), TENANT_ID, REPO_ID, "--json"]
    ).returncode
    all_acked_preserved = True
    all_atomic = True
    for br in branches:
        obs = refs_final.get(f"refs/heads/{br}")
        if br in acked_tips:
            if obs != acked_tips[br]:
                # An unacked later push on the same branch may have committed atomically (newer candidate).
                if obs not in all_candidates[br]:
                    all_acked_preserved = False
                else:
                    # Verify acked_tips[br] is an ancestor of obs in our client repo!
                    anc = run_cmd(
                        [str(git_bin), "merge-base", "--is-ancestor", acked_tips[br], obs],
                        cwd=clients[br],
                        env=env_auth,
                    ).returncode
                    if anc != 0:
                        all_acked_preserved = False
        if obs is not None and obs not in all_candidates[br]:
            all_atomic = False

    ok = all_acked_preserved and all_atomic and doctor_rc == 0 and acked_count >= 6
    logger.log(
        step="ac5_kill9_permitted_twin",
        fmt=fmt,
        inp=f"3 concurrent branches x {rounds} rounds with {kills} SIGKILLs",
        expected="all_acked_preserved=True all_atomic=True doctor=0 acked>=6",
        actual=f"acked={acked_count}/{total_attempts} preserved={all_acked_preserved} atomic={all_atomic} doctor={doctor_rc}",
        exit_code=0 if ok else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    if not ok:
        raise AssertionError(f"AC5 failed ({fmt}): acked={acked_count} preserved={all_acked_preserved} atomic={all_atomic} doctor={doctor_rc}")


# ---------------------------------------------------------------------------
# AC 6: Alternating 1-commit push benchmark (>= 40 per format + A/A control)
# ---------------------------------------------------------------------------


def run_ac6_benchmark(
    fg_bin: Path,
    before_fg: Path,
    git_bin: Path,
    area: Path,
    fmt: str,
    pairs: int,
    aa_pairs: int,
    logger: StepLogger,
) -> dict[str, Any]:
    t0 = time.monotonic()

    def setup_arm(bin_path: Path, tag: str) -> tuple[dict[str, Any], subprocess.Popen[str], Any, str, Path]:
        ctx = init_seed_repo(bin_path, git_bin, area, fmt, tag)
        stop_f = area / f"{tag}_stop"
        err_f = area / f"{tag}.err"
        p, fh, url = start_server(bin_path, ctx["storage"], ctx["creds"], stop_f, err_f, fmt, allow_pulls=False)
        return ctx, p, fh, url, stop_f

    def timed_push(ctx: dict[str, Any], url: str, seq: int) -> float:
        work: Path = ctx["work"]
        env = git_env(ctx["home"], token=TOKEN_OWNER)
        (work / "bench.txt").write_text(f"sample-{seq}\n", encoding="utf-8")
        assert run_cmd([str(git_bin), "add", "bench.txt"], cwd=work, env=env).returncode == 0
        assert run_cmd([str(git_bin), "commit", "-m", f"bench {seq}"], cwd=work, env=env).returncode == 0
        s0 = time.perf_counter()
        r = run_cmd([str(git_bin), "push", url, "refs/heads/main:refs/heads/main"], cwd=work, env=env)
        dt_ms = (time.perf_counter() - s0) * 1000.0
        if r.returncode != 0:
            raise RuntimeError(f"bench push {seq} failed: {r.stderr}")
        return dt_ms

    # A/A control: before_fg vs before_fg alternating
    aa1_ctx, p_aa1, fh_aa1, url_aa1, stop_aa1 = setup_arm(before_fg, "bench_aa1")
    aa2_ctx, p_aa2, fh_aa2, url_aa2, stop_aa2 = setup_arm(before_fg, "bench_aa2")
    aa1_samples: list[float] = []
    aa2_samples: list[float] = []
    try:
        # 2 warmup pushes per arm
        for w in range(2):
            timed_push(aa1_ctx, url_aa1, w)
            timed_push(aa2_ctx, url_aa2, w)
        for i in range(aa_pairs):
            if i % 2 == 0:
                aa1_samples.append(timed_push(aa1_ctx, url_aa1, 100 + i))
                aa2_samples.append(timed_push(aa2_ctx, url_aa2, 100 + i))
            else:
                aa2_samples.append(timed_push(aa2_ctx, url_aa2, 100 + i))
                aa1_samples.append(timed_push(aa1_ctx, url_aa1, 100 + i))
    finally:
        stop_server(p_aa1, fh_aa1, stop_aa1)
        stop_server(p_aa2, fh_aa2, stop_aa2)

    # A/B comparison: before_fg vs fg_bin, >= 40 alternating pushes per arm
    b_ctx, p_b, fh_b, url_b, stop_b = setup_arm(before_fg, "bench_before")
    a_ctx, p_a, fh_a, url_a, stop_a = setup_arm(fg_bin, "bench_after")
    before_samples: list[float] = []
    after_samples: list[float] = []
    try:
        for w in range(2):
            timed_push(b_ctx, url_b, w)
            timed_push(a_ctx, url_a, w)
        for i in range(pairs):
            if i % 2 == 0:
                before_samples.append(timed_push(b_ctx, url_b, 1000 + i))
                after_samples.append(timed_push(a_ctx, url_a, 1000 + i))
            else:
                after_samples.append(timed_push(a_ctx, url_a, 1000 + i))
                before_samples.append(timed_push(b_ctx, url_b, 1000 + i))
    finally:
        stop_server(p_b, fh_b, stop_b)
        stop_server(p_a, fh_a, stop_a)

    aa1_med = statistics.median(aa1_samples)
    aa2_med = statistics.median(aa2_samples)
    aa_spread_pct = abs(aa2_med - aa1_med) / aa1_med * 100.0 if aa1_med > 0 else 0.0
    b_med = statistics.median(before_samples)
    a_med = statistics.median(after_samples)
    delta_pct = (a_med - b_med) / b_med * 100.0 if b_med > 0 else 0.0
    b_p90 = sorted(before_samples)[int(0.9 * len(before_samples)) - 1]
    a_p90 = sorted(after_samples)[int(0.9 * len(after_samples)) - 1]

    ok = delta_pct <= 10.0
    logger.log(
        step="ac6_push_cost_benchmark",
        fmt=fmt,
        inp=f"{pairs} alternating before/after pushes + {aa_pairs} A/A control pairs",
        expected="median_growth_pct<=10.0",
        actual=f"before_med={b_med:.2f}ms after_med={a_med:.2f}ms delta={delta_pct:+.2f}% before_p90={b_p90:.2f}ms after_p90={a_p90:.2f}ms aa_spread={aa_spread_pct:.2f}%",
        exit_code=0 if ok else 1,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    return {
        "object_format": fmt,
        "pairs": pairs,
        "aa_pairs": aa_pairs,
        "before_median_ms": round(b_med, 3),
        "after_median_ms": round(a_med, 3),
        "delta_pct": round(delta_pct, 3),
        "before_p90_ms": round(b_p90, 3),
        "after_p90_ms": round(a_p90, 3),
        "aa1_median_ms": round(aa1_med, 3),
        "aa2_median_ms": round(aa2_med, 3),
        "aa_spread_pct": round(aa_spread_pct, 3),
        "before_samples_ms": [round(x, 3) for x in before_samples],
        "after_samples_ms": [round(x, 3) for x in after_samples],
        "aa1_samples_ms": [round(x, 3) for x in aa1_samples],
        "aa2_samples_ms": [round(x, 3) for x in aa2_samples],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fg", required=True, type=Path)
    ap.add_argument("--git", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--ndjson", required=True, type=Path)
    ap.add_argument("--bench-json", required=True, type=Path)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--before-fg", type=Path, default=None)
    ap.add_argument("--bench-pairs", type=int, default=40)
    ap.add_argument("--aa-pairs", type=int, default=20)
    args = ap.parse_args()

    fg_digest = sha256_file(args.fg)
    logger = StepLogger(args.ndjson, args.sha, fg_digest)
    bench_report: dict[str, Any] = {
        "sha": args.sha,
        "fg_digest": fg_digest,
        "before_fg_digest": sha256_file(args.before_fg) if args.before_fg else None,
        "formats": {},
    }

    for fmt in ("sha1", "sha256"):
        fmt_area = args.work / fmt
        fmt_area.mkdir(parents=True, exist_ok=True)

        # AC 1: after-fix push survives synced-only power cut
        after_wal_syncs = run_ac1_push_powercut(
            args.fg, args.git, fmt_area, fmt, "after", True, logger
        )
        # AC 1 negative control: before-fix binary fails the exact same test
        if args.before_fg is not None:
            run_ac1_push_powercut(
                args.before_fg, args.git, fmt_area, fmt, "before_neg", False, logger
            )

        # AC 2: branch delete, approval, merge, token revocation, agent settle
        run_ac2_other_writes(args.fg, args.git, fmt_area, fmt, logger)

        # AC 4: COMMIT-time WAL sync EIO -> 503 outcome_unknown + idempotent retry
        run_ac4_commit_sync_eio(args.fg, args.git, fmt_area, fmt, logger)

        # AC 5: kill -9 permitted twin
        run_ac5_kill9_twin(args.fg, args.git, fmt_area, fmt, logger)

        # AC 6: alternating 40-push cost benchmark + A/A control
        fmt_bench: dict[str, Any] = {"wal_syncs_per_push_after": after_wal_syncs}
        if args.before_fg is not None:
            fmt_bench.update(
                run_ac6_benchmark(
                    args.fg,
                    args.before_fg,
                    args.git,
                    fmt_area,
                    fmt,
                    args.bench_pairs,
                    args.aa_pairs,
                    logger,
                )
            )
            if fmt_bench["delta_pct"] > 10.0:
                bench_report["formats"][fmt] = fmt_bench
                args.bench_json.write_text(
                    json.dumps(bench_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
                raise AssertionError(
                    f"AC6 median push cost grew by {fmt_bench['delta_pct']:.2f}% (>10%) for {fmt}"
                )
        bench_report["formats"][fmt] = fmt_bench

    args.bench_json.write_text(
        json.dumps(bench_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
